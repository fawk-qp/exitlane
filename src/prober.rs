use crate::subscription::PoolSlot;
use std::collections::{HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

const PROBE_URL: &str = "https://cloudflare.com/cdn-cgi/trace";
const PROBE_CONCURRENCY: usize = 15;

#[derive(Clone)]
pub struct LiveNode {
    pub slot_index: usize,
    pub local_port: u16,
    pub latency_ms: u64,
    pub country: String,
    /// Full external IP; used only as a cooldown key and never logged or sent to UI.
    pub ip: String,
    pub ip_masked: String,
    pub ip_hash: u64,
}

impl std::fmt::Debug for LiveNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveNode")
            .field("slot_index", &self.slot_index)
            .field("local_port", &self.local_port)
            .field("latency_ms", &self.latency_ms)
            .field("country", &self.country)
            .field("ip_masked", &self.ip_masked)
            .finish_non_exhaustive()
    }
}

pub struct ProbeSummary {
    pub total_slots: usize,
    pub alive_total: usize,
    pub unique_before_filter: usize,
    pub unique_nodes: Vec<LiveNode>,
}

pub async fn probe_pool(
    slots: &[PoolSlot],
    timeout_secs: u64,
    max_latency_ms: u64,
    limited_ips: &HashSet<String>,
) -> ProbeSummary {
    let sem = Arc::new(Semaphore::new(PROBE_CONCURRENCY));
    let mut handles = Vec::with_capacity(slots.len());

    for &slot in slots {
        let permit_sem = Arc::clone(&sem);
        handles.push(tokio::spawn(async move {
            let _permit = permit_sem.acquire_owned().await.ok()?;
            probe_single_slot(slot, timeout_secs).await
        }));
    }

    let mut alive_total = 0usize;
    let mut best_by_ip: HashMap<u64, LiveNode> = HashMap::new();

    for handle in handles {
        if let Ok(Some(node)) = handle.await {
            alive_total += 1;
            match best_by_ip.get(&node.ip_hash) {
                Some(existing) if existing.latency_ms <= node.latency_ms => {}
                _ => {
                    best_by_ip.insert(node.ip_hash, node);
                }
            }
        }
    }

    let mut unique_nodes: Vec<LiveNode> = best_by_ip.into_values().collect();
    unique_nodes.sort_by_key(|n| (n.latency_ms, n.slot_index));
    let unique_before_filter = unique_nodes.len();
    unique_nodes = filter_nodes_by_latency(unique_nodes, max_latency_ms, limited_ips);

    ProbeSummary {
        total_slots: slots.len(),
        alive_total,
        unique_before_filter,
        unique_nodes,
    }
}

pub fn filter_nodes_by_latency(
    unique_nodes: Vec<LiveNode>,
    max_latency_ms: u64,
    limited_ips: &HashSet<String>,
) -> Vec<LiveNode> {
    if max_latency_ms == 0 {
        return unique_nodes;
    }
    let fast: Vec<LiveNode> = unique_nodes
        .iter()
        .filter(|n| n.latency_ms <= max_latency_ms)
        .cloned()
        .collect();
    let fast_free_count = fast.iter().filter(|n| !limited_ips.contains(&n.ip)).count();
    if fast_free_count >= 5 {
        fast
    } else {
        unique_nodes
    }
}

async fn probe_single_slot(slot: PoolSlot, timeout_secs: u64) -> Option<LiveNode> {
    let proxy_url = format!(
        "socks5h://{}:{}",
        std::net::Ipv4Addr::LOCALHOST,
        slot.local_port
    );
    let proxy = reqwest::Proxy::all(&proxy_url).ok()?;
    let client = reqwest::Client::builder()
        .proxy(proxy)
        .timeout(Duration::from_secs(timeout_secs))
        .build()
        .ok()?;

    let start = Instant::now();
    let resp = client.get(PROBE_URL).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body = resp.text().await.ok()?;
    let latency_ms = start.elapsed().as_millis() as u64;

    let mut ip = None;
    let mut loc = None;
    for line in body.lines() {
        if let Some(v) = line.strip_prefix("ip=") {
            ip = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("loc=") {
            loc = Some(v.trim().to_string());
        }
    }

    let full_ip = ip.filter(|s| !s.is_empty())?;
    let country = loc
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_alphabetic()))
        .unwrap_or_default();

    let mut hasher = DefaultHasher::new();
    full_ip.hash(&mut hasher);
    let ip_hash = hasher.finish();

    let ip_masked = mask_ip(&full_ip);
    Some(LiveNode {
        slot_index: slot.index,
        local_port: slot.local_port,
        latency_ms,
        country,
        ip: full_ip,
        ip_masked,
        ip_hash,
    })
}

pub fn mask_ip(ip: &str) -> String {
    if ip.contains('.') {
        let parts: Vec<&str> = ip.split('.').collect();
        if parts.len() == 4 {
            return format!("{}.*.*.{}", parts[0], parts[3]);
        }
    } else if ip.contains(':') {
        let parts: Vec<&str> = ip.split(':').filter(|p| !p.is_empty()).collect();
        if parts.len() >= 2 {
            return format!("{}:*:{}", parts[0], parts[parts.len() - 1]);
        }
    }
    "***".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(slot: usize, latency_ms: u64, ip: &str) -> LiveNode {
        LiveNode {
            slot_index: slot,
            local_port: 42_001 + slot as u16,
            latency_ms,
            country: "EE".to_string(),
            ip: ip.to_string(),
            ip_masked: mask_ip(ip),
            ip_hash: slot as u64,
        }
    }

    #[test]
    fn latency_filter_falls_back_when_fast_nodes_are_limited() {
        let nodes = vec![
            node(0, 60, "203.0.113.1"),
            node(1, 70, "203.0.113.2"),
            node(2, 80, "203.0.113.3"),
            node(3, 90, "203.0.113.4"),
            node(4, 100, "203.0.113.5"),
            node(5, 110, "203.0.113.6"),
            node(6, 650, "198.51.100.1"),
            node(7, 720, "198.51.100.2"),
        ];
        let all_fast_limited: HashSet<String> = (1..=6).map(|i| format!("203.0.113.{i}")).collect();

        // All 6 fast nodes are limited -> fallback keeps the slower free nodes too.
        let kept = filter_nodes_by_latency(nodes.clone(), 500, &all_fast_limited);
        assert_eq!(kept.len(), 8);
        assert!(kept.iter().any(|n| n.ip == "198.51.100.1"));

        // If 5 fast nodes are free, filter keeps only the fast subset.
        let one_limited: HashSet<String> = ["203.0.113.1".to_string()].into_iter().collect();
        let filtered = filter_nodes_by_latency(nodes, 500, &one_limited);
        assert_eq!(filtered.len(), 6);
        assert!(filtered.iter().all(|n| n.latency_ms <= 500));
    }
}
