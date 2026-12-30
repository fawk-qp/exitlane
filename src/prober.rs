use crate::subscription::PoolSlot;
use std::collections::{BTreeMap, HashMap, HashSet};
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
    pub subscription_id: String,
    pub subscription_name: String,
}

impl std::fmt::Debug for LiveNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveNode")
            .field("slot_index", &self.slot_index)
            .field("local_port", &self.local_port)
            .field("latency_ms", &self.latency_ms)
            .field("country", &self.country)
            .field("ip_masked", &self.ip_masked)
            .field("subscription_id", &self.subscription_id)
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
    default_max_latency_ms: u64,
    limited_ips: &HashSet<String>,
) -> ProbeSummary {
    let sem = Arc::new(Semaphore::new(PROBE_CONCURRENCY));
    let mut handles = Vec::with_capacity(slots.len());
    let mut sub_limits: HashMap<String, u64> = HashMap::new();

    for slot in slots.iter().cloned() {
        sub_limits
            .entry(slot.subscription_id.clone())
            .or_insert(slot.max_latency_ms);
        let permit_sem = Arc::clone(&sem);
        handles.push(tokio::spawn(async move {
            let _permit = permit_sem.acquire_owned().await.ok()?;
            probe_single_slot(slot, timeout_secs).await
        }));
    }

    let mut alive_total = 0usize;
    // Deduplicate external IPs per subscription so a shared egress IP inside one
    // subscription keeps the fastest port while distinct subscriptions retain visibility.
    let mut best_by_key: HashMap<(String, u64), LiveNode> = HashMap::new();

    for handle in handles {
        if let Ok(Some(node)) = handle.await {
            alive_total += 1;
            let key = (node.subscription_id.clone(), node.ip_hash);
            match best_by_key.get(&key) {
                Some(existing) if existing.latency_ms <= node.latency_ms => {}
                _ => {
                    best_by_key.insert(key, node);
                }
            }
        }
    }

    let mut unique_nodes: Vec<LiveNode> = best_by_key.into_values().collect();
    unique_nodes.sort_by_key(|n| (n.latency_ms, n.slot_index));
    let unique_before_filter = unique_nodes.len();
    unique_nodes = filter_nodes_per_subscription(
        unique_nodes,
        default_max_latency_ms,
        &sub_limits,
        limited_ips,
    );

    ProbeSummary {
        total_slots: slots.len(),
        alive_total,
        unique_before_filter,
        unique_nodes,
    }
}

/// Applies latency filtering independently per subscription so a slower cascade
/// subscription is never wiped out alongside a fast subscription.
pub fn filter_nodes_per_subscription(
    unique_nodes: Vec<LiveNode>,
    default_max_latency_ms: u64,
    sub_max_latency: &HashMap<String, u64>,
    limited_ips: &HashSet<String>,
) -> Vec<LiveNode> {
    let mut by_sub: BTreeMap<String, Vec<LiveNode>> = BTreeMap::new();
    for node in unique_nodes {
        by_sub
            .entry(node.subscription_id.clone())
            .or_default()
            .push(node);
    }

    let mut kept = Vec::new();
    for (sub_id, group) in by_sub {
        let limit = sub_max_latency
            .get(&sub_id)
            .copied()
            .unwrap_or(default_max_latency_ms);
        kept.extend(filter_group_by_latency(group, limit, limited_ips));
    }
    kept.sort_by_key(|n| (n.latency_ms, n.slot_index));
    kept
}

fn filter_group_by_latency(
    group: Vec<LiveNode>,
    max_latency_ms: u64,
    limited_ips: &HashSet<String>,
) -> Vec<LiveNode> {
    if max_latency_ms == 0 {
        return group;
    }
    let fast: Vec<LiveNode> = group
        .iter()
        .filter(|n| n.latency_ms <= max_latency_ms)
        .cloned()
        .collect();
    let fast_free_count = fast.iter().filter(|n| !limited_ips.contains(&n.ip)).count();
    if fast_free_count >= 5 {
        fast
    } else {
        group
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
        subscription_id: slot.subscription_id,
        subscription_name: slot.subscription_name,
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

    fn node(slot: usize, latency_ms: u64, ip: &str, sub_id: &str) -> LiveNode {
        LiveNode {
            slot_index: slot,
            local_port: 42_001 + slot as u16,
            latency_ms,
            country: "EE".to_string(),
            ip: ip.to_string(),
            ip_masked: mask_ip(ip),
            ip_hash: slot as u64,
            subscription_id: sub_id.to_string(),
            subscription_name: sub_id.to_string(),
        }
    }

    #[test]
    fn latency_filter_falls_back_when_fast_nodes_are_limited() {
        let nodes = vec![
            node(0, 60, "203.0.113.1", "sub-1"),
            node(1, 70, "203.0.113.2", "sub-1"),
            node(2, 80, "203.0.113.3", "sub-1"),
            node(3, 90, "203.0.113.4", "sub-1"),
            node(4, 100, "203.0.113.5", "sub-1"),
            node(5, 110, "203.0.113.6", "sub-1"),
            node(6, 650, "198.51.100.1", "sub-1"),
            node(7, 720, "198.51.100.2", "sub-1"),
        ];
        let all_fast_limited: HashSet<String> = (1..=6).map(|i| format!("203.0.113.{i}")).collect();
        let sub_limits = HashMap::new();

        // All 6 fast nodes are limited -> fallback keeps the slower free nodes too.
        let kept =
            filter_nodes_per_subscription(nodes.clone(), 500, &sub_limits, &all_fast_limited);
        assert_eq!(kept.len(), 8);
        assert!(kept.iter().any(|n| n.ip == "198.51.100.1"));

        // If 5 fast nodes are free, filter keeps only the fast subset.
        let one_limited: HashSet<String> = ["203.0.113.1".to_string()].into_iter().collect();
        let filtered = filter_nodes_per_subscription(nodes, 500, &sub_limits, &one_limited);
        assert_eq!(filtered.len(), 6);
        assert!(filtered.iter().all(|n| n.latency_ms <= 500));
    }

    #[test]
    fn per_subscription_fallback_preserves_slow_cascade_alongside_fast_pool() {
        let mut nodes = Vec::new();
        // Fast subscription: 6 nodes at 60..110 ms + 1 slow node at 800 ms.
        for i in 0..6 {
            nodes.push(node(
                i,
                60 + (i as u64) * 10,
                &format!("203.0.113.{}", i + 1),
                "fast",
            ));
        }
        nodes.push(node(6, 800, "203.0.113.99", "fast"));
        // Slow cascade subscription: 3 nodes at 850..950 ms (all above 500 ms global limit).
        for i in 0..3 {
            nodes.push(node(
                10 + i,
                850 + (i as u64) * 50,
                &format!("198.51.100.{}", i + 1),
                "cascade",
            ));
        }

        let sub_limits = HashMap::new();
        let empty_limits = HashSet::new();
        let kept = filter_nodes_per_subscription(nodes, 500, &sub_limits, &empty_limits);

        let fast_kept: Vec<&LiveNode> = kept
            .iter()
            .filter(|n| n.subscription_id == "fast")
            .collect();
        let cascade_kept: Vec<&LiveNode> = kept
            .iter()
            .filter(|n| n.subscription_id == "cascade")
            .collect();

        // Fast subscription trimmed its 800ms outlier because it has 6 fast free nodes.
        assert_eq!(fast_kept.len(), 6);
        assert!(fast_kept.iter().all(|n| n.latency_ms <= 500));
        // Slow cascade subscription kept all 3 of its 850-950ms nodes via per-sub fallback.
        assert_eq!(cascade_kept.len(), 3);
    }
}
