use crate::subscription::PoolSlot;
use std::collections::HashMap;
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

    if max_latency_ms > 0 {
        let fast: Vec<LiveNode> = unique_nodes
            .iter()
            .filter(|n| n.latency_ms <= max_latency_ms)
            .cloned()
            .collect();
        if fast.len() >= 5 {
            unique_nodes = fast;
        }
    }

    ProbeSummary {
        total_slots: slots.len(),
        alive_total,
        unique_before_filter,
        unique_nodes,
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
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "??".to_string());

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
