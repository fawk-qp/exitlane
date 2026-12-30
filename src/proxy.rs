use crate::cooldown::{
    format_remaining, reason_label, unix_now, CooldownBook, CooldownPolicy, LimitReset,
};
use crate::prober::{mask_ip, LiveNode};
use anyhow::{anyhow, Context, Result};
use serde::Serialize;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Mutex, RwLock};
use tokio_socks::tcp::Socks5Stream;
use tracing::{debug, info, warn};

const MAX_HEADER_BYTES: usize = 65_536;
const MAX_EVENTS: usize = 40;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_FAILOVER_ATTEMPTS: usize = 3;
const QUARANTINE_TTL: Duration = Duration::from_secs(45);

#[derive(Clone, Debug, Serialize)]
pub struct StatusSnapshot {
    pub country: String,
    pub ip_masked: String,
    pub latency_ms: u64,
    pub active_port: u16,
    pub proxy_port: u16,
    pub alive_nodes: usize,
    pub rotations: u64,
    pub proxied_requests: u64,
    pub last_host: Option<String>,
    pub uptime_secs: u64,
    pub rotating: bool,
    pub hooked: bool,
    pub xray_alive: bool,
    pub setup_required: bool,
    pub xray_found: bool,
    pub active_scope: Option<String>,
    pub active_subscription_id: Option<String>,
    pub active_subscription_name: Option<String>,
    pub last_error: Option<String>,
    /// Total active saved limits, including IPs that are not in the current probe pool.
    pub cooldown_nodes: usize,
    pub active_cooldown_remaining_secs: u64,
    pub cooldown_triggered_at: Option<u64>,
    pub active_cooldown_until: Option<u64>,
    pub active_cooldown_reason: Option<String>,
    pub cooldowns: Vec<CooldownView>,
}

#[derive(Clone, Debug, Serialize)]
pub struct CooldownView {
    pub country: String,
    pub ip_masked: String,
    pub until_unix: u64,
    pub remaining_secs: u64,
    pub triggered_at_unix: Option<u64>,
    pub reason: String,
}

#[derive(Clone, Debug, Default)]
pub struct SubscriptionRuntimeStats {
    pub total_nodes: usize,
    pub last_error: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct NodeView {
    pub index: usize,
    pub port: u16,
    pub country: String,
    pub ip_masked: String,
    pub latency_ms: u64,
    pub active: bool,
    pub subscription_id: String,
    pub subscription_name: String,
    pub cooldown_until: Option<u64>,
    pub cooldown_remaining_secs: u64,
    pub cooldown_reason: Option<String>,
    pub cooldown_triggered_at: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct ActiveToken {
    pub ip: String,
    pub ip_masked: String,
    pub country: String,
    pub generation: u64,
}

impl ActiveToken {
    pub fn label(&self) -> String {
        node_label(&self.country, &self.ip_masked)
    }
}

fn normalize_country(country: &str) -> String {
    let trimmed = country.trim();
    if trimmed.len() == 2 && trimmed.bytes().all(|b| b.is_ascii_alphabetic()) {
        trimmed.to_ascii_uppercase()
    } else {
        String::new()
    }
}

fn node_label(country: &str, ip_masked: &str) -> String {
    let country = normalize_country(country);
    if country.is_empty() {
        ip_masked.to_string()
    } else {
        format!("{country} {ip_masked}")
    }
}

fn first_octet(ip: &str) -> Option<u16> {
    match ip.parse::<IpAddr>().ok()? {
        IpAddr::V4(v4) => Some(u16::from(v4.octets()[0])),
        IpAddr::V6(v6) => Some(v6.segments()[0]),
    }
}

struct PoolInner {
    nodes: Vec<LiveNode>,
    active_idx: usize,
    /// Short-lived in-memory quarantine for ports that failed upstream connect.
    /// Never persisted to `cooldowns.json`.
    quarantined_until: HashMap<u16, Instant>,
}

impl PoolInner {
    fn prune_quarantine(&mut self, now: Instant) {
        self.quarantined_until.retain(|_, until| *until > now);
    }

    fn is_quarantined(&self, port: u16, now: Instant) -> bool {
        self.quarantined_until
            .get(&port)
            .is_some_and(|until| *until > now)
    }
}

pub struct NodeRotator {
    pool: RwLock<PoolInner>,
    active: Arc<RwLock<Option<LiveNode>>>,
    failover_lock: Mutex<()>,
    switch_lock: Mutex<()>,
    rotation_tx: watch::Sender<bool>,
    rotation_rx: watch::Receiver<bool>,
    generation_seq: AtomicU64,
    generation_tx: watch::Sender<u64>,
    generation_rx: watch::Receiver<u64>,
    rotations: AtomicU64,
    proxied_requests: AtomicU64,
    hooked: AtomicBool,
    xray_alive: AtomicBool,
    setup_required: AtomicBool,
    xray_found: AtomicBool,
    proxy_port: AtomicU16,
    active_scope: RwLock<Option<String>>,
    subscription_stats: RwLock<HashMap<String, SubscriptionRuntimeStats>>,
    last_error: RwLock<Option<String>>,
    last_host: RwLock<Option<String>>,
    events: StdMutex<VecDeque<String>>,
    cooldowns: Arc<CooldownBook>,
    cooldown_policy: CooldownPolicy,
    started_at: Instant,
}

fn pick_initial_index_in(
    nodes: &[LiveNode],
    indices: &[usize],
    active_cd: &HashMap<String, crate::cooldown::CooldownEntry>,
) -> usize {
    indices
        .iter()
        .copied()
        .find(|&index| !active_cd.contains_key(&nodes[index].ip))
        .or_else(|| {
            indices
                .iter()
                .copied()
                .filter_map(|index| {
                    active_cd
                        .get(&nodes[index].ip)
                        .map(|entry| (index, entry.until_unix))
                })
                .min_by_key(|(index, until)| {
                    let node = &nodes[*index];
                    (*until, node.latency_ms, *index)
                })
                .map(|(index, _)| index)
        })
        .unwrap_or_else(|| indices.first().copied().unwrap_or(0))
}

fn pick_initial_index(
    nodes: &[LiveNode],
    active_cd: &HashMap<String, crate::cooldown::CooldownEntry>,
) -> usize {
    let all: Vec<usize> = (0..nodes.len()).collect();
    pick_initial_index_in(nodes, &all, active_cd)
}

impl NodeRotator {
    pub fn new(
        nodes: Vec<LiveNode>,
        cooldowns: Arc<CooldownBook>,
        cooldown_policy: CooldownPolicy,
    ) -> Result<Arc<Self>> {
        if nodes.is_empty() {
            anyhow::bail!("Cannot initialize NodeRotator with empty node list");
        }
        Ok(Self::build(nodes, cooldowns, cooldown_policy, false, true))
    }

    pub fn new_empty(
        cooldowns: Arc<CooldownBook>,
        cooldown_policy: CooldownPolicy,
        xray_found: bool,
    ) -> Arc<Self> {
        Self::build(Vec::new(), cooldowns, cooldown_policy, true, xray_found)
    }

    fn build(
        nodes: Vec<LiveNode>,
        cooldowns: Arc<CooldownBook>,
        cooldown_policy: CooldownPolicy,
        setup_required: bool,
        xray_found: bool,
    ) -> Arc<Self> {
        let now = unix_now();
        let active_cd = cooldowns.active_filtered(now);
        let (active_idx, first) = if nodes.is_empty() {
            (0, None)
        } else {
            let idx = pick_initial_index(&nodes, &active_cd);
            let node = nodes[idx].clone();
            (idx, Some(node))
        };
        let restored = if active_cd.is_empty() {
            None
        } else {
            let mut items: Vec<(u64, String, String)> = active_cd
                .iter()
                .map(|(ip, entry)| {
                    let country = if entry.country.is_empty() {
                        nodes
                            .iter()
                            .find(|node| node.ip == *ip)
                            .map(|node| node.country.clone())
                            .unwrap_or_default()
                    } else {
                        entry.country.clone()
                    };
                    (entry.until_unix, country, mask_ip(ip))
                })
                .collect();
            items.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.2.cmp(&b.2)));
            let list = items
                .iter()
                .map(|(_, country, masked)| node_label(country, masked))
                .collect::<Vec<_>>()
                .join(", ");
            Some(format!("Восстановлено лимитов: {} — {list}", items.len()))
        };
        let (rotation_tx, rotation_rx) = watch::channel(false);
        let (generation_tx, generation_rx) = watch::channel(0u64);
        let has_nodes = first.is_some();
        let rotator = Arc::new(Self {
            pool: RwLock::new(PoolInner {
                nodes,
                active_idx,
                quarantined_until: HashMap::new(),
            }),
            active: Arc::new(RwLock::new(first)),
            failover_lock: Mutex::new(()),
            switch_lock: Mutex::new(()),
            rotation_tx,
            rotation_rx,
            generation_seq: AtomicU64::new(0),
            generation_tx,
            generation_rx,
            rotations: AtomicU64::new(0),
            proxied_requests: AtomicU64::new(0),
            hooked: AtomicBool::new(false),
            xray_alive: AtomicBool::new(has_nodes && !setup_required),
            setup_required: AtomicBool::new(setup_required),
            xray_found: AtomicBool::new(xray_found),
            proxy_port: AtomicU16::new(41987),
            active_scope: RwLock::new(None),
            subscription_stats: RwLock::new(HashMap::new()),
            last_error: RwLock::new(None),
            last_host: RwLock::new(None),
            events: StdMutex::new(VecDeque::with_capacity(MAX_EVENTS)),
            cooldowns,
            cooldown_policy,
            started_at: Instant::now(),
        });
        rotator.report_cooldown_error();
        if let Some(event) = restored {
            rotator.push_event(event);
        }
        rotator
    }

    fn report_cooldown_error(&self) {
        if let Some(message) = self.cooldowns.take_error() {
            self.push_event(format!("ERROR: {message}"));
        }
    }

    pub fn subscribe_generation(&self) -> watch::Receiver<u64> {
        self.generation_rx.clone()
    }

    pub fn current_generation(&self) -> u64 {
        self.generation_seq.load(Ordering::Relaxed)
    }

    pub async fn active_token(&self) -> Option<ActiveToken> {
        let _guard = self.switch_lock.lock().await;
        let node = self.active.read().await.clone()?;
        Some(ActiveToken {
            ip: node.ip,
            ip_masked: node.ip_masked,
            country: node.country,
            generation: self.current_generation(),
        })
    }

    fn bump_generation(&self) {
        let next = self.generation_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let _ = self.generation_tx.send(next);
    }

    pub fn set_xray_alive(&self, alive: bool) {
        self.xray_alive.store(alive, Ordering::Relaxed);
    }

    pub fn set_proxy_port(&self, port: u16) {
        self.proxy_port.store(port, Ordering::Relaxed);
    }

    pub fn set_setup_state(&self, setup_required: bool, xray_found: bool) {
        self.setup_required.store(setup_required, Ordering::Relaxed);
        self.xray_found.store(xray_found, Ordering::Relaxed);
    }

    pub async fn enter_setup_mode(&self, xray_found: bool) {
        let _guard = self.switch_lock.lock().await;
        {
            let mut pool = self.pool.write().await;
            pool.nodes.clear();
            pool.active_idx = 0;
            pool.quarantined_until.clear();
        }
        *self.active.write().await = None;
        self.setup_required.store(true, Ordering::Relaxed);
        self.xray_found.store(xray_found, Ordering::Relaxed);
        self.xray_alive.store(false, Ordering::Relaxed);
        self.bump_generation();
    }

    pub async fn set_subscription_stats(&self, stats: HashMap<String, SubscriptionRuntimeStats>) {
        *self.subscription_stats.write().await = stats;
    }

    pub async fn subscription_stats_snapshot(&self) -> HashMap<String, SubscriptionRuntimeStats> {
        self.subscription_stats.read().await.clone()
    }

    pub async fn set_last_error(&self, error: Option<String>) {
        *self.last_error.write().await = error;
    }

    pub async fn rename_subscription(&self, id: &str, new_name: &str) {
        {
            let mut pool = self.pool.write().await;
            for node in &mut pool.nodes {
                if node.subscription_id == id {
                    node.subscription_name = new_name.to_string();
                }
            }
        }
        let mut active = self.active.write().await;
        if let Some(node) = active.as_mut() {
            if node.subscription_id == id {
                node.subscription_name = new_name.to_string();
            }
        }
    }

    pub async fn active_scope(&self) -> Option<String> {
        self.active_scope.read().await.clone()
    }

    pub async fn set_scope(&self, scope: Option<String>) -> Option<LiveNode> {
        let _guard = self.switch_lock.lock().await;
        let normalized = scope
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        *self.active_scope.write().await = normalized.clone();

        let now = unix_now();
        let active_cd = self.cooldowns.snapshot_active(now).await;
        self.report_cooldown_error();

        let switched = {
            let mut pool = self.pool.write().await;
            if let Some(ref target_sub) = normalized {
                let cur_matches = pool
                    .nodes
                    .get(pool.active_idx)
                    .is_some_and(|n| n.subscription_id == *target_sub);
                if !cur_matches {
                    let sub_indices: Vec<usize> = pool
                        .nodes
                        .iter()
                        .enumerate()
                        .filter_map(|(i, n)| (n.subscription_id == *target_sub).then_some(i))
                        .collect();
                    if !sub_indices.is_empty() {
                        let next_idx = pick_initial_index_in(&pool.nodes, &sub_indices, &active_cd);
                        pool.active_idx = next_idx;
                        Some(pool.nodes[next_idx].clone())
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            }
        };

        if let Some(next_node) = switched {
            *self.active.write().await = Some(next_node.clone());
            self.rotations.fetch_add(1, Ordering::Relaxed);
            self.bump_generation();
            self.push_event(format!(
                "SELECT -> {} ({} ms, port {})",
                node_label(&next_node.country, &next_node.ip_masked),
                next_node.latency_ms,
                next_node.local_port
            ));
        }

        self.active.read().await.clone()
    }

    pub async fn notify_xray_restarted(&self) {
        self.pool.write().await.quarantined_until.clear();
        self.set_xray_alive(true);
        self.bump_generation();
        self.push_event("XRAY Перезапущен");
    }

    pub async fn active_limited_ips(&self) -> HashSet<String> {
        let now = unix_now();
        self.cooldowns
            .snapshot_active(now)
            .await
            .into_keys()
            .collect()
    }

    pub fn set_hooked(&self, hooked: bool) {
        self.hooked.store(hooked, Ordering::Relaxed);
    }

    pub fn push_event(&self, message: impl AsRef<str>) {
        let ts = utc_hms();
        let entry = format!("[{ts}] {}", message.as_ref());
        if let Ok(mut guard) = self.events.lock() {
            if guard.len() >= MAX_EVENTS {
                guard.pop_front();
            }
            guard.push_back(entry);
        }
    }

    pub fn recent_events(&self) -> Vec<String> {
        self.events
            .lock()
            .map(|g| g.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub async fn try_current(&self) -> Option<LiveNode> {
        self.active.read().await.clone()
    }

    #[cfg(test)]
    pub async fn current(&self) -> LiveNode {
        self.active
            .read()
            .await
            .clone()
            .expect("test rotator has an active node")
    }

    pub async fn nodes_snapshot(&self) -> Vec<NodeView> {
        let now = unix_now();
        let active_cd = self.cooldowns.snapshot_active(now).await;
        self.report_cooldown_error();
        let pool = self.pool.read().await;
        let cur_port = if pool.nodes.is_empty() {
            0
        } else {
            pool.nodes
                .get(pool.active_idx)
                .map(|n| n.local_port)
                .unwrap_or(0)
        };
        pool.nodes
            .iter()
            .enumerate()
            .map(|(i, n)| {
                let entry = active_cd.get(&n.ip).filter(|entry| entry.until_unix > now);
                NodeView {
                    index: i,
                    port: n.local_port,
                    country: normalize_country(&n.country),
                    ip_masked: n.ip_masked.clone(),
                    latency_ms: n.latency_ms,
                    active: cur_port != 0 && n.local_port == cur_port,
                    subscription_id: n.subscription_id.clone(),
                    subscription_name: n.subscription_name.clone(),
                    cooldown_until: entry.map(|e| e.until_unix),
                    cooldown_remaining_secs: entry
                        .map(|e| e.until_unix.saturating_sub(now))
                        .unwrap_or(0),
                    cooldown_reason: entry.map(|e| e.reason.clone()),
                    cooldown_triggered_at: entry
                        .filter(|e| e.triggered_at_unix > 0)
                        .map(|e| e.triggered_at_unix),
                }
            })
            .collect()
    }

    pub async fn record_proxied_request(&self, host_port: String) {
        self.proxied_requests.fetch_add(1, Ordering::Relaxed);
        *self.last_host.write().await = Some(host_port);
    }

    pub async fn status(&self) -> StatusSnapshot {
        let now = unix_now();
        let active_cd = self.cooldowns.snapshot_active(now).await;
        self.report_cooldown_error();
        let (alive_nodes, mut cooldowns) = {
            let pool = self.pool.read().await;
            let cooldowns = active_cd
                .iter()
                .map(|(ip, entry)| {
                    let raw_country = if entry.country.is_empty() {
                        pool.nodes
                            .iter()
                            .find(|node| node.ip == *ip)
                            .map(|node| node.country.clone())
                            .unwrap_or_default()
                    } else {
                        entry.country.clone()
                    };
                    let country = normalize_country(&raw_country);
                    CooldownView {
                        country,
                        ip_masked: mask_ip(ip),
                        until_unix: entry.until_unix,
                        remaining_secs: entry.until_unix.saturating_sub(now),
                        triggered_at_unix: (entry.triggered_at_unix > 0)
                            .then_some(entry.triggered_at_unix),
                        reason: entry.reason.clone(),
                    }
                })
                .collect::<Vec<_>>();
            (pool.nodes.len(), cooldowns)
        };
        cooldowns.sort_by(|a, b| {
            a.remaining_secs
                .cmp(&b.remaining_secs)
                .then_with(|| a.ip_masked.cmp(&b.ip_masked))
        });
        let cur = self.active.read().await.clone();
        let last_host = self.last_host.read().await.clone();
        let last_error = self.last_error.read().await.clone();
        let active_scope = self.active_scope.read().await.clone();
        let active_entry = cur
            .as_ref()
            .and_then(|node| active_cd.get(&node.ip))
            .filter(|entry| entry.until_unix > now);
        let active_cooldown_remaining_secs = active_entry
            .map(|e| e.until_unix.saturating_sub(now))
            .unwrap_or(0);
        let (country, ip_masked, latency_ms, active_port, active_sub_id, active_sub_name) =
            match cur {
                Some(node) => (
                    normalize_country(&node.country),
                    node.ip_masked,
                    node.latency_ms,
                    node.local_port,
                    (!node.subscription_id.is_empty()).then_some(node.subscription_id),
                    (!node.subscription_name.is_empty()).then_some(node.subscription_name),
                ),
                None => (String::new(), String::new(), 0, 0, None, None),
            };
        StatusSnapshot {
            country,
            ip_masked,
            latency_ms,
            active_port,
            proxy_port: self.proxy_port.load(Ordering::Relaxed),
            alive_nodes,
            rotations: self.rotations.load(Ordering::Relaxed),
            proxied_requests: self.proxied_requests.load(Ordering::Relaxed),
            last_host,
            uptime_secs: self.started_at.elapsed().as_secs(),
            rotating: *self.rotation_rx.borrow(),
            hooked: self.hooked.load(Ordering::Relaxed),
            xray_alive: self.xray_alive.load(Ordering::Relaxed),
            setup_required: self.setup_required.load(Ordering::Relaxed),
            xray_found: self.xray_found.load(Ordering::Relaxed),
            active_scope,
            active_subscription_id: active_sub_id,
            active_subscription_name: active_sub_name,
            last_error,
            cooldown_nodes: active_cd.len(),
            active_cooldown_remaining_secs,
            cooldown_triggered_at: active_entry
                .filter(|e| e.triggered_at_unix > 0)
                .map(|e| e.triggered_at_unix),
            active_cooldown_until: active_entry.map(|e| e.until_unix),
            active_cooldown_reason: active_entry.map(|e| e.reason.clone()),
            cooldowns,
        }
    }

    pub async fn select_by_port(&self, port: u16) -> Result<LiveNode> {
        let _guard = self.switch_lock.lock().await;
        let _ = self.rotation_tx.send(true);
        let res = self.select_by_port_inner(port).await;
        let _ = self.rotation_tx.send(false);
        res
    }

    async fn select_by_port_inner(&self, port: u16) -> Result<LiveNode> {
        let (next_node, changed) = {
            let mut pool = self.pool.write().await;
            let target_idx = pool
                .nodes
                .iter()
                .position(|n| n.local_port == port)
                .ok_or_else(|| anyhow!("No alive node with local port {port}"))?;
            let prev_port = pool.nodes.get(pool.active_idx).map(|n| n.local_port);
            let next_node = pool.nodes[target_idx].clone();
            pool.active_idx = target_idx;
            pool.quarantined_until.remove(&port);
            (next_node, prev_port != Some(port))
        };

        *self.active.write().await = Some(next_node.clone());
        if changed {
            let count = self.rotations.fetch_add(1, Ordering::Relaxed) + 1;
            self.bump_generation();
            info!(
                reason = "manual-select",
                rotation = count,
                country = %next_node.country,
                ip = %next_node.ip_masked,
                latency_ms = next_node.latency_ms,
                port = next_node.local_port,
                "Switched active proxy node"
            );
            self.push_event(format!(
                "SELECT -> {} ({} ms, port {})",
                node_label(&next_node.country, &next_node.ip_masked),
                next_node.latency_ms,
                next_node.local_port
            ));
        }
        Ok(next_node)
    }

    pub async fn rotate(&self, reason: &str) -> Result<LiveNode> {
        let _guard = self.switch_lock.lock().await;
        self.rotate_locked(reason, false).await
    }

    async fn rotate_for_limit(
        &self,
        reason: &str,
        expected_generation: u64,
    ) -> Result<Option<LiveNode>> {
        let _guard = self.switch_lock.lock().await;
        if self.current_generation() != expected_generation {
            return Ok(None);
        }
        self.rotate_locked(reason, true).await.map(Some)
    }

    async fn rotate_locked(
        &self,
        reason: &str,
        prefer_different_network: bool,
    ) -> Result<LiveNode> {
        let _ = self.rotation_tx.send(true);
        let res = self.rotate_inner(reason, prefer_different_network).await;
        let _ = self.rotation_tx.send(false);
        res
    }

    async fn rotate_inner(&self, reason: &str, prefer_different_network: bool) -> Result<LiveNode> {
        let now = unix_now();
        let mono_now = Instant::now();
        let active_cd = self.cooldowns.snapshot_active(now).await;
        self.report_cooldown_error();
        let scope = self.active_scope.read().await.clone();
        let (next_node, exhausted_waited_secs) = {
            let mut pool = self.pool.write().await;
            if pool.nodes.is_empty() {
                anyhow::bail!("No alive nodes available for rotation");
            }
            pool.prune_quarantine(mono_now);
            let len = pool.nodes.len();
            let cur_idx = pool.active_idx.min(len - 1);
            let cur_node = pool.nodes[cur_idx].clone();
            let cur_hash = cur_node.ip_hash;

            // Restrict candidates to active_scope when set; fall back to all nodes
            // only if the scoped subscription has 0 alive nodes in the pool.
            let candidate_indices: Vec<usize> = match scope.as_deref() {
                Some(sub_id) => {
                    let scoped: Vec<usize> = pool
                        .nodes
                        .iter()
                        .enumerate()
                        .filter_map(|(i, n)| (n.subscription_id == sub_id).then_some(i))
                        .collect();
                    if scoped.is_empty() {
                        (0..len).collect()
                    } else {
                        scoped
                    }
                }
                None => (0..len).collect(),
            };

            let on_cooldown =
                |node: &LiveNode| active_cd.get(&node.ip).is_some_and(|e| e.until_unix > now);

            let best_free = |skip_quarantine: bool, filter: &dyn Fn(&LiveNode) -> bool| {
                candidate_indices
                    .iter()
                    .copied()
                    .filter(|&index| {
                        let node = &pool.nodes[index];
                        !on_cooldown(node) && node.ip_hash != cur_hash
                    })
                    .filter(|&index| {
                        !skip_quarantine
                            || !pool.is_quarantined(pool.nodes[index].local_port, mono_now)
                    })
                    .filter(|&index| filter(&pool.nodes[index]))
                    .min_by_key(|&index| {
                        let node = &pool.nodes[index];
                        let q_until = pool.quarantined_until.get(&node.local_port).copied();
                        (q_until, node.latency_ms, index)
                    })
            };
            let cur_octet = first_octet(&cur_node.ip);
            let pick_free = |skip_quarantine: bool| {
                if prefer_different_network {
                    // Different country first, then a different /8, then the fastest
                    // remaining free node in the same country and subnet.
                    best_free(skip_quarantine, &|node| node.country != cur_node.country)
                        .or_else(|| {
                            best_free(skip_quarantine, &|node| {
                                node.country == cur_node.country
                                    && first_octet(&node.ip) != cur_octet
                            })
                        })
                        .or_else(|| best_free(skip_quarantine, &|_| true))
                } else {
                    best_free(skip_quarantine, &|_| true)
                }
            };
            let has_other_ip = candidate_indices
                .iter()
                .any(|&index| pool.nodes[index].ip_hash != cur_hash);
            if !has_other_ip {
                anyhow::bail!("Only 1 unique IP node is alive; cannot switch to a different IP");
            }

            let free_diff = pick_free(true).or_else(|| pick_free(false));
            let any_free = candidate_indices
                .iter()
                .any(|&index| !on_cooldown(&pool.nodes[index]));
            let allow_cooldown_fallback = !any_free || reason == "upstream-failover";

            let (target_idx, waited_secs) = if let Some(index) = free_diff {
                (index, None)
            } else if allow_cooldown_fallback {
                // Every other live node in scope is on cooldown: pick a different IP that recovers first.
                let (index, until) = candidate_indices
                    .iter()
                    .copied()
                    .filter(|&index| pool.nodes[index].ip_hash != cur_hash)
                    .filter_map(|index| {
                        let node = &pool.nodes[index];
                        active_cd
                            .get(&node.ip)
                            .filter(|entry| entry.until_unix > now)
                            .map(|entry| (index, entry.until_unix))
                    })
                    .min_by_key(|(index, until)| {
                        let node = &pool.nodes[*index];
                        (
                            pool.is_quarantined(node.local_port, mono_now),
                            *until,
                            prefer_different_network && node.country == cur_node.country,
                            prefer_different_network && first_octet(&node.ip) == cur_octet,
                            node.latency_ms,
                        )
                    })
                    .ok_or_else(|| anyhow!("All other live nodes are unavailable"))?;
                (index, Some(until.saturating_sub(now)))
            } else {
                anyhow::bail!("All other unique IP nodes are currently rate-limited");
            };

            let chosen = pool.nodes[target_idx].clone();
            pool.active_idx = target_idx;
            (chosen, waited_secs)
        };

        if let Some(wait_secs) = exhausted_waited_secs {
            warn!(
                remaining_secs = wait_secs,
                country = %next_node.country,
                "Все живые ноды в лимите"
            );
            self.push_event(format!(
                "WARN: Все живые ноды в лимите — выбрана {} (сброс через {})",
                node_label(&next_node.country, &next_node.ip_masked),
                format_remaining(wait_secs)
            ));
        }

        *self.active.write().await = Some(next_node.clone());
        let count = self.rotations.fetch_add(1, Ordering::Relaxed) + 1;
        self.bump_generation();

        info!(
            reason = reason,
            rotation = count,
            country = %next_node.country,
            ip = %next_node.ip_masked,
            latency_ms = next_node.latency_ms,
            port = next_node.local_port,
            "Rotated active proxy node"
        );
        self.push_event(format!(
            "ROTATE -> {} ({} ms)",
            node_label(&next_node.country, &next_node.ip_masked),
            next_node.latency_ms
        ));

        Ok(next_node)
    }

    async fn node_by_port(&self, port: u16) -> Option<LiveNode> {
        self.pool
            .read()
            .await
            .nodes
            .iter()
            .find(|node| node.local_port == port)
            .cloned()
    }

    /// Marks the active node IP as rate-limited from a watcher log event and rotates.
    ///
    /// The cooldown is written and flushed to disk for the IP that was active when
    /// the limit fired, before any rotation can change the active node. `token`
    /// carries the watcher's snapshot generation so a manual hop that already
    /// changed the active node prevents a second, redundant automatic rotation.
    pub async fn apply_log_limit(&self, token: ActiveToken, reset: LimitReset) {
        let now = unix_now();
        let (until_unix, reason) = self.cooldown_policy.resolve(reset, now);
        if self
            .cooldowns
            .set(&token.ip, now, until_unix, reason, &token.country)
            .await
            .is_err()
        {
            self.report_cooldown_error();
        }
        self.push_event(format!(
            "LIMIT {} · сброс через {} ({})",
            token.label(),
            format_remaining(until_unix.saturating_sub(now)),
            reason_label(reason)
        ));
        match self
            .rotate_for_limit("opencode-log-trigger", token.generation)
            .await
        {
            Ok(Some(_)) => {}
            Ok(None) => {
                self.push_event(format!(
                    "SKIP Пропуск авторотации: активный IP уже сменён ({})",
                    token.label()
                ));
            }
            Err(err) => {
                warn!("Limit rotation failed: {}", err);
                self.push_event(format!("SKIP Пропуск авторотации: {}", err));
            }
        }
    }

    /// Manually puts a node on cooldown; without `secs` uses the configured default.
    pub async fn cooldown_set_port(&self, port: u16, secs: Option<u64>) -> Result<()> {
        let node = self
            .node_by_port(port)
            .await
            .ok_or_else(|| anyhow!("No alive node with local port {port}"))?;
        let now = unix_now();
        let (until_unix, reason) = match secs {
            Some(secs) => (now.saturating_add(secs), "manual"),
            None => self.cooldown_policy.default_until(now),
        };
        if self
            .cooldowns
            .set(&node.ip, now, until_unix, reason, &node.country)
            .await
            .is_err()
        {
            self.report_cooldown_error();
        }
        self.push_event(format!(
            "LIMIT {} · сброс через {} ({})",
            node_label(&node.country, &node.ip_masked),
            format_remaining(until_unix.saturating_sub(now)),
            reason_label(reason)
        ));
        Ok(())
    }

    /// Clears the cooldown bound to the external IP of the node on `port`.
    pub async fn cooldown_clear_port(&self, port: u16) -> Result<bool> {
        let node = self
            .node_by_port(port)
            .await
            .ok_or_else(|| anyhow!("No alive node with local port {port}"))?;
        let removed = self.cooldowns.clear_ip(&node.ip).await;
        self.report_cooldown_error();
        if removed {
            self.push_event(format!(
                "LIMIT {} снят",
                node_label(&node.country, &node.ip_masked)
            ));
        }
        Ok(removed)
    }

    /// Clears every stored per-IP cooldown and returns how many were removed.
    pub async fn cooldown_clear_all(&self) -> usize {
        let removed = self.cooldowns.clear_all().await;
        self.report_cooldown_error();
        if removed > 0 {
            self.push_event(format!("LIMIT сброшены все ({removed})"));
        }
        removed
    }

    pub async fn failover_from(&self, failed_port: u16) -> Option<LiveNode> {
        let _guard = self.failover_lock.lock().await;
        {
            let mut pool = self.pool.write().await;
            pool.quarantined_until
                .insert(failed_port, Instant::now() + QUARANTINE_TTL);
        }
        let cur = self.active.read().await.clone()?;
        if cur.local_port != failed_port {
            return Some(cur);
        }
        let _switch = self.switch_lock.lock().await;
        match self.rotate_locked("upstream-failover", true).await {
            Ok(node) => Some(node),
            Err(err) => {
                warn!("Failover rotation failed: {}", err);
                None
            }
        }
    }

    pub async fn replace_nodes(&self, new_nodes: Vec<LiveNode>) -> Result<LiveNode> {
        if new_nodes.is_empty() {
            anyhow::bail!("Reprobe returned 0 alive nodes; keeping existing pool");
        }
        let _guard = self.switch_lock.lock().await;
        let prev = self.active.read().await.clone();
        let scope = self.active_scope.read().await.clone();
        let now = unix_now();
        let active_cd = self.cooldowns.active_filtered(now);

        let preferred_indices: Vec<usize> = match scope.as_deref() {
            Some(sub_id) => {
                let scoped: Vec<usize> = new_nodes
                    .iter()
                    .enumerate()
                    .filter_map(|(i, n)| (n.subscription_id == sub_id).then_some(i))
                    .collect();
                if scoped.is_empty() {
                    (0..new_nodes.len()).collect()
                } else {
                    scoped
                }
            }
            None => (0..new_nodes.len()).collect(),
        };

        let keep_idx = match prev.as_ref() {
            Some(prev_node) if !active_cd.contains_key(&prev_node.ip) => preferred_indices
                .iter()
                .copied()
                .find(|&i| new_nodes[i].ip_hash == prev_node.ip_hash)
                .unwrap_or_else(|| {
                    pick_initial_index_in(&new_nodes, &preferred_indices, &active_cd)
                }),
            _ => pick_initial_index_in(&new_nodes, &preferred_indices, &active_cd),
        };
        let chosen = new_nodes[keep_idx].clone();
        let node_changed = match prev {
            Some(prev_node) => {
                chosen.ip_hash != prev_node.ip_hash || chosen.local_port != prev_node.local_port
            }
            None => false,
        };

        {
            let mut pool = self.pool.write().await;
            pool.nodes = new_nodes;
            pool.active_idx = keep_idx;
            pool.quarantined_until.clear();
        }

        *self.active.write().await = Some(chosen.clone());
        self.setup_required.store(false, Ordering::Relaxed);
        if node_changed {
            self.rotations.fetch_add(1, Ordering::Relaxed);
            self.bump_generation();
        }
        Ok(chosen)
    }
}

pub async fn bind_proxy(listen_port: u16) -> Result<TcpListener> {
    let addr = (std::net::Ipv4Addr::LOCALHOST, listen_port);
    let listener = TcpListener::bind(addr).await.with_context(|| {
        format!("Could not bind proxy port {listen_port}. Is ExitLane already running?")
    })?;
    info!(port = listen_port, "Local HTTP proxy listening");
    Ok(listener)
}

pub async fn run_proxy(
    listener: TcpListener,
    rotator: Arc<NodeRotator>,
    proxy_port: u16,
    control_port: u16,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, _peer)) => {
                        let rot = Arc::clone(&rotator);
                        let client_shutdown = shutdown.clone();
                        tokio::spawn(async move {
                            if let Err(err) =
                                handle_client(stream, rot, proxy_port, control_port, client_shutdown)
                                    .await
                            {
                                debug!("Proxy connection closed: {}", err);
                            }
                        });
                    }
                    Err(err) => {
                        warn!("Proxy accept error: {}", err);
                    }
                }
            }
        }
    }
    Ok(())
}

enum HeadReadError {
    Timeout,
    TooLarge,
    Io(std::io::Error),
}

async fn handle_client(
    mut client: TcpStream,
    rotator: Arc<NodeRotator>,
    proxy_port: u16,
    control_port: u16,
    shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let _ = client.set_nodelay(true);
    let (header_bytes, leftover) = match read_http_head(&mut client).await {
        Ok(pair) => pair,
        Err(HeadReadError::Timeout) => {
            let _ = client
                .write_all(b"HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
            anyhow::bail!("Timed out reading client HTTP headers");
        }
        Err(HeadReadError::TooLarge) => {
            let _ = client
                .write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
            anyhow::bail!("HTTP request headers exceed maximum size");
        }
        Err(HeadReadError::Io(e)) => return Err(e.into()),
    };

    if header_bytes.is_empty() {
        return Ok(());
    }

    let head_str = String::from_utf8_lossy(&header_bytes);
    let mut lines = head_str.split("\r\n");
    let request_line = lines
        .next()
        .filter(|l| !l.trim().is_empty())
        .ok_or_else(|| anyhow!("Empty HTTP request line"))?;
    let mut parts = request_line.split_whitespace();
    let method = match parts.next() {
        Some(m) if !m.is_empty() => m,
        _ => {
            let _ = client
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            anyhow::bail!("Malformed HTTP request line");
        }
    };
    let target = match parts.next() {
        Some(t) if !t.is_empty() => t,
        _ => {
            let _ = client
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            anyhow::bail!("Missing target in HTTP request line");
        }
    };
    let version = parts.next().unwrap_or("HTTP/1.1");

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = match parse_host_port(target, 443) {
            Ok(hp) => hp,
            Err(err) => {
                let _ = client
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                return Err(err);
            }
        };
        if is_blocked_target(&host, port, proxy_port, control_port) {
            let _ = client
                .write_all(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            anyhow::bail!("Blocked proxy loop to local port {port}");
        }
        let (upstream, used_node, gen_rx, start_gen) = match connect_target_fresh(
            &host,
            port,
            &rotator,
            proxy_port,
            control_port,
        )
        .await
        {
            Ok(s) => s,
            Err(err) => {
                let _ = client
                        .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                return Err(err);
            }
        };
        let is_proxied = used_node.is_some();
        if let Some(node) = used_node {
            let host_port = display_target(&host, port);
            rotator.record_proxied_request(host_port.clone()).await;
            let msg = format!(
                "CONNECT {} via {} ({})",
                host_port, node.country, node.local_port
            );
            info!("{}", msg);
            rotator.push_event(msg);
        } else {
            debug!("CONNECT via DIRECT");
        }
        // Final generation guard right before writing 200 Connection Established
        // so a concurrent rotation during metadata recording cannot leave a stale tunnel.
        let (mut upstream, gen_rx, start_gen) = if is_proxied && *gen_rx.borrow() != start_gen {
            drop(upstream);
            match connect_target_fresh(&host, port, &rotator, proxy_port, control_port).await {
                Ok((stream, _, rx, gen)) => (stream, rx, gen),
                Err(err) => {
                    let _ = client
                            .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    return Err(err);
                }
            }
        } else {
            (upstream, gen_rx, start_gen)
        };
        let _ = upstream.set_nodelay(true);
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        if !leftover.is_empty() {
            upstream.write_all(&leftover).await?;
        }
        tunnel_streams(
            &mut client,
            &mut upstream,
            is_proxied,
            gen_rx,
            start_gen,
            shutdown,
        )
        .await;
        return Ok(());
    }

    let (host, port, origin_target) = match parse_http_proxy_target(target, &head_str) {
        Ok(parsed) => parsed,
        Err(err) => {
            let _ = client
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return Err(err);
        }
    };
    if is_blocked_target(&host, port, proxy_port, control_port) {
        let _ = client
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        anyhow::bail!("Blocked proxy loop to local port {port}");
    }
    let (mut upstream, used_node, gen_rx, start_gen) =
        match connect_target_fresh(&host, port, &rotator, proxy_port, control_port).await {
            Ok(s) => s,
            Err(err) => {
                let _ = client
                .write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
                return Err(err);
            }
        };
    let is_proxied = used_node.is_some();
    if let Some(node) = used_node {
        let host_port = display_target(&host, port);
        rotator.record_proxied_request(host_port.clone()).await;
        let msg = format!(
            "{} {} via {} ({})",
            method, host_port, node.country, node.local_port
        );
        info!("{}", msg);
        rotator.push_event(msg);
    } else {
        debug!("{} via DIRECT", method);
    }
    let _ = upstream.set_nodelay(true);

    let mut rewritten = String::with_capacity(header_bytes.len());
    rewritten.push_str(&format!("{method} {origin_target} {version}\r\n"));
    let mut has_host = false;
    for line in head_str.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((hname, _hval)) = line.split_once(':') {
            let trimmed_name = hname.trim();
            if trimmed_name.eq_ignore_ascii_case("proxy-connection")
                || trimmed_name.eq_ignore_ascii_case("proxy-authorization")
            {
                continue;
            }
            if trimmed_name.eq_ignore_ascii_case("host") {
                has_host = true;
            }
        }
        rewritten.push_str(line);
        rewritten.push_str("\r\n");
    }
    if !has_host {
        let host_hdr = if port == 80 {
            bracket_if_ipv6(&host)
        } else {
            format_host_port(&host, port)
        };
        rewritten.push_str(&format!("Host: {host_hdr}\r\n"));
    }
    rewritten.push_str("\r\n");

    upstream.write_all(rewritten.as_bytes()).await?;
    if !leftover.is_empty() {
        upstream.write_all(&leftover).await?;
    }
    tunnel_streams(
        &mut client,
        &mut upstream,
        is_proxied,
        gen_rx,
        start_gen,
        shutdown,
    )
    .await;
    Ok(())
}

async fn tunnel_streams(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    is_proxied: bool,
    mut gen_rx: watch::Receiver<u64>,
    start_gen: u64,
    mut shutdown: watch::Receiver<bool>,
) {
    let wait_shutdown = async {
        if *shutdown.borrow() {
            return;
        }
        loop {
            if shutdown.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
            if *shutdown.borrow() {
                break;
            }
        }
    };

    if !is_proxied {
        tokio::select! {
            _ = tokio::io::copy_bidirectional(client, upstream) => {}
            _ = wait_shutdown => {
                let _ = client.shutdown().await;
                let _ = upstream.shutdown().await;
            }
        }
        return;
    }

    // Close keep-alive tunnels on rotation so the client reconnects through the new node.
    if *gen_rx.borrow() != start_gen {
        debug!("Closing keep-alive tunnel due to IP rotation");
        let _ = client.shutdown().await;
        let _ = upstream.shutdown().await;
        return;
    }
    tokio::select! {
        _ = tokio::io::copy_bidirectional(client, upstream) => {}
        _ = wait_shutdown => {
            let _ = client.shutdown().await;
            let _ = upstream.shutdown().await;
        }
        _ = async {
            loop {
                if *gen_rx.borrow() != start_gen {
                    break;
                }
                if gen_rx.changed().await.is_err() {
                    std::future::pending::<()>().await;
                }
            }
        } => {
            debug!("Closing keep-alive tunnel due to IP rotation");
            let _ = client.shutdown().await;
            let _ = upstream.shutdown().await;
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum AttemptGenCheck {
    Fresh(u64),
    RetryOnNewNode,
    StaleExhausted,
}

fn verify_attempt_generation(
    attempt_gen: u64,
    current_gen: u64,
    has_retries_left: bool,
) -> AttemptGenCheck {
    if current_gen == attempt_gen {
        AttemptGenCheck::Fresh(attempt_gen)
    } else if has_retries_left {
        AttemptGenCheck::RetryOnNewNode
    } else {
        AttemptGenCheck::StaleExhausted
    }
}

async fn connect_target_fresh(
    host: &str,
    port: u16,
    rotator: &NodeRotator,
    proxy_port: u16,
    control_port: u16,
) -> Result<(TcpStream, Option<LiveNode>, watch::Receiver<u64>, u64)> {
    if is_blocked_target(host, port, proxy_port, control_port) {
        anyhow::bail!("Blocked proxy loop to local port {port}");
    }
    if is_loopback_host(host) {
        let gen_rx = rotator.subscribe_generation();
        let start_gen = *gen_rx.borrow();
        let stream =
            tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect((host, port)))
                .await
                .context("Direct loopback connect timed out")??;
        let _ = stream.set_nodelay(true);
        return Ok((stream, None, gen_rx, start_gen));
    }

    let mut candidate = rotator
        .try_current()
        .await
        .ok_or_else(|| anyhow!("No active proxy node configured"))?;
    let mut last_err: Option<anyhow::Error> = None;

    for attempt in 0..MAX_FAILOVER_ATTEMPTS {
        let gen_rx = rotator.subscribe_generation();
        let attempt_gen = *gen_rx.borrow();
        match connect_via_socks5(candidate.local_port, host, port).await {
            Ok(stream) => {
                let current_gen = *gen_rx.borrow();
                match verify_attempt_generation(
                    attempt_gen,
                    current_gen,
                    attempt + 1 < MAX_FAILOVER_ATTEMPTS,
                ) {
                    AttemptGenCheck::Fresh(gen) => {
                        return Ok((stream, Some(candidate), gen_rx, gen));
                    }
                    AttemptGenCheck::RetryOnNewNode => {
                        // A concurrent rotation happened before we answered the client;
                        // switch cleanly to the new active node instead of sending 200
                        // and immediately dropping the tunnel with ECONNRESET.
                        drop(stream);
                        let Some(next) = rotator.try_current().await else {
                            anyhow::bail!("No active proxy node available after rotation");
                        };
                        candidate = next;
                        continue;
                    }
                    AttemptGenCheck::StaleExhausted => {
                        // Never stamp an old-node socket with the newer generation.
                        drop(stream);
                        anyhow::bail!("Active node rotated while establishing upstream connection");
                    }
                }
            }
            Err(err) => {
                let reason = classify_connect_error(&err);
                warn!(
                    attempt = attempt + 1,
                    port = candidate.local_port,
                    country = %candidate.country,
                    ip = %candidate.ip_masked,
                    reason = reason,
                    "Active SOCKS5 node connect failed; quarantining and attempting failover"
                );
                rotator.push_event(format!(
                    "ERR {}:{} — {}",
                    candidate.ip_masked, candidate.local_port, reason
                ));
                last_err = Some(err);
                match rotator.failover_from(candidate.local_port).await {
                    Some(next) if next.local_port != candidate.local_port => {
                        candidate = next;
                    }
                    _ => break,
                }
            }
        }
    }

    Err(last_err.unwrap_or_else(|| anyhow!("All SOCKS5 upstream attempts failed")))
}

fn classify_connect_error(err: &anyhow::Error) -> &'static str {
    use std::io::ErrorKind;

    for cause in err.chain() {
        if let Some(io_err) = cause.downcast_ref::<std::io::Error>() {
            match io_err.kind() {
                ErrorKind::ConnectionRefused => return "connection refused",
                ErrorKind::TimedOut => return "timed out",
                ErrorKind::ConnectionReset => return "connection reset",
                ErrorKind::ConnectionAborted => return "connection aborted",
                ErrorKind::BrokenPipe => return "broken pipe",
                ErrorKind::UnexpectedEof => return "unexpected eof",
                ErrorKind::NotConnected => return "unreachable",
                _ => {}
            }
        }
        let lower = cause.to_string().to_ascii_lowercase();
        if lower.contains("refused") {
            return "connection refused";
        }
        if lower.contains("timed out") || lower.contains("timeout") {
            return "timed out";
        }
        if lower.contains("reset") {
            return "connection reset";
        }
        if lower.contains("aborted") {
            return "connection aborted";
        }
        if lower.contains("unreachable") {
            return "unreachable";
        }
    }
    for cause in err.chain() {
        if cause.to_string().to_ascii_lowercase().contains("socks") {
            return "socks5 error";
        }
    }
    "connect failed"
}

async fn connect_via_socks5(socks_port: u16, host: &str, port: u16) -> Result<TcpStream> {
    let socks_stream = tokio::time::timeout(
        UPSTREAM_CONNECT_TIMEOUT,
        Socks5Stream::connect((std::net::Ipv4Addr::LOCALHOST, socks_port), (host, port)),
    )
    .await
    .context("SOCKS5 upstream connect timed out")?
    .context("SOCKS5 upstream connect failed")?;
    let stream = socks_stream.into_inner();
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

fn is_blocked_target(host: &str, port: u16, proxy_port: u16, control_port: u16) -> bool {
    (port == proxy_port || port == control_port) && is_local_host(host)
}

fn is_local_host(host: &str) -> bool {
    let clean = host
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.');
    if clean.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match clean.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.is_loopback() || v4.is_unspecified(),
        Ok(IpAddr::V6(v6)) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6
                    .to_ipv4_mapped()
                    .map(|v4| v4.is_loopback() || v4.is_unspecified())
                    .unwrap_or(false)
        }
        Err(_) => false,
    }
}

fn is_loopback_host(host: &str) -> bool {
    let clean = host
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.');
    if clean.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => v4.is_loopback(),
            IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6
                        .to_ipv4_mapped()
                        .map(|v4| v4.is_loopback())
                        .unwrap_or(false)
            }
        };
    }
    false
}

async fn read_http_head(
    stream: &mut TcpStream,
) -> std::result::Result<(Vec<u8>, Vec<u8>), HeadReadError> {
    tokio::time::timeout(HEADER_READ_TIMEOUT, async {
        let mut buf = Vec::with_capacity(1024);
        let mut tmp = [0u8; 2048];
        loop {
            let n = stream.read(&mut tmp).await.map_err(HeadReadError::Io)?;
            if n == 0 {
                if buf.is_empty() {
                    return Ok((buf, Vec::new()));
                }
                return Err(HeadReadError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "EOF before end of HTTP headers",
                )));
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = find_header_end(&buf) {
                let head_end = pos + 4;
                if head_end > MAX_HEADER_BYTES {
                    return Err(HeadReadError::TooLarge);
                }
                let leftover = buf.split_off(head_end);
                return Ok((buf, leftover));
            }
            if buf.len() > MAX_HEADER_BYTES {
                return Err(HeadReadError::TooLarge);
            }
        }
    })
    .await
    .unwrap_or(Err(HeadReadError::Timeout))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn bracket_if_ipv6(host: &str) -> String {
    if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

fn display_target(host: &str, port: u16) -> String {
    let host = host.trim_end_matches('.');
    if host.parse::<IpAddr>().is_ok() || host.contains(['@', '/', '?', '#', ':', '\\']) {
        return format!("***:{port}");
    }
    let mut parts = host.rsplit('.');
    match (parts.next(), parts.next()) {
        (Some(tld), Some(name)) if tld.chars().all(|c| c.is_ascii_alphabetic()) => {
            format!("{name}.{tld}:{port}")
        }
        _ => format!("***:{port}"),
    }
}

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn parse_host_port(authority: &str, default_port: u16) -> Result<(String, u16)> {
    let trimmed = authority.trim();
    if trimmed.is_empty() {
        anyhow::bail!("Missing target host");
    }

    if let Some(rest) = trimmed.strip_prefix('[') {
        let end_bracket = rest
            .find(']')
            .ok_or_else(|| anyhow!("Unclosed IPv6 bracket in host"))?;
        let host = &rest[..end_bracket];
        if host.is_empty() || host.parse::<Ipv6Addr>().is_err() {
            anyhow::bail!("Invalid bracketed IPv6 host");
        }
        let after = &rest[end_bracket + 1..];
        let port = if after.is_empty() {
            default_port
        } else if let Some(p) = after.strip_prefix(':') {
            let parsed = p.parse::<u16>().context("Invalid IPv6 port")?;
            if parsed == 0 {
                anyhow::bail!("Port cannot be 0");
            }
            parsed
        } else {
            anyhow::bail!("Unexpected trailing characters after IPv6 literal");
        };
        return Ok((host.to_string(), port));
    }

    if let Some((h, p)) = trimmed.rsplit_once(':') {
        if !h.contains(':') {
            if h.is_empty() {
                anyhow::bail!("Missing host before port");
            }
            let port = p.parse::<u16>().context("Invalid port number")?;
            if port == 0 {
                anyhow::bail!("Port cannot be 0");
            }
            return Ok((h.to_string(), port));
        }
        if trimmed.parse::<Ipv6Addr>().is_ok() {
            return Ok((trimmed.to_string(), default_port));
        }
        anyhow::bail!("Invalid IPv6 authority (wrap IPv6 address in brackets)");
    }

    Ok((trimmed.to_string(), default_port))
}

fn has_http_scheme_ignore_case(target: &str) -> bool {
    let bytes = target.as_bytes();
    (bytes.len() >= 7 && bytes[..7].eq_ignore_ascii_case(b"http://"))
        || (bytes.len() >= 8 && bytes[..8].eq_ignore_ascii_case(b"https://"))
}

fn parse_http_proxy_target(target: &str, head_str: &str) -> Result<(String, u16, String)> {
    if has_http_scheme_ignore_case(target) {
        let parsed = url::Url::parse(target).context("Invalid absolute HTTP proxy URL")?;
        let host = parsed
            .host_str()
            .ok_or_else(|| anyhow!("Missing host in HTTP proxy URL"))?
            .trim_matches(|c| c == '[' || c == ']')
            .to_string();
        let default_port = if parsed.scheme().eq_ignore_ascii_case("https") {
            443
        } else {
            80
        };
        let port = parsed.port().unwrap_or(default_port);
        let mut path = parsed.path().to_string();
        if path.is_empty() {
            path.push('/');
        }
        if let Some(q) = parsed.query() {
            path.push('?');
            path.push_str(q);
        }
        return Ok((host, port, path));
    }

    if !target.starts_with('/') && target != "*" {
        anyhow::bail!("Invalid relative HTTP request target");
    }

    for line in head_str.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("host") {
                let (host, port) = parse_host_port(val.trim(), 80)?;
                return Ok((host, port, target.to_string()));
            }
        }
    }

    anyhow::bail!("HTTP proxy request missing both absolute URL and Host header")
}

fn utc_hms() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let h = (secs / 3600) % 24;
    let m = (secs / 60) % 60;
    let s = secs % 60;
    format!("{h:02}:{m:02}:{s:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cooldown::{CooldownBook, CooldownPolicy};
    use std::path::PathBuf;

    fn ip_for(suffix: u8) -> String {
        format!("{}.{}.{}.{}", 203, 0, 113, suffix)
    }

    fn make_node(port: u16, latency_ms: u64, suffix: u8) -> LiveNode {
        make_node_with(port, latency_ms, suffix, "EE", &ip_for(suffix))
    }

    fn make_node_with(port: u16, latency_ms: u64, suffix: u8, country: &str, ip: &str) -> LiveNode {
        make_node_sub(port, latency_ms, suffix, country, ip, "sub-1", "Sub 1")
    }

    fn make_node_sub(
        port: u16,
        latency_ms: u64,
        suffix: u8,
        country: &str,
        ip: &str,
        sub_id: &str,
        sub_name: &str,
    ) -> LiveNode {
        LiveNode {
            slot_index: usize::from(port - 42_000),
            local_port: port,
            latency_ms,
            country: country.to_string(),
            ip: ip.to_string(),
            ip_masked: mask_ip(ip),
            ip_hash: u64::from(suffix),
            subscription_id: sub_id.to_string(),
            subscription_name: sub_name.to_string(),
        }
    }

    fn make_rotator(nodes: Vec<LiveNode>) -> (Arc<NodeRotator>, Arc<CooldownBook>) {
        let cooldowns = CooldownBook::in_memory();
        let policy = CooldownPolicy::new("utc_midnight", 21_600).unwrap();
        let rotator = NodeRotator::new(nodes, Arc::clone(&cooldowns), policy).unwrap();
        (rotator, cooldowns)
    }

    #[tokio::test]
    async fn rotation_skips_nodes_with_active_cooldown() {
        let (rotator, cooldowns) = make_rotator(vec![
            make_node(42_001, 50, 1),
            make_node(42_002, 80, 2),
            make_node(42_003, 120, 3),
        ]);
        let now = unix_now();
        cooldowns
            .set(&ip_for(1), now, now + 600, "manual", "EE")
            .await
            .unwrap();

        let first = rotator.rotate("test-hop").await.unwrap();
        assert_eq!(first.local_port, 42_002);
        // The fastest node is still cooling down, so the next hop uses 42003.
        let second = rotator.rotate("test-hop").await.unwrap();
        assert_eq!(second.local_port, 42_003);
        let status = rotator.status().await;
        assert_eq!(status.alive_nodes, 3);
        assert_eq!(status.cooldown_nodes, 1);

        let nodes = rotator.nodes_snapshot().await;
        let cooled = nodes.iter().find(|n| n.port == 42_001).unwrap();
        assert!(cooled.cooldown_remaining_secs > 0);
        assert_eq!(cooled.cooldown_reason.as_deref(), Some("manual"));
        assert!(cooled.cooldown_until.is_some());
        assert_eq!(cooled.cooldown_triggered_at, Some(now));
        let free = nodes.iter().find(|n| n.port == 42_003).unwrap();
        assert_eq!(free.cooldown_remaining_secs, 0);
        assert_eq!(free.cooldown_until, None);
        assert_eq!(free.cooldown_reason, None);
        assert_eq!(free.cooldown_triggered_at, None);
    }

    #[tokio::test]
    async fn all_nodes_on_cooldown_pick_soonest_and_warn() {
        let (rotator, cooldowns) = make_rotator(vec![
            make_node(42_001, 50, 1),
            make_node(42_002, 80, 2),
            make_node(42_003, 120, 3),
        ]);
        let now = unix_now();
        cooldowns
            .set(&ip_for(1), now, now + 900, "manual", "EE")
            .await
            .unwrap();
        cooldowns
            .set(&ip_for(2), now, now + 300, "manual", "EE")
            .await
            .unwrap();
        cooldowns
            .set(&ip_for(3), now, now + 600, "manual", "EE")
            .await
            .unwrap();

        let chosen = rotator.rotate("test-hop").await.unwrap();
        assert_eq!(chosen.local_port, 42_002);
        assert!(rotator
            .recent_events()
            .iter()
            .any(|event| event.contains("Все живые ноды в лимите")));
        let status = rotator.status().await;
        assert_eq!(status.cooldown_nodes, 3);
        assert!(status.active_cooldown_remaining_secs > 0);
    }

    #[tokio::test]
    async fn log_limit_marks_active_ip_and_rotates() {
        let (rotator, _) = make_rotator(vec![make_node(42_001, 50, 1), make_node(42_002, 80, 2)]);
        let before = unix_now();
        let token = rotator.active_token().await.unwrap();
        rotator
            .apply_log_limit(token, LimitReset::UtcMidnight)
            .await;

        let status = rotator.status().await;
        assert_eq!(status.active_port, 42_002);
        assert_eq!(status.cooldown_nodes, 1);
        let events = rotator.recent_events();
        assert!(events
            .iter()
            .any(|event| event.contains("LIMIT EE 203.*.*.1 · сброс через")
                && event.contains("00:00 UTC")));
        assert!(events
            .iter()
            .any(|event| event.contains("ROTATE -> EE 203.*.*.2 (80 ms)")));
        let nodes = rotator.nodes_snapshot().await;
        let cooled = nodes
            .iter()
            .find(|n| n.port == 42_001 && n.cooldown_remaining_secs > 0)
            .expect("previous active node is marked");
        assert!(cooled
            .cooldown_triggered_at
            .is_some_and(|triggered| triggered >= before));
        assert_eq!(cooled.cooldown_reason.as_deref(), Some("utc_midnight"));
    }

    #[tokio::test]
    async fn consecutive_limits_on_new_ips_rotate_without_long_pause() {
        let (rotator, _) = make_rotator(vec![
            make_node_with(42_001, 50, 11, "EE", "203.0.113.11"),
            make_node_with(42_002, 60, 12, "SE", "198.51.100.12"),
            make_node_with(42_003, 70, 13, "DE", "192.0.2.13"),
            make_node_with(42_004, 80, 14, "FI", "203.0.113.14"),
        ]);

        let first = rotator.active_token().await.unwrap();
        rotator
            .apply_log_limit(first, LimitReset::UtcMidnight)
            .await;
        assert_eq!(rotator.current().await.local_port, 42_002);

        let second = rotator.active_token().await.unwrap();
        rotator
            .apply_log_limit(second, LimitReset::UtcMidnight)
            .await;
        assert_eq!(rotator.current().await.local_port, 42_003);

        let status = rotator.status().await;
        assert_eq!(status.rotations, 2);
        assert_eq!(status.cooldown_nodes, 2);
    }

    #[tokio::test]
    async fn duplicate_limit_after_switch_does_not_rotate_again() {
        let (rotator, _) = make_rotator(vec![
            make_node_with(42_001, 50, 21, "EE", "203.0.113.21"),
            make_node_with(42_002, 60, 22, "SE", "198.51.100.22"),
            make_node_with(42_003, 70, 23, "DE", "192.0.2.23"),
        ]);

        let token = rotator.active_token().await.unwrap();
        rotator
            .apply_log_limit(token.clone(), LimitReset::UtcMidnight)
            .await;
        let after_first = rotator.current().await;
        assert_eq!(rotator.status().await.rotations, 1);

        rotator
            .apply_log_limit(token, LimitReset::UtcMidnight)
            .await;
        assert_eq!(rotator.current().await.local_port, after_first.local_port);
        assert_eq!(rotator.status().await.rotations, 1);
        assert!(rotator
            .recent_events()
            .iter()
            .any(|event| event.contains("SKIP Пропуск авторотации: активный IP уже сменён")));
    }

    #[tokio::test]
    async fn limit_rotation_prefers_free_node_from_another_country() {
        let (rotator, _) = make_rotator(vec![
            make_node_with(42_001, 20, 31, "EE", "203.0.113.31"),
            make_node_with(42_002, 25, 32, "EE", "203.0.113.32"),
            make_node_with(42_003, 90, 33, "SE", "198.51.100.33"),
        ]);

        let token = rotator.active_token().await.unwrap();
        assert_eq!(token.country, "EE");
        rotator
            .apply_log_limit(token, LimitReset::UtcMidnight)
            .await;

        let active = rotator.current().await;
        assert_eq!(active.local_port, 42_003);
        assert_eq!(active.country, "SE");
    }

    #[tokio::test]
    async fn limit_rotation_prefers_different_first_octet_when_country_matches() {
        let (rotator, _) = make_rotator(vec![
            make_node_with(42_001, 20, 41, "EE", "203.0.113.41"),
            make_node_with(42_002, 25, 42, "EE", "203.0.113.42"),
            make_node_with(42_003, 90, 43, "EE", "198.51.100.43"),
        ]);

        let token = rotator.active_token().await.unwrap();
        rotator
            .apply_log_limit(token, LimitReset::UtcMidnight)
            .await;

        assert_eq!(rotator.current().await.local_port, 42_003);
    }

    #[tokio::test]
    async fn restored_limit_without_country_has_no_question_marks() {
        let cooldowns = CooldownBook::in_memory();
        let now = unix_now();
        cooldowns
            .set("5.83.137.29", now, now + 3600, "utc_midnight", "")
            .await
            .unwrap();
        let policy = CooldownPolicy::new("utc_midnight", 21_600).unwrap();
        let rotator = NodeRotator::new(
            vec![make_node(42_001, 50, 1), make_node(42_002, 80, 2)],
            cooldowns,
            policy,
        )
        .unwrap();

        let events = rotator.recent_events();
        assert!(events.iter().any(|event| {
            event.contains("Восстановлено лимитов: 1")
                && event.contains("5.*.*.29")
                && !event.contains("??")
        }));
    }

    #[tokio::test]
    async fn node_switch_notifies_open_tunnels() {
        let (rotator, _) = make_rotator(vec![
            make_node(42_001, 50, 1),
            make_node(42_002, 80, 2),
            make_node(42_003, 120, 3),
        ]);
        let mut gen_rx = rotator.subscribe_generation();
        let initial = *gen_rx.borrow();
        rotator.rotate("test-hop").await.unwrap();
        gen_rx.changed().await.unwrap();
        let after_rotate = *gen_rx.borrow();
        assert!(after_rotate > initial);

        let target = rotator
            .nodes_snapshot()
            .await
            .into_iter()
            .find(|node| !node.active)
            .unwrap()
            .port;
        rotator.select_by_port(target).await.unwrap();
        gen_rx.changed().await.unwrap();
        assert!(*gen_rx.borrow() > after_rotate);
    }

    fn temp_cooldown_path(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "exitlane-proxy-test-{}-{}-{}",
            tag,
            std::process::id(),
            unix_now()
        ));
        dir.join("cooldowns.json")
    }

    #[tokio::test]
    async fn cooldown_persists_across_restart_and_initial_pick_skips_limited_node() {
        let path = temp_cooldown_path("reload");
        let dir = path.parent().unwrap().to_path_buf();
        let nodes = vec![
            make_node(42_001, 50, 1),
            make_node(42_002, 80, 2),
            make_node(42_003, 120, 3),
        ];
        let policy = CooldownPolicy::new("utc_midnight", 21_600).unwrap();

        let book = CooldownBook::load(path.clone()).await;
        let rotator = NodeRotator::new(nodes.clone(), Arc::clone(&book), policy).unwrap();
        rotator.cooldown_set_port(42_001, Some(3600)).await.unwrap();

        let persisted = CooldownBook::load(path.clone()).await;
        let now = unix_now();
        let snapshot = persisted.snapshot_active(now).await;
        let entry = snapshot.get(&ip_for(1)).expect("entry written to disk");
        let triggered_at = entry.triggered_at_unix;
        let until = entry.until_unix;
        assert!(triggered_at > 0 && triggered_at <= now);
        assert_eq!(entry.until_unix, triggered_at + 3600);
        assert_eq!(entry.country, "EE");
        assert_eq!(entry.reason, "manual");
        drop(rotator);
        drop(persisted);

        let loaded_book = CooldownBook::load(path.clone()).await;
        let reloaded = NodeRotator::new(nodes, loaded_book, policy).unwrap();
        let active = reloaded.current().await;
        assert_eq!(active.local_port, 42_002);
        let status = reloaded.status().await;
        assert_eq!(status.active_port, 42_002);
        assert_eq!(status.cooldown_triggered_at, None);
        assert_eq!(status.cooldown_nodes, 1);
        assert_eq!(status.cooldowns.len(), 1);
        assert_eq!(status.cooldowns[0].country, "EE");
        assert_eq!(status.cooldowns[0].triggered_at_unix, Some(triggered_at));
        assert_eq!(status.cooldowns[0].until_unix, until);

        let views = reloaded.nodes_snapshot().await;
        let cooled = views.iter().find(|n| n.port == 42_001).unwrap();
        assert_eq!(cooled.cooldown_triggered_at, Some(triggered_at));
        assert_eq!(cooled.cooldown_until, Some(until));
        assert_eq!(cooled.cooldown_reason.as_deref(), Some("manual"));
        assert!(views.iter().find(|n| n.port == 42_002).unwrap().active);

        let events = reloaded.recent_events();
        assert!(events.iter().any(|event| {
            event.contains("Восстановлено лимитов: 1")
                && event.contains("EE")
                && event.contains("203.*.*.1")
        }));
        assert!(!events.iter().any(|event| event.contains(&ip_for(1))));
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn saved_limits_outside_pool_are_counted_and_all_limited_picks_soonest() {
        let path = temp_cooldown_path("saved");
        let dir = path.parent().unwrap().to_path_buf();
        let now = unix_now();
        let book = CooldownBook::load(path.clone()).await;
        book.set(&ip_for(1), now, now + 900, "manual", "EE")
            .await
            .unwrap();
        book.set(&ip_for(2), now, now + 300, "manual", "EE")
            .await
            .unwrap();
        book.set("198.51.100.77", now, now + 7200, "manual", "FI")
            .await
            .unwrap();
        let nodes = vec![make_node(42_001, 50, 1), make_node(42_002, 80, 2)];
        let policy = CooldownPolicy::new("utc_midnight", 21_600).unwrap();
        let rotator = NodeRotator::new(nodes, book, policy).unwrap();

        // No free node: the one recovering soonest is selected.
        let active = rotator.current().await;
        assert_eq!(active.local_port, 42_002);
        let status = rotator.status().await;
        assert_eq!(status.cooldown_nodes, 3);
        assert_eq!(status.cooldowns.len(), 3);
        assert!(status
            .cooldowns
            .iter()
            .any(|c| c.country == "FI" && c.ip_masked == "198.*.*.77"));
        assert_eq!(status.cooldown_triggered_at, Some(now));
        assert_eq!(status.active_cooldown_until, Some(now + 300));
        assert!(status.active_cooldown_remaining_secs > 0);
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn failover_quarantines_in_memory_prefers_other_country_and_skips_cooldowns() {
        let (rotator, cooldowns) = make_rotator(vec![
            make_node_with(42_057, 65, 1, "EE", "188.0.0.36"),
            make_node_with(42_058, 65, 2, "EE", "5.0.0.29"),
            make_node_with(42_055, 68, 3, "EE", "188.0.0.22"),
            make_node_with(42_010, 90, 4, "SE", "198.51.100.10"),
            make_node_with(42_011, 95, 5, "DE", "192.0.2.11"),
        ]);

        // Initial active node is fastest EE:42057.
        assert_eq!(rotator.current().await.local_port, 42_057);

        // First failover should NOT pick another EE node — it prefers another country (SE:42010)
        // and puts 42057 in memory quarantine only (0 entries in cooldowns.json).
        let next1 = rotator.failover_from(42_057).await.expect("first failover");
        assert_eq!(next1.local_port, 42_010);
        assert_eq!(next1.country, "SE");
        assert!(cooldowns.snapshot_active(unix_now()).await.is_empty());

        // Second failover from SE:42010 should skip quarantined 42057 and pick another country.
        let next2 = rotator
            .failover_from(42_010)
            .await
            .expect("second failover");
        assert_ne!(next2.local_port, 42_057);
        assert_ne!(next2.local_port, 42_010);
        assert_ne!(next2.country, "SE");
        assert!(cooldowns.snapshot_active(unix_now()).await.is_empty());

        // Even a manual hop after failover skips quarantined 42057 while quarantine is active.
        let next3 = rotator.rotate("manual-hop").await.expect("manual hop");
        assert_ne!(next3.local_port, 42_057);
        assert_ne!(next3.local_port, 42_010);

        // Xray restart clears in-memory quarantine and emits event.
        rotator.notify_xray_restarted().await;
        assert!(rotator
            .recent_events()
            .iter()
            .any(|e| e.contains("XRAY Перезапущен")));
        let after_restart = rotator
            .rotate("after-restart")
            .await
            .expect("rotate after restart");
        assert_eq!(after_restart.local_port, 42_057);
    }

    #[test]
    fn classify_connect_error_produces_safe_short_reason() {
        let refused: anyhow::Error = std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "connection refused by 127.0.0.1:42057",
        )
        .into();
        assert_eq!(classify_connect_error(&refused), "connection refused");

        let timeout = anyhow!("SOCKS5 upstream connect timed out");
        assert_eq!(classify_connect_error(&timeout), "timed out");

        let socks = anyhow!("SOCKS5 handshake rejected");
        assert_eq!(classify_connect_error(&socks), "socks5 error");
    }

    #[tokio::test]
    async fn failover_generation_bump_does_not_trip_fresh_attempt_snapshot() {
        let (rotator, _) = make_rotator(vec![
            make_node_with(42_001, 50, 1, "EE", "203.0.113.1"),
            make_node_with(42_002, 80, 2, "SE", "198.51.100.2"),
        ]);

        // Attempt 0 fails and triggers failover, bumping generation 0 -> 1.
        let gen_before = rotator.current_generation();
        let next = rotator.failover_from(42_001).await.unwrap();
        assert_eq!(next.local_port, 42_002);
        assert_eq!(rotator.current_generation(), gen_before + 1);

        // Attempt 1 snapshots generation AFTER failover: tunnel_streams sees no mismatch.
        let gen_rx = rotator.subscribe_generation();
        let attempt_gen = *gen_rx.borrow();
        assert_eq!(*gen_rx.borrow(), attempt_gen);
    }

    #[tokio::test]
    async fn failover_falls_back_to_soonest_limited_node_and_refuses_single_ip_fake_rotate() {
        let (rotator, cooldowns) = make_rotator(vec![
            make_node_with(42_001, 50, 1, "EE", "203.0.113.1"),
            make_node_with(42_002, 70, 2, "SE", "198.51.100.2"),
            make_node_with(42_003, 90, 3, "DE", "192.0.2.3"),
        ]);
        let now = unix_now();
        // Active node 42001 is free, while ALL other nodes are on cooldown.
        cooldowns
            .set("198.51.100.2", now, now + 900, "manual", "SE")
            .await
            .unwrap();
        cooldowns
            .set("192.0.2.3", now, now + 240, "manual", "DE")
            .await
            .unwrap();

        // Failover from 42001 must switch to 42003 (soonest cooldown reset) instead of failing.
        let next = rotator
            .failover_from(42_001)
            .await
            .expect("failover switches to soonest-resetting limited node");
        assert_eq!(next.local_port, 42_003);
        assert_eq!(next.country, "DE");

        // With only 1 unique IP (even on cooldown), rotation must NOT fake-rotate onto itself.
        let (single, single_cd) =
            make_rotator(vec![make_node_with(42_010, 40, 10, "FI", "203.0.113.10")]);
        single_cd
            .set("203.0.113.10", now, now + 300, "manual", "FI")
            .await
            .unwrap();
        let gen_before = single.current_generation();
        assert!(single.rotate("test-hop").await.is_err());
        assert!(single.failover_from(42_010).await.is_none());
        assert_eq!(single.status().await.rotations, 0);
        assert_eq!(single.current_generation(), gen_before);
    }

    #[test]
    fn verify_attempt_generation_never_stamps_stale_socket_on_last_attempt() {
        assert_eq!(
            verify_attempt_generation(5, 5, true),
            AttemptGenCheck::Fresh(5)
        );
        assert_eq!(
            verify_attempt_generation(5, 5, false),
            AttemptGenCheck::Fresh(5)
        );
        assert_eq!(
            verify_attempt_generation(5, 6, true),
            AttemptGenCheck::RetryOnNewNode
        );
        assert_eq!(
            verify_attempt_generation(5, 6, false),
            AttemptGenCheck::StaleExhausted
        );
    }

    #[tokio::test]
    async fn active_scope_restricts_rotation_and_clears_back_to_all() {
        let (rotator, _) = make_rotator(vec![
            make_node_sub(42_001, 40, 1, "EE", "203.0.113.1", "fast", "Fast"),
            make_node_sub(42_002, 50, 2, "FI", "203.0.113.2", "fast", "Fast"),
            make_node_sub(42_003, 200, 3, "DE", "198.51.100.3", "cascade", "Cascade"),
            make_node_sub(42_004, 240, 4, "NL", "198.51.100.4", "cascade", "Cascade"),
        ]);

        // Default scope = None -> starts on fastest node in "fast".
        assert_eq!(rotator.current().await.subscription_id, "fast");

        // Scope to "cascade" immediately switches active node into "cascade".
        let switched = rotator
            .set_scope(Some("cascade".to_string()))
            .await
            .unwrap();
        assert_eq!(switched.subscription_id, "cascade");
        assert_eq!(switched.local_port, 42_003);

        // Subsequent hops stay strictly inside "cascade", never jumping to faster "fast" nodes.
        let hop1 = rotator.rotate("test-hop").await.unwrap();
        assert_eq!(hop1.subscription_id, "cascade");
        assert_eq!(hop1.local_port, 42_004);
        let hop2 = rotator.rotate("test-hop").await.unwrap();
        assert_eq!(hop2.subscription_id, "cascade");
        assert_eq!(hop2.local_port, 42_003);

        let st = rotator.status().await;
        assert_eq!(st.active_scope.as_deref(), Some("cascade"));
        assert_eq!(st.active_subscription_id.as_deref(), Some("cascade"));
        assert_eq!(st.active_subscription_name.as_deref(), Some("Cascade"));

        // Clearing scope back to None allows rotating back to the fastest node across all subs.
        rotator.set_scope(None).await;
        let back = rotator.rotate("test-hop").await.unwrap();
        assert_eq!(back.subscription_id, "fast");
        assert_eq!(back.local_port, 42_001);
        assert_eq!(rotator.status().await.active_scope, None);
    }
}
