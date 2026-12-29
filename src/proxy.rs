use crate::cooldown::{
    format_remaining, reason_label, unix_now, CooldownBook, CooldownPolicy, LimitReset,
};
use crate::prober::{mask_ip, LiveNode};
use anyhow::{anyhow, Context, Result};
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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

#[derive(Clone, Debug, Serialize)]
pub struct StatusSnapshot {
    pub country: String,
    pub ip_masked: String,
    pub latency_ms: u64,
    pub active_port: u16,
    pub alive_nodes: usize,
    pub rotations: u64,
    pub proxied_requests: u64,
    pub last_host: Option<String>,
    pub uptime_secs: u64,
    pub rotating: bool,
    pub hooked: bool,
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

#[derive(Clone, Debug, Serialize)]
pub struct NodeView {
    pub index: usize,
    pub port: u16,
    pub country: String,
    pub ip_masked: String,
    pub latency_ms: u64,
    pub active: bool,
    pub cooldown_until: Option<u64>,
    pub cooldown_remaining_secs: u64,
    pub cooldown_reason: Option<String>,
    pub cooldown_triggered_at: Option<u64>,
}

struct PoolInner {
    nodes: Vec<LiveNode>,
    active_idx: usize,
    last_rotated: Option<Instant>,
}

pub struct NodeRotator {
    pool: RwLock<PoolInner>,
    active: Arc<RwLock<LiveNode>>,
    failover_lock: Mutex<()>,
    rotation_tx: watch::Sender<bool>,
    rotation_rx: watch::Receiver<bool>,
    generation_seq: AtomicU64,
    generation_tx: watch::Sender<u64>,
    generation_rx: watch::Receiver<u64>,
    rotations: AtomicU64,
    proxied_requests: AtomicU64,
    hooked: AtomicBool,
    last_host: RwLock<Option<String>>,
    events: StdMutex<VecDeque<String>>,
    cooldowns: Arc<CooldownBook>,
    cooldown_policy: CooldownPolicy,
    started_at: Instant,
}

fn pick_initial_index(
    nodes: &[LiveNode],
    active_cd: &HashMap<String, crate::cooldown::CooldownEntry>,
) -> usize {
    nodes
        .iter()
        .enumerate()
        .find(|(_, node)| !active_cd.contains_key(&node.ip))
        .map(|(index, _)| index)
        .or_else(|| {
            nodes
                .iter()
                .enumerate()
                .filter_map(|(index, node)| {
                    active_cd
                        .get(&node.ip)
                        .map(|entry| (index, entry.until_unix))
                })
                .min_by_key(|(index, until)| {
                    let node = &nodes[*index];
                    (*until, node.latency_ms, *index)
                })
                .map(|(index, _)| index)
        })
        .unwrap_or(0)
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
        let now = unix_now();
        let active_cd = cooldowns.active_filtered(now);
        let active_idx = pick_initial_index(&nodes, &active_cd);
        let first = nodes[active_idx].clone();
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
                            .unwrap_or_else(|| "??".to_string())
                    } else {
                        entry.country.clone()
                    };
                    (entry.until_unix, country, mask_ip(ip))
                })
                .collect();
            items.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.2.cmp(&b.2)));
            let list = items
                .iter()
                .map(|(_, country, masked)| format!("{country} {masked}"))
                .collect::<Vec<_>>()
                .join(", ");
            Some(format!("Восстановлено лимитов: {} — {list}", items.len()))
        };
        let (rotation_tx, rotation_rx) = watch::channel(false);
        let (generation_tx, generation_rx) = watch::channel(0u64);
        let rotator = Arc::new(Self {
            pool: RwLock::new(PoolInner {
                nodes,
                active_idx,
                last_rotated: None,
            }),
            active: Arc::new(RwLock::new(first)),
            failover_lock: Mutex::new(()),
            rotation_tx,
            rotation_rx,
            generation_seq: AtomicU64::new(0),
            generation_tx,
            generation_rx,
            rotations: AtomicU64::new(0),
            proxied_requests: AtomicU64::new(0),
            hooked: AtomicBool::new(false),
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
        Ok(rotator)
    }

    fn report_cooldown_error(&self) {
        if let Some(message) = self.cooldowns.take_error() {
            self.push_event(format!("ERROR: {message}"));
        }
    }

    pub fn subscribe_generation(&self) -> watch::Receiver<u64> {
        self.generation_rx.clone()
    }

    fn bump_generation(&self) {
        let next = self.generation_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let _ = self.generation_tx.send(next);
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

    pub async fn current(&self) -> LiveNode {
        self.active.read().await.clone()
    }

    pub async fn nodes_snapshot(&self) -> Vec<NodeView> {
        let now = unix_now();
        let active_cd = self.cooldowns.snapshot_active(now).await;
        self.report_cooldown_error();
        let pool = self.pool.read().await;
        let cur_port = pool
            .nodes
            .get(pool.active_idx)
            .map(|n| n.local_port)
            .unwrap_or(0);
        pool.nodes
            .iter()
            .enumerate()
            .map(|(i, n)| {
                let entry = active_cd.get(&n.ip).filter(|entry| entry.until_unix > now);
                NodeView {
                    index: i,
                    port: n.local_port,
                    country: n.country.clone(),
                    ip_masked: n.ip_masked.clone(),
                    latency_ms: n.latency_ms,
                    active: n.local_port == cur_port,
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
                    let country = if entry.country.is_empty() {
                        pool.nodes
                            .iter()
                            .find(|node| node.ip == *ip)
                            .map(|node| node.country.clone())
                            .unwrap_or_default()
                    } else {
                        entry.country.clone()
                    };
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
        let active_entry = active_cd
            .get(&cur.ip)
            .filter(|entry| entry.until_unix > now);
        let active_cooldown_remaining_secs = active_entry
            .map(|e| e.until_unix.saturating_sub(now))
            .unwrap_or(0);
        StatusSnapshot {
            country: cur.country,
            ip_masked: cur.ip_masked,
            latency_ms: cur.latency_ms,
            active_port: cur.local_port,
            alive_nodes,
            rotations: self.rotations.load(Ordering::Relaxed),
            proxied_requests: self.proxied_requests.load(Ordering::Relaxed),
            last_host,
            uptime_secs: self.started_at.elapsed().as_secs(),
            rotating: *self.rotation_rx.borrow(),
            hooked: self.hooked.load(Ordering::Relaxed),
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
            pool.last_rotated = Some(Instant::now());
            (next_node, prev_port != Some(port))
        };

        *self.active.write().await = next_node.clone();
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
                "SELECT -> {} {} ({} ms, port {})",
                next_node.country, next_node.ip_masked, next_node.latency_ms, next_node.local_port
            ));
        }
        Ok(next_node)
    }

    pub async fn rotate(&self, reason: &str) -> Result<LiveNode> {
        let _ = self.rotation_tx.send(true);
        let res = self.rotate_inner(reason, None).await;
        let _ = self.rotation_tx.send(false);
        res
    }

    async fn rotate_inner(&self, reason: &str, cooldown: Option<Duration>) -> Result<LiveNode> {
        let now = unix_now();
        let active_cd = self.cooldowns.snapshot_active(now).await;
        self.report_cooldown_error();
        let (next_node, exhausted_waited_secs) = {
            let mut pool = self.pool.write().await;
            if let (Some(cd), Some(ts)) = (cooldown, pool.last_rotated) {
                if ts.elapsed() < cd {
                    anyhow::bail!(
                        "Cooldown active ({}s remaining)",
                        cd.saturating_sub(ts.elapsed()).as_secs()
                    );
                }
            }
            if pool.nodes.is_empty() {
                anyhow::bail!("No alive nodes available for rotation");
            }
            let len = pool.nodes.len();
            let cur_idx = pool.active_idx.min(len - 1);
            let cur_hash = pool.nodes[cur_idx].ip_hash;
            let on_cooldown =
                |node: &LiveNode| active_cd.get(&node.ip).is_some_and(|e| e.until_unix > now);

            // Prefer the fastest free node with a different external IP.
            let free_diff = pool
                .nodes
                .iter()
                .enumerate()
                .filter(|(_, node)| !on_cooldown(node) && node.ip_hash != cur_hash)
                .min_by_key(|(index, node)| (node.latency_ms, *index))
                .map(|(index, _)| index);
            let any_free = pool.nodes.iter().any(|node| !on_cooldown(node));

            let (target_idx, waited_secs) = if let Some(index) = free_diff {
                (index, None)
            } else if !any_free {
                // Every live node is on cooldown: pick the one that recovers first.
                let (index, until) = pool
                    .nodes
                    .iter()
                    .enumerate()
                    .filter_map(|(index, node)| {
                        active_cd
                            .get(&node.ip)
                            .filter(|entry| entry.until_unix > now)
                            .map(|entry| (index, entry.until_unix))
                    })
                    .min_by_key(|(index, until)| {
                        let node = &pool.nodes[*index];
                        (*until, node.ip_hash == cur_hash, node.latency_ms)
                    })
                    .ok_or_else(|| anyhow!("All alive nodes are on cooldown"))?;
                (index, Some(until.saturating_sub(now)))
            } else {
                anyhow::bail!("Only 1 unique IP node is alive; cannot switch to a different IP");
            };

            let chosen = pool.nodes[target_idx].clone();
            pool.active_idx = target_idx;
            pool.last_rotated = Some(Instant::now());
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
                next_node.country,
                format_remaining(wait_secs)
            ));
        }

        *self.active.write().await = next_node.clone();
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
            "HOP ({reason}) -> {} {} ({} ms, port {})",
            next_node.country, next_node.ip_masked, next_node.latency_ms, next_node.local_port
        ));

        Ok(next_node)
    }

    pub async fn rotate_with_cooldown(&self, cooldown_secs: u64, reason: &str) -> Option<LiveNode> {
        let _ = self.rotation_tx.send(true);
        let res = self
            .rotate_inner(reason, Some(Duration::from_secs(cooldown_secs)))
            .await;
        let _ = self.rotation_tx.send(false);

        match res {
            Ok(node) => Some(node),
            Err(err) => {
                debug!("Skipping rotation: {}", err);
                None
            }
        }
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
    /// the limit fired, before any rotation can change the active node.
    pub async fn apply_log_limit(&self, reset: LimitReset, rotate_cooldown_secs: u64) {
        let now = unix_now();
        let (until_unix, reason) = self.cooldown_policy.resolve(reset, now);
        let cur = self.current().await;
        if self
            .cooldowns
            .set(&cur.ip, now, until_unix, reason, &cur.country)
            .await
            .is_err()
        {
            self.report_cooldown_error();
        }
        self.push_event(format!(
            "Лимит: {} · сброс через {} ({})",
            cur.country,
            format_remaining(until_unix.saturating_sub(now)),
            reason_label(reason)
        ));
        let _ = self
            .rotate_with_cooldown(rotate_cooldown_secs, "opencode-log-trigger")
            .await;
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
            "Лимит: {} · сброс через {} ({})",
            node.country,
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
            self.push_event(format!("Лимит: {} снят", node.country));
        }
        Ok(removed)
    }

    /// Clears every stored per-IP cooldown and returns how many were removed.
    pub async fn cooldown_clear_all(&self) -> usize {
        let removed = self.cooldowns.clear_all().await;
        self.report_cooldown_error();
        if removed > 0 {
            self.push_event(format!("Лимит: сброшены все ({removed})"));
        }
        removed
    }

    pub async fn failover_from(&self, failed_port: u16) -> Option<LiveNode> {
        let _guard = self.failover_lock.lock().await;
        let cur = self.active.read().await.clone();
        if cur.local_port != failed_port {
            return Some(cur);
        }
        match self.rotate("upstream-failover").await {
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
        let prev = self.active.read().await.clone();
        let now = unix_now();
        let active_cd = self.cooldowns.active_filtered(now);
        let keep_idx = if active_cd.contains_key(&prev.ip) {
            pick_initial_index(&new_nodes, &active_cd)
        } else {
            new_nodes
                .iter()
                .position(|n| n.ip_hash == prev.ip_hash)
                .unwrap_or_else(|| pick_initial_index(&new_nodes, &active_cd))
        };
        let chosen = new_nodes[keep_idx].clone();
        let node_changed = chosen.ip_hash != prev.ip_hash || chosen.local_port != prev.local_port;

        {
            let mut pool = self.pool.write().await;
            pool.nodes = new_nodes;
            pool.active_idx = keep_idx;
            if node_changed {
                pool.last_rotated = Some(Instant::now());
            }
        }

        *self.active.write().await = chosen.clone();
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
        let (mut upstream, used_node) = match connect_target(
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
        let _ = upstream.set_nodelay(true);
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        if !leftover.is_empty() {
            upstream.write_all(&leftover).await?;
        }
        tunnel_streams(&mut client, &mut upstream, is_proxied, &rotator, shutdown).await;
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
    let (mut upstream, used_node) =
        match connect_target(&host, port, &rotator, proxy_port, control_port).await {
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
    tunnel_streams(&mut client, &mut upstream, is_proxied, &rotator, shutdown).await;
    Ok(())
}

async fn tunnel_streams(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    is_proxied: bool,
    rotator: &NodeRotator,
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
    let mut gen_rx = rotator.subscribe_generation();
    let start_gen = *gen_rx.borrow();
    tokio::select! {
        _ = tokio::io::copy_bidirectional(client, upstream) => {}
        _ = wait_shutdown => {
            let _ = client.shutdown().await;
            let _ = upstream.shutdown().await;
        }
        _ = async {
            loop {
                if gen_rx.changed().await.is_err() {
                    std::future::pending::<()>().await;
                }
                if *gen_rx.borrow() != start_gen {
                    break;
                }
            }
        } => {
            debug!("Closing keep-alive tunnel due to IP rotation");
            let _ = client.shutdown().await;
            let _ = upstream.shutdown().await;
        }
    }
}

async fn connect_target(
    host: &str,
    port: u16,
    rotator: &NodeRotator,
    proxy_port: u16,
    control_port: u16,
) -> Result<(TcpStream, Option<LiveNode>)> {
    if is_blocked_target(host, port, proxy_port, control_port) {
        anyhow::bail!("Blocked proxy loop to local port {port}");
    }
    if is_loopback_host(host) {
        let stream =
            tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect((host, port)))
                .await
                .context("Direct loopback connect timed out")??;
        let _ = stream.set_nodelay(true);
        return Ok((stream, None));
    }

    let mut candidate = rotator.current().await;
    let mut last_err: Option<anyhow::Error> = None;

    for attempt in 0..MAX_FAILOVER_ATTEMPTS {
        match connect_via_socks5(candidate.local_port, host, port).await {
            Ok(stream) => return Ok((stream, Some(candidate))),
            Err(err) => {
                warn!(
                    attempt = attempt + 1,
                    port = candidate.local_port,
                    country = %candidate.country,
                    "Active SOCKS5 node connect failed; attempting automatic failover"
                );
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
        LiveNode {
            slot_index: usize::from(port - 42_000),
            local_port: port,
            latency_ms,
            country: "EE".to_string(),
            ip: ip_for(suffix),
            ip_masked: format!("203.*.*.{suffix}"),
            ip_hash: u64::from(suffix),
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
        rotator.apply_log_limit(LimitReset::UtcMidnight, 0).await;

        let status = rotator.status().await;
        assert_eq!(status.active_port, 42_002);
        assert_eq!(status.cooldown_nodes, 1);
        assert!(rotator
            .recent_events()
            .iter()
            .any(|event| event.contains("Лимит: EE · сброс через") && event.contains("00:00 UTC")));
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
}
