#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod config;
mod control;
mod cooldown;
mod gui;
mod opencode_service;
mod prober;
mod proxy;
mod subscription;
mod watcher;
mod webview2_loader;
mod xray;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use config::Config;
use gui::UserEvent;
use opencode_service::ServiceHookGuard;
use proxy::SubscriptionRuntimeStats;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use subscription::PoolSlot;
use tao::event_loop::EventLoopProxy;
use tokio::process::Command;
use tokio::sync::{watch, Mutex, RwLock};
use tokio::task::JoinHandle;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "exitlane",
    version,
    about = "ExitLane: local Xray proxy for OpenCode Desktop"
)]
struct Cli {
    #[arg(long)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Fetch subscriptions, start temporary Xray pool, probe nodes, and print summary table
    Probe,
    /// Run Xray pool, HTTP/HTTPS proxy, log watcher, and control server without a window
    Start,
    /// Launch OpenCode Desktop using the ExitLane proxy
    Launch {
        #[arg(long)]
        restart: bool,
    },
    /// Request immediate IP rotation via the running control server
    Hop,
    /// Query status from the running control server
    Status,
    /// Configure OpenCode background service to use the local proxy and restart it
    Hook,
    /// Remove proxy env vars from OpenCode background service and restart it
    Unhook,
}

/// Shared handles passed from the GUI to the background backend.
pub struct BackendUi {
    pub proxy: EventLoopProxy<UserEvent>,
    pub shutdown_tx: watch::Sender<bool>,
    pub shutdown_rx: watch::Receiver<bool>,
}

struct ActiveDataPlane {
    shutdown_tx: watch::Sender<bool>,
    xray_handle: JoinHandle<()>,
    proxy_handle: JoinHandle<()>,
    watcher_handle: JoinHandle<()>,
}

impl ActiveDataPlane {
    async fn stop(mut self) {
        let _ = self.shutdown_tx.send(true);
        if tokio::time::timeout(Duration::from_secs(4), async {
            if !self.proxy_handle.is_finished() {
                let _ = (&mut self.proxy_handle).await;
            }
            let _ = (&mut self.watcher_handle).await;
            let _ = (&mut self.xray_handle).await;
        })
        .await
        .is_err()
        {
            self.proxy_handle.abort();
            self.watcher_handle.abort();
            self.xray_handle.abort();
        }
    }
}

pub enum ReprobeError {
    Busy,
    SetupRequired,
    Failed(String),
}

pub struct ReprobeOutcome {
    pub probed_slots: usize,
    pub alive_total: usize,
    pub unique_ips: usize,
}

pub struct AppRuntime {
    pub cfg: RwLock<Config>,
    pub rotator: Arc<proxy::NodeRotator>,
    slots: RwLock<Vec<PoolSlot>>,
    /// Single lock serializing `reload_pool`, `reprobe_pool`, and subscription mutations.
    pub op_lock: Mutex<()>,
    plane: Mutex<Option<ActiveDataPlane>>,
    hook_guard: Mutex<ServiceHookGuard>,
    gui_proxy: Option<EventLoopProxy<UserEvent>>,
}

impl AppRuntime {
    pub(crate) fn new(
        cfg: Config,
        rotator: Arc<proxy::NodeRotator>,
        gui_proxy: Option<EventLoopProxy<UserEvent>>,
    ) -> Arc<Self> {
        rotator.set_proxy_port(cfg.proxy_port);
        let hook_guard = ServiceHookGuard::new(cfg.opencode_cli_exe.clone());
        Arc::new(Self {
            cfg: RwLock::new(cfg),
            rotator,
            slots: RwLock::new(Vec::new()),
            op_lock: Mutex::new(()),
            plane: Mutex::new(None),
            hook_guard: Mutex::new(hook_guard),
            gui_proxy,
        })
    }

    pub async fn reload_pool_locked(&self, shutdown_rx: &watch::Receiver<bool>) -> Result<()> {
        let cfg = self.cfg.read().await.clone();
        let xray_found = cfg.xray_found();
        let enabled = cfg.enabled_subscriptions();

        if enabled.is_empty() || !xray_found {
            self.stop_plane_and_unhook().await;
            self.slots.write().await.clear();
            let mut stats = HashMap::new();
            for sub in &cfg.subscriptions {
                stats.insert(
                    sub.id.clone(),
                    SubscriptionRuntimeStats {
                        total_nodes: 0,
                        last_error: if !xray_found && sub.enabled {
                            Some("xray.exe not found".to_string())
                        } else {
                            None
                        },
                    },
                );
            }
            self.rotator.set_subscription_stats(stats).await;
            self.rotator
                .set_last_error(if !xray_found && !enabled.is_empty() {
                    Some("Ядро xray.exe не найдено".to_string())
                } else {
                    None
                })
                .await;
            self.rotator.enter_setup_mode(xray_found).await;
            if enabled.is_empty() {
                info!("Running in setup mode (no enabled subscriptions)");
            } else {
                warn!("Running in setup mode (xray.exe not found)");
            }
            self.notify_status();
            return Ok(());
        }

        let report = {
            let mut cancel_rx = shutdown_rx.clone();
            tokio::select! {
                res = subscription::fetch_and_build_pool(&cfg) => res,
                _ = wait_until_shutdown(&mut cancel_rx) => {
                    anyhow::bail!("Shutdown requested during pool reload");
                }
            }
        };

        let report = match report {
            Ok(r) => r,
            Err(err) => {
                let detail = xray::sanitize_diagnostic_detail(&err.to_string());
                self.mark_enabled_subscriptions_error(&enabled, detail.clone())
                    .await;
                self.rotator.set_last_error(Some(detail.clone())).await;
                self.rotator
                    .set_setup_state(self.rotator.try_current().await.is_none(), xray_found);
                let event = format!("ERROR: Не удалось загрузить подписку: {detail}");
                self.rotator.push_event(event);
                self.notify_status();
                return Err(err);
            }
        };

        info!(
            format = %report.format,
            parsed = report.total_parsed,
            pool_size = report.pool_size,
            "Subscriptions loaded and xray pool config generated"
        );

        let mut stats = HashMap::new();
        for meta in &report.subscription_meta {
            stats.insert(
                meta.id.clone(),
                SubscriptionRuntimeStats {
                    total_nodes: meta.total_nodes,
                    last_error: meta.last_error.clone(),
                },
            );
        }
        self.rotator.set_subscription_stats(stats).await;

        let first_port = report
            .slots
            .first()
            .map(|s| s.local_port)
            .context("No pool slots generated")?;

        // Stop any existing data plane (and its own child xray.exe) before binding ports again.
        if let Some(old_plane) = self.plane.lock().await.take() {
            old_plane.stop().await;
        }

        let proxy_listener = match proxy::bind_proxy(cfg.proxy_port).await {
            Ok(listener) => listener,
            Err(err) => {
                let msg = format!("Не удалось занять локальный порт прокси {}", cfg.proxy_port);
                self.rotator.set_last_error(Some(msg.clone())).await;
                self.rotator.push_event(format!("ERROR: {msg}"));
                self.notify_status();
                return Err(err);
            }
        };

        let spawn_res =
            xray::XrayProcess::spawn(&cfg.xray_exe, &report.pool_config_path, first_port).await;
        let mut xray_proc = match spawn_res {
            Ok(proc) => proc,
            Err(err) => {
                let detail = xray::sanitize_diagnostic_detail(&err.to_string());
                let summary_err = format!("Xray: {detail}");
                self.slots.write().await.clear();
                self.mark_enabled_subscriptions_error(&enabled, summary_err.clone())
                    .await;
                self.rotator.set_last_error(Some(summary_err.clone())).await;
                self.rotator.enter_setup_mode(xray_found).await;
                self.rotator
                    .push_event(format!("XRAY Ошибка запуска: {detail}"));
                self.notify_status();
                anyhow::bail!("{summary_err}");
            }
        };

        let limited_ips = self.rotator.active_limited_ips().await;
        let summary = {
            let mut cancel_rx = shutdown_rx.clone();
            tokio::select! {
                summary = prober::probe_pool(&report.slots, cfg.probe_timeout_secs, cfg.max_latency_ms, &limited_ips) => summary,
                _ = wait_until_shutdown(&mut cancel_rx) => {
                    xray_proc.shutdown().await;
                    anyhow::bail!("Shutdown requested during initial probe");
                }
            }
        };

        if summary.unique_nodes.is_empty() {
            let tail = xray_proc.stderr_tail();
            xray_proc.shutdown().await;
            self.slots.write().await.clear();
            let total = summary.total_slots;
            let msg = match xray::summarize_stderr_tail(&tail) {
                Some(detail) => {
                    format!("Нет доступных узлов после проверки {total} слотов (Xray: {detail})")
                }
                None => format!("Нет доступных узлов после проверки {total} слотов"),
            };
            self.mark_enabled_subscriptions_error(&enabled, msg.clone())
                .await;
            self.rotator.set_last_error(Some(msg.clone())).await;
            self.rotator.enter_setup_mode(xray_found).await;
            self.rotator.push_event(format!("ERROR: {msg}"));
            self.notify_status();
            anyhow::bail!("{msg}");
        }

        let alive_total = summary.alive_total;
        let unique_count = summary.unique_nodes.len();
        let chosen = self.rotator.replace_nodes(summary.unique_nodes).await?;
        self.rotator.set_last_error(None).await;
        self.rotator.set_setup_state(false, xray_found);
        self.rotator.set_xray_alive(true);
        *self.slots.write().await = report.slots;

        info!(
            alive = alive_total,
            unique_ips = unique_count,
            active_country = %chosen.country,
            active_ip = %chosen.ip_masked,
            active_latency_ms = chosen.latency_ms,
            "Pool probe completed"
        );
        self.rotator.push_event(format!(
            "START: {alive_total} alive / {unique_count} unique IPs; active {} {} ({} ms)",
            chosen.country, chosen.ip_masked, chosen.latency_ms
        ));

        let (plane_shutdown_tx, plane_shutdown_rx) = watch::channel(false);
        let xray_handle = tokio::spawn(xray::run_xray_supervisor(
            xray_proc,
            cfg.xray_exe.clone(),
            report.pool_config_path.clone(),
            first_port,
            Arc::clone(&self.rotator),
            plane_shutdown_rx.clone(),
        ));
        let proxy_rotator = Arc::clone(&self.rotator);
        let proxy_port = cfg.proxy_port;
        let control_port = cfg.control_port;
        let proxy_rx = plane_shutdown_rx.clone();
        let proxy_handle = tokio::spawn(async move {
            if let Err(err) = proxy::run_proxy(
                proxy_listener,
                proxy_rotator,
                proxy_port,
                control_port,
                proxy_rx,
            )
            .await
            {
                warn!(error = %err, "Proxy server task ended unexpectedly");
            }
        });
        let watcher_handle = tokio::spawn(watcher::run_log_watcher(
            cfg.log_path.clone(),
            cfg.cooldown_secs,
            Arc::clone(&self.rotator),
            plane_shutdown_rx,
        ));

        *self.plane.lock().await = Some(ActiveDataPlane {
            shutdown_tx: plane_shutdown_tx,
            xray_handle,
            proxy_handle,
            watcher_handle,
        });

        if cfg.auto_hook_service {
            let mut guard = self.hook_guard.lock().await;
            if !guard.is_armed() {
                guard.arm();
                match opencode_service::enable_proxy(&cfg.opencode_cli_exe, cfg.proxy_port).await {
                    Ok(()) => {
                        self.rotator.set_hooked(true);
                        self.rotator.push_event(format!(
                            "HOOK: OpenCode service on port {}",
                            cfg.proxy_port
                        ));
                    }
                    Err(err) => {
                        warn!(error = %err, "Failed to auto-hook OpenCode service; continuing");
                        self.rotator.push_event("HOOK failed");
                    }
                }
            }
        }

        self.notify_status();
        Ok(())
    }

    pub async fn reprobe_pool(&self) -> std::result::Result<ReprobeOutcome, ReprobeError> {
        let Ok(_guard) = self.op_lock.try_lock() else {
            return Err(ReprobeError::Busy);
        };
        let slots = self.slots.read().await.clone();
        if slots.is_empty() {
            return Err(ReprobeError::SetupRequired);
        }
        let (probe_timeout_secs, max_latency_ms) = {
            let cfg = self.cfg.read().await;
            (cfg.probe_timeout_secs, cfg.max_latency_ms)
        };
        self.rotator.push_event("REPROBE: scanning pool...");
        let limited_ips = self.rotator.active_limited_ips().await;
        let summary =
            prober::probe_pool(&slots, probe_timeout_secs, max_latency_ms, &limited_ips).await;
        let alive_total = summary.alive_total;
        let unique_count = summary.unique_nodes.len();
        match self.rotator.replace_nodes(summary.unique_nodes).await {
            Ok(chosen) => {
                self.rotator.push_event(format!(
                    "REPROBE done: {} unique IPs (active {} {} {} ms)",
                    unique_count, chosen.country, chosen.ip_masked, chosen.latency_ms
                ));
                self.notify_status();
                Ok(ReprobeOutcome {
                    probed_slots: summary.total_slots,
                    alive_total,
                    unique_ips: unique_count,
                })
            }
            Err(err) => {
                self.rotator.push_event(format!("REPROBE failed: {}", err));
                self.notify_status();
                Err(ReprobeError::Failed(err.to_string()))
            }
        }
    }

    async fn mark_enabled_subscriptions_error(
        &self,
        enabled: &[config::SubscriptionEntry],
        message: String,
    ) {
        let mut stats = self.rotator.subscription_stats_snapshot().await;
        for sub in enabled {
            stats.entry(sub.id.clone()).or_default().last_error = Some(message.clone());
        }
        self.rotator.set_subscription_stats(stats).await;
    }

    async fn stop_plane_and_unhook(&self) {
        let old_plane = self.plane.lock().await.take();
        let unhook_fut = async {
            let mut guard = self.hook_guard.lock().await;
            if let Err(err) = guard.unhook().await {
                warn!(error = %err, "Failed to unhook OpenCode service");
            } else {
                self.rotator.set_hooked(false);
            }
        };
        let plane_fut = async {
            if let Some(plane) = old_plane {
                plane.stop().await;
            }
        };
        tokio::join!(unhook_fut, plane_fut);
    }

    pub async fn stop_all(&self) {
        self.stop_plane_and_unhook().await;
    }

    pub fn notify_status(&self) {
        if let Some(proxy) = &self.gui_proxy {
            let _ = proxy.send_event(UserEvent::StatusChanged);
        }
    }
}

fn main() -> Result<()> {
    if std::env::args_os().len() > 1 {
        #[cfg(windows)]
        attach_parent_console();
    }
    init_tracing();

    let cli = Cli::parse();
    let Some(command) = cli.command else {
        return gui::run(cli.config);
    };

    opencode_service::disable_stdio_inheritance();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("Failed to start the async runtime")?;
    runtime.block_on(run_command(cli.config, command))
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_ansi(false)
        .try_init();
}

#[cfg(windows)]
fn attach_parent_console() {
    const ATTACH_PARENT_PROCESS: u32 = u32::MAX;
    #[link(name = "kernel32")]
    extern "system" {
        fn AttachConsole(dw_process_id: u32) -> i32;
    }
    unsafe {
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

async fn run_command(config_path: Option<PathBuf>, command: Commands) -> Result<()> {
    let cfg_path = config_path.unwrap_or_else(Config::resolve_default_path);
    let cfg = Config::load_or_default(&cfg_path)?;

    match command {
        Commands::Probe => cmd_probe(&cfg).await,
        Commands::Start => cmd_start(&cfg, None).await,
        Commands::Launch { restart } => cmd_launch(&cfg, restart).await,
        Commands::Hop => cmd_control_call(&cfg, "POST", "/hop").await,
        Commands::Status => cmd_control_call(&cfg, "GET", "/status").await,
        Commands::Hook => {
            opencode_service::enable_proxy(&cfg.opencode_cli_exe, cfg.proxy_port).await
        }
        Commands::Unhook => opencode_service::disable_proxy(&cfg.opencode_cli_exe).await,
    }
}

async fn cmd_probe(cfg: &Config) -> Result<()> {
    let report = subscription::fetch_and_build_pool(cfg).await?;
    let first_port = report
        .slots
        .first()
        .map(|s| s.local_port)
        .context("No pool slots generated")?;

    let mut xray_proc =
        xray::XrayProcess::spawn(&cfg.xray_exe, &report.pool_config_path, first_port).await?;

    let empty_limits = HashSet::new();
    let summary = prober::probe_pool(
        &report.slots,
        cfg.probe_timeout_secs,
        cfg.max_latency_ms,
        &empty_limits,
    )
    .await;
    xray_proc.shutdown().await;

    println!("Subscription format : {}", report.format);
    println!(
        "Parsed nodes        : {} (unique candidates: {})",
        report.total_parsed, report.unique_candidates
    );
    println!("Probed pool slots   : {}", summary.total_slots);
    println!("Alive slots         : {}", summary.alive_total);
    println!(
        "Unique live IPs     : {} (after <={} ms per-sub filter; {} total unique)",
        summary.unique_nodes.len(),
        cfg.max_latency_ms,
        summary.unique_before_filter
    );

    if summary.unique_nodes.is_empty() {
        println!("\nNo reachable nodes found.");
        return Ok(());
    }

    let mut by_country: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    for node in &summary.unique_nodes {
        by_country
            .entry(node.country.clone())
            .or_default()
            .push(node.latency_ms);
    }

    println!("\nCountries summary:");
    println!(
        "{:<8} {:>6} {:>10} {:>10}",
        "Country", "IPs", "Min (ms)", "Avg (ms)"
    );
    println!("{}", "-".repeat(38));
    for (cc, lats) in &by_country {
        let min = lats.iter().copied().min().unwrap_or(0);
        let avg = lats.iter().sum::<u64>() / (lats.len().max(1) as u64);
        println!("{:<8} {:>6} {:>10} {:>10}", cc, lats.len(), min, avg);
    }

    println!("\nUnique live nodes (sorted by latency):");
    println!(
        "{:<4} {:<6} {:<8} {:<18} {:>10}",
        "#", "Port", "Country", "Masked IP", "Ping (ms)"
    );
    println!("{}", "-".repeat(52));
    for (idx, node) in summary.unique_nodes.iter().enumerate() {
        println!(
            "{:<4} {:<6} {:<8} {:<18} {:>10}",
            idx + 1,
            node.local_port,
            node.country,
            node.ip_masked,
            node.latency_ms
        );
    }

    Ok(())
}

pub(crate) async fn cmd_start(cfg: &Config, ui: Option<BackendUi>) -> Result<()> {
    let (shutdown_tx, shutdown_rx) = match ui.as_ref() {
        Some(ui) => (ui.shutdown_tx.clone(), ui.shutdown_rx.clone()),
        None => watch::channel(false),
    };
    let gui_proxy = ui.as_ref().map(|ui| ui.proxy.clone());

    // Bind control port first so a second instance fails fast before touching state.
    let control_listener = control::bind_control(cfg.control_port).await?;

    let cooldown_policy =
        cooldown::CooldownPolicy::new(&cfg.zen_cooldown_mode, cfg.zen_cooldown_default_secs)?;
    let cooldown_path = cfg.runtime_dir.join("cooldowns.json");
    info!(
        runtime_dir = %cfg.runtime_dir.display(),
        cooldown_state = %cooldown_path.display(),
        "Loading cooldown state"
    );
    let cooldowns = cooldown::CooldownBook::load(cooldown_path).await;
    let rotator = proxy::NodeRotator::new_empty(cooldowns, cooldown_policy, cfg.xray_found());
    let runtime = AppRuntime::new(cfg.clone(), Arc::clone(&rotator), gui_proxy.clone());

    // Initial pool load (no-op into setup_required=true if 0 enabled subscriptions or missing xray.exe).
    {
        let _guard = runtime.op_lock.lock().await;
        if let Err(err) = runtime.reload_pool_locked(&shutdown_rx).await {
            if *shutdown_rx.borrow() {
                info!("Shutdown requested during startup");
                notify_quit(&gui_proxy);
                return Ok(());
            }
            // Fail fast on proxy port conflict; otherwise stay alive in control UI so user can manage subscriptions.
            if err.to_string().contains("Could not bind proxy port") {
                return Err(err);
            }
            warn!(error = %err, "Initial pool load failed; staying up in setup/control mode");
            rotator.set_setup_state(true, cfg.xray_found());
            if rotator.recent_events().is_empty() {
                rotator.push_event("ERROR: Не удалось загрузить пул подписок");
            }
        }
    }

    let mut control_handle = tokio::spawn(control::run_control_server(
        control_listener,
        Arc::clone(&runtime),
        shutdown_tx.clone(),
        shutdown_rx.clone(),
        gui_proxy.clone(),
    ));

    if let Some(proxy) = &gui_proxy {
        let _ = proxy.send_event(UserEvent::ControlReady);
    }

    let sig = tokio::select! {
        sig = wait_for_shutdown(shutdown_rx.clone()) => sig,
        res = &mut control_handle => {
            warn!("Control server task ended unexpectedly: {:?}", res);
            "control_task_ended"
        }
    };
    info!(signal = sig, "Shutting down");

    // Signal shutdown immediately and tear down data plane + OpenCode hook in parallel.
    let _ = shutdown_tx.send(true);

    let (_, control_res) = tokio::join!(
        runtime.stop_all(),
        tokio::time::timeout(Duration::from_secs(4), async {
            if !control_handle.is_finished() {
                let _ = (&mut control_handle).await;
            }
        })
    );
    if control_res.is_err() {
        control_handle.abort();
    }

    info!("Stopped cleanly");
    notify_quit(&gui_proxy);
    Ok(())
}

fn notify_quit(proxy: &Option<EventLoopProxy<UserEvent>>) {
    if let Some(proxy) = proxy {
        let _ = proxy.send_event(UserEvent::QuitApp);
    }
}

async fn wait_until_shutdown(shutdown_rx: &mut watch::Receiver<bool>) {
    if *shutdown_rx.borrow() {
        return;
    }
    loop {
        if shutdown_rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
        if *shutdown_rx.borrow() {
            return;
        }
    }
}

async fn wait_for_shutdown(mut shutdown_rx: watch::Receiver<bool>) -> &'static str {
    let wait_channel = async move {
        wait_until_shutdown(&mut shutdown_rx).await;
    };

    #[cfg(windows)]
    {
        let mut ctrl_close = tokio::signal::windows::ctrl_close().ok();
        let mut ctrl_break = tokio::signal::windows::ctrl_break().ok();
        let mut ctrl_shutdown = tokio::signal::windows::ctrl_shutdown().ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => "ctrl_c",
            _ = wait_channel => "http_shutdown",
            _ = async {
                if let Some(ref mut s) = ctrl_close {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => "ctrl_close",
            _ = async {
                if let Some(ref mut s) = ctrl_break {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => "ctrl_break",
            _ = async {
                if let Some(ref mut s) = ctrl_shutdown {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => "ctrl_shutdown",
        }
    }
    #[cfg(not(windows))]
    {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => "ctrl_c",
            _ = wait_channel => "http_shutdown",
        }
    }
}

async fn cmd_launch(cfg: &Config, restart: bool) -> Result<()> {
    if !cfg.opencode_exe.exists() {
        anyhow::bail!("OpenCode Desktop not found; check opencode_exe");
    }

    opencode_service::disable_stdio_inheritance();

    if restart {
        info!("Closing existing OpenCode Desktop and sidecar CLI processes...");
        for proc_name in ["opencode-desktop.exe", "opencode-cli.exe"] {
            let mut kill_cmd = Command::new("taskkill.exe");
            kill_cmd
                .args(["/F", "/IM", proc_name])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            #[cfg(windows)]
            {
                const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                kill_cmd.creation_flags(CREATE_NO_WINDOW);
            }
            let _ = kill_cmd.status().await;
        }
        tokio::time::sleep(Duration::from_millis(800)).await;
    }

    let proxy_url = opencode_service::proxy_url(cfg.proxy_port);
    let no_proxy = opencode_service::no_proxy();

    Command::new(&cfg.opencode_exe)
        .env("HTTP_PROXY", &proxy_url)
        .env("HTTPS_PROXY", &proxy_url)
        .env("http_proxy", &proxy_url)
        .env("https_proxy", &proxy_url)
        .env("NO_PROXY", &no_proxy)
        .env("no_proxy", no_proxy)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("Failed to launch OpenCode Desktop")?;

    println!(
        "Launched OpenCode Desktop using proxy port {}",
        cfg.proxy_port
    );
    Ok(())
}

async fn cmd_control_call(cfg: &Config, method: &str, path: &str) -> Result<()> {
    let url = format!("{}{}", opencode_service::proxy_url(cfg.control_port), path);
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(30))
        .build()?;

    let req = match method {
        "POST" => client.post(&url),
        _ => client.get(&url),
    };

    let resp = req
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("Could not reach the local control server"))?;
    let status = resp.status();
    let text = resp.text().await?;
    println!("{text}");
    if !status.is_success() {
        anyhow::bail!("Control server returned HTTP {}", status.as_u16());
    }
    Ok(())
}
