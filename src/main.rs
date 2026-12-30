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
use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tao::event_loop::EventLoopProxy;
use tokio::process::Command;
use tokio::sync::watch;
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
    /// Fetch subscription, start temporary Xray pool, probe nodes, and print summary table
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
    let cfg = Config::load(&cfg_path)?;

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
        "Unique live IPs     : {} (after <={} ms filter; {} total unique)",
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

    // Bind before a second instance can overwrite the running pool.
    let proxy_listener = proxy::bind_proxy(cfg.proxy_port).await?;
    let control_listener = control::bind_control(cfg.control_port).await?;

    let report = {
        let mut startup_rx = shutdown_rx.clone();
        tokio::select! {
            res = subscription::fetch_and_build_pool(cfg) => res?,
            _ = wait_until_shutdown(&mut startup_rx) => {
                info!("Shutdown requested during startup");
                notify_quit(&gui_proxy);
                return Ok(());
            }
        }
    };
    info!(
        format = %report.format,
        parsed = report.total_parsed,
        pool_size = report.pool_size,
        "Subscription loaded and xray pool config generated"
    );

    let first_port = report
        .slots
        .first()
        .map(|s| s.local_port)
        .context("No pool slots generated")?;

    let cooldown_policy =
        cooldown::CooldownPolicy::new(&cfg.zen_cooldown_mode, cfg.zen_cooldown_default_secs)?;
    let cooldown_path = cfg.runtime_dir.join("cooldowns.json");
    info!(
        runtime_dir = %cfg.runtime_dir.display(),
        cooldown_state = %cooldown_path.display(),
        "Loading cooldown state"
    );
    let cooldowns = cooldown::CooldownBook::load(cooldown_path).await;
    let limited_ips: HashSet<String> = cooldowns
        .active_filtered(cooldown::unix_now())
        .into_keys()
        .collect();

    let mut xray_proc =
        xray::XrayProcess::spawn(&cfg.xray_exe, &report.pool_config_path, first_port).await?;

    let summary = {
        let mut startup_rx = shutdown_rx.clone();
        tokio::select! {
            summary = prober::probe_pool(&report.slots, cfg.probe_timeout_secs, cfg.max_latency_ms, &limited_ips) => summary,
            _ = wait_until_shutdown(&mut startup_rx) => {
                xray_proc.shutdown().await;
                info!("Shutdown requested during startup");
                notify_quit(&gui_proxy);
                return Ok(());
            }
        }
    };
    if summary.unique_nodes.is_empty() {
        xray_proc.shutdown().await;
        anyhow::bail!(
            "No live nodes found after probing {} slots",
            summary.total_slots
        );
    }

    let alive_total = summary.alive_total;
    let unique_count = summary.unique_nodes.len();

    let rotator = proxy::NodeRotator::new(summary.unique_nodes, cooldowns, cooldown_policy)?;
    let first = rotator.current().await;
    info!(
        alive = alive_total,
        unique_ips = unique_count,
        active_country = %first.country,
        active_ip = %first.ip_masked,
        active_latency_ms = first.latency_ms,
        "Initial probe completed"
    );
    rotator.push_event(format!(
        "START: {alive_total} alive / {unique_count} unique IPs; active {} {} ({} ms)",
        first.country, first.ip_masked, first.latency_ms
    ));
    let slots = Arc::new(report.slots);

    let mut xray_handle = tokio::spawn(xray::run_xray_supervisor(
        xray_proc,
        cfg.xray_exe.clone(),
        report.pool_config_path.clone(),
        first_port,
        Arc::clone(&rotator),
        shutdown_rx.clone(),
    ));
    let mut proxy_handle = tokio::spawn(proxy::run_proxy(
        proxy_listener,
        Arc::clone(&rotator),
        cfg.proxy_port,
        cfg.control_port,
        shutdown_rx.clone(),
    ));
    let mut control_handle = tokio::spawn(control::run_control_server(
        control_listener,
        Arc::clone(&rotator),
        Arc::clone(&slots),
        cfg.probe_timeout_secs,
        cfg.max_latency_ms,
        shutdown_tx.clone(),
        shutdown_rx.clone(),
        gui_proxy.clone(),
    ));
    let mut watcher_handle = tokio::spawn(watcher::run_log_watcher(
        cfg.log_path.clone(),
        cfg.cooldown_secs,
        Arc::clone(&rotator),
        shutdown_rx.clone(),
    ));

    if let Some(proxy) = &gui_proxy {
        let _ = proxy.send_event(UserEvent::ControlReady);
    }

    let mut hook_guard = ServiceHookGuard::new(cfg.opencode_cli_exe.clone());
    if cfg.auto_hook_service {
        hook_guard.arm();
        match opencode_service::enable_proxy(&cfg.opencode_cli_exe, cfg.proxy_port).await {
            Ok(()) => {
                rotator.set_hooked(true);
                rotator.push_event(format!("HOOK: OpenCode service on port {}", cfg.proxy_port));
            }
            Err(err) => {
                warn!(error = %err, "Failed to auto-hook OpenCode service; continuing");
                rotator.push_event("HOOK failed");
            }
        }
    }

    let sig = tokio::select! {
        sig = wait_for_shutdown(shutdown_rx.clone()) => sig,
        res = &mut proxy_handle => {
            warn!("Proxy server task ended unexpectedly: {:?}", res);
            "proxy_task_ended"
        }
        res = &mut control_handle => {
            warn!("Control server task ended unexpectedly: {:?}", res);
            "control_task_ended"
        }
    };
    info!(signal = sig, "Shutting down");

    // Signal all background tasks immediately so sockets and child xray.exe close
    // in parallel with unhooking the OpenCode service.
    let _ = shutdown_tx.send(true);

    let (unhook_res, tasks_res) = tokio::join!(
        hook_guard.unhook(),
        tokio::time::timeout(Duration::from_secs(4), async {
            if !proxy_handle.is_finished() {
                let _ = (&mut proxy_handle).await;
            }
            if !control_handle.is_finished() {
                let _ = (&mut control_handle).await;
            }
            let _ = (&mut watcher_handle).await;
            let _ = (&mut xray_handle).await;
        })
    );

    if let Err(err) = unhook_res {
        warn!(error = %err, "Failed to unhook OpenCode service during shutdown");
    } else {
        rotator.set_hooked(false);
    }

    if tasks_res.is_err() {
        proxy_handle.abort();
        control_handle.abort();
        watcher_handle.abort();
        xray_handle.abort();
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
