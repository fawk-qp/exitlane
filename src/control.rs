use crate::config::{validate_pool_port_capacity, SubscriptionEntry};
use crate::gui::UserEvent;
use crate::subscription::{
    default_subscription_name, mask_subscription_url, sanitize_fetch_error,
    validate_subscription_source,
};
use crate::{AppRuntime, ReprobeError};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tao::event_loop::EventLoopProxy;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tracing::{debug, error, info, warn};

const UI_HTML: &[u8] = include_bytes!("ui.html");
const ICON: &[u8] = include_bytes!("../assets/icon.png");
const LOGO: &[u8] = include_bytes!("../assets/icon.svg");
static FLAGS: &[(&str, &[u8])] = &[
    ("at", include_bytes!("../assets/flags/at.svg")),
    ("au", include_bytes!("../assets/flags/au.svg")),
    ("be", include_bytes!("../assets/flags/be.svg")),
    ("bg", include_bytes!("../assets/flags/bg.svg")),
    ("br", include_bytes!("../assets/flags/br.svg")),
    ("ca", include_bytes!("../assets/flags/ca.svg")),
    ("ch", include_bytes!("../assets/flags/ch.svg")),
    ("cy", include_bytes!("../assets/flags/cy.svg")),
    ("cz", include_bytes!("../assets/flags/cz.svg")),
    ("de", include_bytes!("../assets/flags/de.svg")),
    ("dk", include_bytes!("../assets/flags/dk.svg")),
    ("ee", include_bytes!("../assets/flags/ee.svg")),
    ("es", include_bytes!("../assets/flags/es.svg")),
    ("fi", include_bytes!("../assets/flags/fi.svg")),
    ("fr", include_bytes!("../assets/flags/fr.svg")),
    ("gb", include_bytes!("../assets/flags/gb.svg")),
    ("gr", include_bytes!("../assets/flags/gr.svg")),
    ("hk", include_bytes!("../assets/flags/hk.svg")),
    ("hr", include_bytes!("../assets/flags/hr.svg")),
    ("hu", include_bytes!("../assets/flags/hu.svg")),
    ("ie", include_bytes!("../assets/flags/ie.svg")),
    ("il", include_bytes!("../assets/flags/il.svg")),
    ("in", include_bytes!("../assets/flags/in.svg")),
    ("is", include_bytes!("../assets/flags/is.svg")),
    ("it", include_bytes!("../assets/flags/it.svg")),
    ("jp", include_bytes!("../assets/flags/jp.svg")),
    ("kr", include_bytes!("../assets/flags/kr.svg")),
    ("kz", include_bytes!("../assets/flags/kz.svg")),
    ("lt", include_bytes!("../assets/flags/lt.svg")),
    ("lu", include_bytes!("../assets/flags/lu.svg")),
    ("lv", include_bytes!("../assets/flags/lv.svg")),
    ("md", include_bytes!("../assets/flags/md.svg")),
    ("mx", include_bytes!("../assets/flags/mx.svg")),
    ("nl", include_bytes!("../assets/flags/nl.svg")),
    ("no", include_bytes!("../assets/flags/no.svg")),
    ("pl", include_bytes!("../assets/flags/pl.svg")),
    ("pt", include_bytes!("../assets/flags/pt.svg")),
    ("ro", include_bytes!("../assets/flags/ro.svg")),
    ("rs", include_bytes!("../assets/flags/rs.svg")),
    ("ru", include_bytes!("../assets/flags/ru.svg")),
    ("se", include_bytes!("../assets/flags/se.svg")),
    ("sg", include_bytes!("../assets/flags/sg.svg")),
    ("si", include_bytes!("../assets/flags/si.svg")),
    ("sk", include_bytes!("../assets/flags/sk.svg")),
    ("tr", include_bytes!("../assets/flags/tr.svg")),
    ("tw", include_bytes!("../assets/flags/tw.svg")),
    ("ua", include_bytes!("../assets/flags/ua.svg")),
    ("us", include_bytes!("../assets/flags/us.svg")),
    ("za", include_bytes!("../assets/flags/za.svg")),
];
const CONTROL_READ_TIMEOUT: Duration = Duration::from_secs(5);
const CONTROL_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONTROL_HEAD_BYTES: usize = 8_192;
const MAX_CONTROL_BODY_BYTES: usize = 65_536;
const MAX_COOLDOWN_SECS: u64 = 2_592_000;
const MAX_SUBSCRIPTION_NAME_CHARS: usize = 64;
const MAX_USER_AGENT_CHARS: usize = 128;

fn flag_svg(path: &str) -> Option<&'static [u8]> {
    let cc = path.strip_prefix("/flags/")?.strip_suffix(".svg")?;
    if cc.len() != 2 || !cc.bytes().all(|b| b.is_ascii_lowercase()) {
        return None;
    }
    FLAGS
        .iter()
        .find(|(code, _)| *code == cc)
        .map(|(_, bytes)| *bytes)
}

fn host_allowed(host: &str, port: u16) -> bool {
    let Some((name, raw_port)) = host.trim().rsplit_once(':') else {
        return false;
    };
    raw_port == port.to_string()
        && (name.eq_ignore_ascii_case("127.0.0.1") || name.eq_ignore_ascii_case("localhost"))
}

fn origin_allowed(origin: &str, port: u16) -> bool {
    let Some(rest) = origin.trim().strip_prefix("http://") else {
        return false;
    };
    host_allowed(rest, port)
}

#[derive(Deserialize)]
struct SelectPayload {
    port: u16,
}

#[derive(Serialize)]
struct SubscriptionView {
    id: String,
    name: String,
    enabled: bool,
    url_masked: String,
    max_latency_ms: Option<u64>,
    max_nodes: Option<usize>,
    user_agent: Option<String>,
    alive_nodes: usize,
    total_nodes: usize,
    last_error: Option<String>,
}

#[derive(Deserialize)]
struct AddSubscriptionPayload {
    #[serde(default)]
    name: Option<String>,
    url: String,
    #[serde(default)]
    max_latency_ms: Option<u64>,
    #[serde(default)]
    max_nodes: Option<usize>,
    #[serde(default)]
    user_agent: Option<String>,
}

#[derive(Deserialize)]
struct UpdateSubscriptionPayload {
    id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    max_latency_ms: Option<Option<u64>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    max_nodes: Option<Option<usize>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    user_agent: Option<Option<String>>,
    #[serde(default)]
    url: Option<String>,
}

#[derive(Deserialize)]
struct DeleteSubscriptionPayload {
    id: String,
}

#[derive(Deserialize)]
struct ScopePayload {
    #[serde(default)]
    subscription_id: Option<String>,
}

fn deserialize_double_option<'de, T, D>(
    deserializer: D,
) -> std::result::Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Ok(Some(Option::deserialize(deserializer)?))
}

fn sanitize_sub_name(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_SUBSCRIPTION_NAME_CHARS)
        .collect::<String>()
        .trim()
        .to_string()
}

fn sanitize_user_agent(raw: Option<String>) -> Option<String> {
    let cleaned: String = raw?
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_USER_AGENT_CHARS)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

pub async fn bind_control(port: u16) -> Result<TcpListener> {
    let addr = (std::net::Ipv4Addr::LOCALHOST, port);
    let listener = TcpListener::bind(addr).await.with_context(|| {
        format!("Could not bind control port {port}. Is ExitLane already running?")
    })?;
    info!(port, "Local control server listening");
    Ok(listener)
}

pub async fn run_control_server(
    listener: TcpListener,
    runtime: Arc<AppRuntime>,
    shutdown_tx: watch::Sender<bool>,
    mut shutdown: watch::Receiver<bool>,
    gui_proxy: Option<EventLoopProxy<UserEvent>>,
) -> Result<()> {
    let port = listener
        .local_addr()
        .context("Could not read control listener address")?
        .port();
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, _)) => {
                        let rt = Arc::clone(&runtime);
                        let stx = shutdown_tx.clone();
                        let srx = shutdown.clone();
                        let gpx = gui_proxy.clone();
                        tokio::spawn(async move {
                            if let Err(err) = handle_control(
                                stream,
                                port,
                                rt,
                                stx,
                                srx,
                                gpx,
                            )
                            .await
                            {
                                debug!("Control connection closed: {}", err);
                            }
                        });
                    }
                    Err(err) => warn!("Control accept error: {}", err),
                }
            }
        }
    }

    Ok(())
}

struct ControlRequest {
    method: String,
    path: String,
    query: Option<String>,
    body: String,
    host: Option<String>,
    origin: Option<String>,
    sec_fetch_site: Option<String>,
}

enum ControlReadError {
    Empty,
    Timeout,
    BadRequest(&'static str),
    TooLarge,
    Io(std::io::Error),
}

async fn build_subscription_views(runtime: &AppRuntime) -> Vec<SubscriptionView> {
    let subs = runtime.cfg.read().await.subscriptions.clone();
    let stats = runtime.rotator.subscription_stats_snapshot().await;
    let nodes = runtime.rotator.nodes_snapshot().await;
    let mut alive_by_sub: HashMap<String, usize> = HashMap::new();
    for node in nodes {
        *alive_by_sub.entry(node.subscription_id).or_insert(0) += 1;
    }

    subs.into_iter()
        .map(|entry| {
            let st = stats.get(&entry.id);
            SubscriptionView {
                alive_nodes: alive_by_sub.get(&entry.id).copied().unwrap_or(0),
                total_nodes: st.map(|s| s.total_nodes).unwrap_or(0),
                last_error: st.and_then(|s| s.last_error.clone()),
                url_masked: mask_subscription_url(&entry.url),
                id: entry.id,
                name: entry.name,
                enabled: entry.enabled,
                max_latency_ms: entry.max_latency_ms,
                max_nodes: entry.max_nodes,
                user_agent: entry.user_agent,
            }
        })
        .collect()
}

async fn handle_control(
    mut stream: TcpStream,
    port: u16,
    runtime: Arc<AppRuntime>,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
    gui_proxy: Option<EventLoopProxy<UserEvent>>,
) -> Result<()> {
    let _ = stream.set_nodelay(true);
    let req = match read_control_request(&mut stream).await {
        Ok(r) => r,
        Err(ControlReadError::Empty) => return Ok(()),
        Err(ControlReadError::Timeout) => {
            write_json_error(
                &mut stream,
                "408 Request Timeout",
                None,
                "Request timed out",
            )
            .await?;
            return Ok(());
        }
        Err(ControlReadError::TooLarge) => {
            write_json_error(
                &mut stream,
                "413 Payload Too Large",
                None,
                "Request exceeds size limit",
            )
            .await?;
            return Ok(());
        }
        Err(ControlReadError::BadRequest(msg)) => {
            write_json_error(&mut stream, "400 Bad Request", None, msg).await?;
            return Ok(());
        }
        Err(ControlReadError::Io(e)) => return Err(e.into()),
    };

    let method = req.method.as_str();
    let path = req.path.as_str();

    if !req.host.as_deref().is_some_and(|h| host_allowed(h, port)) {
        return write_json_error(&mut stream, "403 Forbidden", None, "Invalid Host header").await;
    }
    if let Some(origin) = req.origin.as_deref() {
        if !origin_allowed(origin, port) {
            return write_json_error(&mut stream, "403 Forbidden", None, "Invalid Origin header")
                .await;
        }
    }
    if method == "POST"
        && req
            .sec_fetch_site
            .as_deref()
            .is_some_and(|v| v.eq_ignore_ascii_case("cross-site"))
    {
        return write_json_error(
            &mut stream,
            "403 Forbidden",
            None,
            "Cross-site request blocked",
        )
        .await;
    }

    let asset = match path {
        "/" | "/index.html" => Some(("text/html; charset=utf-8", UI_HTML)),
        "/icon.png" => Some(("image/png", ICON)),
        "/icon.svg" => Some(("image/svg+xml", LOGO)),
        _ => flag_svg(path).map(|bytes| ("image/svg+xml", bytes)),
    };
    if let Some((mime, bytes)) = asset {
        let body = match method {
            "GET" => bytes,
            "HEAD" => &[][..],
            _ => {
                return write_json_error(
                    &mut stream,
                    "405 Method Not Allowed",
                    Some("GET, HEAD"),
                    "Method not allowed",
                )
                .await;
            }
        };
        return write_http_response(&mut stream, "200 OK", mime, None, body, bytes.len()).await;
    }

    let rotator = &runtime.rotator;

    match path {
        "/status" => {
            if method != "GET" {
                write_json_error(
                    &mut stream,
                    "405 Method Not Allowed",
                    Some("GET"),
                    "Method not allowed",
                )
                .await?;
                return Ok(());
            }
            let st = rotator.status().await;
            write_json_value(&mut stream, "200 OK", &st).await?;
        }
        "/nodes" => {
            if method != "GET" {
                write_json_error(
                    &mut stream,
                    "405 Method Not Allowed",
                    Some("GET"),
                    "Method not allowed",
                )
                .await?;
                return Ok(());
            }
            let nodes = rotator.nodes_snapshot().await;
            write_json_value(&mut stream, "200 OK", &nodes).await?;
        }
        "/logs" => {
            if method != "GET" {
                write_json_error(
                    &mut stream,
                    "405 Method Not Allowed",
                    Some("GET"),
                    "Method not allowed",
                )
                .await?;
                return Ok(());
            }
            let events = rotator.recent_events();
            write_json_value(&mut stream, "200 OK", &json!({ "events": events })).await?;
        }
        "/subscriptions" => {
            if method != "GET" {
                write_json_error(
                    &mut stream,
                    "405 Method Not Allowed",
                    Some("GET"),
                    "Method not allowed",
                )
                .await?;
                return Ok(());
            }
            let views = build_subscription_views(&runtime).await;
            write_json_value(&mut stream, "200 OK", &views).await?;
        }
        "/subscriptions/add" => {
            if method != "POST" {
                write_json_error(
                    &mut stream,
                    "405 Method Not Allowed",
                    Some("POST"),
                    "Method not allowed",
                )
                .await?;
                return Ok(());
            }
            let payload: AddSubscriptionPayload = match serde_json::from_str(&req.body) {
                Ok(p) => p,
                Err(_) => {
                    write_json_error(
                        &mut stream,
                        "400 Bad Request",
                        None,
                        "Invalid JSON payload (expected {\"url\": \"...\"})",
                    )
                    .await?;
                    return Ok(());
                }
            };
            let raw_url = payload.url.trim().to_string();
            if raw_url.is_empty() {
                write_json_error(
                    &mut stream,
                    "400 Bad Request",
                    None,
                    "Subscription URL or node list must not be empty",
                )
                .await?;
                return Ok(());
            }
            let Ok(_op_guard) = runtime.op_lock.try_lock() else {
                write_json_error(
                    &mut stream,
                    "409 Conflict",
                    None,
                    "Another pool reload or reprobe is already in progress",
                )
                .await?;
                return Ok(());
            };

            let cfg_snapshot = runtime.cfg.read().await.clone();
            if let Some(limit) = payload.max_nodes {
                if validate_pool_port_capacity(cfg_snapshot.pool_base_port, limit).is_err() {
                    write_json_error(
                        &mut stream,
                        "400 Bad Request",
                        None,
                        "Invalid max_nodes (must be >= 1 and fit within port 65535)",
                    )
                    .await?;
                    return Ok(());
                }
            }
            let normalized_ua = sanitize_user_agent(payload.user_agent);
            let validated = match validate_subscription_source(
                &cfg_snapshot,
                &raw_url,
                normalized_ua.as_deref(),
            )
            .await
            {
                Ok(v) => v,
                Err(err) => {
                    let msg = sanitize_fetch_error(&err.to_string());
                    write_json_error(&mut stream, "400 Bad Request", None, &msg).await?;
                    return Ok(());
                }
            };

            let entry = {
                let mut cfg = runtime.cfg.write().await;
                let id = cfg.next_subscription_id();
                let next_index = cfg.subscriptions.len() + 1;
                let requested_name = payload
                    .name
                    .as_deref()
                    .map(sanitize_sub_name)
                    .filter(|s| !s.is_empty());
                let name = requested_name
                    .or(validated.detected_title)
                    .unwrap_or_else(|| default_subscription_name(&raw_url, next_index));
                let entry = SubscriptionEntry {
                    id,
                    name,
                    url: raw_url,
                    enabled: true,
                    user_agent: normalized_ua,
                    max_latency_ms: payload.max_latency_ms.filter(|&v| v > 0),
                    max_nodes: payload.max_nodes,
                };
                cfg.subscriptions.push(entry.clone());
                if let Err(err) = cfg.save().await {
                    cfg.subscriptions.pop();
                    warn!(error = %err, "Failed to persist config.toml after adding subscription");
                    write_json_error(
                        &mut stream,
                        "500 Internal Server Error",
                        None,
                        "Failed to save configuration",
                    )
                    .await?;
                    return Ok(());
                }
                entry
            };

            let reload_error = match runtime.reload_pool_locked(&shutdown_rx).await {
                Ok(()) => None,
                Err(err) => {
                    warn!(error = %err, "Pool reload after subscription add failed");
                    Some(crate::xray::sanitize_diagnostic_detail(&err.to_string()))
                }
            };
            let views = build_subscription_views(&runtime).await;
            let added = views.into_iter().find(|v| v.id == entry.id);
            let st = rotator.status().await;
            write_json_value(
                &mut stream,
                "200 OK",
                &json!({
                    "subscription": added,
                    "parsed_nodes": validated.total_nodes,
                    "reload_error": reload_error,
                    "status": st
                }),
            )
            .await?;
            notify_status(&gui_proxy);
        }
        "/subscriptions/update" => {
            if method != "POST" {
                write_json_error(
                    &mut stream,
                    "405 Method Not Allowed",
                    Some("POST"),
                    "Method not allowed",
                )
                .await?;
                return Ok(());
            }
            let payload: UpdateSubscriptionPayload = match serde_json::from_str(&req.body) {
                Ok(p) => p,
                Err(_) => {
                    write_json_error(
                        &mut stream,
                        "400 Bad Request",
                        None,
                        "Invalid JSON payload (expected {\"id\": \"...\"})",
                    )
                    .await?;
                    return Ok(());
                }
            };
            let target_id = payload.id.trim().to_string();
            if target_id.is_empty() {
                write_json_error(
                    &mut stream,
                    "400 Bad Request",
                    None,
                    "Missing subscription id",
                )
                .await?;
                return Ok(());
            }
            let Ok(_op_guard) = runtime.op_lock.try_lock() else {
                write_json_error(
                    &mut stream,
                    "409 Conflict",
                    None,
                    "Another pool reload or reprobe is already in progress",
                )
                .await?;
                return Ok(());
            };

            let cfg_snapshot = runtime.cfg.read().await.clone();
            let Some(existing_sub) = cfg_snapshot
                .subscriptions
                .iter()
                .find(|s| s.id == target_id)
                .cloned()
            else {
                write_json_error(&mut stream, "404 Not Found", None, "Subscription not found")
                    .await?;
                return Ok(());
            };

            if let Some(Some(limit)) = payload.max_nodes {
                if validate_pool_port_capacity(cfg_snapshot.pool_base_port, limit).is_err() {
                    write_json_error(
                        &mut stream,
                        "400 Bad Request",
                        None,
                        "Invalid max_nodes (must be >= 1 and fit within port 65535)",
                    )
                    .await?;
                    return Ok(());
                }
            }

            let next_ua_patch = payload.user_agent.map(sanitize_user_agent);
            let effective_ua_for_validate = match &next_ua_patch {
                Some(ua) => ua.as_deref(),
                None => existing_sub.user_agent.as_deref(),
            };
            let next_url = payload
                .url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            if let Some(ref candidate_url) = next_url {
                if let Err(err) = validate_subscription_source(
                    &cfg_snapshot,
                    candidate_url,
                    effective_ua_for_validate,
                )
                .await
                {
                    let msg = sanitize_fetch_error(&err.to_string());
                    write_json_error(&mut stream, "400 Bad Request", None, &msg).await?;
                    return Ok(());
                }
            }

            let (needs_reload, renamed_to, disabled_active_scope) = {
                let mut cfg = runtime.cfg.write().await;
                let Some(sub) = cfg.subscriptions.iter_mut().find(|s| s.id == target_id) else {
                    write_json_error(&mut stream, "404 Not Found", None, "Subscription not found")
                        .await?;
                    return Ok(());
                };
                let prev = sub.clone();
                let mut needs_reload = false;
                let mut renamed_to = None;

                if let Some(raw_name) = payload.name {
                    let clean = sanitize_sub_name(&raw_name);
                    if !clean.is_empty() && clean != sub.name {
                        sub.name = clean.clone();
                        renamed_to = Some(clean);
                    }
                }
                if let Some(enabled) = payload.enabled {
                    if enabled != sub.enabled {
                        sub.enabled = enabled;
                        needs_reload = true;
                    }
                }
                if let Some(new_limit) = payload.max_latency_ms {
                    let normalized = new_limit.filter(|&v| v > 0);
                    if normalized != sub.max_latency_ms {
                        sub.max_latency_ms = normalized;
                        needs_reload = true;
                    }
                }
                if let Some(new_max_nodes) = payload.max_nodes {
                    if new_max_nodes != sub.max_nodes {
                        sub.max_nodes = new_max_nodes;
                        needs_reload = true;
                    }
                }
                if let Some(new_ua) = next_ua_patch {
                    if new_ua != sub.user_agent {
                        sub.user_agent = new_ua;
                        needs_reload = true;
                    }
                }
                if let Some(new_url) = next_url {
                    if new_url != sub.url {
                        sub.url = new_url;
                        needs_reload = true;
                    }
                }

                let disabled_now = !sub.enabled;
                if let Err(err) = cfg.save().await {
                    if let Some(orig) = cfg.subscriptions.iter_mut().find(|s| s.id == target_id) {
                        *orig = prev;
                    }
                    warn!(error = %err, "Failed to persist config.toml after subscription update");
                    write_json_error(
                        &mut stream,
                        "500 Internal Server Error",
                        None,
                        "Failed to save configuration",
                    )
                    .await?;
                    return Ok(());
                }
                (needs_reload, renamed_to, disabled_now)
            };

            if let Some(new_name) = renamed_to {
                rotator.rename_subscription(&target_id, &new_name).await;
            }
            if disabled_active_scope && rotator.active_scope().await.as_deref() == Some(&target_id)
            {
                rotator.set_scope(None).await;
            }
            let reload_error = if needs_reload {
                match runtime.reload_pool_locked(&shutdown_rx).await {
                    Ok(()) => None,
                    Err(err) => {
                        warn!(error = %err, "Pool reload after subscription update failed");
                        Some(crate::xray::sanitize_diagnostic_detail(&err.to_string()))
                    }
                }
            } else {
                None
            };

            let views = build_subscription_views(&runtime).await;
            let updated = views.into_iter().find(|v| v.id == target_id);
            let st = rotator.status().await;
            write_json_value(
                &mut stream,
                "200 OK",
                &json!({
                    "subscription": updated,
                    "reload_error": reload_error,
                    "status": st
                }),
            )
            .await?;
            notify_status(&gui_proxy);
        }
        "/subscriptions/delete" => {
            if method != "POST" {
                write_json_error(
                    &mut stream,
                    "405 Method Not Allowed",
                    Some("POST"),
                    "Method not allowed",
                )
                .await?;
                return Ok(());
            }
            let payload: DeleteSubscriptionPayload = match serde_json::from_str(&req.body) {
                Ok(p) => p,
                Err(_) => {
                    write_json_error(
                        &mut stream,
                        "400 Bad Request",
                        None,
                        "Invalid JSON payload (expected {\"id\": \"...\"})",
                    )
                    .await?;
                    return Ok(());
                }
            };
            let target_id = payload.id.trim().to_string();
            if target_id.is_empty() {
                write_json_error(
                    &mut stream,
                    "400 Bad Request",
                    None,
                    "Missing subscription id",
                )
                .await?;
                return Ok(());
            }
            let Ok(_op_guard) = runtime.op_lock.try_lock() else {
                write_json_error(
                    &mut stream,
                    "409 Conflict",
                    None,
                    "Another pool reload or reprobe is already in progress",
                )
                .await?;
                return Ok(());
            };

            {
                let mut cfg = runtime.cfg.write().await;
                let Some(pos) = cfg.subscriptions.iter().position(|s| s.id == target_id) else {
                    write_json_error(&mut stream, "404 Not Found", None, "Subscription not found")
                        .await?;
                    return Ok(());
                };
                let removed = cfg.subscriptions.remove(pos);
                if let Err(err) = cfg.save().await {
                    cfg.subscriptions.insert(pos, removed);
                    warn!(error = %err, "Failed to persist config.toml after subscription delete");
                    write_json_error(
                        &mut stream,
                        "500 Internal Server Error",
                        None,
                        "Failed to save configuration",
                    )
                    .await?;
                    return Ok(());
                }
            }

            if rotator.active_scope().await.as_deref() == Some(&target_id) {
                rotator.set_scope(None).await;
            }
            if let Err(err) = runtime.reload_pool_locked(&shutdown_rx).await {
                warn!(error = %err, "Pool reload after subscription delete failed");
            }
            let st = rotator.status().await;
            write_json_value(
                &mut stream,
                "200 OK",
                &json!({
                    "ok": true,
                    "status": st
                }),
            )
            .await?;
            notify_status(&gui_proxy);
        }
        "/scope" => {
            if method != "POST" {
                write_json_error(
                    &mut stream,
                    "405 Method Not Allowed",
                    Some("POST"),
                    "Method not allowed",
                )
                .await?;
                return Ok(());
            }
            let payload: ScopePayload = match serde_json::from_str(&req.body) {
                Ok(p) => p,
                Err(_) => {
                    write_json_error(
                        &mut stream,
                        "400 Bad Request",
                        None,
                        "Invalid JSON payload (expected {\"subscription_id\": null | \"sub-1\"})",
                    )
                    .await?;
                    return Ok(());
                }
            };
            let normalized = payload
                .subscription_id
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            if let Some(ref sub_id) = normalized {
                let exists = runtime
                    .cfg
                    .read()
                    .await
                    .subscriptions
                    .iter()
                    .any(|s| s.id == *sub_id);
                if !exists {
                    write_json_error(&mut stream, "404 Not Found", None, "Subscription not found")
                        .await?;
                    return Ok(());
                }
            }
            rotator.set_scope(normalized).await;
            let st = rotator.status().await;
            write_json_value(&mut stream, "200 OK", &st).await?;
            notify_status(&gui_proxy);
        }
        "/hop" => {
            if method != "POST" {
                write_json_error(
                    &mut stream,
                    "405 Method Not Allowed",
                    Some("POST"),
                    "Method not allowed",
                )
                .await?;
                return Ok(());
            }
            match rotator.rotate("control-hop").await {
                Ok(_) => {
                    let st = rotator.status().await;
                    write_json_value(&mut stream, "200 OK", &st).await?;
                    notify_status(&gui_proxy);
                }
                Err(err) => {
                    write_json_error(&mut stream, "409 Conflict", None, &err.to_string()).await?;
                }
            }
        }
        "/select" => {
            if method != "POST" {
                write_json_error(
                    &mut stream,
                    "405 Method Not Allowed",
                    Some("POST"),
                    "Method not allowed",
                )
                .await?;
                return Ok(());
            }
            match extract_select_port(req.query.as_deref(), &req.body) {
                Some(0) | None => {
                    write_json_error(
                        &mut stream,
                        "400 Bad Request",
                        None,
                        "Missing or invalid port (use ?port=420xx or JSON {\"port\": 420xx})",
                    )
                    .await?;
                }
                Some(target_port) => match rotator.select_by_port(target_port).await {
                    Ok(_) => {
                        let st = rotator.status().await;
                        write_json_value(&mut stream, "200 OK", &st).await?;
                        notify_status(&gui_proxy);
                    }
                    Err(err) => {
                        write_json_error(&mut stream, "404 Not Found", None, &err.to_string())
                            .await?;
                    }
                },
            }
        }
        "/cooldown/clear" => {
            if method != "POST" {
                write_json_error(
                    &mut stream,
                    "405 Method Not Allowed",
                    Some("POST"),
                    "Method not allowed",
                )
                .await?;
                return Ok(());
            }
            if query_value(req.query.as_deref(), "all") == Some("1") {
                rotator.cooldown_clear_all().await;
                let st = rotator.status().await;
                write_json_value(&mut stream, "200 OK", &st).await?;
                notify_status(&gui_proxy);
            } else {
                match query_value(req.query.as_deref(), "port")
                    .and_then(|value| value.trim().parse::<u16>().ok())
                    .filter(|port| *port > 0)
                {
                    Some(target_port) => match rotator.cooldown_clear_port(target_port).await {
                        Ok(_) => {
                            let st = rotator.status().await;
                            write_json_value(&mut stream, "200 OK", &st).await?;
                            notify_status(&gui_proxy);
                        }
                        Err(err) => {
                            write_json_error(&mut stream, "404 Not Found", None, &err.to_string())
                                .await?;
                        }
                    },
                    None => {
                        write_json_error(
                            &mut stream,
                            "400 Bad Request",
                            None,
                            "Missing or invalid port (use ?port=420xx or ?all=1)",
                        )
                        .await?;
                    }
                }
            }
        }
        "/cooldown/set" => {
            if method != "POST" {
                write_json_error(
                    &mut stream,
                    "405 Method Not Allowed",
                    Some("POST"),
                    "Method not allowed",
                )
                .await?;
                return Ok(());
            }
            let Some(target_port) = query_value(req.query.as_deref(), "port")
                .and_then(|value| value.trim().parse::<u16>().ok())
                .filter(|port| *port > 0)
            else {
                write_json_error(
                    &mut stream,
                    "400 Bad Request",
                    None,
                    "Missing or invalid port (use ?port=420xx)",
                )
                .await?;
                return Ok(());
            };
            let secs = match query_value(req.query.as_deref(), "secs").map(str::trim) {
                None | Some("") => None,
                Some(raw) => match raw.parse::<u64>() {
                    Ok(value) if (1..=MAX_COOLDOWN_SECS).contains(&value) => Some(value),
                    _ => {
                        write_json_error(
                            &mut stream,
                            "400 Bad Request",
                            None,
                            "Invalid secs (use 1..=2592000)",
                        )
                        .await?;
                        return Ok(());
                    }
                },
            };
            match rotator.cooldown_set_port(target_port, secs).await {
                Ok(()) => {
                    let st = rotator.status().await;
                    write_json_value(&mut stream, "200 OK", &st).await?;
                    notify_status(&gui_proxy);
                }
                Err(err) => {
                    write_json_error(&mut stream, "404 Not Found", None, &err.to_string()).await?;
                }
            }
        }
        "/reprobe" | "/refresh" => {
            if method != "POST" {
                write_json_error(
                    &mut stream,
                    "405 Method Not Allowed",
                    Some("POST"),
                    "Method not allowed",
                )
                .await?;
                return Ok(());
            }
            match runtime.reprobe_pool().await {
                Ok(outcome) => {
                    let st = rotator.status().await;
                    let resp = json!({
                        "probed_slots": outcome.probed_slots,
                        "alive_total": outcome.alive_total,
                        "unique_ips": outcome.unique_ips,
                        "status": st
                    });
                    write_json_value(&mut stream, "200 OK", &resp).await?;
                    notify_status(&gui_proxy);
                }
                Err(ReprobeError::Busy) => {
                    write_json_error(
                        &mut stream,
                        "409 Conflict",
                        None,
                        "Pool reload or reprobe is already in progress",
                    )
                    .await?;
                }
                Err(ReprobeError::SetupRequired) => {
                    write_json_error(
                        &mut stream,
                        "409 Conflict",
                        None,
                        "No active pool configured; add or enable a subscription first",
                    )
                    .await?;
                }
                Err(ReprobeError::Failed(msg)) => {
                    let st = rotator.status().await;
                    let resp = json!({
                        "error": msg,
                        "status": st
                    });
                    write_json_value(&mut stream, "503 Service Unavailable", &resp).await?;
                    notify_status(&gui_proxy);
                }
            }
        }
        "/show" => {
            if method != "POST" {
                write_json_error(
                    &mut stream,
                    "405 Method Not Allowed",
                    Some("POST"),
                    "Method not allowed",
                )
                .await?;
                return Ok(());
            }
            let window_shown = match &gui_proxy {
                Some(proxy) => proxy.send_event(UserEvent::ShowWindow).is_ok(),
                None => false,
            };
            let payload = json!({
                "ok": true,
                "window": window_shown
            });
            write_json_value(&mut stream, "200 OK", &payload).await?;
        }
        "/shutdown" => {
            if method != "POST" {
                write_json_error(
                    &mut stream,
                    "405 Method Not Allowed",
                    Some("POST"),
                    "Method not allowed",
                )
                .await?;
                return Ok(());
            }
            info!("Shutdown requested via POST /shutdown");
            rotator.push_event("SHUTDOWN requested via control API");
            let payload = json!({
                "ok": true,
                "message": "Shutting down and unhooking OpenCode service"
            });
            write_json_value(&mut stream, "200 OK", &payload).await?;
            notify_status(&gui_proxy);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(60)).await;
                let _ = shutdown_tx.send(true);
            });
        }
        _ => {
            write_json_error(
                &mut stream,
                "404 Not Found",
                None,
                "Not found. Available: GET /, GET /status, GET /nodes, GET /logs, GET /subscriptions, POST /subscriptions/add, POST /subscriptions/update, POST /subscriptions/delete, POST /scope, POST /hop, POST /select, POST /cooldown/clear, POST /cooldown/set, POST /reprobe, POST /refresh, POST /show, POST /shutdown",
            )
            .await?;
        }
    }

    Ok(())
}

fn notify_status(proxy: &Option<EventLoopProxy<UserEvent>>) {
    if let Some(proxy) = proxy {
        let _ = proxy.send_event(UserEvent::StatusChanged);
    }
}

async fn read_control_request(
    stream: &mut TcpStream,
) -> std::result::Result<ControlRequest, ControlReadError> {
    tokio::time::timeout(CONTROL_READ_TIMEOUT, async {
        let mut buf = Vec::with_capacity(1024);
        let mut tmp = [0u8; 2048];

        let head_end = loop {
            let n = stream.read(&mut tmp).await.map_err(ControlReadError::Io)?;
            if n == 0 {
                if buf.is_empty() {
                    return Err(ControlReadError::Empty);
                }
                return Err(ControlReadError::BadRequest(
                    "Incomplete HTTP request headers",
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                if pos + 4 > MAX_CONTROL_HEAD_BYTES {
                    return Err(ControlReadError::TooLarge);
                }
                break pos + 4;
            }
            if buf.len() > MAX_CONTROL_HEAD_BYTES {
                return Err(ControlReadError::TooLarge);
            }
        };

        let head_str = std::str::from_utf8(&buf[..head_end - 4])
            .map_err(|_| ControlReadError::BadRequest("Invalid UTF-8 in HTTP headers"))?;
        let mut lines = head_str.split("\r\n");
        let req_line = lines
            .next()
            .filter(|l| !l.trim().is_empty())
            .ok_or(ControlReadError::BadRequest("Empty HTTP request line"))?;

        let mut parts = req_line.split_whitespace();
        let method = parts
            .next()
            .ok_or(ControlReadError::BadRequest("Missing HTTP method"))?
            .to_ascii_uppercase();
        let raw_target = parts
            .next()
            .ok_or(ControlReadError::BadRequest("Missing HTTP request target"))?;
        if !raw_target.starts_with('/') {
            return Err(ControlReadError::BadRequest("Invalid HTTP request target"));
        }
        let (path, query) = match raw_target.split_once('?') {
            Some((p, q)) => (p.to_string(), Some(q.to_string())),
            None => (raw_target.to_string(), None),
        };

        let mut content_length: Option<usize> = None;
        let mut host: Option<String> = None;
        let mut origin: Option<String> = None;
        let mut sec_fetch_site: Option<String> = None;
        for hdr in lines {
            if hdr.is_empty() {
                continue;
            }
            if hdr.starts_with([' ', '\t']) {
                return Err(ControlReadError::BadRequest(
                    "Obsolete HTTP header folding is not supported",
                ));
            }
            let (name, val) = hdr
                .split_once(':')
                .ok_or(ControlReadError::BadRequest("Malformed HTTP header"))?;
            if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                return Err(ControlReadError::BadRequest("Malformed HTTP header name"));
            }
            let val = val.trim();
            if name.eq_ignore_ascii_case("content-length") {
                if content_length.is_some() {
                    return Err(ControlReadError::BadRequest("Duplicate Content-Length"));
                }
                if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(ControlReadError::BadRequest("Invalid Content-Length"));
                }
                let parsed = val
                    .parse::<usize>()
                    .map_err(|_| ControlReadError::BadRequest("Invalid Content-Length"))?;
                if parsed > MAX_CONTROL_BODY_BYTES {
                    return Err(ControlReadError::TooLarge);
                }
                content_length = Some(parsed);
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                return Err(ControlReadError::BadRequest(
                    "Transfer-Encoding is not supported",
                ));
            } else if name.eq_ignore_ascii_case("host") {
                if host.is_some() {
                    return Err(ControlReadError::BadRequest("Duplicate Host header"));
                }
                host = Some(val.to_string());
            } else if name.eq_ignore_ascii_case("origin") {
                if origin.is_some() {
                    return Err(ControlReadError::BadRequest("Duplicate Origin header"));
                }
                origin = Some(val.to_string());
            } else if name.eq_ignore_ascii_case("sec-fetch-site") {
                sec_fetch_site = Some(val.to_string());
            }
        }
        let content_length = content_length.unwrap_or(0);

        let mut body_bytes = buf.split_off(head_end);
        if body_bytes.len() > MAX_CONTROL_BODY_BYTES {
            return Err(ControlReadError::TooLarge);
        }
        while body_bytes.len() < content_length {
            let n = stream.read(&mut tmp).await.map_err(ControlReadError::Io)?;
            if n == 0 {
                return Err(ControlReadError::BadRequest("Incomplete HTTP request body"));
            }
            body_bytes.extend_from_slice(&tmp[..n]);
            if body_bytes.len() > MAX_CONTROL_BODY_BYTES {
                return Err(ControlReadError::TooLarge);
            }
        }
        body_bytes.truncate(content_length);

        let body = String::from_utf8(body_bytes)
            .map_err(|_| ControlReadError::BadRequest("Invalid UTF-8 in request body"))?;

        Ok(ControlRequest {
            method,
            path,
            query,
            body,
            host,
            origin,
            sec_fetch_site,
        })
    })
    .await
    .unwrap_or(Err(ControlReadError::Timeout))
}

async fn write_json_value<T: serde::Serialize>(
    stream: &mut TcpStream,
    status_line: &str,
    value: &T,
) -> Result<()> {
    match serde_json::to_string_pretty(value) {
        Ok(body) => {
            write_http_response(
                stream,
                status_line,
                "application/json",
                None,
                body.as_bytes(),
                body.len(),
            )
            .await
        }
        Err(err) => {
            error!("Control JSON serialization error: {}", err);
            write_json_error(
                stream,
                "500 Internal Server Error",
                None,
                "Internal serialization error",
            )
            .await
        }
    }
}

async fn write_json_error(
    stream: &mut TcpStream,
    status_line: &str,
    allow: Option<&str>,
    message: &str,
) -> Result<()> {
    let body = json!({ "error": message }).to_string();
    write_http_response(
        stream,
        status_line,
        "application/json",
        allow,
        body.as_bytes(),
        body.len(),
    )
    .await
}

fn build_response_head(
    status_line: &str,
    content_type: &str,
    allow: Option<&str>,
    content_length: usize,
) -> String {
    let allow_hdr = allow.map(|a| format!("Allow: {a}\r\n")).unwrap_or_default();
    let cache = match content_type {
        "image/png" | "image/svg+xml" => "no-cache",
        _ => "no-store",
    };
    format!(
        "HTTP/1.1 {status_line}\r\nContent-Type: {content_type}\r\n{allow_hdr}Cache-Control: {cache}\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nContent-Security-Policy: frame-ancestors 'none'\r\nContent-Length: {content_length}\r\nConnection: close\r\n\r\n"
    )
}

async fn write_http_response(
    stream: &mut TcpStream,
    status_line: &str,
    content_type: &str,
    allow: Option<&str>,
    body: &[u8],
    content_length: usize,
) -> Result<()> {
    let head = build_response_head(status_line, content_type, allow, content_length);
    tokio::time::timeout(CONTROL_WRITE_TIMEOUT, async {
        stream.write_all(head.as_bytes()).await?;
        if !body.is_empty() {
            stream.write_all(body).await?;
        }
        stream.flush().await?;
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::TimedOut, "control response timed out")
    })??;
    Ok(())
}

fn query_value<'a>(query: Option<&'a str>, key: &str) -> Option<&'a str> {
    let query = query?;
    for pair in query.split('&') {
        if let Some((name, value)) = pair.split_once('=') {
            if name == key {
                return Some(value);
            }
        }
    }
    None
}

fn extract_select_port(query: Option<&str>, body: &str) -> Option<u16> {
    if let Some(q) = query {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "port" {
                    return v.trim().parse::<u16>().ok();
                }
            }
        }
    }
    let trimmed = body.trim();
    if !trimmed.is_empty() {
        if let Ok(payload) = serde_json::from_str::<SelectPayload>(trimmed) {
            return Some(payload.port);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flag_route_uses_strict_whitelist() {
        assert_eq!(FLAGS.len(), 49);
        assert!(flag_svg("/flags/de.svg").is_some());
        assert!(flag_svg("/flags/xx.svg").is_none());
        assert!(flag_svg("/flags/DE.svg").is_none());
        assert!(flag_svg("/flags/d.svg").is_none());
        assert!(flag_svg("/flags/../../config.toml").is_none());
        assert!(flag_svg("/flags/../de.svg").is_none());
        assert!(flag_svg("/flags/de.svg/extra").is_none());
    }

    #[test]
    fn host_and_origin_must_match_loopback_port() {
        assert!(host_allowed("127.0.0.1:41988", 41988));
        assert!(host_allowed("localhost:41988", 41988));
        assert!(!host_allowed("evil.example:41988", 41988));
        assert!(!host_allowed("127.0.0.1:41987", 41988));
        assert!(!host_allowed("127.0.0.1", 41988));
        assert!(origin_allowed("http://127.0.0.1:41988", 41988));
        assert!(origin_allowed("http://localhost:41988", 41988));
        assert!(!origin_allowed("https://evil.example", 41988));
        assert!(!origin_allowed("http://127.0.0.1:41987", 41988));
        assert!(!origin_allowed("null", 41988));
    }

    #[test]
    fn query_values_are_parsed_exactly() {
        let query = Some("port=42001&secs=60&all=1");
        assert_eq!(query_value(query, "port"), Some("42001"));
        assert_eq!(query_value(query, "secs"), Some("60"));
        assert_eq!(query_value(query, "all"), Some("1"));
        assert_eq!(query_value(query, "missing"), None);
        assert_eq!(query_value(Some("port"), "port"), None);
        assert_eq!(query_value(None, "port"), None);
    }

    #[test]
    fn response_headers_include_clickjacking_protection() {
        let head = build_response_head("200 OK", "text/html; charset=utf-8", None, 42);
        assert!(head.contains("X-Frame-Options: DENY\r\n"));
        assert!(head.contains("Content-Security-Policy: frame-ancestors 'none'\r\n"));
        assert!(head.contains("X-Content-Type-Options: nosniff\r\n"));
    }

    #[test]
    fn update_payload_distinguishes_omitted_vs_null_fields() {
        let omitted: UpdateSubscriptionPayload = serde_json::from_str(r#"{"id":"sub-1"}"#).unwrap();
        assert_eq!(omitted.max_latency_ms, None);
        assert_eq!(omitted.max_nodes, None);
        assert_eq!(omitted.user_agent, None);
        assert_eq!(omitted.url, None);

        let cleared: UpdateSubscriptionPayload = serde_json::from_str(
            r#"{"id":"sub-1","max_latency_ms":null,"max_nodes":null,"user_agent":null}"#,
        )
        .unwrap();
        assert_eq!(cleared.max_latency_ms, Some(None));
        assert_eq!(cleared.max_nodes, Some(None));
        assert_eq!(cleared.user_agent, Some(None));

        let set: UpdateSubscriptionPayload = serde_json::from_str(
            r#"{"id":"sub-1","max_latency_ms":1500,"max_nodes":15,"user_agent":"Happ/4.8.17"}"#,
        )
        .unwrap();
        assert_eq!(set.max_latency_ms, Some(Some(1500)));
        assert_eq!(set.max_nodes, Some(Some(15)));
        assert_eq!(set.user_agent, Some(Some("Happ/4.8.17".to_string())));
    }

    async fn send_raw_http(
        port: u16,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> (u16, String) {
        let mut stream = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        let body_bytes = body.unwrap_or("").as_bytes();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body_bytes.len()
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        if !body_bytes.is_empty() {
            stream.write_all(body_bytes).await.unwrap();
        }
        stream.flush().await.unwrap();
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        let raw = String::from_utf8(resp).unwrap();
        let (head, resp_body) = raw.split_once("\r\n\r\n").unwrap();
        let status = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u16>()
            .unwrap();
        (status, resp_body.to_string())
    }

    #[tokio::test]
    async fn subscriptions_update_modifies_per_sub_fields_without_leaking_raw_url() {
        let dir = std::env::temp_dir().join(format!(
            "exitlane-control-update-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.toml");
        let missing_xray = dir.join("nonexistent-xray.exe");
        let secret_token = "super-secret-sub-token-xyz";
        let initial_url = format!("https://provider.example/s/{secret_token}");
        std::fs::write(
            &cfg_path,
            format!(
                "xray_exe = '{}'\n[[subscriptions]]\nid = \"sub-1\"\nname = \"Main\"\nurl = \"{initial_url}\"\nenabled = true\n",
                missing_xray.display()
            ),
        )
        .unwrap();

        let cfg = crate::config::Config::load(&cfg_path).unwrap();
        let cooldowns = crate::cooldown::CooldownBook::load(dir.join("cooldowns.json")).await;
        let policy = crate::cooldown::CooldownPolicy::new("utc_midnight", 21_600).unwrap();
        let rotator = crate::proxy::NodeRotator::new_empty(cooldowns, policy, false);
        let runtime = crate::AppRuntime::new(cfg, rotator, None);

        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn(run_control_server(
            listener,
            Arc::clone(&runtime),
            shutdown_tx.clone(),
            shutdown_rx,
            None,
        ));

        // 1. Update max_nodes, user_agent, max_latency_ms, and rename.
        let (code, body) = send_raw_http(
            port,
            "POST",
            "/subscriptions/update",
            Some(
                r#"{"id":"sub-1","name":"Cascade EU","max_latency_ms":1600,"max_nodes":18,"user_agent":"Happ/4.8.17","url":""}"#,
            ),
        )
        .await;
        assert_eq!(code, 200, "unexpected body: {body}");
        let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed["subscription"]["name"], "Cascade EU");
        assert_eq!(parsed["subscription"]["max_latency_ms"], 1600);
        assert_eq!(parsed["subscription"]["max_nodes"], 18);
        assert_eq!(parsed["subscription"]["user_agent"], "Happ/4.8.17");
        assert_eq!(parsed["subscription"]["url_masked"], "provider.example/***");
        assert!(!body.contains(secret_token));

        // 2. Reject invalid max_nodes (0) and invalid replacement URL.
        let (code_zero, _) = send_raw_http(
            port,
            "POST",
            "/subscriptions/update",
            Some(r#"{"id":"sub-1","max_nodes":0}"#),
        )
        .await;
        assert_eq!(code_zero, 400);

        let (code_bad_url, _) = send_raw_http(
            port,
            "POST",
            "/subscriptions/update",
            Some(r#"{"id":"sub-1","url":"not-a-valid-source"}"#),
        )
        .await;
        assert_eq!(code_bad_url, 400);

        // 3. Replace URL with valid offline vless:// node and reset optional fields to null.
        let secret_uuid = "11111111-2222-3333-4444-555555555555";
        let secret_ip = "203.0.113.77";
        let new_uri = format!("vless://{secret_uuid}@{secret_ip}:443?security=tls");
        let update_body = serde_json::json!({
            "id": "sub-1",
            "url": new_uri,
            "max_latency_ms": null,
            "max_nodes": null,
            "user_agent": ""
        })
        .to_string();
        let (code_url, _) =
            send_raw_http(port, "POST", "/subscriptions/update", Some(&update_body)).await;
        assert_eq!(code_url, 200);

        // 4. Verify GET /subscriptions exposes max_nodes/user_agent and NEVER raw URL/UUID/IP,
        //    and GET /status exposes read-only proxy_port.
        let (code_st, st_body) = send_raw_http(port, "GET", "/status", None).await;
        assert_eq!(code_st, 200);
        let st_json: serde_json::Value = serde_json::from_str(&st_body).unwrap();
        assert_eq!(st_json["proxy_port"], 41987);

        let (code_get, get_body) = send_raw_http(port, "GET", "/subscriptions", None).await;
        assert_eq!(code_get, 200);
        assert!(!get_body.contains(secret_token));
        assert!(!get_body.contains(secret_uuid));
        assert!(!get_body.contains(secret_ip));
        let subs: serde_json::Value = serde_json::from_str(&get_body).unwrap();
        assert_eq!(subs[0]["name"], "Cascade EU");
        assert_eq!(subs[0]["url_masked"], "manual");
        assert!(subs[0]["max_latency_ms"].is_null());
        assert!(subs[0]["max_nodes"].is_null());
        assert!(subs[0]["user_agent"].is_null());

        // Verify persisted on disk.
        let reloaded = crate::config::Config::load(&cfg_path).unwrap();
        assert_eq!(reloaded.subscriptions[0].url, new_uri);
        assert_eq!(reloaded.subscriptions[0].max_nodes, None);
        assert_eq!(reloaded.subscriptions[0].user_agent, None);

        let _ = shutdown_tx.send(true);
        let _ = server.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn add_subscription_payload_accepts_null_optional_fields_and_max_nodes() {
        let raw_nulls = r#"{"url":"  https://example.com/s/AbC1-deF2-GhI3 \n","name":null,"max_latency_ms":null,"max_nodes":null}"#;
        let parsed: AddSubscriptionPayload = serde_json::from_str(raw_nulls).unwrap();
        assert_eq!(parsed.url.trim(), "https://example.com/s/AbC1-deF2-GhI3");
        assert_eq!(parsed.name, None);
        assert_eq!(parsed.max_latency_ms, None);
        assert_eq!(parsed.max_nodes, None);
        assert_eq!(parsed.user_agent, None);

        let raw_with_cap = r#"{"url":"https://example.com/s/AbC1-deF2-GhI3","max_nodes":20,"user_agent":"Happ/4.8.17"}"#;
        let capped: AddSubscriptionPayload = serde_json::from_str(raw_with_cap).unwrap();
        assert_eq!(capped.max_nodes, Some(20));
        assert_eq!(capped.user_agent.as_deref(), Some("Happ/4.8.17"));
        assert!(validate_pool_port_capacity(42001, capped.max_nodes.unwrap()).is_ok());
        assert!(validate_pool_port_capacity(42001, 0).is_err());
    }

    #[test]
    fn ui_html_has_no_innerhtml_or_external_cdn() {
        let html = std::str::from_utf8(UI_HTML).unwrap();
        assert!(!html.contains("innerHTML"));
        assert!(!html.contains("outerHTML"));
        assert!(!html.contains("insertAdjacentHTML"));
        assert!(!html.contains("src=\"http"));
        assert!(!html.contains("href=\"http"));
        assert!(html.contains("setup-view"));
        assert!(html.contains("subs-modal"));
        assert!(html.contains("[hidden], .hidden { display:none !important }"));
    }
}
