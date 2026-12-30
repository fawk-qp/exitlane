use crate::gui::UserEvent;
use crate::prober::probe_pool;
use crate::proxy::NodeRotator;
use crate::subscription::PoolSlot;
use anyhow::{Context, Result};
use serde::Deserialize;
use serde_json::json;
use std::sync::atomic::{AtomicBool, Ordering};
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
const MAX_CONTROL_BODY_BYTES: usize = 8_192;
const MAX_COOLDOWN_SECS: u64 = 2_592_000;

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

pub async fn bind_control(port: u16) -> Result<TcpListener> {
    let addr = (std::net::Ipv4Addr::LOCALHOST, port);
    let listener = TcpListener::bind(addr).await.with_context(|| {
        format!("Could not bind control port {port}. Is ExitLane already running?")
    })?;
    info!(port, "Local control server listening");
    Ok(listener)
}

#[allow(clippy::too_many_arguments)]
pub async fn run_control_server(
    listener: TcpListener,
    rotator: Arc<NodeRotator>,
    slots: Arc<Vec<PoolSlot>>,
    probe_timeout_secs: u64,
    max_latency_ms: u64,
    shutdown_tx: watch::Sender<bool>,
    mut shutdown: watch::Receiver<bool>,
    gui_proxy: Option<EventLoopProxy<UserEvent>>,
) -> Result<()> {
    let port = listener
        .local_addr()
        .context("Could not read control listener address")?
        .port();
    let reprobe_in_flight = Arc::new(AtomicBool::new(false));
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
                        let rot = Arc::clone(&rotator);
                        let sl = Arc::clone(&slots);
                        let rpf = Arc::clone(&reprobe_in_flight);
                        let stx = shutdown_tx.clone();
                        let gpx = gui_proxy.clone();
                        tokio::spawn(async move {
                            if let Err(err) = handle_control(
                                stream,
                                port,
                                rot,
                                sl,
                                rpf,
                                probe_timeout_secs,
                                max_latency_ms,
                                stx,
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

#[allow(clippy::too_many_arguments)]
async fn handle_control(
    mut stream: TcpStream,
    port: u16,
    rotator: Arc<NodeRotator>,
    slots: Arc<Vec<PoolSlot>>,
    reprobe_in_flight: Arc<AtomicBool>,
    probe_timeout_secs: u64,
    max_latency_ms: u64,
    shutdown_tx: watch::Sender<bool>,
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
            if reprobe_in_flight
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                write_json_error(
                    &mut stream,
                    "409 Conflict",
                    None,
                    "Pool reprobe is already in progress",
                )
                .await?;
                return Ok(());
            }
            struct ReprobeGuard(Arc<AtomicBool>);
            impl Drop for ReprobeGuard {
                fn drop(&mut self) {
                    self.0.store(false, Ordering::Release);
                }
            }
            let _reprobe_guard = ReprobeGuard(Arc::clone(&reprobe_in_flight));

            rotator.push_event("REPROBE: scanning pool...");
            let limited_ips = rotator.active_limited_ips().await;
            let summary =
                probe_pool(&slots, probe_timeout_secs, max_latency_ms, &limited_ips).await;
            let alive_total = summary.alive_total;
            let unique_count = summary.unique_nodes.len();
            match rotator.replace_nodes(summary.unique_nodes).await {
                Ok(chosen) => {
                    rotator.push_event(format!(
                        "REPROBE done: {} unique IPs (active {} {} {} ms)",
                        unique_count, chosen.country, chosen.ip_masked, chosen.latency_ms
                    ));
                    let st = rotator.status().await;
                    let resp = json!({
                        "probed_slots": summary.total_slots,
                        "alive_total": alive_total,
                        "unique_ips": unique_count,
                        "status": st
                    });
                    write_json_value(&mut stream, "200 OK", &resp).await?;
                    notify_status(&gui_proxy);
                }
                Err(err) => {
                    rotator.push_event(format!("REPROBE failed: {}", err));
                    let st = rotator.status().await;
                    let resp = json!({
                        "error": err.to_string(),
                        "probed_slots": summary.total_slots,
                        "alive_total": alive_total,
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
                "Not found. Available: GET /, GET /icon.png, GET /icon.svg, GET /flags/{cc}.svg, GET /status, GET /nodes, GET /logs, POST /hop, POST /select, POST /cooldown/clear, POST /cooldown/set, POST /reprobe, POST /refresh, POST /show, POST /shutdown",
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
}
