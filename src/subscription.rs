use crate::config::{default_user_agent, Config, SubscriptionEntry};
use anyhow::{anyhow, Context, Result};
use base64::Engine;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::path::PathBuf;
use std::time::Duration;
use tracing::warn;
use url::Url;

const MAX_PROFILE_TITLE_CHARS: usize = 64;
const VNEXT_USER_KEYS: &str = "id encryption flow level security alterId email experiments";
const SERVER_KEYS: &str = "address port password method level uot email ota ivCheck flow";

#[derive(Clone, Debug)]
pub struct PoolSlot {
    pub index: usize,
    pub local_port: u16,
    pub subscription_id: String,
    pub subscription_name: String,
    pub max_latency_ms: u64,
}

#[derive(Clone, Debug)]
pub struct SubscriptionFetchMeta {
    pub id: String,
    pub total_nodes: usize,
    pub last_error: Option<String>,
}

pub struct FetchReport {
    pub format: String,
    pub total_parsed: usize,
    pub unique_candidates: usize,
    pub pool_size: usize,
    pub slots: Vec<PoolSlot>,
    pub pool_config_path: PathBuf,
    pub subscription_meta: Vec<SubscriptionFetchMeta>,
}

pub struct ValidatedSubscription {
    pub detected_title: Option<String>,
    pub total_nodes: usize,
}

struct LoadedSubscription {
    entry: SubscriptionEntry,
    format: String,
    detected_title: Option<String>,
    total_parsed: usize,
    unique_outbounds: Vec<Value>,
}

pub fn is_manual_source(source: &str) -> bool {
    let trimmed = source.trim();
    if trimmed.contains('\n') || trimmed.contains('\r') {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("inline://")
        || lower.starts_with("vless://")
        || lower.starts_with("vmess://")
        || lower.starts_with("trojan://")
        || lower.starts_with("ss://")
        || trimmed.starts_with('{')
        || trimmed.starts_with('[')
}

pub fn mask_subscription_url(source: &str) -> String {
    let trimmed = source.trim();
    if trimmed.is_empty() {
        return "***".to_string();
    }
    if is_manual_source(trimmed) {
        return "manual".to_string();
    }
    if let Ok(parsed) = Url::parse(trimmed) {
        if matches!(parsed.scheme(), "http" | "https") {
            if let Some(host) = parsed.host_str().filter(|h| !h.is_empty()) {
                return format!("{host}/***");
            }
        }
    }
    "***".to_string()
}

pub fn default_subscription_name(source: &str, fallback_index: usize) -> String {
    let trimmed = source.trim();
    if is_manual_source(trimmed) {
        return format!("Manual #{fallback_index}");
    }
    if let Ok(parsed) = Url::parse(trimmed) {
        if matches!(parsed.scheme(), "http" | "https") {
            if let Some(host) = parsed.host_str().filter(|h| !h.is_empty()) {
                return host.to_string();
            }
        }
    }
    format!("Subscription #{fallback_index}")
}

pub fn parse_profile_title(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let decoded = if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("base64:") {
        decode_base64_flexible(trimmed[7..].trim()).ok()?
    } else {
        trimmed.to_string()
    };
    let clean: String = decoded
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_PROFILE_TITLE_CHARS)
        .collect();
    let clean = clean.trim().to_string();
    if clean.is_empty() {
        None
    } else {
        Some(clean)
    }
}

/// Fairly divides `max_nodes` slots across subscriptions using equal-quota
/// water-filling with deterministic round-robin remainder redistribution.
/// Each subscription's effective capacity is capped by its optional individual
/// `max_nodes` limit (`caps[i]`), redistributing any unused slots to the rest.
pub fn allocate_slots_fairly(
    counts: &[usize],
    caps: &[Option<usize>],
    max_nodes: usize,
) -> Vec<usize> {
    let effective: Vec<usize> = counts
        .iter()
        .enumerate()
        .map(|(i, &count)| match caps.get(i).copied().flatten() {
            Some(cap) => count.min(cap),
            None => count,
        })
        .collect();
    let mut allocated = vec![0usize; effective.len()];
    let mut remaining = max_nodes;

    while remaining > 0 {
        let active: Vec<usize> = effective
            .iter()
            .enumerate()
            .filter_map(|(i, &cap)| (allocated[i] < cap).then_some(i))
            .collect();
        if active.is_empty() {
            break;
        }
        let share = remaining / active.len();
        if share == 0 {
            for idx in active.into_iter().take(remaining) {
                allocated[idx] += 1;
            }
            break;
        }
        let mut granted_any = false;
        for idx in active {
            let need = effective[idx] - allocated[idx];
            let grant = need.min(share);
            if grant > 0 {
                allocated[idx] += grant;
                remaining -= grant;
                granted_any = true;
            }
        }
        if !granted_any {
            break;
        }
    }

    allocated
}

pub async fn validate_subscription_source(
    cfg: &Config,
    raw_source: &str,
    user_agent: Option<&str>,
) -> Result<ValidatedSubscription> {
    let entry = SubscriptionEntry {
        id: "validate".to_string(),
        name: "validate".to_string(),
        url: raw_source.trim().to_string(),
        enabled: true,
        user_agent: user_agent
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string),
        max_latency_ms: None,
        max_nodes: None,
    };
    let client = build_http_client()?;
    let hwid = cfg.resolve_hwid().await;
    let loaded = load_single_subscription(&client, &entry, hwid.as_deref()).await?;
    Ok(ValidatedSubscription {
        detected_title: loaded.detected_title,
        total_nodes: loaded.unique_outbounds.len(),
    })
}

pub async fn fetch_and_build_pool(cfg: &Config) -> Result<FetchReport> {
    let enabled = cfg.enabled_subscriptions();
    if enabled.is_empty() {
        anyhow::bail!("No enabled subscriptions configured");
    }

    let client = build_http_client()?;
    let hwid = cfg.resolve_hwid().await;

    let mut loaded_list: Vec<LoadedSubscription> = Vec::new();
    let mut subscription_meta: Vec<SubscriptionFetchMeta> = Vec::with_capacity(enabled.len());

    for entry in enabled {
        match load_single_subscription(&client, &entry, hwid.as_deref()).await {
            Ok(loaded) => {
                subscription_meta.push(SubscriptionFetchMeta {
                    id: entry.id.clone(),
                    total_nodes: loaded.unique_outbounds.len(),
                    last_error: None,
                });
                loaded_list.push(loaded);
            }
            Err(err) => {
                let msg = sanitize_fetch_error(&err.to_string());
                warn!(
                    subscription_id = %entry.id,
                    subscription_name = %entry.name,
                    error = %msg,
                    "Failed to load subscription; skipping"
                );
                subscription_meta.push(SubscriptionFetchMeta {
                    id: entry.id.clone(),
                    total_nodes: 0,
                    last_error: Some(msg),
                });
            }
        }
    }

    if loaded_list.is_empty() {
        let first_err = subscription_meta
            .iter()
            .find_map(|m| m.last_error.clone())
            .unwrap_or_else(|| "All enabled subscriptions failed to load".to_string());
        anyhow::bail!("{first_err}");
    }

    let total_parsed: usize = loaded_list.iter().map(|l| l.total_parsed).sum();
    let counts: Vec<usize> = loaded_list
        .iter()
        .map(|l| l.unique_outbounds.len())
        .collect();
    let caps: Vec<Option<usize>> = loaded_list.iter().map(|l| l.entry.max_nodes).collect();
    let unique_candidates: usize = counts.iter().sum();
    let quotas = allocate_slots_fairly(&counts, &caps, cfg.max_nodes);

    let mut selected_with_meta: Vec<(Value, String, String, u64)> =
        Vec::with_capacity(cfg.max_nodes);
    let mut formats: Vec<String> = Vec::new();

    for (loaded, quota) in loaded_list.into_iter().zip(quotas) {
        if !formats.contains(&loaded.format) {
            formats.push(loaded.format);
        }
        if quota == 0 {
            continue;
        }
        let sampled = sample_evenly(&loaded.unique_outbounds, quota);
        let sub_max_latency = loaded.entry.max_latency_ms.unwrap_or(cfg.max_latency_ms);
        let display_name = loaded
            .detected_title
            .filter(|_| loaded.entry.name.trim().is_empty())
            .unwrap_or_else(|| loaded.entry.name.clone());
        for ob in sampled {
            selected_with_meta.push((
                ob,
                loaded.entry.id.clone(),
                display_name.clone(),
                sub_max_latency,
            ));
        }
    }

    if selected_with_meta.is_empty() {
        anyhow::bail!("No usable proxy outbounds found across enabled subscriptions");
    }

    let use_flat_settings = crate::xray::should_use_flat_outbound_settings(&cfg.xray_exe).await;

    tokio::fs::create_dir_all(&cfg.runtime_dir)
        .await
        .context("Failed to create runtime_dir")?;

    let mut inbounds = Vec::with_capacity(selected_with_meta.len());
    let mut outbounds = Vec::with_capacity(selected_with_meta.len());
    let mut rules = Vec::with_capacity(selected_with_meta.len());
    let mut slots = Vec::with_capacity(selected_with_meta.len());

    for (i, (mut ob, sub_id, sub_name, sub_max_latency)) in
        selected_with_meta.into_iter().enumerate()
    {
        let local_port = cfg
            .pool_base_port
            .checked_add(i as u16)
            .ok_or_else(|| anyhow!("pool_base_port overflow"))?;
        let inbound_tag = format!("in-{i}");
        let outbound_tag = format!("out-{i}");

        sanitize_outbound(&mut ob, &outbound_tag, use_flat_settings);

        inbounds.push(json!({
            "tag": inbound_tag,
            "listen": std::net::Ipv4Addr::LOCALHOST,
            "port": local_port,
            "protocol": "socks",
            "settings": {
                "auth": "noauth",
                "udp": false
            }
        }));
        outbounds.push(ob);
        rules.push(json!({
            "type": "field",
            "inboundTag": [inbound_tag],
            "outboundTag": outbound_tag
        }));

        slots.push(PoolSlot {
            index: i,
            local_port,
            subscription_id: sub_id,
            subscription_name: sub_name,
            max_latency_ms: sub_max_latency,
        });
    }

    let pool_json = json!({
        "log": {
            "loglevel": "warning"
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": "AsIs",
            "rules": rules
        }
    });

    let pool_config_path = cfg.runtime_dir.join("xray-pool.json");
    let tmp_config_path = cfg.runtime_dir.join("xray-pool.json.tmp");
    let serialized = serde_json::to_string_pretty(&pool_json)?;
    tokio::fs::write(&tmp_config_path, &serialized)
        .await
        .context("Failed to write temporary Xray configuration")?;
    if let Err(_rename_err) = tokio::fs::rename(&tmp_config_path, &pool_config_path).await {
        tokio::fs::write(&pool_config_path, &serialized)
            .await
            .context("Failed to write Xray configuration")?;
        let _ = tokio::fs::remove_file(&tmp_config_path).await;
    }

    let pool_size = slots.len();
    Ok(FetchReport {
        format: formats.join("+"),
        total_parsed,
        unique_candidates,
        pool_size,
        slots,
        pool_config_path,
        subscription_meta,
    })
}

fn build_http_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(20))
        .build()
        .context("Failed to create HTTP client for subscription fetch")
}

fn sample_evenly(unique: &[Value], quota: usize) -> Vec<Value> {
    if unique.len() <= quota {
        return unique.to_vec();
    }
    let mut sampled = Vec::with_capacity(quota);
    let n = unique.len();
    for i in 0..quota {
        let idx = (i * n) / quota;
        sampled.push(unique[idx].clone());
    }
    sampled
}

fn dedup_outbounds(raw_outbounds: Vec<Value>) -> Vec<Value> {
    let mut seen = HashSet::new();
    let mut unique = Vec::with_capacity(raw_outbounds.len());
    for ob in raw_outbounds {
        let fp = outbound_fingerprint(&ob);
        if seen.insert(fp) {
            unique.push(ob);
        }
    }
    unique
}

async fn load_single_subscription(
    client: &reqwest::Client,
    entry: &SubscriptionEntry,
    hwid: Option<&str>,
) -> Result<LoadedSubscription> {
    let raw_source = entry.url.trim();
    if raw_source.is_empty() {
        anyhow::bail!("Subscription source is empty");
    }

    if is_manual_source(raw_source) {
        let payload = raw_source
            .strip_prefix("inline://")
            .or_else(|| raw_source.strip_prefix("INLINE://"))
            .unwrap_or(raw_source)
            .trim();
        let (format, raw_outbounds) = parse_subscription_body(payload)?;
        let total_parsed = raw_outbounds.len();
        if total_parsed == 0 {
            anyhow::bail!("No usable proxy outbounds found in manual subscription");
        }
        let unique_outbounds = dedup_outbounds(raw_outbounds);
        return Ok(LoadedSubscription {
            entry: entry.clone(),
            format,
            detected_title: None,
            total_parsed,
            unique_outbounds,
        });
    }

    let parsed = Url::parse(raw_source).map_err(|_| {
        anyhow!("Invalid subscription URL (expected http://, https://, or node URI)")
    })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        anyhow::bail!("Unsupported subscription URL scheme");
    }

    let std_ua = default_user_agent();
    let mut attempts: Vec<(&str, bool)> = Vec::new();
    if let Some(custom) = entry
        .user_agent
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        attempts.push((custom, true));
        if !custom.eq_ignore_ascii_case("v2rayN/7.0") {
            attempts.push(("v2rayN/7.0", false));
        }
    } else {
        attempts.push(("Happ/4.8.17", true));
        attempts.push(("v2rayN/7.0", false));
        attempts.push((&std_ua, false));
    }

    let mut last_err: Option<anyhow::Error> = None;
    for (ua, send_device_headers) in attempts {
        match fetch_http_once(client, raw_source, ua, send_device_headers, hwid).await {
            Ok((title, body)) => match parse_subscription_body(&body) {
                Ok((format, raw_outbounds)) if !raw_outbounds.is_empty() => {
                    let total_parsed = raw_outbounds.len();
                    let unique_outbounds = dedup_outbounds(raw_outbounds);
                    return Ok(LoadedSubscription {
                        entry: entry.clone(),
                        format,
                        detected_title: title,
                        total_parsed,
                        unique_outbounds,
                    });
                }
                Ok((format, _)) => {
                    last_err = Some(anyhow!(
                        "No usable proxy outbounds found in subscription ({format})"
                    ));
                }
                Err(err) => {
                    last_err = Some(err);
                }
            },
            Err(err) => {
                last_err = Some(err);
            }
        }
    }

    Err(last_err.unwrap_or_else(|| anyhow!("Failed to download subscription")))
}

async fn fetch_http_once(
    client: &reqwest::Client,
    url: &str,
    user_agent: &str,
    send_device_headers: bool,
    hwid: Option<&str>,
) -> Result<(Option<String>, String)> {
    let mut req = client.get(url).header("User-Agent", user_agent);
    if send_device_headers {
        req = req
            .header("x-device-os", "Windows")
            .header("x-ver-os", "11")
            .header("x-device-model", "Windows PC");
        if let Some(id) = hwid {
            req = req.header("x-hwid", id);
        }
    }

    let resp = req
        .send()
        .await
        .map_err(|e| anyhow!("Subscription HTTP request failed: {}", e.without_url()))?;

    let status = resp.status();
    if !status.is_success() {
        anyhow::bail!("Subscription endpoint returned HTTP {}", status.as_u16());
    }

    let detected_title = resp
        .headers()
        .get("profile-title")
        .and_then(|v| v.to_str().ok())
        .and_then(parse_profile_title);

    let body = resp
        .text()
        .await
        .map_err(|e| anyhow!("Failed to read subscription body: {}", e.without_url()))?;

    Ok((detected_title, body))
}

fn parse_subscription_body(body: &str) -> Result<(String, Vec<Value>)> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        anyhow::bail!("Subscription response body is empty");
    }
    if trimmed.starts_with("happ://crypt") {
        anyhow::bail!("Subscription returned encrypted happ://crypt format");
    }

    if trimmed.starts_with('[') || trimmed.starts_with('{') {
        let obs = parse_json_outbounds(trimmed)?;
        Ok(("json-xray".to_string(), obs))
    } else {
        parse_uri_subscription(trimmed)
    }
}

fn sanitize_fetch_error(raw: &str) -> String {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("happ://crypt") {
        return "Encrypted happ://crypt format is not supported".to_string();
    }
    if lower.contains("returned http ") {
        if let Some(pos) = lower.find("returned http ") {
            let suffix = &trimmed[pos..];
            let short: String = suffix.chars().take(32).collect();
            return format!("Subscription endpoint {short}");
        }
    }
    if lower.contains("timed out") {
        return "Subscription request timed out".to_string();
    }
    if lower.contains("empty") {
        return "Subscription response is empty".to_string();
    }
    if lower.contains("no usable proxy") {
        return "No usable proxy nodes found".to_string();
    }
    if lower.contains("invalid subscription url") || lower.contains("unsupported subscription") {
        return "Invalid subscription URL or format".to_string();
    }
    "Failed to fetch or parse subscription".to_string()
}

fn is_builtin_protocol(proto: &str) -> bool {
    matches!(
        proto.to_ascii_lowercase().as_str(),
        "freedom" | "blackhole" | "dns" | "direct" | "block" | "loopback"
    )
}

fn is_dummy_localhost_outbound(ob: &Value) -> bool {
    if let Some(addr) = extract_outbound_address(ob) {
        let low = addr.to_ascii_lowercase();
        return low == "localhost"
            || matches!(
                low.parse::<std::net::IpAddr>(),
                Ok(std::net::IpAddr::V4(
                    std::net::Ipv4Addr::LOCALHOST | std::net::Ipv4Addr::UNSPECIFIED
                )) | Ok(std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST))
            );
    }
    false
}

fn parse_json_outbounds(text: &str) -> Result<Vec<Value>> {
    let val: Value = serde_json::from_str(text).context("Invalid JSON in subscription response")?;

    let mut single_entry_obs = Vec::new();
    let mut fallback_obs = Vec::new();

    match val {
        Value::Array(items) => {
            for item in items {
                if let Some(arr) = item.get("outbounds").and_then(|v| v.as_array()) {
                    let proxy_obs: Vec<Value> = arr
                        .iter()
                        .filter(|o| {
                            o.get("protocol")
                                .and_then(|p| p.as_str())
                                .map(|p| !is_builtin_protocol(p))
                                .unwrap_or(false)
                                && !is_dummy_localhost_outbound(o)
                        })
                        .cloned()
                        .collect();
                    if proxy_obs.len() == 1 {
                        single_entry_obs.push(proxy_obs[0].clone());
                    } else {
                        fallback_obs.extend(proxy_obs);
                    }
                } else if item
                    .get("protocol")
                    .and_then(|p| p.as_str())
                    .map(|p| !is_builtin_protocol(p))
                    .unwrap_or(false)
                    && !is_dummy_localhost_outbound(&item)
                {
                    single_entry_obs.push(item);
                }
            }
        }
        Value::Object(map) => {
            if let Some(arr) = map.get("outbounds").and_then(|v| v.as_array()) {
                for o in arr {
                    if o.get("protocol")
                        .and_then(|p| p.as_str())
                        .map(|p| !is_builtin_protocol(p))
                        .unwrap_or(false)
                        && !is_dummy_localhost_outbound(o)
                    {
                        single_entry_obs.push(o.clone());
                    }
                }
            } else if map
                .get("protocol")
                .and_then(|p| p.as_str())
                .map(|p| !is_builtin_protocol(p))
                .unwrap_or(false)
            {
                let item = Value::Object(map);
                if !is_dummy_localhost_outbound(&item) {
                    single_entry_obs.push(item);
                }
            }
        }
        _ => anyhow::bail!("Unexpected JSON root type in subscription"),
    }

    if !single_entry_obs.is_empty() {
        Ok(single_entry_obs)
    } else {
        Ok(fallback_obs)
    }
}

fn parse_uri_subscription(text: &str) -> Result<(String, Vec<Value>)> {
    let (format, decoded) = if text.contains("://") {
        ("uri-list".to_string(), text.to_string())
    } else {
        let dec = decode_base64_flexible(text)
            .context("Failed to base64-decode subscription response")?;
        ("base64-uri-list".to_string(), dec)
    };

    let mut outbounds = Vec::new();
    for line in decoded.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let parsed = if l.starts_with("vless://") {
            parse_vless_uri(l).ok()
        } else if l.starts_with("trojan://") {
            parse_trojan_uri(l).ok()
        } else if l.starts_with("ss://") {
            parse_shadowsocks_uri(l).ok()
        } else if l.starts_with("vmess://") {
            parse_vmess_uri(l).ok()
        } else {
            None
        };
        if let Some(ob) = parsed {
            if !is_dummy_localhost_outbound(&ob) {
                outbounds.push(ob);
            }
        }
    }

    Ok((format, outbounds))
}

fn decode_base64_flexible(input: &str) -> Result<String> {
    let cleaned: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    let engines = [
        base64::engine::general_purpose::STANDARD,
        base64::engine::general_purpose::STANDARD_NO_PAD,
        base64::engine::general_purpose::URL_SAFE,
        base64::engine::general_purpose::URL_SAFE_NO_PAD,
    ];
    for eng in engines {
        if let Ok(bytes) = eng.decode(&cleaned) {
            if let Ok(s) = String::from_utf8(bytes) {
                return Ok(s);
            }
        }
    }
    let pad_len = (4 - (cleaned.len() % 4)) % 4;
    let padded = format!("{cleaned}{}", "=".repeat(pad_len));
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(&padded)
        .context("Invalid base64 payload")?;
    String::from_utf8(bytes).context("Decoded base64 payload is not valid UTF-8")
}

fn build_stream_settings(params: &HashMap<String, String>, default_security: &str) -> Value {
    let network = params
        .get("type")
        .filter(|s| !s.is_empty())
        .cloned()
        .unwrap_or_else(|| "tcp".to_string());
    let security = params
        .get("security")
        .filter(|s| !s.is_empty())
        .cloned()
        .unwrap_or_else(|| default_security.to_string());

    let mut stream = Map::new();
    stream.insert("network".to_string(), Value::String(network.clone()));
    stream.insert("security".to_string(), Value::String(security.clone()));

    match security.as_str() {
        "tls" => {
            let mut tls = Map::new();
            if let Some(sni) = params.get("sni").filter(|s| !s.is_empty()) {
                tls.insert("serverName".to_string(), Value::String(sni.clone()));
            }
            if let Some(fp) = params.get("fp").filter(|s| !s.is_empty()) {
                tls.insert("fingerprint".to_string(), Value::String(fp.clone()));
            }
            if let Some(alpn) = params.get("alpn").filter(|s| !s.is_empty()) {
                let list: Vec<Value> = alpn
                    .split(',')
                    .map(|s| Value::String(s.trim().to_string()))
                    .filter(|v| !v.as_str().unwrap_or("").is_empty())
                    .collect();
                if !list.is_empty() {
                    tls.insert("alpn".to_string(), Value::Array(list));
                }
            }
            if let Some(pcs) = params.get("pcs").filter(|s| !s.is_empty()) {
                tls.insert(
                    "pinnedPeerCertSha256".to_string(),
                    Value::String(pcs.clone()),
                );
            }
            if let Some(vcn) = params.get("vcn").filter(|s| !s.is_empty()) {
                tls.insert(
                    "verifyPeerCertByName".to_string(),
                    Value::String(vcn.clone()),
                );
            }
            stream.insert("tlsSettings".to_string(), Value::Object(tls));
        }
        "reality" => {
            let mut reality = Map::new();
            reality.insert("show".to_string(), Value::Bool(false));
            if let Some(sni) = params.get("sni").filter(|s| !s.is_empty()) {
                reality.insert("serverName".to_string(), Value::String(sni.clone()));
            }
            if let Some(fp) = params.get("fp").filter(|s| !s.is_empty()) {
                reality.insert("fingerprint".to_string(), Value::String(fp.clone()));
            } else {
                reality.insert(
                    "fingerprint".to_string(),
                    Value::String("chrome".to_string()),
                );
            }
            if let Some(pbk) = params.get("pbk").filter(|s| !s.is_empty()) {
                reality.insert("publicKey".to_string(), Value::String(pbk.clone()));
            }
            if let Some(sid) = params.get("sid") {
                reality.insert("shortId".to_string(), Value::String(sid.clone()));
            }
            if let Some(spx) = params.get("spx").filter(|s| !s.is_empty()) {
                reality.insert("spiderX".to_string(), Value::String(spx.clone()));
            }
            stream.insert("realitySettings".to_string(), Value::Object(reality));
        }
        _ => {}
    }

    match network.as_str() {
        "grpc" => {
            let mut grpc = Map::new();
            if let Some(sn) = params.get("serviceName").filter(|s| !s.is_empty()) {
                grpc.insert("serviceName".to_string(), Value::String(sn.clone()));
            }
            if params.get("mode").map(|m| m == "multi").unwrap_or(false) {
                grpc.insert("multiMode".to_string(), Value::Bool(true));
            }
            stream.insert("grpcSettings".to_string(), Value::Object(grpc));
        }
        "ws" => {
            let mut ws = Map::new();
            if let Some(path) = params.get("path").filter(|s| !s.is_empty()) {
                ws.insert("path".to_string(), Value::String(path.clone()));
            }
            if let Some(h) = params.get("host").filter(|s| !s.is_empty()) {
                ws.insert("host".to_string(), Value::String(h.clone()));
            }
            stream.insert("wsSettings".to_string(), Value::Object(ws));
        }
        _ => {}
    }

    Value::Object(stream)
}

fn parse_vless_uri(uri: &str) -> Result<Value> {
    let parsed = Url::parse(uri)?;
    let uuid = parsed.username().to_string();
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("VLESS URI missing host"))?
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    let port = parsed.port().unwrap_or(443);

    let params: HashMap<String, String> = parsed
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();

    let encryption = params
        .get("encryption")
        .filter(|s| !s.is_empty())
        .cloned()
        .unwrap_or_else(|| "none".to_string());
    let flow = params.get("flow").cloned().unwrap_or_default();

    let mut user = Map::new();
    user.insert("id".to_string(), Value::String(uuid));
    user.insert("encryption".to_string(), Value::String(encryption));
    if !flow.is_empty() {
        user.insert("flow".to_string(), Value::String(flow));
    }

    let stream = build_stream_settings(&params, "none");

    Ok(json!({
        "protocol": "vless",
        "settings": {
            "vnext": [{
                "address": host,
                "port": port,
                "users": [Value::Object(user)]
            }]
        },
        "streamSettings": stream
    }))
}

fn parse_trojan_uri(uri: &str) -> Result<Value> {
    let parsed = Url::parse(uri)?;
    let password = parsed.username().to_string();
    if password.is_empty() {
        anyhow::bail!("Trojan URI missing password");
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("Trojan URI missing host"))?
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    let port = parsed.port().unwrap_or(443);
    let params: HashMap<String, String> = parsed
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();

    let stream = build_stream_settings(&params, "tls");
    Ok(json!({
        "protocol": "trojan",
        "settings": {
            "servers": [{
                "address": host,
                "port": port,
                "password": password
            }]
        },
        "streamSettings": stream
    }))
}

fn parse_shadowsocks_uri(uri: &str) -> Result<Value> {
    let rest = uri
        .strip_prefix("ss://")
        .ok_or_else(|| anyhow!("Not a Shadowsocks URI"))?;
    let without_frag = rest.split('#').next().unwrap_or(rest);
    let without_query = without_frag.split('?').next().unwrap_or(without_frag);

    let (method, password, host, port) =
        if let Some((userinfo, hostport)) = without_query.split_once('@') {
            let creds = if userinfo.contains(':') {
                userinfo.to_string()
            } else {
                decode_base64_flexible(userinfo)?
            };
            let (method, password) = creds
                .split_once(':')
                .ok_or_else(|| anyhow!("Invalid Shadowsocks credentials"))?;
            let (host, port) = split_host_port(hostport)?;
            (method.to_string(), password.to_string(), host, port)
        } else {
            let decoded = decode_base64_flexible(without_query)?;
            let (creds, hostport) = decoded
                .rsplit_once('@')
                .ok_or_else(|| anyhow!("Invalid base64 Shadowsocks URI"))?;
            let (method, password) = creds
                .split_once(':')
                .ok_or_else(|| anyhow!("Invalid Shadowsocks credentials"))?;
            let (host, port) = split_host_port(hostport)?;
            (method.to_string(), password.to_string(), host, port)
        };

    if method.is_empty() || host.is_empty() {
        anyhow::bail!("Incomplete Shadowsocks URI");
    }

    Ok(json!({
        "protocol": "shadowsocks",
        "settings": {
            "servers": [{
                "address": host,
                "port": port,
                "method": method,
                "password": password
            }]
        }
    }))
}

fn parse_vmess_uri(uri: &str) -> Result<Value> {
    let payload = uri
        .strip_prefix("vmess://")
        .ok_or_else(|| anyhow!("Not a VMess URI"))?
        .trim();
    let decoded = decode_base64_flexible(payload)?;
    let obj: Value = serde_json::from_str(&decoded)?;

    let host = obj
        .get("add")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("VMess missing add"))?
        .to_string();
    let port: u16 = match obj.get("port") {
        Some(Value::Number(n)) => n
            .as_u64()
            .and_then(|v| u16::try_from(v).ok())
            .ok_or_else(|| anyhow!("Invalid VMess port"))?,
        Some(Value::String(s)) => s.trim().parse::<u16>()?,
        _ => anyhow::bail!("VMess missing port"),
    };
    let uuid = obj
        .get("id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("VMess missing id"))?
        .to_string();
    let security = obj
        .get("scy")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("auto")
        .to_string();

    let mut params = HashMap::new();
    if let Some(net) = obj
        .get("net")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        params.insert("type".to_string(), net.to_string());
    }
    if let Some(tls) = obj
        .get("tls")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        params.insert("security".to_string(), tls.to_string());
    }
    if let Some(sni) = obj
        .get("sni")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        params.insert("sni".to_string(), sni.to_string());
    }
    if let Some(h) = obj
        .get("host")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        params.insert("host".to_string(), h.to_string());
    }
    if let Some(p) = obj
        .get("path")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        params.insert("path".to_string(), p.to_string());
    }
    let stream = build_stream_settings(&params, "none");

    Ok(json!({
        "protocol": "vmess",
        "settings": {
            "vnext": [{
                "address": host,
                "port": port,
                "users": [{
                    "id": uuid,
                    "security": security
                }]
            }]
        },
        "streamSettings": stream
    }))
}

fn split_host_port(authority: &str) -> Result<(String, u16)> {
    let trimmed = authority.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| anyhow!("Unclosed IPv6 bracket"))?;
        let host = &rest[..end];
        let port = rest[end + 1..]
            .strip_prefix(':')
            .ok_or_else(|| anyhow!("Missing port"))?
            .parse::<u16>()?;
        return Ok((host.to_string(), port));
    }
    let (host, port) = trimmed
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("Missing port"))?;
    Ok((host.to_string(), port.parse::<u16>()?))
}

pub fn normalize_outbound_for_xray(ob: &mut Value, use_flat_settings: bool) {
    let Some(proto) = ob
        .get("protocol")
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase)
    else {
        return;
    };
    let Some(settings) = ob.get_mut("settings").and_then(Value::as_object_mut) else {
        return;
    };

    if use_flat_settings {
        match proto.as_str() {
            "vless" | "vmess" => {
                if let Some(Value::Array(mut vnext)) = settings.remove("vnext") {
                    if let Some(Value::Object(mut server)) = vnext.drain(..).next() {
                        let first_user = server.remove("users").and_then(|v| match v {
                            Value::Array(mut arr) => match arr.drain(..).next() {
                                Some(Value::Object(user)) => Some(user),
                                _ => None,
                            },
                            _ => None,
                        });
                        for (k, v) in server {
                            settings.entry(k).or_insert(v);
                        }
                        if let Some(user) = first_user {
                            for (k, v) in user {
                                settings.entry(k).or_insert(v);
                            }
                        }
                    }
                }
                if proto == "vless" {
                    let has_enc = settings
                        .get("encryption")
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.trim().is_empty());
                    if !has_enc {
                        settings.insert("encryption".to_string(), Value::from("none"));
                    }
                }
            }
            "trojan" | "shadowsocks" => {
                if let Some(Value::Array(mut servers)) = settings.remove("servers") {
                    if let Some(Value::Object(server)) = servers.drain(..).next() {
                        for (k, v) in server {
                            settings.entry(k).or_insert(v);
                        }
                    }
                }
            }
            _ => {}
        }
    } else {
        match proto.as_str() {
            "vless" | "vmess" => {
                if !settings.contains_key("vnext")
                    && settings.contains_key("address")
                    && settings.contains_key("port")
                {
                    let mut server = Map::new();
                    if let Some(addr) = settings.remove("address") {
                        server.insert("address".to_string(), addr);
                    }
                    if let Some(port) = settings.remove("port") {
                        server.insert("port".to_string(), port);
                    }
                    let mut user = Map::new();
                    for key in VNEXT_USER_KEYS.split_whitespace() {
                        if let Some(val) = settings.remove(key) {
                            user.insert(key.to_string(), val);
                        }
                    }
                    if proto == "vless" {
                        let has_enc = user
                            .get("encryption")
                            .and_then(Value::as_str)
                            .is_some_and(|s| !s.trim().is_empty());
                        if !has_enc {
                            user.insert("encryption".to_string(), Value::from("none"));
                        }
                    }
                    let users = Value::Array(vec![Value::Object(user)]);
                    server.insert("users".to_string(), users);
                    let vnext = Value::Array(vec![Value::Object(server)]);
                    settings.insert("vnext".to_string(), vnext);
                }
            }
            "trojan" | "shadowsocks" => {
                if !settings.contains_key("servers")
                    && settings.contains_key("address")
                    && settings.contains_key("port")
                {
                    let mut server = Map::new();
                    for key in SERVER_KEYS.split_whitespace() {
                        if let Some(val) = settings.remove(key) {
                            server.insert(key.to_string(), val);
                        }
                    }
                    let servers = Value::Array(vec![Value::Object(server)]);
                    settings.insert("servers".to_string(), servers);
                }
            }
            _ => {}
        }
    }
}

fn sanitize_outbound(ob: &mut Value, new_tag: &str, use_flat_settings: bool) {
    if let Some(map) = ob.as_object_mut() {
        map.insert("tag".to_string(), Value::String(new_tag.to_string()));
        if let Some(sockopt) = map
            .get_mut("streamSettings")
            .and_then(|v| v.as_object_mut())
            .and_then(|ss| ss.get_mut("sockopt"))
            .and_then(|v| v.as_object_mut())
        {
            sockopt.remove("dialerProxy");
        }
    }
    normalize_outbound_for_xray(ob, use_flat_settings);
}

fn extract_outbound_address(ob: &Value) -> Option<String> {
    if let Some(addr) = ob.pointer("/settings/address").and_then(|v| v.as_str()) {
        return Some(addr.to_string());
    }
    if let Some(addr) = ob
        .pointer("/settings/vnext/0/address")
        .and_then(|v| v.as_str())
    {
        return Some(addr.to_string());
    }
    if let Some(addr) = ob
        .pointer("/settings/servers/0/address")
        .and_then(|v| v.as_str())
    {
        return Some(addr.to_string());
    }
    None
}

fn outbound_fingerprint(ob: &Value) -> u64 {
    let mut h = DefaultHasher::new();
    ob.get("protocol").and_then(|v| v.as_str()).hash(&mut h);
    extract_outbound_address(ob).hash(&mut h);
    ob.pointer("/settings/port")
        .and_then(|v| v.as_u64())
        .or_else(|| {
            ob.pointer("/settings/vnext/0/port")
                .and_then(|v| v.as_u64())
        })
        .or_else(|| {
            ob.pointer("/settings/servers/0/port")
                .and_then(|v| v.as_u64())
        })
        .hash(&mut h);
    ob.pointer("/streamSettings/network")
        .and_then(|v| v.as_str())
        .hash(&mut h);
    ob.pointer("/streamSettings/security")
        .and_then(|v| v.as_str())
        .hash(&mut h);
    ob.pointer("/streamSettings/tlsSettings/serverName")
        .or_else(|| ob.pointer("/streamSettings/realitySettings/serverName"))
        .and_then(|v| v.as_str())
        .hash(&mut h);
    ob.pointer("/settings/flow")
        .or_else(|| ob.pointer("/settings/vnext/0/users/0/flow"))
        .and_then(|v| v.as_str())
        .hash(&mut h);
    h.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_plain_and_base64_profile_title() {
        assert_eq!(
            parse_profile_title("My Fast Pool"),
            Some("My Fast Pool".to_string())
        );
        let b64 = base64::engine::general_purpose::STANDARD.encode("Каскад EU");
        assert_eq!(
            parse_profile_title(&format!("base64:{b64}")),
            Some("Каскад EU".to_string())
        );
        assert_eq!(
            parse_profile_title(&format!("BASE64: {b64}")),
            Some("Каскад EU".to_string())
        );
        assert_eq!(parse_profile_title("   "), None);
    }

    #[test]
    fn masks_subscription_urls_without_leaking_paths_or_tokens() {
        assert_eq!(
            mask_subscription_url("https://provider.example/s/secret-token-123?key=abc"),
            "provider.example/***"
        );
        assert_eq!(
            mask_subscription_url("vless://uuid@203.0.113.1:443?security=tls"),
            "manual"
        );
        assert_eq!(
            mask_subscription_url("inline://trojan://pass@203.0.113.2:443"),
            "manual"
        );
    }

    #[test]
    fn allocates_slots_fairly_across_multiple_subscriptions() {
        // Large + small subscription: small keeps all 10, large gets remaining 50.
        assert_eq!(
            allocate_slots_fairly(&[100, 10], &[None, None], 60),
            vec![50, 10]
        );
        // Three subscriptions of different sizes: small gets all 5, rest split evenly.
        assert_eq!(
            allocate_slots_fairly(&[100, 40, 5], &[None, None, None], 60),
            vec![28, 27, 5]
        );
        // Total candidates smaller than max_nodes: everyone gets all their nodes.
        assert_eq!(
            allocate_slots_fairly(&[12, 8, 4], &[None, None, None], 60),
            vec![12, 8, 4]
        );
        // Three huge subscriptions split equally.
        assert_eq!(
            allocate_slots_fairly(&[200, 200, 200], &[None, None, None], 60),
            vec![20, 20, 20]
        );
    }

    #[test]
    fn allocates_slots_with_per_subscription_max_nodes_cap_and_redistribution() {
        // Sub 0 capped at 10; remaining 50 slots flow to Sub 1.
        assert_eq!(
            allocate_slots_fairly(&[100, 100], &[Some(10), None], 60),
            vec![10, 50]
        );
        // Two capped subscriptions + one uncapped: unused slots redistribute fairly.
        assert_eq!(
            allocate_slots_fairly(&[80, 80, 80], &[Some(12), Some(8), None], 60),
            vec![12, 8, 40]
        );
        // Cap larger than available candidates still respects candidate count.
        assert_eq!(
            allocate_slots_fairly(&[6, 100], &[Some(20), Some(30)], 60),
            vec![6, 30]
        );
        // All capped below global max_nodes: total stays at sum of caps.
        assert_eq!(
            allocate_slots_fairly(&[50, 50], &[Some(15), Some(10)], 60),
            vec![15, 10]
        );
    }

    #[test]
    fn parses_multi_protocol_inline_nodes() {
        let vmess_payload = base64::engine::general_purpose::STANDARD.encode(
            r#"{"add":"203.0.113.4","port":443,"id":"11111111-1111-1111-1111-111111111111","net":"ws","tls":"tls","sni":"edge.example"}"#,
        );
        let ss_creds = base64::engine::general_purpose::STANDARD.encode("aes-256-gcm:secret");
        let inline = format!(
            "inline://vless://22222222-2222-2222-2222-222222222222@203.0.113.1:443?security=tls\n\
             trojan://secretpass@203.0.113.2:443?sni=trojan.example\n\
             ss://{ss_creds}@203.0.113.3:8388#SSNode\n\
             vmess://{vmess_payload}"
        );
        let payload = inline.strip_prefix("inline://").unwrap();
        let (_, obs) = parse_subscription_body(payload).unwrap();
        assert_eq!(obs.len(), 4);
        assert_eq!(obs[0]["protocol"], "vless");
        assert_eq!(obs[1]["protocol"], "trojan");
        assert_eq!(obs[2]["protocol"], "shadowsocks");
        assert_eq!(obs[3]["protocol"], "vmess");
    }

    #[test]
    fn normalizes_vless_from_json_xray_and_uri_for_flat_and_legacy_xray() {
        let json_sub = r#"[{
            "outbounds": [{
                "tag": "proxy",
                "protocol": "vless",
                "settings": {
                    "reverse": { "tag": "rev" },
                    "vnext": [{
                        "address": "203.0.113.10",
                        "port": 443,
                        "users": [{
                            "id": "11111111-1111-1111-1111-111111111111",
                            "flow": "xtls-rprx-vision",
                            "level": 0
                        }]
                    }]
                }
            }]
        }]"#;
        let (fmt, mut parsed) = parse_subscription_body(json_sub).unwrap();
        assert_eq!(fmt, "json-xray");
        assert_eq!(parsed.len(), 1);

        let mut flat = parsed[0].clone();
        normalize_outbound_for_xray(&mut flat, true);
        assert!(flat["settings"].get("vnext").is_none());
        assert_eq!(flat["settings"]["address"], "203.0.113.10");
        assert_eq!(flat["settings"]["port"], 443);
        assert_eq!(
            flat["settings"]["id"],
            "11111111-1111-1111-1111-111111111111"
        );
        assert_eq!(flat["settings"]["encryption"], "none");
        assert_eq!(flat["settings"]["flow"], "xtls-rprx-vision");
        assert_eq!(flat["settings"]["level"], 0);
        assert_eq!(flat["settings"]["reverse"]["tag"], "rev");

        // Legacy mode preserves vnext intact.
        normalize_outbound_for_xray(&mut parsed[0], false);
        assert!(parsed[0]["settings"]["vnext"].is_array());
        assert_eq!(parsed[0]["settings"]["vnext"][0]["address"], "203.0.113.10");

        // Legacy mode converts flat input back into vnext.
        let mut back_to_legacy = flat.clone();
        normalize_outbound_for_xray(&mut back_to_legacy, false);
        assert!(back_to_legacy["settings"].get("address").is_none());
        assert_eq!(
            back_to_legacy["settings"]["vnext"][0]["address"],
            "203.0.113.10"
        );
        assert_eq!(
            back_to_legacy["settings"]["vnext"][0]["users"][0]["encryption"],
            "none"
        );
        assert_eq!(back_to_legacy["settings"]["reverse"]["tag"], "rev");

        // URI-parsed VLESS normalizes to flat as well.
        let mut uri_ob = parse_vless_uri(
            "vless://22222222-2222-2222-2222-222222222222@203.0.113.11:8443?security=tls&flow=xtls-rprx-vision",
        )
        .unwrap();
        normalize_outbound_for_xray(&mut uri_ob, true);
        assert!(uri_ob["settings"].get("vnext").is_none());
        assert_eq!(uri_ob["settings"]["address"], "203.0.113.11");
        assert_eq!(uri_ob["settings"]["port"], 8443);
        assert_eq!(uri_ob["settings"]["encryption"], "none");
        assert_eq!(uri_ob["settings"]["flow"], "xtls-rprx-vision");
    }

    #[test]
    fn normalizes_vmess_trojan_and_shadowsocks_for_flat_and_legacy_xray() {
        let vmess_payload = base64::engine::general_purpose::STANDARD.encode(
            r#"{"add":"203.0.113.20","port":443,"id":"33333333-3333-3333-3333-333333333333","scy":"aes-128-gcm","net":"ws","tls":"tls"}"#,
        );
        let ss_creds = base64::engine::general_purpose::STANDARD.encode("aes-256-gcm:secretpass");

        let mut vmess_flat = parse_vmess_uri(&format!("vmess://{vmess_payload}")).unwrap();
        let mut vmess_legacy = vmess_flat.clone();
        normalize_outbound_for_xray(&mut vmess_flat, true);
        assert!(vmess_flat["settings"].get("vnext").is_none());
        assert_eq!(vmess_flat["settings"]["address"], "203.0.113.20");
        assert_eq!(vmess_flat["settings"]["port"], 443);
        assert_eq!(
            vmess_flat["settings"]["id"],
            "33333333-3333-3333-3333-333333333333"
        );
        assert_eq!(vmess_flat["settings"]["security"], "aes-128-gcm");
        normalize_outbound_for_xray(&mut vmess_legacy, false);
        assert!(vmess_legacy["settings"]["vnext"].is_array());

        let mut trojan_flat =
            parse_trojan_uri("trojan://mypass@203.0.113.21:443?sni=trojan.example").unwrap();
        let mut trojan_legacy = trojan_flat.clone();
        normalize_outbound_for_xray(&mut trojan_flat, true);
        assert!(trojan_flat["settings"].get("servers").is_none());
        assert_eq!(trojan_flat["settings"]["address"], "203.0.113.21");
        assert_eq!(trojan_flat["settings"]["port"], 443);
        assert_eq!(trojan_flat["settings"]["password"], "mypass");
        normalize_outbound_for_xray(&mut trojan_legacy, false);
        assert!(trojan_legacy["settings"]["servers"].is_array());

        let mut ss_flat =
            parse_shadowsocks_uri(&format!("ss://{ss_creds}@203.0.113.22:8388")).unwrap();
        let mut ss_legacy = ss_flat.clone();
        normalize_outbound_for_xray(&mut ss_flat, true);
        assert!(ss_flat["settings"].get("servers").is_none());
        assert_eq!(ss_flat["settings"]["address"], "203.0.113.22");
        assert_eq!(ss_flat["settings"]["port"], 8388);
        assert_eq!(ss_flat["settings"]["method"], "aes-256-gcm");
        assert_eq!(ss_flat["settings"]["password"], "secretpass");
        normalize_outbound_for_xray(&mut ss_legacy, false);
        assert!(ss_legacy["settings"]["servers"].is_array());
    }
}
