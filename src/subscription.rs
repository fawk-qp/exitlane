use crate::config::Config;
use anyhow::{anyhow, Context, Result};
use base64::Engine;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::path::PathBuf;
use std::time::Duration;
use url::Url;

#[derive(Copy, Clone, Debug)]
pub struct PoolSlot {
    pub index: usize,
    pub local_port: u16,
}

pub struct FetchReport {
    pub format: String,
    pub total_parsed: usize,
    pub unique_candidates: usize,
    pub pool_size: usize,
    pub slots: Vec<PoolSlot>,
    pub pool_config_path: PathBuf,
}

pub async fn fetch_and_build_pool(cfg: &Config) -> Result<FetchReport> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(20))
        .build()
        .context("Failed to create HTTP client for subscription fetch")?;

    let mut req = client
        .get(&cfg.subscription_url)
        .header("User-Agent", &cfg.subscription_user_agent)
        .header("x-device-os", "Windows")
        .header("x-ver-os", "11")
        .header("x-device-model", "Windows PC");

    // Some subscription providers bind downloads to the x-hwid header.
    if let Some(hwid) = cfg.resolve_hwid().await {
        req = req.header("x-hwid", hwid);
    }

    let resp = req
        .send()
        .await
        .map_err(|e| anyhow!("Subscription HTTP request failed: {}", e.without_url()))?;

    let status = resp.status();
    if !status.is_success() {
        anyhow::bail!("Subscription endpoint returned HTTP {}", status.as_u16());
    }

    let body = resp
        .text()
        .await
        .map_err(|e| anyhow!("Failed to read subscription body: {}", e.without_url()))?;

    let trimmed = body.trim();
    if trimmed.is_empty() {
        anyhow::bail!("Subscription response body is empty");
    }
    if trimmed.starts_with("happ://crypt") {
        anyhow::bail!("Subscription returned encrypted happ://crypt format");
    }

    let (format, raw_outbounds) = if trimmed.starts_with('[') || trimmed.starts_with('{') {
        let obs = parse_json_outbounds(trimmed)?;
        ("json-xray".to_string(), obs)
    } else {
        let (fmt, obs) = parse_uri_subscription(trimmed)?;
        (fmt, obs)
    };

    let total_parsed = raw_outbounds.len();
    if total_parsed == 0 {
        anyhow::bail!("No usable proxy outbounds found in subscription ({format})");
    }

    let mut seen = HashSet::new();
    let mut unique = Vec::with_capacity(total_parsed);
    for ob in raw_outbounds {
        let fp = outbound_fingerprint(&ob);
        if seen.insert(fp) {
            unique.push(ob);
        }
    }
    let unique_candidates = unique.len();

    // Providers often group endpoints by country.
    let selected = if unique.len() <= cfg.max_nodes {
        unique
    } else {
        let mut sampled = Vec::with_capacity(cfg.max_nodes);
        let n = unique.len();
        let k = cfg.max_nodes;
        for i in 0..k {
            let idx = (i * n) / k;
            sampled.push(unique[idx].clone());
        }
        sampled
    };

    tokio::fs::create_dir_all(&cfg.runtime_dir)
        .await
        .context("Failed to create runtime_dir")?;

    let mut inbounds = Vec::with_capacity(selected.len());
    let mut outbounds = Vec::with_capacity(selected.len());
    let mut rules = Vec::with_capacity(selected.len());
    let mut slots = Vec::with_capacity(selected.len());

    for (i, mut ob) in selected.into_iter().enumerate() {
        let local_port = cfg
            .pool_base_port
            .checked_add(i as u16)
            .ok_or_else(|| anyhow!("pool_base_port overflow"))?;
        let inbound_tag = format!("in-{i}");
        let outbound_tag = format!("out-{i}");

        sanitize_outbound(&mut ob, &outbound_tag);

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
        format,
        total_parsed,
        unique_candidates,
        pool_size,
        slots,
        pool_config_path,
    })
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
        if l.is_empty() {
            continue;
        }
        if l.starts_with("vless://") {
            if let Ok(ob) = parse_vless_uri(l) {
                if !is_dummy_localhost_outbound(&ob) {
                    outbounds.push(ob);
                }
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
    let network = params
        .get("type")
        .filter(|s| !s.is_empty())
        .cloned()
        .unwrap_or_else(|| "tcp".to_string());
    let security = params
        .get("security")
        .filter(|s| !s.is_empty())
        .cloned()
        .unwrap_or_else(|| "none".to_string());

    let mut user = Map::new();
    user.insert("id".to_string(), Value::String(uuid));
    user.insert("encryption".to_string(), Value::String(encryption));
    if !flow.is_empty() {
        user.insert("flow".to_string(), Value::String(flow));
    }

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

    Ok(json!({
        "protocol": "vless",
        "settings": {
            "vnext": [{
                "address": host,
                "port": port,
                "users": [Value::Object(user)]
            }]
        },
        "streamSettings": Value::Object(stream)
    }))
}

fn sanitize_outbound(ob: &mut Value, new_tag: &str) {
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
}

fn extract_outbound_address(ob: &Value) -> Option<String> {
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
    ob.pointer("/settings/vnext/0/port")
        .and_then(|v| v.as_u64())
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
    ob.pointer("/settings/vnext/0/users/0/flow")
        .and_then(|v| v.as_str())
        .hash(&mut h);
    h.finish()
}
