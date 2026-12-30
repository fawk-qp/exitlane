use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SubscriptionEntry {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_latency_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_nodes: Option<usize>,
}

/// On-disk TOML representation preserving optional paths so saving never bakes
/// expanded user-specific absolute paths unless explicitly configured.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct StoredConfig {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    subscription_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    subscription_user_agent: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    subscriptions: Vec<SubscriptionEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hwid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    xray_exe: Option<PathBuf>,
    #[serde(default = "default_runtime_dir")]
    runtime_dir: PathBuf,
    #[serde(default = "default_proxy_port")]
    proxy_port: u16,
    #[serde(default = "default_control_port")]
    control_port: u16,
    #[serde(default = "default_pool_base_port")]
    pool_base_port: u16,
    #[serde(default = "default_max_nodes")]
    max_nodes: usize,
    #[serde(default = "default_max_latency_ms")]
    max_latency_ms: u64,
    #[serde(default = "default_probe_timeout_secs")]
    probe_timeout_secs: u64,
    #[serde(default = "default_cooldown_secs")]
    cooldown_secs: u64,
    #[serde(default = "default_zen_cooldown_mode")]
    zen_cooldown_mode: String,
    #[serde(default = "default_zen_cooldown_default_secs")]
    zen_cooldown_default_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    log_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    opencode_exe: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    opencode_cli_exe: Option<PathBuf>,
    #[serde(default = "default_auto_hook_service")]
    auto_hook_service: bool,
}

#[derive(Clone)]
pub struct Config {
    pub config_path: PathBuf,
    pub subscription_url: String,
    pub subscription_user_agent: String,
    pub subscriptions: Vec<SubscriptionEntry>,
    pub hwid: Option<String>,
    pub xray_exe: PathBuf,
    pub runtime_dir: PathBuf,
    pub proxy_port: u16,
    pub control_port: u16,
    pub pool_base_port: u16,
    pub max_nodes: usize,
    pub max_latency_ms: u64,
    pub probe_timeout_secs: u64,
    pub cooldown_secs: u64,
    pub zen_cooldown_mode: String,
    pub zen_cooldown_default_secs: u64,
    pub log_path: PathBuf,
    pub opencode_exe: PathBuf,
    pub opencode_cli_exe: PathBuf,
    pub auto_hook_service: bool,
    stored: StoredConfig,
}

fn default_true() -> bool {
    true
}

pub fn default_user_agent() -> String {
    concat!("ExitLane/", env!("CARGO_PKG_VERSION")).to_string()
}

fn default_runtime_dir() -> PathBuf {
    PathBuf::from("runtime")
}

fn default_proxy_port() -> u16 {
    41987
}

fn default_control_port() -> u16 {
    41988
}

fn default_pool_base_port() -> u16 {
    42001
}

fn default_max_nodes() -> usize {
    60
}

fn default_max_latency_ms() -> u64 {
    500
}

fn default_probe_timeout_secs() -> u64 {
    4
}

fn default_cooldown_secs() -> u64 {
    25
}

fn default_zen_cooldown_mode() -> String {
    "utc_midnight".to_string()
}

fn default_zen_cooldown_default_secs() -> u64 {
    21_600
}

fn default_auto_hook_service() -> bool {
    true
}

fn resolve_path(base: &Path, path: &Path) -> Result<PathBuf> {
    let mut expanded = path.to_string_lossy().into_owned();
    for key in ["USERPROFILE", "LOCALAPPDATA", "PROGRAMFILES"] {
        let token = format!("%{key}%");
        if expanded.contains(&token) {
            let value = std::env::var(key).with_context(|| format!("{key} is not set"))?;
            expanded = expanded.replace(&token, &value);
        }
    }
    Ok(base.join(expanded))
}

fn exe_dir() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf))
}

fn find_in_path(binary_name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(binary_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

pub fn discover_xray_exe(base: &Path) -> PathBuf {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(dir) = exe_dir() {
        candidates.push(dir.join("runtime").join("xray.exe"));
        candidates.push(dir.join("xray.exe"));
    }
    candidates.push(base.join("runtime").join("xray.exe"));
    candidates.push(base.join("xray.exe"));

    if let Ok(pf) = std::env::var("PROGRAMFILES") {
        let pf = PathBuf::from(pf);
        candidates.push(
            pf.join("FlyFrogLLC")
                .join("Happ")
                .join("core")
                .join("xray.exe"),
        );
        candidates.push(pf.join("v2rayN").join("bin").join("xray").join("xray.exe"));
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let local = PathBuf::from(local);
        candidates.push(
            local
                .join("v2rayN")
                .join("bin")
                .join("xray")
                .join("xray.exe"),
        );
        candidates.push(
            local
                .join("Programs")
                .join("v2rayN")
                .join("bin")
                .join("xray")
                .join("xray.exe"),
        );
        candidates.push(local.join("Happ").join("core").join("xray.exe"));
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let profile = PathBuf::from(profile);
        candidates.push(
            profile
                .join("v2rayN")
                .join("bin")
                .join("xray")
                .join("xray.exe"),
        );
    }

    for candidate in candidates {
        if candidate.is_file() {
            return candidate;
        }
    }
    if let Some(in_path) = find_in_path("xray.exe") {
        return in_path;
    }
    base.join("runtime").join("xray.exe")
}

pub fn discover_log_path() -> PathBuf {
    if let Ok(profile) = std::env::var("USERPROFILE") {
        return PathBuf::from(profile)
            .join(".local")
            .join("share")
            .join("opencode")
            .join("log")
            .join("opencode.log");
    }
    PathBuf::from("opencode.log")
}

pub fn discover_opencode_binary(file_name: &str) -> PathBuf {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let local = PathBuf::from(local);
        candidates.push(
            local
                .join("Programs")
                .join("ai.opencode.desktop")
                .join(file_name),
        );
        candidates.push(local.join("Programs").join("OpenCode").join(file_name));
        candidates.push(local.join("opencode").join(file_name));
    }
    for candidate in &candidates {
        if candidate.is_file() {
            return candidate.clone();
        }
    }
    if let Some(in_path) = find_in_path(file_name) {
        return in_path;
    }
    candidates
        .into_iter()
        .next()
        .unwrap_or_else(|| PathBuf::from(file_name))
}

fn infer_legacy_name(url: &str) -> String {
    let trimmed = url.trim();
    if let Ok(parsed) = url::Url::parse(trimmed) {
        if matches!(parsed.scheme(), "http" | "https") {
            if let Some(host) = parsed.host_str().filter(|h| !h.is_empty()) {
                return host.to_string();
            }
        }
    }
    "Default".to_string()
}

/// Directory used as the base for relative paths in `config.toml`.
///
/// Always anchored to the configuration file location (and the default config
/// is next to `exitlane.exe`), never to the process working directory.
fn config_base_dir(path: &Path) -> PathBuf {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };
    absolute
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn validate_pool_port_capacity(pool_base_port: u16, limit: usize) -> Result<()> {
    if limit == 0 {
        anyhow::bail!("max_nodes must be greater than 0");
    }
    let pool_span = limit.saturating_sub(1);
    let pool_end =
        u32::from(pool_base_port).saturating_add(pool_span.min(u32::MAX as usize) as u32);
    if limit > usize::from(u16::MAX) || pool_end > u32::from(u16::MAX) {
        anyhow::bail!(
            "pool_base_port ({pool_base_port}) with max_nodes ({limit}) exceeds maximum port 65535"
        );
    }
    Ok(())
}

fn build_from_stored(path: &Path, mut stored: StoredConfig) -> Result<Config> {
    if stored.proxy_port == 0 {
        anyhow::bail!("proxy_port must be greater than 0");
    }
    if stored.control_port == 0 {
        anyhow::bail!("control_port must be greater than 0");
    }
    if stored.pool_base_port == 0 {
        anyhow::bail!("pool_base_port must be greater than 0");
    }
    if stored.proxy_port == stored.control_port {
        anyhow::bail!("proxy_port and control_port must be distinct");
    }
    validate_pool_port_capacity(stored.pool_base_port, stored.max_nodes)?;

    let mode = stored.zen_cooldown_mode.trim().to_ascii_lowercase();
    if mode != "utc_midnight" && mode != "fixed" {
        anyhow::bail!("zen_cooldown_mode must be \"utc_midnight\" or \"fixed\"");
    }
    stored.zen_cooldown_mode = mode;
    if stored.zen_cooldown_mode == "fixed" && stored.zen_cooldown_default_secs == 0 {
        anyhow::bail!("zen_cooldown_default_secs must be greater than 0 in fixed mode");
    }

    let effective_ua = stored
        .subscription_user_agent
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(default_user_agent);

    let mut subscriptions = stored.subscriptions.clone();
    if subscriptions.is_empty() && !stored.subscription_url.trim().is_empty() {
        subscriptions.push(SubscriptionEntry {
            id: "sub-1".to_string(),
            name: infer_legacy_name(&stored.subscription_url),
            url: stored.subscription_url.trim().to_string(),
            enabled: true,
            user_agent: stored
                .subscription_user_agent
                .clone()
                .filter(|s| !s.trim().is_empty()),
            max_latency_ms: None,
            max_nodes: None,
        });
    }

    let mut seen_ids = HashSet::new();
    for (idx, sub) in subscriptions.iter_mut().enumerate() {
        sub.id = sub.id.trim().to_string();
        if sub.id.is_empty() {
            sub.id = format!("sub-{}", idx + 1);
        }
        if !seen_ids.insert(sub.id.clone()) {
            anyhow::bail!("Duplicate subscription id '{}' in config.toml", sub.id);
        }
        sub.name = sub.name.trim().to_string();
        if sub.name.is_empty() {
            sub.name = infer_legacy_name(&sub.url);
        }
        if let Some(limit) = sub.max_nodes {
            validate_pool_port_capacity(stored.pool_base_port, limit)
                .with_context(|| format!("Invalid max_nodes for subscription '{}'", sub.id))?;
        }
    }

    let base = config_base_dir(path);
    let runtime_dir = resolve_path(&base, &stored.runtime_dir)?;

    let xray_exe = match stored
        .xray_exe
        .as_ref()
        .filter(|p| !p.as_os_str().is_empty())
    {
        Some(p) => resolve_path(&base, p)?,
        None => discover_xray_exe(&base),
    };
    let log_path = match stored
        .log_path
        .as_ref()
        .filter(|p| !p.as_os_str().is_empty())
    {
        Some(p) => resolve_path(&base, p)?,
        None => discover_log_path(),
    };
    let opencode_exe = match stored
        .opencode_exe
        .as_ref()
        .filter(|p| !p.as_os_str().is_empty())
    {
        Some(p) => resolve_path(&base, p)?,
        None => discover_opencode_binary("opencode-desktop.exe"),
    };
    let opencode_cli_exe = match stored
        .opencode_cli_exe
        .as_ref()
        .filter(|p| !p.as_os_str().is_empty())
    {
        Some(p) => resolve_path(&base, p)?,
        None => discover_opencode_binary("opencode-cli.exe"),
    };

    Ok(Config {
        config_path: path.to_path_buf(),
        subscription_url: stored.subscription_url.clone(),
        subscription_user_agent: effective_ua,
        subscriptions,
        hwid: stored.hwid.clone(),
        xray_exe,
        runtime_dir,
        proxy_port: stored.proxy_port,
        control_port: stored.control_port,
        pool_base_port: stored.pool_base_port,
        max_nodes: stored.max_nodes,
        max_latency_ms: stored.max_latency_ms,
        probe_timeout_secs: stored.probe_timeout_secs,
        cooldown_secs: stored.cooldown_secs,
        zen_cooldown_mode: stored.zen_cooldown_mode.clone(),
        zen_cooldown_default_secs: stored.zen_cooldown_default_secs,
        log_path,
        opencode_exe,
        opencode_cli_exe,
        auto_hook_service: stored.auto_hook_service,
        stored,
    })
}

impl Config {
    pub fn resolve_default_path() -> PathBuf {
        std::env::current_exe()
            .map(|exe| exe.with_file_name("config.toml"))
            .unwrap_or_else(|_| PathBuf::from("config.toml"))
    }

    /// Loads `config.toml` from `path`, or constructs an in-memory default
    /// configuration when the file does not exist yet (without writing to disk).
    pub fn load_or_default(path: &Path) -> Result<Self> {
        if !path.exists() {
            let stored = StoredConfig {
                runtime_dir: default_runtime_dir(),
                proxy_port: default_proxy_port(),
                control_port: default_control_port(),
                pool_base_port: default_pool_base_port(),
                max_nodes: default_max_nodes(),
                max_latency_ms: default_max_latency_ms(),
                probe_timeout_secs: default_probe_timeout_secs(),
                cooldown_secs: default_cooldown_secs(),
                zen_cooldown_mode: default_zen_cooldown_mode(),
                zen_cooldown_default_secs: default_zen_cooldown_default_secs(),
                auto_hook_service: default_auto_hook_service(),
                ..StoredConfig::default()
            };
            return build_from_stored(path, stored);
        }
        Self::load(path)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path).context("Failed to read the configuration file")?;
        // TOML diagnostics can include the subscription URL.
        let stored: StoredConfig = toml::from_str(&raw)
            .map_err(|_| anyhow::anyhow!("Invalid TOML or missing configuration field"))?;
        build_from_stored(path, stored)
    }

    pub fn xray_found(&self) -> bool {
        !self.xray_exe.as_os_str().is_empty() && self.xray_exe.is_file()
    }

    pub fn enabled_subscriptions(&self) -> Vec<SubscriptionEntry> {
        self.subscriptions
            .iter()
            .filter(|s| s.enabled && !s.url.trim().is_empty())
            .cloned()
            .collect()
    }

    pub fn next_subscription_id(&self) -> String {
        let existing: HashSet<&str> = self.subscriptions.iter().map(|s| s.id.as_str()).collect();
        let mut n = 1usize;
        loop {
            let candidate = format!("sub-{n}");
            if !existing.contains(candidate.as_str()) {
                return candidate;
            }
            n += 1;
        }
    }

    /// Atomically persists the current subscription list and settings to `config.toml`.
    pub async fn save(&mut self) -> Result<()> {
        self.stored.subscriptions = self.subscriptions.clone();
        // Once subscriptions are explicitly managed via API, clear the legacy single URL
        // so deleting or toggling the migrated entry cannot resurrect it on restart.
        self.stored.subscription_url.clear();
        self.subscription_url.clear();

        let serialized = toml::to_string_pretty(&self.stored)
            .map_err(|_| anyhow::anyhow!("Failed to serialize configuration"))?;
        if let Some(parent) = self
            .config_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
        {
            tokio::fs::create_dir_all(parent)
                .await
                .context("Failed to create config directory")?;
        }
        let tmp_path = self.config_path.with_extension("toml.tmp");
        tokio::fs::write(&tmp_path, &serialized)
            .await
            .context("Failed to write temporary configuration file")?;
        if tokio::fs::rename(&tmp_path, &self.config_path)
            .await
            .is_err()
        {
            tokio::fs::write(&self.config_path, &serialized)
                .await
                .context("Failed to write configuration file")?;
            let _ = tokio::fs::remove_file(&tmp_path).await;
        }
        Ok(())
    }

    pub async fn resolve_hwid(&self) -> Option<String> {
        if let Some(ref custom) = self.hwid {
            let trimmed = custom.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        tokio::task::spawn_blocking(read_windows_machine_guid)
            .await
            .ok()
            .flatten()
    }
}

fn read_windows_machine_guid() -> Option<String> {
    let mut cmd = Command::new("reg.exe");
    cmd.args([
        "query",
        r"HKLM\SOFTWARE\Microsoft\Cryptography",
        "/v",
        "MachineGuid",
    ])
    .stdin(Stdio::null());

    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let output = cmd.output().ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        if line.contains("MachineGuid") {
            if let Some(val) = line.split_whitespace().last() {
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_config_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "exitlane-config-{}-{}-{}",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn example_config_uses_portable_paths() {
        let cfg: StoredConfig = toml::from_str(include_str!("../config.example.toml")).unwrap();
        assert!(cfg.subscription_url.is_empty());
        assert!(cfg.subscriptions.is_empty());
        assert!(cfg.xray_exe.is_none());
        assert!(cfg.log_path.is_none());
        assert!(cfg.opencode_exe.is_none());
        assert!(cfg.opencode_cli_exe.is_none());
        assert_eq!(cfg.zen_cooldown_mode, "utc_midnight");
        assert_eq!(cfg.zen_cooldown_default_secs, 21_600);
        let legacy: StoredConfig = toml::from_str("subscription_url = \"\"\n").unwrap();
        assert_eq!(legacy.zen_cooldown_mode, "utc_midnight");
        assert_eq!(legacy.zen_cooldown_default_secs, 21_600);
        let base = Path::new("folder with spaces");
        assert_eq!(
            resolve_path(base, &cfg.runtime_dir).unwrap(),
            base.join("runtime")
        );
        for (raw, key) in [
            (
                r"%USERPROFILE%\.local\share\opencode\log\opencode.log",
                "USERPROFILE",
            ),
            (
                r"%LOCALAPPDATA%\Programs\ai.opencode.desktop\opencode-desktop.exe",
                "LOCALAPPDATA",
            ),
            (
                r"%LOCALAPPDATA%\Programs\ai.opencode.desktop\opencode-cli.exe",
                "LOCALAPPDATA",
            ),
            (
                r"%PROGRAMFILES%\FlyFrogLLC\Happ\core\xray.exe",
                "PROGRAMFILES",
            ),
        ] {
            if let Some(value) = std::env::var_os(key) {
                assert!(resolve_path(base, Path::new(raw))
                    .unwrap()
                    .starts_with(value));
            }
        }
    }

    #[test]
    fn default_config_and_relative_paths_are_anchored_to_exe_or_config_dir() {
        let default = Config::resolve_default_path();
        assert!(default.is_absolute());
        let exe_dir = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        assert_eq!(default.parent().unwrap(), exe_dir);

        let dir = temp_config_dir("anchor");
        let config_path = dir.join("config.toml");
        std::fs::write(
            &config_path,
            "subscription_url = \"http://example.invalid/sub\"\nruntime_dir = \"runtime\"\n",
        )
        .unwrap();
        let cfg = Config::load(&config_path).unwrap();
        assert_eq!(cfg.runtime_dir, dir.join("runtime"));
        assert_eq!(super::exe_dir().as_ref(), Some(&exe_dir));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_subscription_url_migrates_into_first_subscription_entry() {
        let dir = temp_config_dir("legacy");
        let config_path = dir.join("config.toml");
        std::fs::write(
            &config_path,
            "subscription_url = \"https://example.invalid/s/secret-token\"\nsubscription_user_agent = \"Happ/4.8.17\"\n",
        )
        .unwrap();
        let cfg = Config::load(&config_path).unwrap();
        assert_eq!(cfg.subscriptions.len(), 1);
        assert_eq!(cfg.subscriptions[0].id, "sub-1");
        assert_eq!(cfg.subscriptions[0].name, "example.invalid");
        assert!(cfg.subscriptions[0].enabled);
        assert_eq!(
            cfg.subscriptions[0].user_agent.as_deref(),
            Some("Happ/4.8.17")
        );
        assert_eq!(cfg.subscriptions[0].max_latency_ms, None);

        // Explicit [[subscriptions]] takes precedence over legacy subscription_url.
        std::fs::write(
            &config_path,
            r#"
subscription_url = "https://legacy.invalid/sub"

[[subscriptions]]
id = "fast"
name = "Fast Pool"
url = "https://fast.invalid/sub"
enabled = true

[[subscriptions]]
id = "cascade"
name = "Cascade"
url = "https://slow.invalid/sub"
enabled = false
max_latency_ms = 1500
"#,
        )
        .unwrap();
        let multi = Config::load(&config_path).unwrap();
        assert_eq!(multi.subscriptions.len(), 2);
        assert_eq!(multi.subscriptions[0].id, "fast");
        assert_eq!(multi.subscriptions[1].id, "cascade");
        assert!(!multi.subscriptions[1].enabled);
        assert_eq!(multi.subscriptions[1].max_latency_ms, Some(1500));
        assert_eq!(multi.enabled_subscriptions().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_or_default_succeeds_when_config_file_is_missing() {
        let dir = temp_config_dir("missing");
        let config_path = dir.join("config.toml");
        assert!(!config_path.exists());
        let cfg = Config::load_or_default(&config_path).unwrap();
        assert!(cfg.subscriptions.is_empty());
        assert!(!config_path.exists(), "must not create file until mutated");
        assert_eq!(cfg.proxy_port, 41987);
        assert_eq!(cfg.control_port, 41988);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_zero_ports_and_pool_port_overflow() {
        let dir = temp_config_dir("ports");
        let config_path = dir.join("config.toml");

        for invalid in [
            "subscription_url = \"http://example.invalid/sub\"\nproxy_port = 0\n",
            "subscription_url = \"http://example.invalid/sub\"\ncontrol_port = 0\n",
            "subscription_url = \"http://example.invalid/sub\"\npool_base_port = 0\n",
            "subscription_url = \"http://example.invalid/sub\"\npool_base_port = 65500\nmax_nodes = 60\n",
        ] {
            std::fs::write(&config_path, invalid).unwrap();
            assert!(
                Config::load(&config_path).is_err(),
                "expected error for: {invalid}"
            );
        }

        // Exact boundary 65530 + (6 - 1) = 65535 is valid.
        std::fs::write(
            &config_path,
            "subscription_url = \"http://example.invalid/sub\"\npool_base_port = 65530\nmax_nodes = 6\n",
        )
        .unwrap();
        assert!(Config::load(&config_path).is_ok());

        // Per-subscription max_nodes validation: 0 and u16 overflow are rejected, >= 1 within range is accepted.
        for invalid_sub in [
            "[[subscriptions]]\nid = \"s1\"\nname = \"Zero\"\nurl = \"https://example.invalid/a\"\nmax_nodes = 0\n",
            "pool_base_port = 65530\nmax_nodes = 6\n[[subscriptions]]\nid = \"s1\"\nname = \"Over\"\nurl = \"https://example.invalid/a\"\nmax_nodes = 7\n",
        ] {
            std::fs::write(&config_path, invalid_sub).unwrap();
            assert!(
                Config::load(&config_path).is_err(),
                "expected error for: {invalid_sub}"
            );
        }

        std::fs::write(
            &config_path,
            "pool_base_port = 65530\nmax_nodes = 6\n[[subscriptions]]\nid = \"s1\"\nname = \"Ok\"\nurl = \"https://example.invalid/a\"\nmax_nodes = 6\n",
        )
        .unwrap();
        let valid_sub = Config::load(&config_path).unwrap();
        assert_eq!(valid_sub.subscriptions[0].max_nodes, Some(6));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
