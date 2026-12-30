use anyhow::{Context, Result};
use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[derive(Clone, Deserialize)]
pub struct Config {
    pub subscription_url: String,
    #[serde(default = "default_user_agent")]
    pub subscription_user_agent: String,
    #[serde(default)]
    pub hwid: Option<String>,
    #[serde(default = "default_xray_exe")]
    pub xray_exe: PathBuf,
    #[serde(default = "default_runtime_dir")]
    pub runtime_dir: PathBuf,
    #[serde(default = "default_proxy_port")]
    pub proxy_port: u16,
    #[serde(default = "default_control_port")]
    pub control_port: u16,
    #[serde(default = "default_pool_base_port")]
    pub pool_base_port: u16,
    #[serde(default = "default_max_nodes")]
    pub max_nodes: usize,
    #[serde(default = "default_max_latency_ms")]
    pub max_latency_ms: u64,
    #[serde(default = "default_probe_timeout_secs")]
    pub probe_timeout_secs: u64,
    #[serde(default = "default_cooldown_secs")]
    pub cooldown_secs: u64,
    #[serde(default = "default_zen_cooldown_mode")]
    pub zen_cooldown_mode: String,
    #[serde(default = "default_zen_cooldown_default_secs")]
    pub zen_cooldown_default_secs: u64,
    #[serde(default = "default_log_path")]
    pub log_path: PathBuf,
    #[serde(default = "default_opencode_exe")]
    pub opencode_exe: PathBuf,
    #[serde(default = "default_opencode_cli_exe")]
    pub opencode_cli_exe: PathBuf,
    #[serde(default = "default_auto_hook_service")]
    pub auto_hook_service: bool,
}

fn default_user_agent() -> String {
    concat!("ExitLane/", env!("CARGO_PKG_VERSION")).to_string()
}

fn default_xray_exe() -> PathBuf {
    PathBuf::from(r"%PROGRAMFILES%\FlyFrogLLC\Happ\core\xray.exe")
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

fn default_log_path() -> PathBuf {
    PathBuf::from(r"%USERPROFILE%\.local\share\opencode\log\opencode.log")
}

fn default_opencode_exe() -> PathBuf {
    PathBuf::from(r"%LOCALAPPDATA%\Programs\ai.opencode.desktop\opencode-desktop.exe")
}

fn default_opencode_cli_exe() -> PathBuf {
    PathBuf::from(r"%LOCALAPPDATA%\Programs\ai.opencode.desktop\opencode-cli.exe")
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

impl Config {
    pub fn resolve_default_path() -> PathBuf {
        std::env::current_exe()
            .map(|exe| exe.with_file_name("config.toml"))
            .unwrap_or_else(|_| PathBuf::from("config.toml"))
    }

    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path).context("Failed to read the configuration file")?;
        // TOML diagnostics can include the subscription URL.
        let mut cfg: Config = toml::from_str(&raw)
            .map_err(|_| anyhow::anyhow!("Invalid TOML or missing configuration field"))?;
        if cfg.subscription_url.trim().is_empty() {
            anyhow::bail!("subscription_url in config.toml must not be empty");
        }
        if cfg.max_nodes == 0 {
            anyhow::bail!("max_nodes must be greater than 0");
        }
        if cfg.proxy_port == 0 {
            anyhow::bail!("proxy_port must be greater than 0");
        }
        if cfg.control_port == 0 {
            anyhow::bail!("control_port must be greater than 0");
        }
        if cfg.pool_base_port == 0 {
            anyhow::bail!("pool_base_port must be greater than 0");
        }
        if cfg.proxy_port == cfg.control_port {
            anyhow::bail!("proxy_port and control_port must be distinct");
        }
        let pool_span = cfg.max_nodes.saturating_sub(1);
        let pool_end =
            u32::from(cfg.pool_base_port).saturating_add(pool_span.min(u32::MAX as usize) as u32);
        if cfg.max_nodes > usize::from(u16::MAX) || pool_end > u32::from(u16::MAX) {
            anyhow::bail!(
                "pool_base_port ({}) with max_nodes ({}) exceeds maximum port 65535",
                cfg.pool_base_port,
                cfg.max_nodes
            );
        }
        let mode = cfg.zen_cooldown_mode.trim().to_ascii_lowercase();
        if mode != "utc_midnight" && mode != "fixed" {
            anyhow::bail!("zen_cooldown_mode must be \"utc_midnight\" or \"fixed\"");
        }
        cfg.zen_cooldown_mode = mode;
        if cfg.zen_cooldown_mode == "fixed" && cfg.zen_cooldown_default_secs == 0 {
            anyhow::bail!("zen_cooldown_default_secs must be greater than 0 in fixed mode");
        }
        let base = config_base_dir(path);
        for field in [
            &mut cfg.xray_exe,
            &mut cfg.runtime_dir,
            &mut cfg.log_path,
            &mut cfg.opencode_exe,
            &mut cfg.opencode_cli_exe,
        ] {
            *field = resolve_path(&base, field)?;
        }
        Ok(cfg)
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

    #[test]
    fn example_config_uses_portable_paths() {
        let cfg: Config = toml::from_str(include_str!("../config.example.toml")).unwrap();
        assert!(cfg.subscription_url.is_empty());
        assert_eq!(cfg.zen_cooldown_mode, "utc_midnight");
        assert_eq!(cfg.zen_cooldown_default_secs, 21_600);
        let legacy: Config = toml::from_str("subscription_url = \"\"\n").unwrap();
        assert_eq!(legacy.zen_cooldown_mode, "utc_midnight");
        assert_eq!(legacy.zen_cooldown_default_secs, 21_600);
        let base = Path::new("folder with spaces");
        assert_eq!(
            resolve_path(base, &cfg.runtime_dir).unwrap(),
            base.join("runtime")
        );
        for (path, key) in [
            (cfg.log_path, "USERPROFILE"),
            (cfg.opencode_exe, "LOCALAPPDATA"),
            (cfg.opencode_cli_exe, "LOCALAPPDATA"),
            (cfg.xray_exe, "PROGRAMFILES"),
        ] {
            if let Some(value) = std::env::var_os(key) {
                assert!(resolve_path(base, &path).unwrap().starts_with(value));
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

        let dir = std::env::temp_dir().join(format!(
            "exitlane-config-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = dir.join("config.toml");
        std::fs::write(
            &config_path,
            "subscription_url = \"http://example.invalid/sub\"\nruntime_dir = \"runtime\"\n",
        )
        .unwrap();
        let cfg = Config::load(&config_path).unwrap();
        assert_eq!(cfg.runtime_dir, dir.join("runtime"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_zero_ports_and_pool_port_overflow() {
        let dir = std::env::temp_dir().join(format!(
            "exitlane-config-ports-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = dir.join("config.toml");

        for invalid in [
            "subscription_url = \"http://example.invalid/sub\"\nproxy_port = 0\n",
            "subscription_url = \"http://example.invalid/sub\"\ncontrol_port = 0\n",
            "subscription_url = \"http://example.invalid/sub\"\npool_base_port = 0\n",
            "subscription_url = \"http://example.invalid/sub\"\npool_base_port = 65500\nmax_nodes = 60\n",
        ] {
            std::fs::write(&config_path, invalid).unwrap();
            assert!(Config::load(&config_path).is_err(), "expected error for: {invalid}");
        }

        // Exact boundary 65530 + (6 - 1) = 65535 is valid.
        std::fs::write(
            &config_path,
            "subscription_url = \"http://example.invalid/sub\"\npool_base_port = 65530\nmax_nodes = 6\n",
        )
        .unwrap();
        assert!(Config::load(&config_path).is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
