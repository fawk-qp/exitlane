use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;
use tracing::{error, info};

const SECS_PER_DAY: u64 = 86_400;
const DEFAULT_REASON: &str = "default";

fn default_reason() -> String {
    DEFAULT_REASON.to_string()
}

/// Per-IP cooldown entry persisted in `runtime/cooldowns.json`.
///
/// Fields added after the original two-field format use `#[serde(default)]`
/// so existing state files keep loading without losing active limits.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CooldownEntry {
    #[serde(default)]
    pub triggered_at_unix: u64,
    pub until_unix: u64,
    #[serde(default)]
    pub country: String,
    #[serde(default = "default_reason")]
    pub reason: String,
}

/// Time hint extracted from an OpenCode rate/free limit log line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitReset {
    UtcMidnight,
    AfterSecs(u64),
    Default,
}

impl LimitReset {
    fn priority(self) -> u8 {
        match self {
            LimitReset::UtcMidnight => 3,
            LimitReset::AfterSecs(_) => 2,
            LimitReset::Default => 1,
        }
    }
}

/// Picks the most specific reset hint when several error lines arrive together.
pub fn stronger_reset(current: Option<LimitReset>, next: LimitReset) -> LimitReset {
    match current {
        Some(existing) if existing.priority() >= next.priority() => existing,
        _ => next,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CooldownMode {
    UtcMidnight,
    Fixed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CooldownPolicy {
    pub mode: CooldownMode,
    pub default_secs: u64,
}

impl CooldownPolicy {
    pub fn new(mode: &str, default_secs: u64) -> Result<Self> {
        let mode = match mode.trim().to_ascii_lowercase().as_str() {
            "utc_midnight" => CooldownMode::UtcMidnight,
            "fixed" => CooldownMode::Fixed,
            _ => anyhow::bail!("zen_cooldown_mode must be \"utc_midnight\" or \"fixed\""),
        };
        if mode == CooldownMode::Fixed && default_secs == 0 {
            anyhow::bail!("zen_cooldown_default_secs must be greater than 0 in fixed mode");
        }
        Ok(Self { mode, default_secs })
    }

    pub fn default_until(&self, now_unix: u64) -> (u64, &'static str) {
        match self.mode {
            CooldownMode::UtcMidnight => (next_utc_midnight(now_unix), "utc_midnight"),
            CooldownMode::Fixed => (
                now_unix.saturating_add(self.default_secs.max(1)),
                DEFAULT_REASON,
            ),
        }
    }

    pub fn resolve(&self, reset: LimitReset, now_unix: u64) -> (u64, &'static str) {
        match reset {
            LimitReset::UtcMidnight => (next_utc_midnight(now_unix), "utc_midnight"),
            LimitReset::AfterSecs(secs) => (now_unix.saturating_add(secs), "retry_after"),
            LimitReset::Default => self.default_until(now_unix),
        }
    }
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Next 00:00 UTC strictly after `now_unix`.
pub fn next_utc_midnight(now_unix: u64) -> u64 {
    ((now_unix / SECS_PER_DAY) + 1) * SECS_PER_DAY
}

/// Compact Russian duration used in events and UI badges: `11ч 42м`, `42м`, `<1м`.
pub fn format_remaining(secs: u64) -> String {
    if secs == 0 {
        return "0м".to_string();
    }
    if secs < 60 {
        return "<1м".to_string();
    }
    let hours = secs / 3600;
    let mins = (secs % 3600) / 60;
    if hours > 0 {
        format!("{hours}ч {mins}м")
    } else {
        format!("{mins}м")
    }
}

pub fn reason_label(reason: &str) -> &'static str {
    match reason {
        "utc_midnight" => "00:00 UTC",
        "retry_after" => "по ответу",
        DEFAULT_REASON => "по умолчанию",
        "manual" => "вручную",
        _ => "лимит",
    }
}

/// Thread-safe map of external IP -> cooldown with durable atomic JSON persistence.
pub struct CooldownBook {
    path: PathBuf,
    entries: StdRwLock<HashMap<String, CooldownEntry>>,
    persist_lock: Mutex<()>,
    last_error: StdMutex<Option<String>>,
}

impl CooldownBook {
    pub async fn load(path: PathBuf) -> Arc<Self> {
        let now = unix_now();
        let mut entries = HashMap::new();
        let mut pruned = false;
        let mut dirty = false;
        let mut missing = false;
        let mut startup_error: Option<String> = None;

        match tokio::fs::read(&path).await {
            Ok(bytes) => match serde_json::from_slice::<HashMap<String, CooldownEntry>>(&bytes) {
                Ok(map) => {
                    for (ip, entry) in map {
                        if entry.until_unix > now {
                            entries.insert(ip, entry);
                        } else {
                            pruned = true;
                        }
                    }
                }
                Err(err) => {
                    // Never silently destroy an unreadable state file: keep a copy first.
                    let backup = path.with_extension(format!("json.corrupt-{now}"));
                    match tokio::fs::copy(&path, &backup).await {
                        Ok(_) => {
                            startup_error = Some(format!(
                                "Файл лимитов повреждён ({err}); резервная копия: {}",
                                backup.display()
                            ));
                            dirty = true;
                        }
                        Err(copy_err) => {
                            startup_error = Some(format!(
                                "Файл лимитов повреждён ({err}); не удалось сохранить копию: {copy_err}"
                            ));
                        }
                    }
                }
            },
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                missing = true;
            }
            Err(err) => {
                startup_error = Some(format!("Не удалось прочитать {}: {err}", path.display()));
            }
        }

        let book = Arc::new(Self {
            path,
            entries: StdRwLock::new(entries),
            persist_lock: Mutex::new(()),
            last_error: StdMutex::new(startup_error),
        });
        if missing || pruned || dirty {
            let _ = book.persist().await;
        }
        let active = book.active_filtered(unix_now()).len();
        if active > 0 || pruned || missing {
            info!(
                active,
                path = %book.path.display(),
                pruned,
                "Loaded cooldown state"
            );
        }
        book
    }

    #[cfg(test)]
    pub fn in_memory() -> Arc<Self> {
        Arc::new(Self {
            path: PathBuf::new(),
            entries: StdRwLock::new(HashMap::new()),
            persist_lock: Mutex::new(()),
            last_error: StdMutex::new(None),
        })
    }

    fn read_entries(&self) -> std::sync::RwLockReadGuard<'_, HashMap<String, CooldownEntry>> {
        self.entries.read().unwrap_or_else(|err| err.into_inner())
    }

    fn write_entries(&self) -> std::sync::RwLockWriteGuard<'_, HashMap<String, CooldownEntry>> {
        self.entries.write().unwrap_or_else(|err| err.into_inner())
    }

    fn record_failure(&self, context: &str, err: &anyhow::Error) {
        let message = format!("{context}: {err:#}");
        eprintln!("ExitLane: {message}");
        error!("{message}");
        if let Ok(mut slot) = self.last_error.lock() {
            if slot.is_none() {
                *slot = Some(message);
            }
        }
    }

    /// Returns and clears the most recent persistence/load error for UI event reporting.
    pub fn take_error(&self) -> Option<String> {
        self.last_error
            .lock()
            .ok()
            .and_then(|mut guard| guard.take())
    }

    /// Synchronous unexpired snapshot for choosing the initial active node.
    pub fn active_filtered(&self, now: u64) -> HashMap<String, CooldownEntry> {
        self.read_entries()
            .iter()
            .filter(|(_, entry)| entry.until_unix > now)
            .map(|(ip, entry)| (ip.clone(), entry.clone()))
            .collect()
    }

    /// Returns unexpired entries and drops expired ones from memory/disk.
    pub async fn snapshot_active(&self, now: u64) -> HashMap<String, CooldownEntry> {
        let (snapshot, pruned) = {
            let mut guard = self.write_entries();
            let before = guard.len();
            guard.retain(|_, entry| entry.until_unix > now);
            (guard.clone(), guard.len() != before)
        };
        if pruned {
            let _ = self.persist().await;
        }
        snapshot
    }

    /// Stores a cooldown and flushes it to disk before returning.
    pub async fn set(
        &self,
        ip: &str,
        triggered_at_unix: u64,
        until_unix: u64,
        reason: &str,
        country: &str,
    ) -> Result<()> {
        let now = unix_now();
        {
            let mut guard = self.write_entries();
            if until_unix > now {
                guard.insert(
                    ip.to_string(),
                    CooldownEntry {
                        triggered_at_unix: if triggered_at_unix == 0 {
                            now
                        } else {
                            triggered_at_unix
                        },
                        until_unix,
                        country: country.to_string(),
                        reason: reason.to_string(),
                    },
                );
            } else {
                guard.remove(ip);
            }
        }
        self.persist().await
    }

    pub async fn clear_ip(&self, ip: &str) -> bool {
        let removed = self.write_entries().remove(ip).is_some();
        if removed {
            let _ = self.persist().await;
        }
        removed
    }

    pub async fn clear_all(&self) -> usize {
        let removed = {
            let mut guard = self.write_entries();
            let count = guard.len();
            guard.clear();
            count
        };
        if removed > 0 {
            let _ = self.persist().await;
        }
        removed
    }

    async fn persist(&self) -> Result<()> {
        if self.path.as_os_str().is_empty() {
            return Ok(());
        }
        let _guard = self.persist_lock.lock().await;
        let snapshot = self.read_entries().clone();
        if let Err(err) = self.write_atomic(&snapshot).await {
            self.record_failure("Не удалось сохранить лимиты в cooldowns.json", &err);
            return Err(err);
        }
        Ok(())
    }

    async fn write_atomic(&self, snapshot: &HashMap<String, CooldownEntry>) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                tokio::fs::create_dir_all(parent)
                    .await
                    .with_context(|| format!("create {}", parent.display()))?;
            }
        }
        let tmp = self.path.with_extension("json.tmp");
        let data = serde_json::to_vec_pretty(snapshot)?;
        {
            let mut file = tokio::fs::File::create(&tmp)
                .await
                .with_context(|| format!("create {}", tmp.display()))?;
            file.write_all(&data)
                .await
                .with_context(|| format!("write {}", tmp.display()))?;
            file.sync_all()
                .await
                .with_context(|| format!("sync {}", tmp.display()))?;
        }

        // On Windows an existing destination can be briefly locked by AV/indexers.
        // Retry the replace with backoff instead of giving up after one sharing violation.
        let mut last_err: Option<std::io::Error> = None;
        for attempt in 0..5u8 {
            match tokio::fs::rename(&tmp, &self.path).await {
                Ok(()) => {
                    last_err = None;
                    break;
                }
                Err(err) => {
                    last_err = Some(err);
                    if attempt < 4 {
                        tokio::time::sleep(Duration::from_millis(25 * (u64::from(attempt) + 1)))
                            .await;
                    }
                }
            }
        }
        if let Some(err) = last_err {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(anyhow::Error::new(err).context(format!("replace {}", self.path.display())));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_cooldown_path(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "exitlane-cooldown-test-{}-{}-{}",
            tag,
            std::process::id(),
            unix_now()
        ));
        dir.join("cooldowns.json")
    }

    #[test]
    fn next_utc_midnight_rounds_forward() {
        assert_eq!(next_utc_midnight(0), 86_400);
        assert_eq!(next_utc_midnight(1), 86_400);
        assert_eq!(next_utc_midnight(86_399), 86_400);
        assert_eq!(next_utc_midnight(86_400), 172_800);
        assert_eq!(next_utc_midnight(86_400 + 12 * 3600), 172_800);
    }

    #[test]
    fn duration_format_is_compact() {
        assert_eq!(format_remaining(0), "0м");
        assert_eq!(format_remaining(1), "<1м");
        assert_eq!(format_remaining(59), "<1м");
        assert_eq!(format_remaining(60), "1м");
        assert_eq!(format_remaining(42 * 60), "42м");
        assert_eq!(format_remaining(11 * 3600 + 42 * 60), "11ч 42м");
    }

    #[test]
    fn policy_resolves_reset_hints() {
        let utc = CooldownPolicy::new("utc_midnight", 21_600).unwrap();
        let now = 86_400 + 3_600;
        assert_eq!(
            utc.resolve(LimitReset::UtcMidnight, now),
            (172_800, "utc_midnight")
        );
        assert_eq!(
            utc.resolve(LimitReset::AfterSecs(120), now),
            (now + 120, "retry_after")
        );
        assert_eq!(
            utc.resolve(LimitReset::Default, now),
            (172_800, "utc_midnight")
        );

        let fixed = CooldownPolicy::new("fixed", 21_600).unwrap();
        assert_eq!(
            fixed.resolve(LimitReset::Default, now),
            (now + 21_600, "default")
        );
        assert_eq!(
            stronger_reset(Some(LimitReset::Default), LimitReset::UtcMidnight),
            LimitReset::UtcMidnight
        );
        assert_eq!(
            stronger_reset(Some(LimitReset::AfterSecs(120)), LimitReset::Default),
            LimitReset::AfterSecs(120)
        );
    }

    #[tokio::test]
    async fn persists_and_prunes_expired_entries() {
        let path = temp_cooldown_path("persist");
        let dir = path.parent().unwrap().to_path_buf();
        let now = unix_now();
        let book = CooldownBook::load(path.clone()).await;
        // Missing state file is materialized so the runtime path is visible immediately.
        assert_eq!(tokio::fs::read_to_string(&path).await.unwrap().trim(), "{}");

        let ip = format!("{}.{}.{}.{}", 203, 0, 113, 10);
        book.set(&ip, now, now + 600, "utc_midnight", "EE")
            .await
            .unwrap();
        let raw = tokio::fs::read_to_string(&path).await.unwrap();
        let parsed: HashMap<String, serde_json::Value> = serde_json::from_str(&raw).unwrap();
        let entry = parsed.get(&ip).expect("entry persisted");
        assert_eq!(entry["triggered_at_unix"].as_u64(), Some(now));
        assert_eq!(entry["until_unix"].as_u64(), Some(now + 600));
        assert_eq!(entry["country"].as_str(), Some("EE"));
        assert_eq!(entry["reason"].as_str(), Some("utc_midnight"));
        assert!(!path.with_extension("json.tmp").exists());

        let loaded = CooldownBook::load(path.clone()).await;
        let snapshot = loaded.snapshot_active(now).await;
        assert_eq!(
            snapshot.get(&ip),
            Some(&CooldownEntry {
                triggered_at_unix: now,
                until_unix: now + 600,
                country: "EE".to_string(),
                reason: "utc_midnight".to_string(),
            })
        );
        assert!(loaded.snapshot_active(now + 601).await.is_empty());
        let raw = tokio::fs::read_to_string(&path).await.unwrap();
        assert_eq!(raw.trim(), "{}");
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn loads_legacy_two_field_entries_and_keeps_active_ones() {
        let path = temp_cooldown_path("legacy");
        let dir = path.parent().unwrap().to_path_buf();
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let now = unix_now();
        let legacy = format!(
            r#"{{
                "203.0.113.10": {{ "until_unix": {}, "reason": "utc_midnight" }},
                "203.0.113.11": {{ "until_unix": {}, "reason": "manual" }}
            }}"#,
            now + 3600,
            now - 10
        );
        tokio::fs::write(&path, legacy).await.unwrap();

        let book = CooldownBook::load(path.clone()).await;
        let snapshot = book.snapshot_active(now).await;
        assert_eq!(snapshot.len(), 1);
        let entry = snapshot.get("203.0.113.10").unwrap();
        assert_eq!(entry.triggered_at_unix, 0);
        assert_eq!(entry.until_unix, now + 3600);
        assert_eq!(entry.country, "");
        assert_eq!(entry.reason, "utc_midnight");
        // Expired entry is removed from disk while the active one stays.
        let raw = tokio::fs::read_to_string(&path).await.unwrap();
        assert!(raw.contains("203.0.113.10"));
        assert!(!raw.contains("203.0.113.11"));
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn replaces_existing_state_atomically_and_backs_up_malformed_files() {
        let path = temp_cooldown_path("atomic");
        let dir = path.parent().unwrap().to_path_buf();
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let now = unix_now();
        let book = CooldownBook::load(path.clone()).await;
        book.set("203.0.113.10", now, now + 100, "default", "FI")
            .await
            .unwrap();
        book.set("203.0.113.10", now + 1, now + 200, "retry_after", "FI")
            .await
            .unwrap();
        let loaded = CooldownBook::load(path.clone()).await;
        let entry = loaded
            .snapshot_active(now)
            .await
            .remove("203.0.113.10")
            .unwrap();
        assert_eq!(entry.triggered_at_unix, now + 1);
        assert_eq!(entry.until_unix, now + 200);
        assert_eq!(entry.reason, "retry_after");

        tokio::fs::write(&path, b"{not valid json").await.unwrap();
        let corrupted = CooldownBook::load(path.clone()).await;
        assert!(corrupted.take_error().is_some());
        let backup_prefix = "cooldowns.json.corrupt-";
        let mut found_backup = false;
        let mut entries = tokio::fs::read_dir(&dir).await.unwrap();
        while let Some(entry) = entries.next_entry().await.unwrap() {
            if entry
                .file_name()
                .to_string_lossy()
                .starts_with(backup_prefix)
            {
                found_backup = true;
            }
        }
        assert!(found_backup);
        assert_eq!(tokio::fs::read_to_string(&path).await.unwrap().trim(), "{}");
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }
}
