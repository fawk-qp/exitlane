use crate::cooldown::{stronger_reset, LimitReset};
use crate::proxy::{ActiveToken, NodeRotator};
use regex::Regex;
use std::io::SeekFrom;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio::sync::watch;
use tracing::{error, info, warn};

const POLL_INTERVAL: Duration = Duration::from_millis(250);
const MAX_READ_CHUNK: u64 = 1_048_576;
const MAX_PARTIAL_LINE_BYTES: usize = 262_144;
const TRIGGER_PATTERN: &str = r#"(?i)(free tier daily limit reached|free usage limit reached|free usage exceeded|freeusagelimiterror|provider\.free-limit|quotaexceeded|too many requests|\bstatus(?:[\s_-]?code)?["'\\]*[\s:=]+429\b)"#;
const IGNORED_ERROR_LOWER: &str = "subscription_sharing_usage_limit_exceeded";
const MIN_RETRY_SECS: u64 = 60;
const MAX_RETRY_SECS: u64 = 86_400;
const MAX_LIMIT_DEBOUNCE_SECS: u64 = 3;
const SAME_IP_DEBOUNCE_SECS: u64 = 5;

fn limit_debounce(cooldown_secs: u64) -> Duration {
    Duration::from_secs(cooldown_secs.min(MAX_LIMIT_DEBOUNCE_SECS))
}

struct LimitStamp {
    ip: String,
    generation: u64,
    at: Instant,
}

struct LimitDebouncer {
    debounce: Duration,
    last: Option<LimitStamp>,
}

impl LimitDebouncer {
    fn new(debounce: Duration) -> Self {
        Self {
            debounce,
            last: None,
        }
    }

    fn is_duplicate(&self, token: &ActiveToken) -> bool {
        let Some(last) = &self.last else {
            return false;
        };
        let elapsed = last.at.elapsed();
        let same_ip_window = self
            .debounce
            .max(Duration::from_secs(SAME_IP_DEBOUNCE_SECS));
        let same_unswitched_ip =
            last.ip == token.ip && last.generation == token.generation && elapsed < same_ip_window;
        let recent_burst = elapsed < self.debounce;
        same_unswitched_ip || recent_burst
    }

    fn record(&mut self, token: &ActiveToken) {
        self.last = Some(LimitStamp {
            ip: token.ip.clone(),
            generation: token.generation,
            at: Instant::now(),
        });
    }
}

struct LimitParser {
    resets_utc: Regex,
    retrying_in: Regex,
    retry_after: Regex,
}

impl LimitParser {
    fn new() -> Option<Self> {
        let resets_utc = Regex::new(r"(?i)\bresets?\s+(?:at\s+)?00:00\s*utc\b").ok()?;
        let retrying_in = Regex::new(r"(?i)\bretrying\s+in\s+(\d+)\s*s\b").ok()?;
        let retry_after = Regex::new(r#"(?i)\bretry[-_\s]?after["']?\s*[:=]?\s*(\d+)\b"#).ok()?;
        Some(Self {
            resets_utc,
            retrying_in,
            retry_after,
        })
    }

    fn parse(&self, line: &str) -> LimitReset {
        if self.resets_utc.is_match(line) {
            return LimitReset::UtcMidnight;
        }
        for re in [&self.retrying_in, &self.retry_after] {
            for caps in re.captures_iter(line) {
                let Some(raw) = caps.get(1) else { continue };
                let Ok(secs) = raw.as_str().parse::<u64>() else {
                    continue;
                };
                if (MIN_RETRY_SECS..=MAX_RETRY_SECS).contains(&secs) {
                    return LimitReset::AfterSecs(secs);
                }
            }
        }
        LimitReset::Default
    }
}

pub async fn run_log_watcher(
    log_path: PathBuf,
    cooldown_secs: u64,
    rotator: Arc<NodeRotator>,
    mut shutdown: watch::Receiver<bool>,
) {
    let trigger_re = match Regex::new(TRIGGER_PATTERN) {
        Ok(re) => Some(re),
        Err(err) => {
            error!("Failed to compile watcher trigger regex: {}", err);
            None
        }
    };
    let limit_parser = match LimitParser::new() {
        Some(parser) => Some(parser),
        None => {
            error!("Failed to compile watcher limit parser regexes");
            None
        }
    };

    let (mut offset, mut last_identity): (u64, Option<FileIdentity>) =
        match query_file_state(&log_path).await {
            Some((len, id)) => (len, Some(id)),
            None => (0, None),
        };
    let mut partial: Vec<u8> = Vec::new();
    let debounce = limit_debounce(cooldown_secs);
    let mut debouncer = LimitDebouncer::new(debounce);

    info!(
        start_offset = offset,
        cooldown_secs = cooldown_secs,
        debounce_ms = debounce.as_millis() as u64,
        "Log watcher started"
    );

    let mut ticker = tokio::time::interval(POLL_INTERVAL);
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            _ = ticker.tick() => {
                let Some((file_len, identity)) = query_file_state(&log_path).await else {
                    continue;
                };
                if last_identity.as_ref().is_some_and(|prev| *prev != identity) || file_len < offset {
                    offset = 0;
                    partial.clear();
                }
                last_identity = Some(identity);
                if file_len == offset {
                    continue;
                }

                let mut file = match File::open(&log_path).await {
                    Ok(f) => f,
                    Err(_) => continue,
                };
                if file.seek(SeekFrom::Start(offset)).await.is_err() {
                    continue;
                }

                let to_read = (file_len - offset).min(MAX_READ_CHUNK) as usize;
                let mut buf = vec![0u8; to_read];
                let n = match file.read(&mut buf).await {
                    Ok(0) => continue,
                    Ok(n) => n,
                    Err(_) => continue,
                };
                offset += n as u64;
                partial.extend_from_slice(&buf[..n]);

                let mut pending_reset: Option<LimitReset> = None;
                while let Some(pos) = partial.iter().position(|&b| b == b'\n') {
                    let mut line_bytes = &partial[..pos];
                    if let Some(stripped) = line_bytes.strip_suffix(b"\r") {
                        line_bytes = stripped;
                    }
                    let line = String::from_utf8_lossy(line_bytes);
                    note_limit_line(&line, trigger_re.as_ref(), limit_parser.as_ref(), &mut pending_reset);
                    partial.drain(..=pos);
                }

                // Bound memory use for logs without newlines.
                if partial.len() > MAX_PARTIAL_LINE_BYTES {
                    let valid_end = utf8_safe_prefix_len(&partial);
                    let line = String::from_utf8_lossy(&partial[..valid_end]);
                    note_limit_line(&line, trigger_re.as_ref(), limit_parser.as_ref(), &mut pending_reset);
                    partial.drain(..valid_end);
                }

                if let Some(reset) = pending_reset {
                    let Some(token) = rotator.active_token().await else {
                        continue;
                    };
                    if debouncer.is_duplicate(&token) {
                        warn!(
                            country = %token.country,
                            ip = %token.ip_masked,
                            "Skipping duplicate limit event (debounce)"
                        );
                        rotator.push_event(format!(
                            "SKIP Пропуск дубля лимита ({})",
                            token.label()
                        ));
                    } else {
                        debouncer.record(&token);
                        warn!("Detected OpenCode rate/free limit error in log");
                        rotator.apply_log_limit(token, reset).await;
                    }
                }
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct FileIdentity {
    volume_serial: u64,
    file_index: u64,
    creation_time: u64,
}

async fn query_file_state(path: &std::path::Path) -> Option<(u64, FileIdentity)> {
    let owned = path.to_path_buf();
    tokio::task::spawn_blocking(move || query_file_state_sync(&owned))
        .await
        .ok()
        .and_then(Result::ok)
}

#[cfg(windows)]
fn query_file_state_sync(path: &std::path::Path) -> std::io::Result<(u64, FileIdentity)> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;

    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    const FILE_SHARE_ALL: u32 = 0x0000_0001 | 0x0000_0002 | 0x0000_0004;

    #[repr(C)]
    #[derive(Default)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct ByHandleFileInformation {
        file_attributes: u32,
        creation_time: FileTime,
        last_access_time: FileTime,
        last_write_time: FileTime,
        volume_serial_number: u32,
        file_size_high: u32,
        file_size_low: u32,
        number_of_links: u32,
        file_index_high: u32,
        file_index_low: u32,
    }

    extern "system" {
        fn GetFileInformationByHandle(
            h_file: *mut core::ffi::c_void,
            lp_file_information: *mut ByHandleFileInformation,
        ) -> i32;
    }

    let file = std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_ALL)
        .open(path)?;

    let mut info = ByHandleFileInformation::default();
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }

    let len = (u64::from(info.file_size_high) << 32) | u64::from(info.file_size_low);
    let creation_time =
        (u64::from(info.creation_time.high) << 32) | u64::from(info.creation_time.low);
    let file_index = (u64::from(info.file_index_high) << 32) | u64::from(info.file_index_low);
    Ok((
        len,
        FileIdentity {
            volume_serial: u64::from(info.volume_serial_number),
            file_index,
            creation_time,
        },
    ))
}

#[cfg(not(windows))]
fn query_file_state_sync(path: &std::path::Path) -> std::io::Result<(u64, FileIdentity)> {
    let meta = std::fs::metadata(path)?;
    #[cfg(unix)]
    let id = {
        use std::os::unix::fs::MetadataExt;
        FileIdentity {
            volume_serial: meta.dev(),
            file_index: meta.ino(),
            creation_time: 0,
        }
    };
    #[cfg(not(unix))]
    let id = FileIdentity {
        volume_serial: 0,
        file_index: 0,
        creation_time: 0,
    };
    Ok((meta.len(), id))
}

fn note_limit_line(
    line: &str,
    trigger_re: Option<&Regex>,
    parser: Option<&LimitParser>,
    pending: &mut Option<LimitReset>,
) {
    if !should_trigger(line, trigger_re) {
        return;
    }
    let reset = parser.map(|p| p.parse(line)).unwrap_or(LimitReset::Default);
    *pending = Some(match *pending {
        Some(existing) => stronger_reset(Some(existing), reset),
        None => reset,
    });
}

fn utf8_safe_prefix_len(bytes: &[u8]) -> usize {
    match std::str::from_utf8(bytes) {
        Ok(_) => bytes.len(),
        Err(err) => {
            let valid = err.valid_up_to();
            if valid > 0 {
                valid
            } else {
                bytes.len()
            }
        }
    }
}

fn should_trigger(line: &str, trigger_re: Option<&Regex>) -> bool {
    if !line.contains("level=ERROR") {
        return false;
    }
    let lower = line.to_ascii_lowercase();
    if lower.contains(IGNORED_ERROR_LOWER) {
        return false;
    }
    if let Some(re) = trigger_re {
        return re.is_match(line);
    }
    lower.contains("free tier daily limit reached")
        || lower.contains("free usage limit reached")
        || lower.contains("free usage exceeded")
        || lower.contains("too many requests")
        || lower.contains("status 429")
        || lower.contains("status=429")
        || lower.contains("status: 429")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parser() -> LimitParser {
        LimitParser::new().expect("limit parser regexes compile")
    }

    #[test]
    fn parses_resets_utc_midnight_case_insensitively() {
        let p = parser();
        let line =
            "2026-12-29T10:00:00Z level=ERROR msg=\"Free usage limit reached. Resets 00:00 UTC\"";
        assert!(should_trigger(
            line,
            Regex::new(TRIGGER_PATTERN).ok().as_ref()
        ));
        assert_eq!(p.parse(line), LimitReset::UtcMidnight);
        assert_eq!(
            p.parse("level=ERROR free tier daily limit reached; resets 00:00 utc"),
            LimitReset::UtcMidnight
        );
    }

    #[test]
    fn parses_retrying_in_and_retry_after_within_range() {
        let p = parser();
        assert_eq!(
            p.parse("level=ERROR Free tier daily limit reached retrying in 62032s"),
            LimitReset::AfterSecs(62_032)
        );
        assert_eq!(
            p.parse("level=ERROR too many requests retry-after: 120"),
            LimitReset::AfterSecs(120)
        );
        assert_eq!(
            p.parse("level=ERROR status=429 retry-after=3600"),
            LimitReset::AfterSecs(3600)
        );
        assert_eq!(
            p.parse("level=ERROR retry-after 60"),
            LimitReset::AfterSecs(60)
        );
        assert_eq!(
            p.parse("level=ERROR retry-after: 86400"),
            LimitReset::AfterSecs(86_400)
        );
    }

    #[test]
    fn out_of_range_or_missing_time_falls_back_to_default() {
        let p = parser();
        assert_eq!(p.parse("level=ERROR retrying in 59s"), LimitReset::Default);
        assert_eq!(
            p.parse("level=ERROR retrying in 86401s"),
            LimitReset::Default
        );
        assert_eq!(p.parse("level=ERROR retry-after: 5"), LimitReset::Default);
        assert_eq!(
            p.parse("level=ERROR Free usage limit reached without any time hint"),
            LimitReset::Default
        );
        assert_eq!(
            p.parse("level=ERROR too many requests"),
            LimitReset::Default
        );
    }

    #[test]
    fn triggers_on_limit_patterns_and_ignores_sharing_limit() {
        assert!(should_trigger(
            "level=ERROR Free usage exceeded",
            Regex::new(TRIGGER_PATTERN).ok().as_ref()
        ));
        assert!(should_trigger(
            "level=ERROR status_code=429",
            Regex::new(TRIGGER_PATTERN).ok().as_ref()
        ));
        assert!(!should_trigger(
            "level=ERROR subscription_sharing_usage_limit_exceeded",
            Regex::new(TRIGGER_PATTERN).ok().as_ref()
        ));
        assert!(!should_trigger(
            "level=INFO Free usage limit reached",
            Regex::new(TRIGGER_PATTERN).ok().as_ref()
        ));
    }

    #[test]
    fn triggers_on_fresh_opencode_limit_wordings() {
        let trigger = Regex::new(TRIGGER_PATTERN).expect("trigger regex compiles");
        let fresh = r#"timestamp=2026-12-29T12:17:03.052Z level=ERROR run=dc9a18ee message="Failed to drain Session" cause="AI.Error: Free usage limit reached. Free models work in OpenCode (subscribe to OpenCode Go to keep going) {\"type\":\"FreeUsageLimitError\",\"status\":429} AI.Error.QuotaExceeded" role=server"#;
        assert!(should_trigger(fresh, Some(&trigger)));
        assert!(should_trigger(
            "level=ERROR provider.free-limit",
            Some(&trigger)
        ));
        assert!(should_trigger(
            r#"level=ERROR {\"type\":\"FreeUsageLimitError\"}"#,
            Some(&trigger)
        ));
        assert!(should_trigger(
            r#"level=ERROR cause=\"status\":429"#,
            Some(&trigger)
        ));
        assert!(should_trigger(
            "level=ERROR AI.Error.QuotaExceeded",
            Some(&trigger)
        ));
        assert!(!should_trigger(
            "level=ERROR subscription_sharing_usage_limit_exceeded",
            Some(&trigger)
        ));
        assert_eq!(
            parser().parse(fresh),
            LimitReset::Default,
            "fresh wording has no reset time hint"
        );
        assert_eq!(
            parser().parse(r#"level=ERROR "retryAfter": 180"#),
            LimitReset::AfterSecs(180)
        );
    }

    #[test]
    fn limit_debounce_is_capped_to_short_pause() {
        assert_eq!(limit_debounce(25), Duration::from_secs(3));
        assert_eq!(limit_debounce(2), Duration::from_secs(2));
        assert_eq!(limit_debounce(0), Duration::from_secs(0));
    }

    fn token(ip: &str, ip_masked: &str, country: &str, generation: u64) -> ActiveToken {
        ActiveToken {
            ip: ip.to_string(),
            ip_masked: ip_masked.to_string(),
            country: country.to_string(),
            generation,
        }
    }

    #[test]
    fn debounce_skips_burst_duplicate_but_allows_new_ip_after_short_pause() {
        let mut debouncer = LimitDebouncer::new(Duration::from_secs(3));
        let first = token("203.0.113.10", "203.*.*.10", "EE", 0);
        let next_ip = token("198.51.100.20", "198.*.*.20", "SE", 1);

        assert!(!debouncer.is_duplicate(&first));
        debouncer.record(&first);
        assert!(debouncer.is_duplicate(&next_ip));
        assert!(debouncer.is_duplicate(&first));

        debouncer.last.as_mut().unwrap().at = Instant::now() - Duration::from_secs(3);
        assert!(!debouncer.is_duplicate(&next_ip));
        debouncer.record(&next_ip);
        assert!(debouncer.is_duplicate(&next_ip));

        debouncer.last.as_mut().unwrap().at = Instant::now() - Duration::from_secs(3);
        assert!(debouncer.is_duplicate(&next_ip));
        let third = token("192.0.2.30", "192.*.*.30", "DE", 2);
        assert!(!debouncer.is_duplicate(&third));

        // After the short same-IP window expires (5s), the same unswitched IP can trigger again
        // (e.g., after a manual cooldown clear or failed rotation recovery).
        debouncer.last.as_mut().unwrap().at =
            Instant::now() - Duration::from_secs(SAME_IP_DEBOUNCE_SECS);
        assert!(!debouncer.is_duplicate(&next_ip));
    }

    #[test]
    fn file_identity_detects_log_rotation_even_when_new_file_is_larger() {
        let dir = std::env::temp_dir().join(format!(
            "exitlane-watcher-test-{}-{}",
            std::process::id(),
            crate::cooldown::unix_now()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let active = dir.join("opencode.log");
        let rotated = dir.join("opencode.log.1");

        std::fs::write(&active, "old-short-line\n").unwrap();
        let (len1, id1) = query_file_state_sync(&active).unwrap();

        std::fs::rename(&active, &rotated).unwrap();
        std::fs::write(&active, "brand-new-rotated-file-with-longer-content\n").unwrap();
        let (len2, id2) = query_file_state_sync(&active).unwrap();

        assert!(len2 > len1);
        assert_ne!(id1, id2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stronger_reset_wins_inside_one_batch() {
        let mut pending = None;
        let p = parser();
        let trigger = Regex::new(TRIGGER_PATTERN).ok();
        note_limit_line(
            "level=ERROR too many requests",
            trigger.as_ref(),
            Some(&p),
            &mut pending,
        );
        assert_eq!(pending, Some(LimitReset::Default));
        note_limit_line(
            "level=ERROR Free tier daily limit reached retrying in 62032s",
            trigger.as_ref(),
            Some(&p),
            &mut pending,
        );
        assert_eq!(pending, Some(LimitReset::AfterSecs(62_032)));
        note_limit_line(
            "level=ERROR Free usage limit reached. Resets 00:00 UTC",
            trigger.as_ref(),
            Some(&p),
            &mut pending,
        );
        assert_eq!(pending, Some(LimitReset::UtcMidnight));
        note_limit_line(
            "level=ERROR too many requests",
            trigger.as_ref(),
            Some(&p),
            &mut pending,
        );
        assert_eq!(pending, Some(LimitReset::UtcMidnight));
    }
}
