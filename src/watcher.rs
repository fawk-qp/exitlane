use crate::cooldown::{stronger_reset, LimitReset};
use crate::proxy::NodeRotator;
use regex::Regex;
use std::io::SeekFrom;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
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

    let mut offset: u64 = tokio::fs::metadata(&log_path)
        .await
        .map(|m| m.len())
        .unwrap_or(0);
    let mut partial: Vec<u8> = Vec::new();

    info!(
        start_offset = offset,
        cooldown_secs = cooldown_secs,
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
                let meta = match tokio::fs::metadata(&log_path).await {
                    Ok(m) => m,
                    Err(_) => continue,
                };
                let file_len = meta.len();
                if file_len < offset {
                    offset = 0;
                    partial.clear();
                }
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
                    warn!("Detected OpenCode rate/free limit error in log");
                    rotator.apply_log_limit(reset, cooldown_secs).await;
                }
            }
        }
    }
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
