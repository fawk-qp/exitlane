use crate::proxy::NodeRotator;
use anyhow::{anyhow, Context, Result};
use regex::Regex;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{error, info, warn};

const MAX_STDERR_LINES: usize = 24;
const MAX_STDERR_LINE_CHARS: usize = 160;
const RESTART_BACKOFF_SECS: &[u64] = &[1, 2, 4, 8, 15, 30];
const HEALTHY_UPTIME_RESET: Duration = Duration::from_secs(30);
const MAX_CONSECUTIVE_RESTART_FAILURES: usize = 8;
const XRAY_VERSION_TIMEOUT: Duration = Duration::from_secs(3);
const FLAT_OUTBOUND_MIN_VERSION: (u32, u32, u32) = (26, 12, 22);

pub fn parse_xray_version(output: &str) -> Option<(u32, u32, u32)> {
    static RE_VER: OnceLock<Regex> = OnceLock::new();
    let re = RE_VER.get_or_init(|| {
        Regex::new(r"(?i)\bXray\s+v?(\d+)\.(\d+)\.(\d+)\b").expect("version regex compiles")
    });
    let caps = re.captures(output)?;
    let major = caps.get(1)?.as_str().parse::<u32>().ok()?;
    let minor = caps.get(2)?.as_str().parse::<u32>().ok()?;
    let patch = caps.get(3)?.as_str().parse::<u32>().ok()?;
    Some((major, minor, patch))
}

pub fn supports_flat_outbound_settings(version: (u32, u32, u32)) -> bool {
    version >= FLAT_OUTBOUND_MIN_VERSION
}

pub async fn detect_xray_version(xray_exe: &Path) -> Option<(u32, u32, u32)> {
    if !xray_exe.is_file() {
        return None;
    }

    let mut cmd = Command::new(xray_exe);
    cmd.arg("version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let output = match tokio::time::timeout(XRAY_VERSION_TIMEOUT, cmd.output()).await {
        Ok(Ok(out)) => out,
        Ok(Err(err)) => {
            warn!(error = %err, "Failed to run xray version");
            return None;
        }
        Err(_) => {
            warn!("Timed out waiting for xray version");
            return None;
        }
    };

    let stdout = String::from_utf8_lossy(&output.stdout);
    if let Some(ver) = parse_xray_version(&stdout) {
        return Some(ver);
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    parse_xray_version(&stderr)
}

pub async fn should_use_flat_outbound_settings(xray_exe: &Path) -> bool {
    match detect_xray_version(xray_exe).await {
        Some(ver) => {
            let flat = supports_flat_outbound_settings(ver);
            info!(
                major = ver.0,
                minor = ver.1,
                patch = ver.2,
                flat_settings = flat,
                "Detected Xray-core version"
            );
            flat
        }
        None => {
            warn!("Could not detect Xray-core version; using flat outbound settings");
            true
        }
    }
}

pub fn sanitize_diagnostic_detail(raw: &str) -> String {
    sanitize_xray_stderr_line(raw).unwrap_or_else(|| "unknown error".to_string())
}

pub fn summarize_stderr_tail(tail: &[String]) -> Option<String> {
    for line in tail.iter().rev() {
        let lower = line.to_ascii_lowercase();
        if lower.contains("failed to start")
            || lower.contains("failed to load")
            || lower.contains("failed to build")
            || lower.contains("failed to parse")
            || lower.contains("address already in use")
            || lower.contains("bind:")
            || lower.contains("invalid config")
            || lower.contains("panic")
            || lower.contains("fatal")
        {
            return Some(line.clone());
        }
    }
    classify_stderr_reason(tail).map(str::to_string)
}

fn spawn_output_reader<R>(reader: R, tail: Arc<StdMutex<VecDeque<String>>>) -> JoinHandle<()>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut lines = BufReader::new(reader).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let Some(clean) = sanitize_xray_stderr_line(&line) else {
                continue;
            };
            if let Ok(mut guard) = tail.lock() {
                if guard.len() >= MAX_STDERR_LINES {
                    guard.pop_front();
                }
                guard.push_back(clean.clone());
            }
            let lower = clean.to_ascii_lowercase();
            if lower.contains("failed to start")
                || lower.contains("failed to load")
                || lower.contains("failed to parse")
                || lower.contains("address already in use")
                || lower.contains("panic")
                || lower.contains("fatal")
            {
                warn!(detail = %clean, "Xray reported an error");
            }
        }
    })
}

pub struct XrayProcess {
    child: Child,
    output_tasks: Vec<JoinHandle<()>>,
    stderr_tail: Arc<StdMutex<VecDeque<String>>>,
    #[cfg(windows)]
    job: Option<WinJobGuard>,
}

impl XrayProcess {
    pub async fn spawn(xray_exe: &Path, config_path: &Path, ready_port: u16) -> Result<Self> {
        if !xray_exe.exists() {
            anyhow::bail!("Xray executable not found; check xray_exe");
        }

        let mut cmd = Command::new(xray_exe);
        cmd.arg("run")
            .arg("-c")
            .arg(config_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        #[cfg(windows)]
        {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = cmd.spawn().context("Failed to start Xray")?;
        let pid = child.id();

        #[cfg(windows)]
        let job = pid.and_then(WinJobGuard::assign_pid);

        let stderr_tail: Arc<StdMutex<VecDeque<String>>> =
            Arc::new(StdMutex::new(VecDeque::with_capacity(MAX_STDERR_LINES)));
        let mut output_tasks = Vec::new();
        if let Some(stdout) = child.stdout.take() {
            output_tasks.push(spawn_output_reader(stdout, Arc::clone(&stderr_tail)));
        }
        if let Some(stderr) = child.stderr.take() {
            output_tasks.push(spawn_output_reader(stderr, Arc::clone(&stderr_tail)));
        }

        for _ in 0..60 {
            if let Some(status) = child.try_wait()? {
                tokio::time::sleep(Duration::from_millis(50)).await;
                for task in output_tasks {
                    task.abort();
                }
                let code = format_exit_code(status);
                let tail = snapshot_stderr_tail(&stderr_tail);
                persist_stderr_tail(config_path, &code, &tail).await;
                if let Some(detail) = summarize_stderr_tail(&tail) {
                    return Err(anyhow!("xray exited prematurely (code {code}): {detail}"));
                }
                return Err(anyhow!("xray exited prematurely (code {code})"));
            }
            if TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, ready_port))
                .await
                .is_ok()
            {
                info!(pid = pid.unwrap_or(0), ready_port, "xray pool ready");
                return Ok(Self {
                    child,
                    output_tasks,
                    stderr_tail,
                    #[cfg(windows)]
                    job,
                });
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        let _ = child.kill().await;
        let _ = child.wait().await;
        for task in output_tasks {
            task.abort();
        }
        let tail = snapshot_stderr_tail(&stderr_tail);
        persist_stderr_tail(config_path, "startup-timeout", &tail).await;
        if let Some(detail) = summarize_stderr_tail(&tail) {
            anyhow::bail!("Timed out waiting for Xray on local port {ready_port}: {detail}");
        }
        anyhow::bail!("Timed out waiting for Xray on local port {}", ready_port)
    }

    pub async fn wait_exit(&mut self) -> std::io::Result<ExitStatus> {
        self.child.wait().await
    }

    pub fn stderr_tail(&self) -> Vec<String> {
        snapshot_stderr_tail(&self.stderr_tail)
    }

    pub async fn shutdown(&mut self) {
        if let Ok(None) = self.child.try_wait() {
            if let Err(err) = self.child.kill().await {
                warn!("Failed to terminate xray cleanly: {}", err);
            }
        }
        let _ = tokio::time::timeout(Duration::from_secs(3), self.child.wait()).await;
        for task in self.output_tasks.drain(..) {
            task.abort();
        }
        #[cfg(windows)]
        {
            self.job.take();
        }
    }
}

pub async fn run_xray_supervisor(
    mut proc: XrayProcess,
    xray_exe: PathBuf,
    config_path: PathBuf,
    ready_port: u16,
    rotator: Arc<NodeRotator>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut consecutive_failures: usize = 0;

    loop {
        let started_at = Instant::now();
        let exit_res = tokio::select! {
            _ = wait_until_shutdown(&mut shutdown) => {
                proc.shutdown().await;
                return;
            }
            res = proc.wait_exit() => res,
        };

        if *shutdown.borrow() {
            proc.shutdown().await;
            return;
        }

        rotator.set_xray_alive(false);

        // Let stderr reader drain any final lines briefly before cleanup.
        tokio::time::sleep(Duration::from_millis(80)).await;
        let tail = proc.stderr_tail();
        proc.shutdown().await;

        let code = match exit_res {
            Ok(status) => format_exit_code(status),
            Err(err) => {
                warn!(error = %err, "Failed to read child xray.exe exit status");
                "unknown".to_string()
            }
        };
        persist_stderr_tail(&config_path, &code, &tail).await;

        let reason = classify_stderr_reason(&tail);
        error!(
            exit_code = %code,
            reason = reason.unwrap_or("none"),
            stderr_lines = tail.len(),
            "Child xray.exe exited unexpectedly"
        );
        if let Some(short_reason) = reason {
            rotator.push_event(format!("XRAY Остановился (код {code}): {short_reason}"));
        } else {
            rotator.push_event(format!("XRAY Остановился (код {code})"));
        }

        consecutive_failures = next_crash_failure_count(consecutive_failures, started_at.elapsed());

        loop {
            if *shutdown.borrow() {
                return;
            }
            if consecutive_failures >= MAX_CONSECUTIVE_RESTART_FAILURES {
                error!(
                    attempts = consecutive_failures,
                    "Stopping child xray.exe auto-restart after repeated failures"
                );
                rotator.set_xray_alive(false);
                rotator.push_event("XRAY Автоперезапуск остановлен");
                wait_until_shutdown(&mut shutdown).await;
                return;
            }

            let delay_secs = restart_backoff_secs(consecutive_failures);
            info!(
                attempt = consecutive_failures + 1,
                delay_secs, "Scheduling child xray.exe restart"
            );
            tokio::select! {
                _ = wait_until_shutdown(&mut shutdown) => return,
                _ = tokio::time::sleep(Duration::from_secs(delay_secs)) => {}
            }
            if *shutdown.borrow() {
                return;
            }

            match XrayProcess::spawn(&xray_exe, &config_path, ready_port).await {
                Ok(new_proc) => {
                    proc = new_proc;
                    rotator.notify_xray_restarted().await;
                    info!("Child xray.exe restarted successfully");
                    break;
                }
                Err(err) => {
                    consecutive_failures += 1;
                    error!(
                        attempt = consecutive_failures,
                        max_attempts = MAX_CONSECUTIVE_RESTART_FAILURES,
                        error = %err,
                        "Failed to restart child xray.exe"
                    );
                    rotator.push_event(format!(
                        "XRAY Ошибка перезапуска (попытка {consecutive_failures}/{MAX_CONSECUTIVE_RESTART_FAILURES})"
                    ));
                }
            }
        }
    }
}

fn next_crash_failure_count(current: usize, uptime: Duration) -> usize {
    if uptime >= HEALTHY_UPTIME_RESET {
        0
    } else {
        current.saturating_add(1)
    }
}

fn restart_backoff_secs(consecutive_failures: usize) -> u64 {
    RESTART_BACKOFF_SECS[consecutive_failures.min(RESTART_BACKOFF_SECS.len() - 1)]
}

async fn wait_until_shutdown(shutdown: &mut watch::Receiver<bool>) {
    if *shutdown.borrow() {
        return;
    }
    loop {
        if shutdown.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
        if *shutdown.borrow() {
            return;
        }
    }
}

fn snapshot_stderr_tail(buf: &StdMutex<VecDeque<String>>) -> Vec<String> {
    buf.lock()
        .map(|guard| guard.iter().cloned().collect())
        .unwrap_or_default()
}

fn format_exit_code(status: ExitStatus) -> String {
    match status.code() {
        Some(code) if code < 0 => format!("0x{:08X}", code as u32),
        Some(code) if code > 0xFFFF => format!("0x{:08X}", code as u32),
        Some(code) => code.to_string(),
        None => "unknown".to_string(),
    }
}

fn classify_stderr_reason(tail: &[String]) -> Option<&'static str> {
    for line in tail.iter().rev() {
        let lower = line.to_ascii_lowercase();
        if lower.contains("address already in use") || lower.contains("bind:") {
            return Some("port in use");
        }
        if lower.contains("failed to parse")
            || lower.contains("failed to load config")
            || lower.contains("failed to build outbound")
            || lower.contains("invalid config")
        {
            return Some("config error");
        }
        if lower.contains("failed to start") {
            return Some("startup failed");
        }
    }
    None
}

fn sanitize_xray_stderr_line(raw: &str) -> Option<String> {
    static RE_URL: OnceLock<Regex> = OnceLock::new();
    static RE_WIN_PATH: OnceLock<Regex> = OnceLock::new();
    static RE_UUID: OnceLock<Regex> = OnceLock::new();
    static RE_IPV6: OnceLock<Regex> = OnceLock::new();
    static RE_IPV4: OnceLock<Regex> = OnceLock::new();
    static RE_DOMAIN: OnceLock<Regex> = OnceLock::new();

    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let re_url = RE_URL
        .get_or_init(|| Regex::new(r"(?i)\b[a-z][a-z0-9+.-]*://\S+").expect("url regex compiles"));
    let re_win_path = RE_WIN_PATH.get_or_init(|| {
        Regex::new(r#"(?i)(?:\\\\[?.]\\)?\b[a-z]:[\\/][^\s"'<>|]+"#).expect("path regex compiles")
    });
    let re_uuid = RE_UUID.get_or_init(|| {
        Regex::new(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
            .expect("uuid regex compiles")
    });
    let re_ipv6 = RE_IPV6.get_or_init(|| {
        Regex::new(
            r"(?i)(?:\[[0-9a-f:]+\]|\b[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){3,7}\b|(?:[0-9a-f]{1,4})?::(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4})*)?)",
        )
        .expect("ipv6 regex compiles")
    });
    let re_ipv4 = RE_IPV4
        .get_or_init(|| Regex::new(r"\b\d{1,3}(?:\.\d{1,3}){3}\b").expect("ipv4 regex compiles"));
    let re_domain = RE_DOMAIN.get_or_init(|| {
        Regex::new(r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b")
            .expect("domain regex compiles")
    });

    let step1 = re_url.replace_all(trimmed, "[url]");
    let step2 = re_win_path.replace_all(&step1, "[path]");
    let step3 = re_uuid.replace_all(&step2, "[id]");
    let step4 = re_ipv6.replace_all(&step3, "[ipv6]");
    let step5 = re_ipv4.replace_all(&step4, "[ip]");
    let step6 = re_domain.replace_all(&step5, |caps: &regex::Captures| {
        let token = &caps[0];
        let lower = token.to_ascii_lowercase();
        if lower.ends_with(".json")
            || lower.ends_with(".exe")
            || lower.ends_with(".go")
            || lower.ends_with(".dll")
        {
            token.to_string()
        } else {
            "[host]".to_string()
        }
    });

    let mut clean: String = step6
        .chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(MAX_STDERR_LINE_CHARS)
        .collect();
    clean = clean.trim().to_string();
    if clean.is_empty() {
        None
    } else {
        Some(clean)
    }
}

async fn persist_stderr_tail(config_path: &Path, exit_code: &str, tail: &[String]) {
    let Some(parent) = config_path.parent() else {
        return;
    };
    let log_path = parent.join("xray-stderr.log");
    let mut content = format!("last_exit_code={exit_code}\n");
    if tail.is_empty() {
        content.push_str("(stderr empty)\n");
    } else {
        for line in tail {
            content.push_str(line);
            content.push('\n');
        }
    }
    let _ = tokio::fs::write(&log_path, content).await;
}

impl Drop for XrayProcess {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
        for task in self.output_tasks.drain(..) {
            task.abort();
        }
    }
}

// JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE also covers an abrupt parent exit.
#[cfg(windows)]
struct WinJobGuard(*mut core::ffi::c_void);

#[cfg(windows)]
unsafe impl Send for WinJobGuard {}
#[cfg(windows)]
unsafe impl Sync for WinJobGuard {}

#[cfg(windows)]
impl WinJobGuard {
    fn assign_pid(pid: u32) -> Option<Self> {
        use core::ffi::c_void;

        const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: i32 = 9;
        const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
        const PROCESS_SET_QUOTA: u32 = 0x0100;
        const PROCESS_TERMINATE: u32 = 0x0001;

        #[repr(C)]
        #[derive(Default, Copy, Clone)]
        struct IoCounters {
            read_operation_count: u64,
            write_operation_count: u64,
            other_operation_count: u64,
            read_transfer_count: u64,
            write_transfer_count: u64,
            other_transfer_count: u64,
        }

        #[repr(C)]
        #[derive(Default, Copy, Clone)]
        struct JobObjectBasicLimitInformation {
            per_process_user_time_limit: i64,
            per_job_user_time_limit: i64,
            limit_flags: u32,
            minimum_working_set_size: usize,
            maximum_working_set_size: usize,
            active_process_limit: u32,
            affinity: usize,
            priority_class: u32,
            scheduling_class: u32,
        }

        #[repr(C)]
        #[derive(Default, Copy, Clone)]
        struct JobObjectExtendedLimitInformation {
            basic_limit_information: JobObjectBasicLimitInformation,
            io_info: IoCounters,
            process_memory_limit: usize,
            job_memory_limit: usize,
            peak_process_memory_used: usize,
            peak_job_memory_used: usize,
        }

        extern "system" {
            fn CreateJobObjectW(attrs: *mut c_void, name: *const u16) -> *mut c_void;
            fn SetInformationJobObject(
                job: *mut c_void,
                info_class: i32,
                info: *const c_void,
                info_len: u32,
            ) -> i32;
            fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
            fn AssignProcessToJobObject(job: *mut c_void, proc_handle: *mut c_void) -> i32;
            fn CloseHandle(handle: *mut c_void) -> i32;
        }

        unsafe {
            let job = CreateJobObjectW(core::ptr::null_mut(), core::ptr::null());
            if job.is_null() {
                return None;
            }

            let info = JobObjectExtendedLimitInformation {
                basic_limit_information: JobObjectBasicLimitInformation {
                    limit_flags: JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
                    ..Default::default()
                },
                ..Default::default()
            };

            let ok_info = SetInformationJobObject(
                job,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                (&info as *const JobObjectExtendedLimitInformation).cast::<c_void>(),
                core::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
            );
            if ok_info == 0 {
                CloseHandle(job);
                return None;
            }

            let proc_handle = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid);
            if proc_handle.is_null() {
                CloseHandle(job);
                return None;
            }

            let assigned = AssignProcessToJobObject(job, proc_handle);
            CloseHandle(proc_handle);
            if assigned == 0 {
                CloseHandle(job);
                return None;
            }

            Some(Self(job))
        }
    }
}

#[cfg(windows)]
impl Drop for WinJobGuard {
    fn drop(&mut self) {
        extern "system" {
            fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
        }
        if !self.0.is_null() {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_xray_stderr_redacts_ips_uuids_urls_ipv6_domains_and_paths() {
        let raw = r"2026/12/30 08:29:04 [Warning] dial https://secret.example/sub 188.12.34.56 [2001:db8::42]:443 sni=edge.myvpn.net C:\Users\Alice\xray-pool.json 123e4567-e89b-12d3-a456-426614174000";
        let clean = sanitize_xray_stderr_line(raw).expect("non-empty");
        assert!(clean.contains("08:29:04"));
        assert!(!clean.contains("secret.example"));
        assert!(!clean.contains("188.12.34.56"));
        assert!(!clean.contains("2001:db8"));
        assert!(!clean.contains("edge.myvpn.net"));
        assert!(!clean.contains("Alice"));
        assert!(!clean.contains("123e4567-e89b"));
        assert!(clean.contains("[url]"));
        assert!(clean.contains("[ip]"));
        assert!(clean.contains("[ipv6]"));
        assert!(clean.contains("[host]"));
        assert!(clean.contains("[path]"));
        assert!(clean.contains("[id]"));
    }

    #[test]
    fn crash_loop_increments_failures_and_resets_after_healthy_uptime() {
        let mut failures = 0;
        for expected in 1..=MAX_CONSECUTIVE_RESTART_FAILURES {
            failures = next_crash_failure_count(failures, Duration::from_secs(2));
            assert_eq!(failures, expected);
        }
        assert!(failures >= MAX_CONSECUTIVE_RESTART_FAILURES);
        assert_eq!(restart_backoff_secs(0), 1);
        assert_eq!(restart_backoff_secs(1), 2);
        assert_eq!(restart_backoff_secs(10), 30);

        // Staying alive >= 30s resets consecutive failure counter.
        assert_eq!(next_crash_failure_count(failures, HEALTHY_UPTIME_RESET), 0);
    }

    #[test]
    fn classify_stderr_reason_detects_known_startup_errors() {
        assert_eq!(
            classify_stderr_reason(&[
                "listen tcp 127.0.0.1:42001: bind: address already in use".to_string()
            ]),
            Some("port in use")
        );
        assert_eq!(
            classify_stderr_reason(&["infra/conf: failed to parse json".to_string()]),
            Some("config error")
        );
        assert_eq!(
            classify_stderr_reason(&["ordinary warning".to_string()]),
            None
        );
    }

    #[test]
    fn parses_xray_versions_and_detects_flat_settings_support() {
        let v26 = parse_xray_version(
            "Xray 26.12.22 (Xray, Penetrates Everything.) cb0b20e (go1.27.5 windows/amd64)",
        );
        assert_eq!(v26, Some((26, 12, 22)));
        assert!(supports_flat_outbound_settings(v26.unwrap()));
        assert!(supports_flat_outbound_settings((27, 0, 0)));

        let v25 = parse_xray_version("Xray 25.3.6 (Xray, Penetrates Everything.)");
        assert_eq!(v25, Some((25, 3, 6)));
        assert!(!supports_flat_outbound_settings(v25.unwrap()));

        let v1 = parse_xray_version("Xray 1.8.24 (Xray, Penetrates Everything.)");
        assert_eq!(v1, Some((1, 8, 24)));
        assert!(!supports_flat_outbound_settings(v1.unwrap()));

        assert!(!supports_flat_outbound_settings((26, 12, 21)));
        assert_eq!(parse_xray_version("not an xray banner"), None);
    }

    #[test]
    fn summarizes_and_sanitizes_xray_startup_error() {
        let raw = r#"Failed to start: main: failed to load config files: [C:\Users\Alice\xray-pool.json] > infra/conf: failed to build outbound handler for protocol vless"#;
        let clean = sanitize_diagnostic_detail(raw);
        assert!(!clean.contains("Alice"));
        assert!(clean.contains("Failed to start"));

        let tail = vec![
            "Xray 26.12.22 (Xray, Penetrates Everything.)".to_string(),
            clean.clone(),
        ];
        assert_eq!(summarize_stderr_tail(&tail), Some(clean));
    }
}
