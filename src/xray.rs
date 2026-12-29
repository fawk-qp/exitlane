use anyhow::{anyhow, Context, Result};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tokio::task::JoinHandle;
use tracing::{info, warn};

pub struct XrayProcess {
    child: Child,
    stderr_task: Option<JoinHandle<()>>,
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
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        #[cfg(windows)]
        {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = cmd.spawn().context("Failed to start Xray")?;

        #[cfg(windows)]
        let job = child.id().and_then(WinJobGuard::assign_pid);

        let stderr_task = child.stderr.take().map(|stderr| {
            tokio::spawn(async move {
                let mut reader = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    let trimmed = line.trim();
                    if trimmed.contains("Failed to start")
                        || trimmed.contains("failed to parse")
                        || trimmed.contains("address already in use")
                    {
                        warn!("Xray startup failed; check the configuration and port availability");
                    }
                }
            })
        });

        for _ in 0..60 {
            if let Some(status) = child.try_wait()? {
                if let Some(t) = stderr_task {
                    t.abort();
                }
                return Err(anyhow!("xray exited prematurely with status: {}", status));
            }
            if TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, ready_port))
                .await
                .is_ok()
            {
                info!("xray pool ready (first local SOCKS5 port {})", ready_port);
                return Ok(Self {
                    child,
                    stderr_task,
                    #[cfg(windows)]
                    job,
                });
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        let _ = child.kill().await;
        let _ = child.wait().await;
        if let Some(t) = stderr_task {
            t.abort();
        }
        anyhow::bail!("Timed out waiting for Xray on local port {}", ready_port)
    }

    pub async fn shutdown(&mut self) {
        if let Ok(None) = self.child.try_wait() {
            if let Err(err) = self.child.kill().await {
                warn!("Failed to terminate xray cleanly: {}", err);
            }
        }
        let _ = tokio::time::timeout(Duration::from_secs(3), self.child.wait()).await;
        if let Some(task) = self.stderr_task.take() {
            task.abort();
        }
        #[cfg(windows)]
        {
            self.job.take();
        }
    }
}

impl Drop for XrayProcess {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
        if let Some(task) = self.stderr_task.take() {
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
