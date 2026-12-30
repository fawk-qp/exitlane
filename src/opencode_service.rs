use anyhow::{Context, Result};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;
use tracing::{info, warn};

const RESTART_TIMEOUT: Duration = Duration::from_secs(12);

pub fn proxy_url(port: u16) -> String {
    format!("http://{}:{port}", Ipv4Addr::LOCALHOST)
}

pub fn no_proxy() -> String {
    format!("{},localhost,{}", Ipv4Addr::LOCALHOST, Ipv6Addr::LOCALHOST)
}

pub struct ServiceHookGuard {
    cli_exe: PathBuf,
    armed: bool,
}

impl ServiceHookGuard {
    pub fn new(cli_exe: PathBuf) -> Self {
        Self {
            cli_exe,
            armed: false,
        }
    }

    pub fn arm(&mut self) {
        self.armed = true;
    }

    pub fn is_armed(&self) -> bool {
        self.armed
    }

    pub async fn unhook(&mut self) -> Result<()> {
        if !self.armed {
            return Ok(());
        }
        self.armed = false;
        disable_proxy(&self.cli_exe).await
    }
}

impl Drop for ServiceHookGuard {
    fn drop(&mut self) {
        if self.armed {
            self.armed = false;
            warn!(
                "ServiceHookGuard dropped while still armed; running synchronous emergency unhook"
            );
            disable_proxy_sync(&self.cli_exe);
        }
    }
}

pub async fn enable_proxy(cli_exe: &Path, proxy_port: u16) -> Result<()> {
    ensure_cli_exists(cli_exe)?;
    let proxy_url = proxy_url(proxy_port);

    run_cli_captured(
        cli_exe,
        &["service", "set", "env", "HTTP_PROXY", &proxy_url],
    )
    .await?;
    run_cli_captured(
        cli_exe,
        &["service", "set", "env", "HTTPS_PROXY", &proxy_url],
    )
    .await?;
    run_cli_captured(cli_exe, &["service", "set", "env", "NO_PROXY", &no_proxy()]).await?;
    run_cli_detached_io(cli_exe, &["service", "restart"]).await?;

    info!(
        proxy_port,
        "Restarted OpenCode service with the local proxy"
    );
    Ok(())
}

pub async fn disable_proxy(cli_exe: &Path) -> Result<()> {
    ensure_cli_exists(cli_exe)?;

    let mut first_err: Option<anyhow::Error> = None;
    for var in ["HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"] {
        if let Err(err) = run_cli_captured(cli_exe, &["service", "unset", "env", var]).await {
            warn!(var = var, error = %err, "Failed to unset OpenCode service env var");
            if first_err.is_none() {
                first_err = Some(err);
            }
        }
    }

    if let Err(err) = run_cli_detached_io(cli_exe, &["service", "restart"]).await {
        warn!(error = %err, "Failed to restart OpenCode service after unhooking");
        if first_err.is_none() {
            first_err = Some(err);
        }
    }

    if let Some(err) = first_err {
        return Err(err);
    }

    info!("Unhooked proxy env from OpenCode background service and restarted service");
    Ok(())
}

fn disable_proxy_sync(cli_exe: &Path) {
    if !cli_exe.exists() {
        return;
    }
    disable_stdio_inheritance();
    for var in ["HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"] {
        let _ = sync_cmd(cli_exe, &["service", "unset", "env", var]).status();
    }
    let _ = sync_cmd(cli_exe, &["service", "restart"]).status();
}

fn sync_cmd(cli_exe: &Path, args: &[&str]) -> std::process::Command {
    let mut cmd = std::process::Command::new(cli_exe);
    cmd.args(args)
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

fn ensure_cli_exists(cli_exe: &Path) -> Result<()> {
    if !cli_exe.exists() {
        anyhow::bail!("OpenCode CLI not found; check opencode_cli_exe");
    }
    Ok(())
}

fn base_cmd(cli_exe: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new(cli_exe);
    cmd.args(args)
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .stdin(Stdio::null())
        .kill_on_drop(true);
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

async fn run_cli_captured(cli_exe: &Path, args: &[&str]) -> Result<()> {
    let output = tokio::time::timeout(RESTART_TIMEOUT, base_cmd(cli_exe, args).output())
        .await
        .context("Timed out updating the OpenCode service environment")?
        .context("Failed to run OpenCode CLI")?;

    if !output.status.success() {
        anyhow::bail!(
            "OpenCode service environment update failed: {}",
            output.status
        );
    }
    Ok(())
}

// Clear HANDLE_FLAG_INHERIT so the service cannot keep the parent shell's pipes open.
async fn run_cli_detached_io(cli_exe: &Path, args: &[&str]) -> Result<()> {
    disable_stdio_inheritance();

    let mut cmd = base_cmd(cli_exe, args);
    cmd.stdout(Stdio::null()).stderr(Stdio::null());

    let status = tokio::time::timeout(RESTART_TIMEOUT, cmd.status())
        .await
        .context("Timed out restarting the OpenCode service")?
        .context("Failed to run OpenCode CLI")?;

    if !status.success() {
        anyhow::bail!("opencode-cli {:?} exited with {}", args, status);
    }
    Ok(())
}

#[cfg(windows)]
pub fn disable_stdio_inheritance() {
    const STD_INPUT_HANDLE: u32 = (-10i32) as u32;
    const STD_OUTPUT_HANDLE: u32 = (-11i32) as u32;
    const STD_ERROR_HANDLE: u32 = (-12i32) as u32;
    const HANDLE_FLAG_INHERIT: u32 = 0x0000_0001;
    extern "system" {
        fn GetStdHandle(n_std_handle: u32) -> *mut core::ffi::c_void;
        fn SetHandleInformation(
            h_object: *mut core::ffi::c_void,
            dw_mask: u32,
            dw_flags: u32,
        ) -> i32;
    }
    unsafe {
        for std_h in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
            let h = GetStdHandle(std_h);
            if !h.is_null() && (h as isize) != -1 {
                SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0);
            }
        }
    }
}

#[cfg(not(windows))]
pub fn disable_stdio_inheritance() {}
