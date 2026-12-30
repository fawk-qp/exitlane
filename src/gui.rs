use crate::config::Config;
use crate::{opencode_service, BackendUi};
use anyhow::{anyhow, Context, Result};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tao::dpi::LogicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoop, EventLoopBuilder, EventLoopProxy};
use tao::window::{Icon as WindowIcon, Theme, Window, WindowBuilder};
use tracing::{info, warn};
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{
    Icon as TrayImage, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent,
};
use wry::{WebContext, WebView, WebViewBuilder};

const ICON_PNG: &[u8] = include_bytes!("../assets/icon.png");
const WINDOW_BACKGROUND: (u8, u8, u8, u8) = (0x16, 0x18, 0x1d, 0xff);
const LOADING_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>ExitLane</title>
<style>
html,body{margin:0;height:100%;background:#16181d;color:#8b93a4;
font:13px "Segoe UI Variable","Segoe UI",system-ui,sans-serif}
body{display:grid;place-items:center}
</style>
</head>
<body>Starting ExitLane...</body>
</html>"#;

/// Events delivered from the backend, tray, and control server to the GUI thread.
#[derive(Debug, Clone)]
pub enum UserEvent {
    ShowWindow,
    QuitApp,
    StatusChanged,
    ControlReady,
    StartupFailed(String),
}

/// Run the native GUI (window + tray + background backend).
///
/// The tao event loop and all window/webview/tray objects stay on the main
/// thread. The Tokio backend lives on its own thread with its own runtime.
pub fn run(config_path: Option<PathBuf>) -> Result<()> {
    let cfg_path = config_path.unwrap_or_else(Config::resolve_default_path);
    let cfg = match Config::load_or_default(&cfg_path) {
        Ok(cfg) => cfg,
        Err(err) => {
            show_error(&format!("Failed to load configuration:\n{err:#}"));
            return Err(err);
        }
    };

    if notify_existing_instance(cfg.control_port) {
        info!("ExitLane is already running; asked the existing window to show");
        return Ok(());
    }

    match run_app(cfg) {
        Ok(()) => Ok(()),
        Err(err) => {
            show_error(&format!("ExitLane could not start:\n{err:#}"));
            Err(err)
        }
    }
}

fn run_app(cfg: Config) -> Result<()> {
    let mut builder = EventLoopBuilder::<UserEvent>::with_user_event();
    #[cfg(windows)]
    {
        use tao::platform::windows::EventLoopBuilderExtWindows;
        builder.with_theme(Some(Theme::Dark));
    }
    let event_loop = builder.build();
    let proxy = event_loop.create_proxy();

    let window = create_window(&event_loop).context("Failed to create the main window")?;
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let tray = create_tray(&proxy, shutdown_tx.clone(), cfg.control_port)
        .context("Failed to create the system tray icon")?;
    let webview = create_webview(&window, &cfg).context("Failed to create WebView2")?;
    window.set_visible(true);

    let backend_cfg = cfg.clone();
    let backend_proxy = proxy.clone();
    let backend_shutdown_tx = shutdown_tx.clone();
    let backend_shutdown_rx = shutdown_rx;
    if let Err(err) = std::thread::Builder::new()
        .name("exitlane-backend".to_string())
        .spawn(move || {
            run_backend_thread(
                backend_cfg,
                backend_proxy,
                backend_shutdown_tx,
                backend_shutdown_rx,
            );
        })
    {
        drop(webview);
        drop(tray);
        return Err(err).context("Failed to start the backend thread");
    }

    let control_url = format!("http://127.0.0.1:{}/", cfg.control_port);
    let window = window;
    let mut webview = Some(webview);
    let mut tray = Some(tray);

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                // Keep the proxy and tray icon alive; hide to tray instead.
                window.set_visible(false);
            }
            Event::UserEvent(UserEvent::ShowWindow) => {
                show_window(&window);
            }
            Event::UserEvent(UserEvent::ControlReady) => {
                if let Some(view) = webview.as_ref() {
                    if let Err(err) = view.load_url(&control_url) {
                        warn!(error = %err, "Failed to load the ExitLane UI");
                    }
                }
            }
            Event::UserEvent(UserEvent::StatusChanged) => {}
            Event::UserEvent(UserEvent::QuitApp) => {
                webview.take();
                tray.take();
                window.set_visible(false);
                *control_flow = ControlFlow::Exit;
            }
            Event::UserEvent(UserEvent::StartupFailed(message)) => {
                webview.take();
                tray.take();
                window.set_visible(false);
                show_error(&format!("ExitLane could not start:\n{message}"));
                *control_flow = ControlFlow::Exit;
            }
            _ => {}
        }
    });
}

fn run_backend_thread(
    cfg: Config,
    proxy: EventLoopProxy<UserEvent>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
) {
    opencode_service::disable_stdio_inheritance();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            let _ = proxy.send_event(UserEvent::StartupFailed(format!(
                "Failed to start the async runtime: {err}"
            )));
            return;
        }
    };
    let ui = BackendUi {
        proxy: proxy.clone(),
        shutdown_tx,
        shutdown_rx,
    };
    if let Err(err) = runtime.block_on(crate::cmd_start(&cfg, Some(ui))) {
        warn!(error = %err, "ExitLane backend failed");
        let _ = proxy.send_event(UserEvent::StartupFailed(err.to_string()));
    }
}

fn create_window(event_loop: &EventLoop<UserEvent>) -> Result<Window> {
    let (rgba, width, height) = decode_icon(None)?;
    let window_icon = WindowIcon::from_rgba(rgba, width, height)
        .map_err(|err| anyhow!("Invalid window icon: {err:?}"))?;

    let window = WindowBuilder::new()
        .with_title("ExitLane")
        .with_inner_size(LogicalSize::new(1040.0, 720.0))
        .with_min_inner_size(LogicalSize::new(520.0, 680.0))
        .with_theme(Some(Theme::Dark))
        .with_background_color(WINDOW_BACKGROUND)
        .with_window_icon(Some(window_icon))
        .with_visible(false)
        .build(event_loop)
        .context("Failed to create the ExitLane window")?;

    apply_dark_titlebar(&window);
    Ok(window)
}

fn create_webview(window: &Window, cfg: &Config) -> Result<WebView> {
    let data_dir = cfg.runtime_dir.join("webview2");
    std::fs::create_dir_all(&data_dir).with_context(|| {
        format!(
            "Failed to create the WebView2 data directory {}",
            data_dir.display()
        )
    })?;
    let mut web_context = WebContext::new(Some(data_dir));

    let builder = WebViewBuilder::new_with_web_context(&mut web_context)
        .with_html(LOADING_HTML)
        .with_background_color(WINDOW_BACKGROUND)
        .with_devtools(cfg!(debug_assertions))
        .with_hotkeys_zoom(false);

    #[cfg(windows)]
    let builder = {
        use wry::WebViewBuilderExtWindows;
        let release = !cfg!(debug_assertions);
        builder
            .with_theme(wry::Theme::Dark)
            .with_browser_accelerator_keys(!release)
            .with_default_context_menus(!release)
    };

    builder
        .build(window)
        .context("Failed to initialize the WebView2 control")
}

fn create_tray(
    proxy: &EventLoopProxy<UserEvent>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    control_port: u16,
) -> Result<TrayIcon> {
    let open_item = MenuItem::with_id("open", "Open ExitLane", true, None);
    let hop_item = MenuItem::with_id("hop", "Hop IP", true, None);
    let separator = PredefinedMenuItem::separator();
    let quit_item = MenuItem::with_id("quit", "Quit", true, None);
    let menu = Menu::with_items(&[&open_item, &hop_item, &separator, &quit_item])?;
    let open_id = open_item.id().clone();
    let hop_id = hop_item.id().clone();
    let quit_id = quit_item.id().clone();

    let menu_proxy = proxy.clone();
    MenuEvent::set_event_handler(Some(Arc::new(move |event: MenuEvent| {
        if event.id == open_id {
            let _ = menu_proxy.send_event(UserEvent::ShowWindow);
        } else if event.id == hop_id {
            std::thread::spawn(move || {
                if let Err(err) = post_control(control_port, "/hop") {
                    warn!(error = %err, "Tray Hop IP request failed");
                }
            });
        } else if event.id == quit_id {
            let _ = shutdown_tx.send(true);
        }
    })));

    let tray_proxy = proxy.clone();
    TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| match event {
        TrayIconEvent::Click {
            button: MouseButton::Left,
            button_state: MouseButtonState::Up,
            ..
        }
        | TrayIconEvent::DoubleClick {
            button: MouseButton::Left,
            ..
        } => {
            let _ = tray_proxy.send_event(UserEvent::ShowWindow);
        }
        _ => {}
    }));

    let (rgba, width, height) = decode_icon(Some(32))?;
    let icon = TrayImage::from_rgba(rgba, width, height)
        .map_err(|err| anyhow!("Invalid tray icon: {err:?}"))?;

    TrayIconBuilder::new()
        .with_icon(icon)
        .with_tooltip("ExitLane")
        .with_menu(Box::new(menu))
        .with_menu_on_left_click(false)
        .build()
        .context("Failed to register the tray icon")
}

fn decode_icon(target_size: Option<u32>) -> Result<(Vec<u8>, u32, u32)> {
    let decoded = image::load_from_memory(ICON_PNG).context("Failed to decode assets/icon.png")?;
    let rgba = match target_size {
        Some(size) => decoded
            .resize_exact(size, size, image::imageops::FilterType::Lanczos3)
            .to_rgba8(),
        None => decoded.to_rgba8(),
    };
    let (width, height) = rgba.dimensions();
    Ok((rgba.into_raw(), width, height))
}

fn show_window(window: &Window) {
    if window.is_minimized() {
        window.set_minimized(false);
    }
    window.set_visible(true);
    window.set_focus();
}

/// Ask an already running ExitLane to show its window. Returns true only when
/// the local control port responds with ExitLane's `200 OK` / `{"ok": true}` payload.
fn notify_existing_instance(port: u16) -> bool {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(400)) else {
        return false;
    };
    let _ = stream.set_write_timeout(Some(Duration::from_millis(1000)));
    let _ = stream.set_read_timeout(Some(Duration::from_millis(1500)));
    let request = format!(
        "POST /show HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    if stream.write_all(request.as_bytes()).is_err() {
        return false;
    }
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    while buf.len() < 4096 {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    let raw = String::from_utf8_lossy(&buf);
    is_valid_show_response(&raw)
}

fn is_valid_show_response(raw: &str) -> bool {
    let Some((head, body)) = raw.split_once("\r\n\r\n") else {
        return false;
    };
    let Some(status_line) = head.lines().next() else {
        return false;
    };
    let is_200 = status_line.starts_with("HTTP/1.1 200") || status_line.starts_with("HTTP/1.0 200");
    if !is_200 {
        return false;
    }
    let Ok(json) = serde_json::from_str::<serde_json::Value>(body.trim()) else {
        return false;
    };
    json.get("ok").and_then(serde_json::Value::as_bool) == Some(true)
        && json
            .get("window")
            .and_then(serde_json::Value::as_bool)
            .is_some()
}

fn post_control(port: u16, path: &str) -> Result<String> {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(800))
        .context("Could not reach the local control server")?;
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes())?;
    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    Ok(response)
}

#[cfg(windows)]
fn apply_dark_titlebar(window: &Window) {
    use tao::platform::windows::WindowExtWindows;

    const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
    const DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1: u32 = 19;

    #[link(name = "dwmapi")]
    extern "system" {
        fn DwmSetWindowAttribute(
            hwnd: *mut core::ffi::c_void,
            attribute: u32,
            value: *const core::ffi::c_void,
            value_size: u32,
        ) -> i32;
    }

    let hwnd = window.hwnd() as *mut core::ffi::c_void;
    let enabled: i32 = 1;
    let value = (&enabled as *const i32).cast();
    let size = std::mem::size_of::<i32>() as u32;
    unsafe {
        let _ = DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, value, size);
        let _ = DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1, value, size);
    }
}

#[cfg(not(windows))]
fn apply_dark_titlebar(_window: &Window) {}

#[cfg(windows)]
fn show_error(message: &str) {
    let text: Vec<u16> = message.encode_utf16().chain(std::iter::once(0)).collect();
    let caption: Vec<u16> = "ExitLane"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    const MB_OK: u32 = 0x0000_0000;
    const MB_ICONERROR: u32 = 0x0000_0010;

    #[link(name = "user32")]
    extern "system" {
        fn MessageBoxW(
            hwnd: *mut core::ffi::c_void,
            text: *const u16,
            caption: *const u16,
            u_type: u32,
        ) -> i32;
    }

    unsafe {
        let _ = MessageBoxW(
            std::ptr::null_mut(),
            text.as_ptr(),
            caption.as_ptr(),
            MB_OK | MB_ICONERROR,
        );
    }
}

#[cfg(not(windows))]
fn show_error(message: &str) {
    eprintln!("{message}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_exitlane_show_response_strictly() {
        let valid = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true,\"window\":true}";
        assert!(is_valid_show_response(valid));

        let wrong_status = "HTTP/1.1 404 Not Found\r\n\r\n{\"ok\":true,\"window\":true}";
        assert!(!is_valid_show_response(wrong_status));

        let foreign_service = "HTTP/1.1 200 OK\r\n\r\n<html>Other app</html>";
        assert!(!is_valid_show_response(foreign_service));

        let missing_window = "HTTP/1.1 200 OK\r\n\r\n{\"ok\":true}";
        assert!(!is_valid_show_response(missing_window));

        assert!(!is_valid_show_response(""));
    }
}
