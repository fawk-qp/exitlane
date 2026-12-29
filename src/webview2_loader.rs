// On GNU targets webview2-com-sys links WebView2Loader.dll dynamically, which
// breaks the single-exe requirement. Export the same loader entry points here
// and forward them to the official WebView2Loader.dll embedded at build time.
#![cfg(all(windows, target_env = "gnu"))]

use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use tracing::warn;

const LOADER_DLL: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/WebView2Loader.dll"));
const E_FAIL: i32 = 0x8000_4005u32 as i32;

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryW(lp_lib_file_name: *const u16) -> *mut c_void;
    fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *mut c_void;
}

type CreateEnvironmentFn =
    unsafe extern "system" fn(*const u16, *const u16, *mut c_void, *mut c_void) -> i32;
type VersionFn = unsafe extern "system" fn(*const u16, *mut *mut u16) -> i32;
type VersionWithOptionsFn =
    unsafe extern "system" fn(*const u16, *mut c_void, *mut *mut u16) -> i32;

struct Loader {
    create_environment: CreateEnvironmentFn,
    browser_version: VersionFn,
    browser_version_with_options: VersionWithOptionsFn,
}

// The loader module and its function pointers are valid for the process lifetime.
unsafe impl Send for Loader {}
unsafe impl Sync for Loader {}

static LOADER: OnceLock<Option<Loader>> = OnceLock::new();

fn loader() -> Option<&'static Loader> {
    LOADER.get_or_init(load_loader).as_ref()
}

fn load_loader() -> Option<Loader> {
    let path = ensure_loader_on_disk()?;
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        let module = LoadLibraryW(wide.as_ptr());
        if module.is_null() {
            return None;
        }
        let create = GetProcAddress(
            module,
            c"CreateCoreWebView2EnvironmentWithOptions".as_ptr().cast(),
        );
        let version = GetProcAddress(
            module,
            c"GetAvailableCoreWebView2BrowserVersionString"
                .as_ptr()
                .cast(),
        );
        let version_with_options = GetProcAddress(
            module,
            c"GetAvailableCoreWebView2BrowserVersionStringWithOptions"
                .as_ptr()
                .cast(),
        );
        if create.is_null() || version.is_null() || version_with_options.is_null() {
            return None;
        }
        Some(Loader {
            create_environment: std::mem::transmute::<*mut c_void, CreateEnvironmentFn>(create),
            browser_version: std::mem::transmute::<*mut c_void, VersionFn>(version),
            browser_version_with_options: std::mem::transmute::<*mut c_void, VersionWithOptionsFn>(
                version_with_options,
            ),
        })
    }
}

fn ensure_loader_on_disk() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let exe = std::path::absolute(exe).ok()?;
    let dir = exe.parent()?.join("runtime");
    let path = dir.join("WebView2Loader.dll");

    if loader_matches(&path) {
        return Some(path);
    }

    if let Err(err) = std::fs::create_dir_all(&dir) {
        warn!("failed to create WebView2 loader directory: {err}");
        return None;
    }

    let tmp = dir.join(format!("WebView2Loader-{}.tmp", std::process::id()));
    if let Err(err) = std::fs::write(&tmp, LOADER_DLL) {
        warn!("failed to stage WebView2 loader: {err}");
        let _ = std::fs::remove_file(&tmp);
        return None;
    }
    if let Err(err) = std::fs::rename(&tmp, &path) {
        let _ = std::fs::remove_file(&tmp);
        // The destination may exist but differ from the embedded loader.
        if let Err(write_err) = std::fs::write(&path, LOADER_DLL) {
            warn!("failed to replace WebView2 loader: rename: {err}; write: {write_err}");
            return None;
        }
    }

    if !loader_matches(&path) {
        warn!("WebView2 loader on disk does not match the embedded copy");
        return None;
    }
    Some(path)
}

fn loader_matches(path: &Path) -> bool {
    std::fs::read(path).is_ok_and(|bytes| bytes == LOADER_DLL)
}

#[no_mangle]
pub unsafe extern "system" fn CreateCoreWebView2EnvironmentWithOptions(
    browser_executable_folder: *const u16,
    user_data_folder: *const u16,
    environment_options: *mut c_void,
    environment_created_handler: *mut c_void,
) -> i32 {
    match loader() {
        Some(loader) => (loader.create_environment)(
            browser_executable_folder,
            user_data_folder,
            environment_options,
            environment_created_handler,
        ),
        None => E_FAIL,
    }
}

#[no_mangle]
pub unsafe extern "system" fn GetAvailableCoreWebView2BrowserVersionString(
    browser_executable_folder: *const u16,
    version_info: *mut *mut u16,
) -> i32 {
    match loader() {
        Some(loader) => (loader.browser_version)(browser_executable_folder, version_info),
        None => E_FAIL,
    }
}

#[no_mangle]
pub unsafe extern "system" fn GetAvailableCoreWebView2BrowserVersionStringWithOptions(
    browser_executable_folder: *const u16,
    environment_options: *mut c_void,
    version_info: *mut *mut u16,
) -> i32 {
    match loader() {
        Some(loader) => (loader.browser_version_with_options)(
            browser_executable_folder,
            environment_options,
            version_info,
        ),
        None => E_FAIL,
    }
}
