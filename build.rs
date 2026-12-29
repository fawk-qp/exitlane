fn main() {
    println!("cargo:rerun-if-changed=assets/icon.ico");

    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_env == "gnu" {
        embed_webview2_loader();
    }

    #[cfg(windows)]
    {
        let version = std::env::var("CARGO_PKG_VERSION").unwrap_or_default();
        let mut res = winres::WindowsResource::new();
        res.set_icon("assets/icon.ico")
            .set("ProductName", "ExitLane")
            .set("FileDescription", "ExitLane")
            .set("FileVersion", &version)
            .set("ProductVersion", &version)
            .set("OriginalFilename", "exitlane.exe")
            .set("InternalName", "exitlane")
            .set("LegalCopyright", "MIT License");
        if let Some(packed) = packed_windows_version(&version) {
            res.set_version_info(winres::VersionInfo::FILEVERSION, packed);
            res.set_version_info(winres::VersionInfo::PRODUCTVERSION, packed);
        }
        if let Err(err) = res.compile() {
            panic!("Failed to compile Windows resources: {err}");
        }

        // GNU ld drops unreferenced archive members, so winres' libresource.a
        // never reaches the PE. Link the compiled object directly instead.
        if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("gnu") {
            let out_dir = std::env::var("OUT_DIR").expect("OUT_DIR is set by cargo");
            println!(
                "cargo:rustc-link-arg={}",
                std::path::Path::new(&out_dir).join("resource.o").display()
            );
        }
    }
}

// Pack a semantic version into the 4x16-bit PE fixed file info layout.
fn packed_windows_version(version: &str) -> Option<u64> {
    let mut parts = version.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    Some(((major & 0xffff) << 48) | ((minor & 0xffff) << 32) | ((patch & 0xffff) << 16))
}

// GNU builds link WebView2Loader.dll dynamically via webview2-com-sys. Grab
// the DLL that crate ships and embed it for the runtime shim instead.
fn embed_webview2_loader() {
    use std::path::PathBuf;

    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR is set by cargo"));
    let arch = match std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("x86_64") => "x64",
        Ok("x86") => "x86",
        Ok("aarch64") => "arm64",
        other => panic!("Unsupported Windows architecture for WebView2: {other:?}"),
    };

    let mut candidates = Vec::new();

    // webview2-com-sys copies its loader DLL into its build output first.
    if let Some(profile_dir) = out_dir.ancestors().nth(3) {
        let build_dir = profile_dir.join("build");
        if let Ok(entries) = std::fs::read_dir(&build_dir) {
            for entry in entries.flatten() {
                if entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with("webview2-com-sys-")
                {
                    candidates.push(
                        entry
                            .path()
                            .join("out")
                            .join(arch)
                            .join("WebView2Loader.dll"),
                    );
                }
            }
        }
    }

    // Fallback: scan the cargo registry source checkout.
    let cargo_home = std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("USERPROFILE").map(|home| PathBuf::from(home).join(".cargo")));
    if let Some(cargo_home) = cargo_home {
        let registry_src = cargo_home.join("registry").join("src");
        if let Ok(indexes) = std::fs::read_dir(&registry_src) {
            for index in indexes.flatten() {
                if let Ok(crates) = std::fs::read_dir(index.path()) {
                    for krate in crates.flatten() {
                        if krate
                            .file_name()
                            .to_string_lossy()
                            .starts_with("webview2-com-sys-")
                        {
                            candidates.push(krate.path().join(arch).join("WebView2Loader.dll"));
                        }
                    }
                }
            }
        }
    }

    let Some(dll) = candidates.into_iter().find(|path| path.is_file()) else {
        panic!("Could not locate WebView2Loader.dll from webview2-com-sys");
    };
    std::fs::copy(&dll, out_dir.join("WebView2Loader.dll"))
        .unwrap_or_else(|err| panic!("Failed to embed {}: {err}", dll.display()));
}
