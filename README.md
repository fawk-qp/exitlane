# ExitLane

ExitLane is a native Windows app that runs a local HTTP proxy for OpenCode Desktop through Xray routes from one or more subscriptions. The window shows the active route, measured latency, subscription tabs, rate-limit cooldowns, and recent connections.

![ExitLane UI](docs/screenshot.png)

## Quick start

1. Install OpenCode Desktop. Download `exitlane-win64.zip` from [Releases](https://github.com/fawk-qp/exitlane/releases) and extract it — the official `xray.exe` binary is already included in the archive.
2. Double-click `exitlane.exe`. On first launch (without `config.toml`), ExitLane opens a clean setup screen right in the window.
3. Paste your subscription URL (`https://...`) or a multiline list of node URIs (`vless://`, `vmess://`, `trojan://`, `ss://`), optionally set a name, and click **«Добавить и запустить»**. ExitLane probes the nodes, saves `config.toml`, hooks the OpenCode service, and switches straight to the live dashboard.
4. Run `create-shortcut.bat` to add ExitLane to the desktop. Run it again if you move the folder.

If you build from source or bring your own binary, ExitLane automatically searches for `xray.exe` next to `exitlane.exe`, in `runtime\xray.exe`, common client installations (Happ, v2rayN), and `PATH`. Optional paths (`xray_exe`, `log_path`, `opencode_exe`, `opencode_cli_exe`) can still be overridden in `config.toml` (see `config.example.toml`).

The window comes with WebView2, which is built into Windows 11. Keep `config.toml` and `runtime/` private: subscription requests send the configured device identifier or, by default, the Windows machine identifier to your provider.

## Multi-subscriptions & rotation scope

- Click **`+`** (or **`Настроить`** on a subscription) to manage subscriptions: add HTTP/HTTPS subscriptions or manual node URI lists, toggle subscriptions on/off, rename them, set per-subscription latency thresholds (`max_latency_ms`, default `500 ms`; use `1500+` for cascade chains), slot caps (`max_nodes`), `User-Agent`, or replace their URL.
- Slots in the Xray pool (`max_nodes`) are allocated fairly across all enabled subscriptions with remainder redistribution.
- Switch between **`Все`** and individual subscriptions to filter the node list, and sort nodes by `Пинг ↑`, `Пинг ↓`, `Страна А–Я`, `Подписка`, or `Порт ↑`. When multiple subscriptions are active, selecting a subscription reveals the **«Ротация: Текущая / Все»** toggle to scope automatic and manual (`H`) rotation to that subscription or across the whole pool.
- Existing `config.toml` files using the single `subscription_url` key continue to work seamlessly and migrate automatically into `[[subscriptions]]` when edited via the UI.

## Using the app

- Press `H` in the window to switch routes, or click a node to select it.
- ExitLane watches `opencode.log` for OpenCode Zen/Free rate-limit errors and puts the active node's external IP on a personal cooldown. It parses `Resets 00:00 UTC`, `retry-after` / `retrying in Ns` delays and otherwise uses the configured default; smart rotation skips nodes on cooldown, cooldowns persist in `runtime/cooldowns.json`, and the UI shows the remaining time.
- Hover a node on cooldown and click `×` to clear its cooldown, or click `В лимите: N` in the node list header to inspect or clear all cooldowns.
- Closing the window (`X`) hides it to the system tray; the proxy keeps running.
- Click the tray icon to reopen the window. The tray menu has `Open ExitLane`, `Hop IP` and `Quit`.
- Click `Остановить` in the window or `Quit` in the tray to stop cleanly: ExitLane removes the proxy variables from the OpenCode service, restarts it and stops Xray.

With `auto_hook_service = true`, ExitLane points the OpenCode service at the local proxy and restarts it on startup. If ExitLane exits unexpectedly, run `unhook.bat` to reset the service.

## CLI commands

`exitlane.exe [--config <path>] <command>`

| Command | Action |
| --- | --- |
| `start` | Run the proxy and control server without a window. |
| `probe` | Check the configured subscriptions and list reachable nodes. |
| `status` | Print the active route and counters. |
| `hop` | Switch to the next route. |
| `hook` | Set the OpenCode service proxy variables and restart the service. |
| `unhook` | Remove the proxy variables and restart the service. |

Run `exitlane.exe` without arguments to open the GUI.

## Build from source

Install stable Rust for Windows. From the repository root, run:

```powershell
cargo build --release
Copy-Item target\release\exitlane.exe .
```

Place `xray.exe` next to `exitlane.exe` or in `runtime\xray.exe` if Xray-core is not already installed on the machine.

The app icon is embedded in `exitlane.exe` from `assets/icon.ico`. After editing `assets/icon.svg`, run `node assets/make_icon.mjs` with Microsoft Edge installed to regenerate the icon files.

## License and credits

ExitLane is released under the MIT License.

- Flag icons: [flag-icons](https://github.com/lipis/flag-icons) (MIT), embedded offline as simplified SVG files served from `/flags/{cc}.svg`.
- Release archives bundle the official unmodified [Xray-core](https://github.com/XTLS/Xray-core) (`xray.exe`, licensed under MPL-2.0), verified by pinned SHA-256 during the GitHub Actions release build.

## Disclaimer

ExitLane routes traffic through your own Xray/VLESS nodes.  
The software is provided as is, without warranty.
