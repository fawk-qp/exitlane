# ExitLane

ExitLane is a native Windows app that runs a local HTTP proxy for OpenCode Desktop through Xray routes from your subscription. The window shows the active route, measured latency and recent connections.

![ExitLane UI](docs/screenshot.png)

## Quick start

1. Install OpenCode Desktop and Xray. Download `exitlane-win64.zip` from [Releases](https://github.com/fawk-qp/exitlane/releases) and extract it.
2. Copy `config.example.toml` to `config.toml`. Set `subscription_url` and check `xray_exe`, `opencode_cli_exe` and `log_path`. Relative paths resolve from the config directory. Optional `zen_cooldown_mode` (`utc_midnight` or `fixed`) and `zen_cooldown_default_secs` control fallback per-IP cooldowns.
3. Double-click `exitlane.exe`. ExitLane opens its window and a system tray icon.
4. Run `create-shortcut.bat` to add ExitLane to the desktop. Run it again if you move the folder.

The window comes with WebView2, which is built into Windows 11. Keep `config.toml` and `runtime/` private: subscription requests send the configured device identifier or, by default, the Windows machine identifier to your provider.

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
| `probe` | Check the subscription and list reachable nodes. |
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

The app icon is embedded in `exitlane.exe` from `assets/icon.ico`. After editing `assets/icon.svg`, run `node assets/make_icon.mjs` with Microsoft Edge installed to regenerate the icon files.

## License and credits

ExitLane is released under the MIT License.

- Flag icons: [flag-icons](https://github.com/lipis/flag-icons) (MIT), embedded offline as simplified SVG files served from `/flags/{cc}.svg`.
- Xray-core is developed by the XTLS project and used as an external executable.

## Disclaimer

ExitLane routes traffic through your own Xray/VLESS nodes.  
The software is provided as is, without warranty.
