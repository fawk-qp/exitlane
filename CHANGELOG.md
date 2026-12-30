# Changelog

All notable changes to ExitLane are documented in this file.

## 0.3.0

### Added
- Persistent per-IP rate-limit cooldown tracking in `runtime/cooldowns.json`, parsing `Resets 00:00 UTC`, `retry-after`, and `retrying in Ns` hints from `opencode.log` with configurable fallback (`zen_cooldown_mode`, `zen_cooldown_default_secs`).
- Manual limit marking from the hero card, per-node and global cooldown clearing (`POST /cooldown/set`, `POST /cooldown/clear`), and a cooldown popover (`В лимите: N`).
- Supervised child `xray.exe` lifecycle with sanitized stderr capture (`runtime/xray-stderr.log`), bounded crash-loop backoff, automatic restart, and live `xray_alive` status reporting in `/status` and UI.
- In-memory upstream failure quarantine (`45s`) with country-diverse failover and `ERR` event logging.
- Embedded offline country flag SVGs (`/flags/{cc}.svg`) and graphite UI polish (seamless dividers, aligned IP/port/ping columns, in-place journal collapse).

### Fixed
- Latency filter fallback now counts free (non-limited) fast nodes before discarding slower routes.
- Failover falls back to the soonest-recovering limited node when all other IPs are rate-limited, without fake-rotating onto a single IP.
- Eliminated stale-tunnel `ECONNRESET` race across failover retries and final generation checks before `200 Connection Established`.
- Bounded same-IP limit debouncing and added Windows file-identity rotation detection for `opencode.log`.
- Parallelized shutdown unhooking with task/Xray teardown and enabled `kill_on_drop` on `opencode-cli.exe` subprocesses.
- Added `X-Frame-Options: DENY` and `Content-Security-Policy: frame-ancestors 'none'` headers, `POST /reprobe` deduplication (`409 Conflict`), port/overflow validation in `config.toml`, and strict `/show` single-instance verification.

## 0.2.0

### Added
- Native Windows desktop shell (WebView2 + system tray icon + dark titlebar) built into a single `exitlane.exe` binary.
- Local HTTP/HTTPS proxy (`127.0.0.1:41987`) over an Xray SOCKS5 pool with automatic OpenCode background service hooking (`hook` / `unhook`).
- Built-in control server (`127.0.0.1:41988`) with Web UI, node selector, pool reprobe, and graceful shutdown.
- Automatic OpenCode log watcher for free-tier / `429` rate-limit rotation and keep-alive tunnel reset on IP switch.
