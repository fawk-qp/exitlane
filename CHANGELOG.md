# Changelog

All notable changes to ExitLane are documented in this file.

## 0.4.1

### Fixed
- Automatically detect `xray.exe` version (`xray.exe version`) and normalize `vless`, `vmess`, `trojan`, and `shadowsocks` outbounds (from both URI parsers and `json-xray` subscriptions) to flat `settings` for `Xray-core >= 26.12.22`, while preserving legacy `vnext`/`servers` format for older Xray binaries (`< 26.12.22`, such as Happ).
- Prevent both onboarding cards («Ядро xray.exe не найдено» and «Быстрый старт») from appearing simultaneously in setup mode by enforcing `[hidden], .hidden { display: none !important }`, strict state toggling, and a single centered 560px setup column with aligned event journal.
- Capture both `stdout` and `stderr` from child `xray.exe`, log sanitized startup/reload errors into the EventLog (`XRAY`/`ERROR`), and surface concise sanitized failure reasons in `POST /subscriptions/add`, `GET /status` (`last_error`), and subscription status without leaking raw URLs, UUIDs, or full IPs.

## 0.4.0

### Added
- Zero-config onboarding screen in the Web UI (`setup_required` mode): paste a subscription URL (`https://...`) or multiline node URI list (`vless://`, `vmess://`, `trojan://`, `ss://`) directly on first launch without editing `config.toml`, plus a calm guidance card when `xray.exe` is missing.
- Multi-subscription support (`[[subscriptions]]` in `config.toml` with backwards-compatible migration from legacy `subscription_url`), fair slot allocation with per-subscription `max_nodes` caps and remainder redistribution, per-subscription latency thresholds (`max_latency_ms` for cascades), per-subscription `user_agent` (`Авто` / `Happ` / `v2rayN` / `Свой`), optional in-place URL replacement, and automatic `Profile-Title` detection.
- Subscription management API (`GET /subscriptions`, `POST /subscriptions/add`, `POST /subscriptions/update`, `POST /subscriptions/delete`, `POST /scope`) with atomic `config.toml` saving, rename without unnecessary pool reload, and read-only `proxy_port` in `GET /status`.
- Full-width 3-column desktop dashboard (`>= 1360px`) with dedicated **«Подписки»**, **«Квота и лимиты»** (quota bar, live `00:00 UTC` countdown, per-IP reset), **«Доступные узлы»**, **«Подключение»** (one-click proxy URL copy, OpenCode hook & Xray core status), and **«Журнал событий»** (category filter chips), while keeping the 2-column (`920–1359px`) and 1-column (`< 920px`) layouts.
- Interactive node list sorting (`Пинг ↑`, `Пинг ↓`, `Страна А–Я`, `Подписка`, `Порт ↑`) persisted in `localStorage` with rate-limited nodes pinned to the bottom, rotation scope switcher (`Ротация: Текущая / Все`), and unified Russian technical UI copy.
- Automatic path discovery for `xray.exe` (`./xray.exe`, `./runtime/xray.exe`, Happ, v2rayN, `PATH`) and OpenCode Desktop/CLI paths.
- GitHub Actions release workflow now downloads, SHA-256-verifies, and bundles the pinned official `XTLS/Xray-core` (`v26.12.22`, MPL-2.0) alongside `CHANGELOG.md` and `docs/screenshot.png` in `exitlane-win64.zip`.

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
