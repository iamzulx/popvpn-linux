# PopVPN Linux CLI rebuild (`popvpn-cli`) — v1.0.2

> **Release v1.0.2** — build: `packaging/build-dist.sh` → `../dist/popvpn-cli-1.0.2-linux-x86_64-static.tar.gz`
> (static musl `popvpn-cli` + static `xray` 26.10.31 + geoip/geosite + portable `pvpn` wrapper;
> state defaults to `~/.local/state/popvpn`; xray is found next to the binary). Git: this repo, tag `v1.0.2`.
>
> **v1.0.2 = re-audit polish** (AUDIT2-sast + AUDIT2-devil, no high/critical): `xray.log`
> created 0600 and tightened on existing files; log-open failure degrades to null output
> instead of aborting connect; server-controlled summary strings sanitized (ANSI/control
> chars stripped) and exit IP strictly validated as `IpAddr`; TUN exit probe uses
> `--noproxy '*'`; `--quiet` is truly one line (no `disconnected`) while default still prints
> `disconnected`; final connect failure prints one concise stderr reason even in default/quiet;
> summary transport shows the actually verified candidate (`cand_tk`); TUN proxy line reflects
> real kill-switch/DNS state; `pvpn` `PVPN_VERBOSE=1` only + `PVPN_SOCKS` documented + pipefail
> fix; `--help` default state dir corrected. Tests 86/86.
>
> **v1.0.1 = quiet connect UX** (operator feedback): default connect output is one clean summary
> block (location · node, proxy, exit IP, log path); xray stdout/stderr goes to
> `<state_dir>/xray.log` (truncated per connect); `--quiet`/`-q` = one line for scripts;
> `--verbose`/`-v` = old behavior (inherited xray output + debug lines); Ctrl+C prints
> `disconnected` after cleanup. The `pvpn` wrapper is quiet too (`PVPN_VERBOSE=1` restores
> progress lines).

Rust rebuild of the PopVPN Windows client (v1.1.6.9) protocol + configuration surface for Linux
x86_64. Wave3 delivered the crypto/API/xray MVP; wave4 delivered the full official configuration
surface; **wave5 closes the remaining parity gaps**: DPI preflight + `fallback_configs` /
`preferFallback` swap + auto-failover/rollback, Linux system DNS takeover (NRPT equivalent),
route probes / stall watchdog / crash watchdog / 1s stats, ping/health/connection-history scoring
caches, and account command parity (OTP, evict-and-login, register, entitlements, account
mutations).

- **Source:** `rust/` (~11k LOC incl. tests)
- **Binary:** static musl `popvpn-cli` (built via `packaging/build-dist.sh`) = `rust/popvpn-cli`,
  6,211,640 B, sha256 `abec6065b4fd39f93239fcdca9f64e5e5ae34fd5819269c1c4b287484fc9328d` (wave8 / v1.0.2)
- **Release archive:** `../dist/popvpn-cli-1.0.2-linux-x86_64-static.tar.gz` sha256
  `a73855334098a91428a442104bbda67dd4edc2e384d36a81491423fd2c5627d9`
- **Build:** `./packaging/build-dist.sh` (cargo release `-j2 --offline --target x86_64-unknown-linux-musl`)
- **Tests:** `cargo test -j2 --offline` → **86/86 passed** (29 lib unit + 8 bin unit (wave7
  summary/exit-info/CLI parse/log redirect + wave8 sanitize/IP validation/quiet gating/log
  perms+degrade) + 16 wave3 vectors `tests/vectors.rs` + 13 wave4 `tests/wave4.rs` + 9 wave5
  `tests/wave5.rs` + 11 wave6 `tests/wave6.rs`)
- **Xray-core:** `loot/data/tools/xray/xray` = Xray 26.10.31 (go1.27.3 linux/amd64)
- **Live evidence:** wave8 `rust/evidence/live-w8-*` (default/quiet/verbose smoke + exit IP +
  login/logout); wave7 `rust/evidence/live-w7-*`; wave6
  `rust/evidence/live-w6-*`; earlier `live-w5-*` / `live-w4-*`, `vuln/NOTES-exploit-wave7.md`,
  `vuln/NOTES-exploit-wave6.md`, `vuln/NOTES-exploit-wave5.md`, `vuln/NOTES-exploit-wave4.md`,
  audit `vuln/AUDIT-sast.md`, `vuln/AUDIT-devil.md`, resolutions `vuln/AUDIT-*-resolution.md`

## Layout

```
rust/
  src/
    main.rs        CLI (all commands, connect pipeline: preflight/failover/rollback/DNS/probes/
                   crash watchdog/stats, lifecycle threads, IPC unix socket)
    lib.rs
    constants.rs   keys/pins/publisher pubkey/Sparkle key (wave3)
    crypto.rs      h1 HMAC, canonical query/request, AES-256-GCM envelope + AADs, gzip≤4MiB,
                   store fallback blob crypto, h3 signed envelope verify (v1/v2 + managed)
    tls.rs         DER SPKI extractor, 8-pin matcher, rustls-webpki chain validation with pinned
                   root as trust anchor (+ server_name/validity), default Strict pin mode
    guards.rs      SIGINT/SIGTERM flag handler (async-signal-safe) + ExitGuard RAII (drop order test)
    store.rs       DpapiSecretStore-compatible fallback store (SecureStore/<sha256(key)>.dat);
                   atomic tmp+rename 0600 writes, flock-serialized nonce (corrupt -> fail, not reset),
                   device id win- + 32 hex (36 chars)
    dto.rs         API DTOs (auth, OTP, evict, v2 catalog, resolve + FallbackConfig, feedback,
                   sessions, tunnel, account, entitlements)
    envelope.rs    envelope verify + v1/v2 payload parse + inline ServerSpec extraction
    api.rs         signed+encrypted request pipeline, 401/426/409/429, refresh, chunked C1,
                   bootstrap/ApplyBootstrap, resolve (official body rules), tunnel/*, feedback,
                   sessions, account/entitlements/logout, OTP send/verify, evict-and-login,
                   register, change-password, update-email, delete-account, subscription/active,
                   IsWindowsEligible
    xray.rs        ServerSpec, share-link parsers, RenderParsedLink/NormalizeRawConfig parity
                   (incl. preferFallback outbound swap), Linux TUN + socks inbound, routing,
                   split-tunnel rules, endpoint/SNI extraction per outbound tag
    config.rs      ★ 19 official UserSettings keys 1:1 + CLI extensions, get/set/list, normalizers,
                   DoH presets/ResolveDohConfig, location selection, recent servers,
                   TransportPreferenceStore (TTL 24h/10m/5m, node failures cap 40, network scope,
                   invalidate/clear), detect_network_key
    lifecycle.rs   ★ Sparkle appcast parse/select/Ed25519 verify, version compare, bootstrap rules,
                   heartbeat schedule + mid-session feedback rule, diagnostics report + sanitizer
    killswitch.rs  ★ Linux nftables kill switch (full IPv4 + IPv6-only mode), root check, endpoint
                   resolution, active-plan state, restore
    preflight.rs   ★ wave5: TlsDpiPreflight equivalent (minimal TLS ClientHello builder, endpoint
                   detailed probe Reachable/BlockedReset/TimedOut, parallel PrioritizeAndFilter,
                   candidate ordering, SelectReachablePreferFallback, PreflightAttemptPlan)
    failover.rs    ★ wave5: FailoverBudget (60s deadline, +45s extension, max 7), terminal error
                   classes, PickNextAutoLocation, RollbackSnapshot persistence + message,
                   CrashRecovery backoff (3 attempts)
    dns.rs         ★ wave5: Linux system DNS takeover (resolv.conf rewrite + backup/restore,
                   systemd-resolved resolvectl per-link dns/domain/revert, auto detect, none,
                   DnsGuard RAII restore-on-drop, ExtractDnsServerIPs + service DNS composition)
    watchdog.rs    ★ wave5: probe inbounds injection (dns-probe-in/probe-in dokodemo-door),
                   loopback DNS + TLS/443 route verify (6000ms), TunnelHealthMonitor stall
                   watchdog (12s/20s/2048/512/16384 defaults), 1s StatsSnapshot writer/reader
    health.rs      ★ wave5: ConnectionHistory (cooldowns 1800/7200/21600s), PingCache/HealthCache
                   (TTL 2700s + network sig invalidation), ServerScorer (weights/derived ping/
                   rank/should_switch hysteresis), auto-server exclusion helper
  tests/vectors.rs 16 wave3 offline tests
  tests/wave4.rs   13 wave4 offline tests
  tests/wave5.rs   9 wave5 offline tests (resolve body rules, fallback_configs, preferFallback
                   swap + xray -test, probe inbounds + xray -test, failover/rollback/crash,
                   DNS takeover guard, caches/scoring/filter, OTP/evict/eligibility, health/stats)
  tests/wave6.rs   11 wave6 audit-fix regression tests (TLS real chain + 2-cert bypass reject,
                   official null blob/ext key, encrypted-401 decrypt+refresh, refresh 503 vs 401,
                   store nonce lock/atomic/corrupt/device-id, CLI flags/export/killswitch rules,
                   managed raw-text envelope + schema2, killswitch/dns input validation)
  evidence/        live/resolve/update/diagnostics artifacts (wave4 + wave5)
```

## 0a. Wave7 quiet connect UX (v1.0.1, hardened v1.0.2)

Operator feedback: xray chatter flooded the terminal; a connect should just show the country
and exit IP. Changes:

- **xray output → `<state_dir>/xray.log`** (stdout+stderr redirected; created mode `0600`
  and existing log tightened to `0600`; truncated per connect, appended within the same
  connect on candidate failover as well as crash-restart/rollback; if the log cannot be
  opened connect continues with xray output discarded). `--verbose` keeps inherited
  stdout/stderr.
- **Default connect output = one summary block** after route verification (interim lines
  `starting`, `SOCKS5 inbound`, `system DNS takeover`, `route verified`, preflight/failover/
  lifecycle/feedback traces collected in memory and shown only under `--verbose`):

  ```
  ✔ connected  NL · Amsterdam · vless_reality · node 3699
    proxy   SOCKS5 127.0.0.1:1085
    exit    159.253.3.7 (Amsterdam, NL — AS30088 GTHost)
    logs    /tmp/user/1000/opencode/w7state/xray.log
    stop    Ctrl+C
  ```

  TUN mode proxy line reflects actually applied flags (e.g. `TUN popvpn0 (kill switch on,
  DNS takeover resolved)`; shows `kill switch off` / `DNS takeover off` / `DNS takeover failed`
  when applicable; live TUN needs root). Non-live/dry sources skip the exit line. `--quiet`/`-q`
  prints only the `✔ connected ...` line (with `· exit <ip>` when available) — exactly one line
  total, no `disconnected` after Ctrl+C. Default mode Ctrl+C (after cleanup) prints one line:
  `disconnected` (verbose keeps old `xray exited cleanly`). Summary transport is the actually
  verified candidate's transport (`cand_tk`), even after candidate failover. A failed connect
  prints one concise line to stderr in all modes:
  `error: unable to establish a verified encrypted route (last: <detail>)`.
- **Exit IP lookup** (`lookup_exit_ip`, best-effort ≤4 s total): SOCKS inbound uses
  `curl -fs --max-time 4 --socks5-hostname <listen> https://ipinfo.io/json`; TUN uses
  `curl -fs --max-time 4 --noproxy '*' https://ipinfo.io/json` (follows the tunnel, ignores
  env proxy); fallback `https://ipinfo.io/ip` (accepted only if the line parses as `IpAddr`,
  so HTML/garbage is rejected). Parses `ip/city/country/org`; `ip` must parse as `IpAddr`;
  `city/country/org/transport` are sanitized (ANSI escapes + control/newline stripped, length
  capped); partial parse prints ip only; missing curl/failure silently omits the line and
  never breaks connect.
- **TLS pin log line** (`[tls] SPKI pin matched + chain validated`) is now gated on verbose
  (`PinVerifier.verbose`) so default output stays clean; `--verbose` still shows it.
- **Wrapper** `pvpn` is quiet by default (auto-login silent on success, no progress echoes);
  `PVPN_VERBOSE=1` (exact value `1`) restores them; `PVPN_SOCKS` overrides the listen address;
  `logged_in` status capture avoids a pipefail/SIGPIPE false negative.
- **Tests**: `tests` in `src/main.rs` cover summary formatter (block/quiet/TUN/partial/dupe),
  ipinfo parser, CLI `--quiet`/`-q`/`--verbose`/`-v` mode parse, log-redirect truncation +
  stdout/stderr capture, sanitize (ANSI/OSC/control/newline), strict IP validation
  (HTML/garbage reject), quiet shutdown/rollback/failure-line gating, TUN proxy label, and
  0600 perms + open-failure degrade (86/86 total).

## 0. Wave6 audit-fix summary (fixes from AUDIT-sast / AUDIT-devil)

| # | fix | evidence / test |
|---|---|---|
| P0-1 | **TLS pin now does real chain validation**: rustls-webpki builds leaf→intermediate→anchor path (signatures, validity, server_name, CA) with the presented pinned cert as trust anchor; pinned root must terminate the validated path (attacker leaf + pinned-root-as-intermediate rejected). Non-strict/warn is opt-in. | `tests/wave6.rs::tls_real_chain_validates_and_two_cert_pin_bypass_rejected`; live `live-w6-*.log` lines `SPKI pin matched + chain validated: pin[2]` |
| P0-2 | **Default PinMode = Strict** (parity with official PinningEnabled=true); `--no-strict-pin` (warn) and `--no-pin` opt-in; `--strict-pin` still accepted. | `Cli::api_config`; live wave6 ran with **no pin flag** (default Strict) |
| P0-3 | **Official settings null interop**: `LastSelectedNodeId`/`OriginCountry`/`OriginCity` are `Option<String>` (load `null`, emit `null`, `config set X null` works); official blob = 19 keys in IL order; CLI extensions moved to `popvpn.cli.ext.json`; `config export --official --json` honors `--official`. | `tests/wave6.rs::config_official_null_blob_loads_and_extensions_separate`, `config_nullable_set_null_repairs_validators`, `cli_config_export_official_killswitch_rules_and_null_blob` |
| P0-4 | **Signal-safe host cleanup**: SIGINT/SIGTERM flag handler (`guards.rs`) + RAII `KillSwitchGuard`/`DnsGuard` (dns drops before ks); all fallible prep before arming KS; `?` after arming covered by Drop; connect loop exits cleanly on signal (tunnel/disconnect + guards). | `guards::tests::guard_drop_order_is_dns_then_killswitch`; live SIGINT run: `live-w6-diagnostics-tail.txt` (`SIGINT/SIGTERM received -> stopping tunnel`, `tunnel/disconnect ok`, no xray left) |
| P0-5 | **Encrypted 401 decrypt-before-classify**: 401 envelopes (`X-Payload-Enc: v1` or `{"v":1,"nonce","ct"}` body) are decrypted with response AAD before nonce/timestamp/signature vs integrity vs else classification, so refresh is actually called. | `tests/wave6.rs::encrypted_401_is_decrypted_and_refresh_is_called`; live `live-w6-401-refresh.log` (401 decrypted → `POST v1/auth/refresh` → 401 decrypted) |
| P1-6 | `refresh()` clears session only on 401 or missing refresh token (transient timeout/503/429 keep session). | `tests/wave6.rs::refresh_transient_503_keeps_session_but_401_clears_it` |
| P1-7 | Store: atomic tmp+rename 0600 writes; flock-serialized nonce (concurrent-safe); corrupt/undecryptable nonce fails instead of resetting to 0/1; device id = `win-` + 32 hex (36 chars, official format; note: changes device id/sessions vs earlier wave builds). | `tests/wave6.rs::store_nonce_locking_atomic_and_device_id_format` |
| P1-8 | CLI parsing: `--signature`/`--version` in VALUE_FLAGS; global `--version` only when bare; `update check --version X` works; `config export --official --json` honors `--official`; `killswitch rules` honors `KillSwitchEnabled=false`; help updated. | `tests/wave6.rs::cli_version_and_parsing_fixes`, `cli_config_export_official_killswitch_rules_and_null_blob` |
| P1-9 | login 409 auto-evicts **only with `--evict`**; otherwise prints device-limit info (session ids/kickout presence) and exits non-zero. | `cmd_login`; unit-covered indirectly (no live 409) |
| P1-10 | Kill switch validates iface `^[a-zA-Z0-9_.-]{1,15}$`, `vpn_ip`/`dns_allow` as IPv4 before render/apply; `normalize_dns_servers` rejects non-IP (no newline injection); CIDR prefix bounds fixed; blank DoH repair literal defaults; ValidatePreferredProtocol on fetch. | `tests/wave6.rs::killswitch_validation_and_ipv6_only_mode`, `dns_normalize_rejects_non_ip_injection`, `config_nullable_set_null_repairs_validators` |
| P1-11 | IPC: `SO_PEERCRED` uid check (euid or root), socket 0600 + dir 0700, StartTunnel validates config JSON (non-empty outbounds) before spawn, logs capped to last 150 lines, StopTunnel only kills pid whose `/proc/<pid>/comm` == `xray`. | `cmd_ipc`/`ipc_handle_line` |
| P1-12 | Managed inline-object envelope canonical uses raw JSON text (`serde_json::RawValue`, .NET `GetRawText` parity) + schema-2 structural validation for object payloads. | `tests/wave6.rs::managed_inline_object_uses_raw_json_text_and_schema2_validation` |
| P2 | xray raw-config DNS merge (keeps custom servers, appends missing marker DoH); `tlsSettings.fingerprint`; wrapper object `config`/`static_config`; diagnostics sanitizer (`Bearer:`/`ip=1.2.3.4`) + diagnostics.log capped 150; rollback route-verify + signal polled wait; failover_depth captured before `on_success` reset; `POPVPN_XRAY` documented. | `src/xray.rs`, `src/lifecycle.rs`, `src/main.rs` |

**Claim softening per AUDIT-devil §6** (kept explicit in matrix below): chunked envelope C1 =
implemented + unit/code only (no captured live chunked response); failover/rollback = unit-tested
only (rollback now route-verifies when run, still never live-triggered); preferFallback = synthetic
unit/xray -test only; 401 refresh = **now live-proven** (refresh called; old refresh token expired
→ 401 session cleared); exit IP = **now curl-captured through socks** (`151.245.213.121` via
ipinfo.io + api.ipify.org, `live-w6-exit-ip.txt`); "full parity" qualified to protocol/crypto/API/
config surface, Windows-UI-only and root-bound host features offline/unit verified.

## 1. Config system (official parity)

- **Official store key:** `popvpn.user.settings` — single JSON blob in `SecureStore` (same fallback
  AES-GCM format as Windows `DpapiSecretStore`), **PascalCase** property names, **exactly the 19
  official keys in IL order** (nullable `LastSelectedNodeId`/`OriginCountry`/`OriginCity` load
  from `null` and serialize as `null`). **CLI extensions live in a separate store key**
  `popvpn.cli.ext.json` (never inside the official blob). `config.json` remains the full CLI
  config file (precedence unchanged).
- **Config file:** `<state_dir>/config.json` (`--config FILE` or `POPVPN_CONFIG` override).
  Precedence: defaults → store key → config.json → env `POPVPN_*` → CLI flags.
- **Commands:** `config get <key>`, `config set <key> <value>`, `config list [--official] [--json]`,
  `config export [--out FILE]`, `config import <file>`, `config path`, `config reset`.
- **Defaults (exact UserSettings ctor):** `KillSwitchEnabled=true, AllowLan=true,
  ConnectionMode="auto", HasExplicitConnectionMode=false, PreferredProtocol="Auto",
  DohPrimary="8.8.8.8", DohSecondary="1.1.1.1", ThemePreference="system",
  LanguagePreference="system", AutomaticallyCheckForUpdates=true, LaunchOnStartup=true,
  StartMinimizedToTray=false, LastSelectedNodeId=null, OriginCountry/City/Lat/Lon=null,
  RecommendedProtocols=[], RecentServerIds=[].
- **Load repair / normalizers:** blank DoH → literal `8.8.8.8` / `1.1.1.1`; blank theme → `system`; blank mode →
  `auto`; `stealth ultra`→`stealth`, `fastest`/`speed`→`speed`; protocol labels/aliases → canonical
  wire (`Apex Reality`→`vless_reality`, etc.; `Auto` stays `Auto`); origin trim/upper `UK`→`GB`,
  `XX`/invalid→null.
- **ValidatePreferredProtocol:** on v2 catalog fetch (`servers` or connect auto-fetch), a stored
  `PreferredProtocol` absent from the catalog's `available_protocols` is reset to `Auto` and saved.
- **CLI extensions (NOT in official Windows 1.1.6.9 — spec §14; excluded from `--official`,
  stored under `popvpn.cli.ext.json`, `config export --official --json` honors `--official`):**
  `DohPreset`, `Mtu` (1280 default), `StatsPort` (null default), `OptimalLocationId`,
  `PreferredLocations`, `SplitTunnel{Enabled,Mode,Cidrs,Domains}`, `TunInterface` (`popvpn0`),
  `SocksListen` (`127.0.0.1:1080`), `ExcludeTransports`.

## 2. Wave5 features (new)

### 2.1 DPI preflight + `fallback_configs` + preferFallback + failover/rollback

- Resolve response `fallback_configs` parsed into typed `dto::FallbackConfig {transport_key,
  display_label, sni, config}` (string or object config tolerated). Candidate list =
  `[(transport_key, primary_config)] + fallback entries`. Each candidate rendered with
  `XrayOpts.prefer_fallback=false` and validated via `ExtractEndpointFromXrayJson`; invalid
  candidates dropped with reasons; if none valid → `All resolved transports failed validation`.
- Non-strict with >1 candidate: `preflight::order_candidates` reorders preferred (not cooling
  down) first, then other non-cooling, then cooling-down; DPI preflight
  `prioritize_and_filter(candidates, false, 2500ms)` probes each unique endpoint with a minimal
  TLS ClientHello (SNI from reality/tls settings or host), classifies `Reachable` /
  `BlockedReset` (`blocked`) / `TimedOut` (`timeout`), filters unreachable candidates (all-blocked
  keeps original list), records skipped transports + feedback outcomes and records failures in
  `TransportPreferenceStore`; `--no-preflight` / `--no-dpi-preflight` / `--preflight-timeout MS`.
- `preferFallback`: `NormalizeRawConfig` with `prefer_fallback=true` clones outbound tagged
  `fallback` → tag `proxy` in proxy slot (or index 0), removes original fallback; chosen when
  `select_reachable_prefer_fallback` finds primary endpoint unreachable and embedded fallback
  reachable (v1 config path / any config with `fallback` outbound; `--no-prefer-fallback`).
- Failover loop (live v2 auto, manual selection blocks it): budget `60 s` initial deadline,
  `+45 s` extension per failure while retries remain, max `7` route failovers, `250 ms` delay;
  terminal non-retryable 401/403/423/426/429 + `premium_required`; `PickNextAutoLocation` from
  catalog recommendation order → selectable order skipping failed locations; each candidate
  failure (spawn/probe/crash/stall) records attempt feedback (`blocked`/`timeout`), prefs
  (`TransportPreferenceState::record_node_transport_failure`), `ConnectionHistory` failure,
  ping dead + health suspect caches.
- Rollback snapshot: every verified connect saves `rollback-snapshot.json` (location, node,
  transport, dispatch token, config). When all failover attempts fail and a different previous
  snapshot exists, `AttemptRollbackToPreviousTunnelAsync` equivalent restarts xray with the
  snapshot config and prints `Could not switch to <name> — kept your previous connection.`
- `--no-failover` disables cross-location failover.

### 2.2 Linux system DNS takeover (NRPT equivalent)

- `dns.rs`: `--dns-mode {auto,resolv,resolved,none}` (default `auto` in TUN mode, `none` in socks
  mode unless explicitly set), `--dns-dry-run`.
  - `resolv`: backup `/etc/resolv.conf` → `<state_dir>/resolv.conf.bak` (original preserved),
    write managed nameservers, marker `dns-active.json`, restore original on disconnect/error.
  - `resolved`: `resolvectl dns <iface> <ips...>` + `resolvectl domain <iface> "~."` (per-link DNS
    + default-route domain ≈ NRPT namespace `"."`), `resolvectl revert <iface>` on restore;
    automatic fallback to `resolv` if resolvectl fails.
  - `auto`: `resolved` when `/run/systemd/resolve` + `resolvectl` exist, else `resolv`.
  - DNS list: `ExtractDnsServerIPs(config)` IPv4 + DoH ip1/ip2 (`compose_service_dns`), fallback
    `8.8.8.8; 1.1.1.1`.
  - `DnsGuard` RAII restores on Drop (restores even on error/early return); host boundary: only
    active while connected. nft kill switch still provides the DNS 53/853 leak guard.
  - Standalone `dns show|apply|restore [--dns-mode] [--dns-ips a,b] [--dry-run]`.
- Note: `/etc/resolv.conf` rewrite / `resolvectl` requires root; TUN mode already requires root.

### 2.3 Probes / watchdogs / route verification / caches / 1s stats

- Probe inbounds injected into runtime xray config only (not `--config-out`):
  `dns-probe-in` (udp/tcp → 8.8.8.8:53 via `dns-out`) and `probe-in` (tcp → 1.1.1.1:443 via
  `proxy`) dokodemo-door on free loopback ports, with routing rules prepended (idempotent).
- Route verification after 250 ms settle: loopback DNS probe (A query `example.com`, matches id)
  + TLS/443 probe (ClientHello → TLS record) with overall 6000 ms deadline; failure marks the
  candidate failed and moves on. `--verify-route` / `--no-verify-route` (default on for live
  v2/v1 sources, off for local/synthetic unless forced). `watchdog::verify_route` testable locally.
- Crash watchdog: monitors xray child; unexpected non-zero exit restarts with stored prepared
  config up to 3 attempts with backoff `[500,1500,3000] ms` (array values approximated; IL RVA
  data token not decodable from dump), re-verifies route; if exhausted logs `stage crashed` and
  triggers candidate/location failover. `--no-crash-watchdog`.
- Stall watchdog: `TunnelHealthMonitor` (HealthyDownBytes 2048, StallMaxDownBytes 512,
  StallMinDemandBytes 16384, StallAfter 12 s, ProbeCooldown 20 s) fed from interface counters in
  the 1 s stats thread; on stall triggers route probe; failed probe triggers failover.
- 1 s stats: stats thread writes `<state_dir>/stats.json`
  `{up_bytes,down_bytes,up_speed,down_speed,duration_seconds}` (tun sysfs counters); IPC
  `GetStats` returns `StatsUpdated`; CLI `stats [--once|--watch]`.
- Caches (`health.rs`): `ConnectionHistory` (`popvpn_conn_history`, cooldowns 1800/7200/21600 s
  for 1/2/≥3 failures, lastGood), `PingCache` (`popvpn_ping_cache`, locations/servers/dead set/
  tunnel-active, TTL 2700 s + network signature), `HealthCache` (`popvpn_health_cache`, TTL
  2700 s), `popvpn_ping_network_sig`; auto-location excludes nodes cooling down / dead / bad
  health; `ServerScorer` weights and `ShouldSwitchOptimal` hysteresis implemented and tested;
  `caches show|clear` CLI.
- Transport prefs fully: `RecordNodeTransportFailure`, `RecordFailedNode` (5 min TTL, cap 40
  persisted), `RecordNodeSuccess`, `RecentlyFailedNodeIds` (max 25, newest first),
  `IsCoolingDown`, `InvalidateForNetworkChange`, `ClearAll`; network key detection from sysfs
  (`wifi/wired/cellular/other/default`), scope `COUNTRY|network`.

### 2.4 Account / auth command parity

- `otp send <login>` → `POST v1/auth/otp/send {login}` (live validated; backend returns
  `email_masked`), `otp verify <login> <code>` → `POST v1/auth/otp/verify` + official auth save
  (token/account/refresh/has_subscription + entitlement promotion if eligible).
- `login --evict <session_id>`: on 409 device limit (with `kickout_token` + sessions) evicts the
  chosen session via `POST v1/auth/evict-and-login {kickout_token, evict_session_id, device_id,
  device_name, platform:"windows"}` and retries; without `--evict` reports session count/token
  presence. Standalone `evict-login <kickout_token> <session_id>`.
- `register --body JSON | --login EMAIL --password PW` → `POST v1/auth/register` (route constant,
  unused in Core; body pass-through).
- `entitlements` (also `account entitlements`) → `GET v1/entitlements/me` + `is_windows_eligible`
  implementing official logic (is_premium/may_connect/tier/active + allowed_platforms windows).
- `account` (show) + `account subscription` (`v1/subscription/active`) +
  `account change-password` (min 8 chars, confirmation) + `account update-email` (PATCH v1/account)
  + `account delete --confirm delete`.
- `sessions list|revoke`, `logout` (clear 5 auth keys) unchanged from wave4.
- `resolve` body official rules: `preferred_protocol` null when Auto; `strict_protocol` serialized
  only when true; `exclude_transports` null when empty; `exclude_node_ids` list (recently failed,
  max 25); origin normalized.
- Transport prefs + health caches updated on connect success/failure (verified live).

## 3. Lifecycle endpoints

| Command | Route | Live result |
|---|---|---|
| `bootstrap` | `GET v1/app/version?platform=windows&current_version=1.1.6.9` | wave4 200; server_time/network/ApplyBootstrap |
| `sessions list` | `GET v1/auth/sessions` | wave5 200: 1 session id=58027 current (spare revoke test: no spare) |
| `sessions revoke <id>` | `DELETE v1/auth/sessions/{id}` | implemented |
| `connect --dry-run` | `POST v2/connect/resolve` | wave5 200: NL/vless_reality 0 fallback; NL/stealth → `fallback_configs=1`, candidates=2, preflight reachable=2 |
| `connect --socks` (live) | resolve + tunnel/connect + feedback ok + 60s mid_session + tunnel/disconnect | wave5 all ok; route verify dns ok + tls/443 ok (2046 ms); socks exit 181.214.120.121 |
| `feedback` | `POST v2/connect/feedback` | wave4 200; wave5 auto candidate ok feedback sent on connect |
| `tunnel-connect` / `heartbeat` / `tunnel-disconnect` | v1 tunnel/* | wave4 200; wave5 live connect emitted tunnel/connect + disconnect user_action |
| `account [--entitlements]` / `entitlements` / `account subscription` | account/entitlements/subscription | wave5 200 account ..6087, entitlements is_premium=true may_connect=true allowed incl WINDOWS → eligible=true |
| `otp send` / `otp verify` / `evict-login` | v1/auth/otp/*, v1/auth/evict-and-login | `otp send` live 200 (email masked `a****i@iamzulx.com`); verify/evict offline-tested |
| `register` | v1/auth/register | implemented (pass-through; unused by Core) |
| `logout` | v1/auth/logout + clear 5 keys | implemented (not burned live to keep operator session) |
| `update check` / `verify` | Sparkle appcast | wave4 200 + Ed25519 verified true against real installer |

## 4. Kill switch + TUN on Linux

- TUN: xray `tun` inbound `popvpn0`, gateway `198.18.0.1/15`, mtu 1280, `dns=[ip1,ip2]`,
  `autoSystemRoutingTable` = PublicInternetRoutes (46) if allowLan else `0.0.0.0/0`;
  requires root. `--socks` rootless path unchanged.
- Kill switch: nftables `table inet popvpn` full fail-closed IPv4 (allow lo/tun/endpoint tcp+udp/
  DHCP/LAN subnets, block IPv6, DNS 53+853 drop) and IPv6-only mode when KillSwitchEnabled=false;
  applied at connect, restored at disconnect, active plan recorded `<state_dir>/killswitch-active.json`.
  `killswitch rules|apply|restore|status`. `/usr/sbin/nft` IS present on this box; live apply
  needs root (operator `sudo` path documented; analysis runs non-root).
- DNS takeover documented in §2.2 (requires root when active).

## 5. CLI usage (wave5 additions)

```
# new connect controls
connect ... [--no-preflight] [--preflight-timeout MS] [--no-prefer-fallback]
            [--dns-mode auto|resolv|resolved|none] [--dns-dry-run]
            [--verify-route | --no-verify-route] [--no-crash-watchdog] [--no-failover]
            [--quiet | -q | --verbose | -v]     # wave7: default summary block; quiet=1 line
# wave7: xray logs -> <state_dir>/xray.log; default output:
#   ✔ connected  NL · Amsterdam · vless_reality · node 3699
#     proxy   SOCKS5 127.0.0.1:1080
#     exit    159.253.3.7 (Amsterdam, NL — AS30088 GTHost)
#     logs    ~/.local/state/popvpn/xray.log
#     stop    Ctrl+C
# probes / caches / dns / stats
probe <host> <port> [--sni NAME] [--timeout MS] [--json]
caches show | caches clear
stats [--json] | stats --watch [--iface IFACE]
dns show | dns apply [--dns-mode MODE] [--dns-ips a,b] [--dry-run] | dns restore

# auth/account parity
otp send <login> | otp verify <login> <code>
evict-login <kickout_token> <evict_session_id>
login ... [--evict SESSION_ID]
register --body JSON | --login EMAIL --password PW
entitlements | account entitlements | account subscription
account change-password --password NEW [--current-password OLD] [--password-confirmation NEW]
account update-email EMAIL [--current-password PW]
account delete --confirm delete --account-number N
```

Env vars: same as wave4 (`POPVPN_*`).

## 6. Test / verification matrix (wave6)

| check | result |
|---|---|
| `cargo test -j2 --offline` | **86/86 passed** (29 lib unit + 8 bin unit + 16 vectors + 13 wave4 + 9 wave5 + 11 wave6) |
| `./packaging/build-dist.sh` (wave8) | OK static musl → `rust/popvpn-cli` 6,211,640 B sha256 `abec6065..328d`; dist tar sha256 `a7385533..627d9` |
| wave7 live smoke (fresh state `/tmp/.../w7state`, socks `127.0.0.1:1085`, NL vless_reality, default) | clean 5-line summary: node 3699, exit `159.253.3.7` (Amsterdam, NL — AS30088 GTHost), xray chatter in `xray.log` (10 lines), curl via socks confirms `159.253.3.7`, SIGINT → `disconnected`, rc=0, no leftover xray; evidence `evidence/live-w7-quiet.txt`, `live-w7-exit-ip.txt` |
| wave7 live `--verbose` smoke | old logs preserved: `[api]` requests/signatures, `[tls] pin[2]`, `starting ...`, `SOCKS5 inbound`, inherited xray lines, `route verified`, summary, `xray exited cleanly`; evidence `evidence/live-w7-verbose.txt` |
| wave8 live smoke (fresh state `/tmp/.../w8state`, socks `127.0.0.1:1087`, NL vless_reality) | default clean 6-line stdout (5-line summary + `disconnected`), stderr empty, exit IP == curl via socks, xray.log mode 600, SIGINT rc=0, no leftover; `--quiet` exactly 1 line/no `disconnected`; `--verbose` full logs preserved + `xray exited cleanly`; evidence `evidence/live-w8-*` |
| `--quiet` synthetic (wave7) | single `✔ connected  vless_reality` (+ no `disconnected` in v1.0.2) |
| `cargo build --release -j2` (wave6) | OK → `rust/popvpn-cli` sha256 `45dd0935..06f3` (6,080,424 B) |
| wave6 audit fixes (TLS real chain + 2-cert bypass reject, official null blob/ext key, encrypted-401 decrypt+refresh, refresh 503 vs 401, store nonce lock/atomic/corrupt/device-id, CLI flags/export/killswitch rules, managed raw-text envelope + schema2, killswitch/dns input validation, guard drop order) | 11 tests in `tests/wave6.rs` + 3 lib guard tests, all green |
| resolve body official rules (strict omit, null excludes, preferred null) | test (wave5) |
| fallback_configs typed parse/render/validate/order | test (wave5) |
| preferFallback outbound swap + `xray run -test` | test OK |
| probe inbounds injection + `xray run -test` | test OK |
| preflight probes reachable/blocked/timeout + prioritize/reorder/select fallback | lib tests + live probe |
| failover budget 60s/+45s/max7, terminal errors, pick next, rollback snapshot, crash backoff | tests (lib+wave5) |
| DNS takeover resolv/resolved/none/auto + guard Drop restore + composition | tests (lib+wave5) |
| probe route verify (UDP DNS + TCP TLS) + stall monitor + stats snapshot | tests (lib+wave5) |
| connection history cooldowns (1800/7200/21600), ping/health TTL 2700 + sig, scorer/hysteresis | tests |
| transport pref TTL 24h/10m/5m, node failures cap 40/return 25, network scope, invalidate | tests |
| OTP/evict/device-limit DTOs + IsWindowsEligible logic | test (wave5) |
| live wave5: sessions, entitlements (eligible=true), account, resolve NL, resolve NL stealth (fallback_configs=1, preflight 2 reachable), otp send, socks connect (route verified, 60s mid-session, disconnect) | evidence `live-w5-*` |
| live endpoint probe (181.214.120.121:443 reachable) | evidence `live-w5-probe-endpoint.txt` |
| offline dry-run synthetic + `xray run -test` | Configuration OK |
| previous wave4 checks (appcast/Ed25519 real installer, settings, killswitch, xray) | unchanged green |

## 7. FINAL parity matrix vs official PopVPN Windows app (1.1.6.9)

Legend: ✓ = implemented & validated (tests or live), ◐ = implemented but environment/root-bound
validation only, ✗ = genuinely Windows-only.

| Area / feature | Status | Notes |
|---|---|---|
| Crypto: h1 HMAC, AES-GCM envelope, h3 Ed25519 envelope v1/v2, 8 SPKI pins + webpki chain validation | ✓ | wave3 vectors + wave6 real-chain/2-cert-bypass test + live default-Strict chain-validated pin[2] |
| Store keys (DpapiSecretStore fallback AES-GCM) + 19-key UserSettings blob | ✓ | wave6: official nulls load/emit, extensions separate key, atomic 0600 + flock nonce, 36-char device id |
| Config file + precedence + `config` CLI | ✓ | |
| DoH presets 4 + FormatDohUrl + ResolveDohConfig + censorship fallback | ✓ | |
| Protocol/mode/origin/theme/language normalizers + interaction defaults | ✓ | |
| Catalog recommended_mode auto-follow (until HasExplicitConnectionMode) | ✓ | |
| Optimal/preferred/recommended location selection | ✓ | + history/health/auto-exclusion |
| AllowLan routing semantics (PublicInternetRoutes 46 vs 0.0.0.0/0) | ✓ | xray -test |
| xray template (tun/socks, mtu/dns/rules/trojan reject/dns-out/direct/block/stats api) | ✓ | |
| `fallback_configs` rendering + candidate validation | ✓ | live resolve raw captured wave6 `live-w6-resolve-nl-stealth-raw.json` (`fallback_configs` len=1) + tests |
| DPI preflight (TLS ClientHello, 2500ms, filter blocked/timeout, skipped lists) | ✓ | lib tests + live reachable=2 |
| preferFallback outbound swap + SelectReachablePreferFallback | ◐ (unit/synthetic only) | test + xray -test; never observed live (synthetic swap) |
| Failover 60s deadline / +45s / max 7 / next auto location / terminal errors | ◐ (unit-tested only) | unit tests; live connects succeeded on first candidate so failover loop never fired |
| Rollback to last verified snapshot | ◐ (unit-tested only) | unit test + code path; now route-verifies + polls signal; never live-triggered |
| Bootstrap version/426/server_time/prefer flags + chunked envelope C1 | ◐ (code/unit only) | wave4; C1 has 0 unit tests and was never served live (bootstrap flags false) — treat as implemented, unverified live |
| Heartbeat 120s + mid-session feedback 60s + tunnel connect/disconnect telemetry | ✓ (mid-session + disconnect live; 120s auto-heartbeat not fired live) | wave5 + wave6 live socks (mid_session ok at +60s, SIGINT → disconnect user_action) |
| Feedback outcomes + prefs/history update | ✓ | live + tests |
| IPv6 leak block always while connected (IPv6-only mode when KS off) | ✓ | nft golden + xray ::/0 rule |
| Full kill switch WFP matrix → nftables (root) | ◐ | ruleset golden-tested; live needs root (`nft` present) |
| TUN/wintun adapter → Linux tun popvpn0 (root) | ◐ | config xray-tested; live needs root/CAP_NET_ADMIN |
| System DNS takeover (NRPT → resolv.conf/resolvectl) + restore/leak guard | ◐ | implemented + tests; live host apply needs root |
| Route verification probes (dns-probe-in/probe-in) + 6000ms | ✓ | live verified wave5 (2046ms) and wave6 (2073ms, `live-w6-connect-socks.log`) |
| Stall watchdog (TunnelHealthMonitor) + probe cooldown | ✓ | state machine tests; wired to 1s stats thread |
| Crash recovery xray (3 backoff attempts) | ✓ | logic tests + wired (backoff values approximate) |
| Stats broadcast 1s (StatsSnapshot JSON + IPC GetStats) | ✓ | stats file + IPC; basic |
| ConnectionHistory cooldowns / LastGood | ✓ | tests + live persisted |
| Ping/health caches (TTL 2700s, network sig invalidation) + dead set | ✓ | tests; probing itself is basic (not full ICMP engine) |
| ServerScorer weights + hysteresis + DerivedPing | ✓ | implemented per IL weights; formula approximations noted |
| TransportPreferenceStore (24h/10m/5m, node failures, network scope) | ✓ | tests + live |
| Resolve request field rules (strict only true, null excludes, preferred null) | ✓ | live accepted + tests |
| Auth login/refresh/logout/sessions/revoke | ✓ | wave4 live login/sessions; wave6 live 401→decrypt→refresh called (`live-w6-401-refresh.log`); revoke code untested live |
| OTP send/verify | ✓ | send live 200; verify flow tested offline |
| 409 device-limit evict-and-login flow | ◐ (not live) | 409 parse/test; now auto-evicts only with `--evict`; live needs second device session |
| Register route | ✓ | pass-through (unused in Core) |
| Account/entitlements/subscription + IsWindowsEligible | ✓ | live entitlements eligible=true |
| Account change-password/update-email/delete | ✓ | implemented (routes per spec) |
| Sparkle appcast parse/select/Ed25519 verify + update loop rules | ✓ | real installer verified true |
| Diagnostics report + redaction + export | ✓ | wave4 tests; wave6 sanitizer tightened (`Bearer:`/`ip=`) and log capped 150 |
| IPC PopVPN_Control ↔ unix socket line-JSON | ◐ (offline only) | wave6: SO_PEERCRED uid check, socket 0600/dir 0700, config validation before spawn, 150-line logs cap, xray-only StopTunnel; no live client test |
| Single instance / tray / theme / language UI / startup registry | ✗ | WinUI/tray/registry Windows-only; values persisted in settings |
| WFP kernel filters / Wintun driver / WinRT | ✗ | mapped to nftables + tun (root-bound on Linux) |
| Split tunneling / MTU override / custom DoH / stats port | ✓ (CLI ext) | NOT in Windows 1.1.6.9 (spec §14), kept out of official export |

**Remaining root/live-only items (documented, not code gaps):** live TUN + nft `--apply`/`--restore`
with sudo; live resolv.conf/resolvectl takeover; 409 evict flow against a real second device;
`sessions revoke` on a spare session; logout live burn of operator session.

## 8. Live validation summary wave5 (≤15 API requests; used 12)

All direct ID egress, `--strict-pin` (pin[2] ISRG Root X2 each time), state dir `rust/state`.

1. (smoke) `entitlements` (200)
2. `sessions list` → 1 session id=58027 current → no spare session to revoke
3. `entitlements` → is_premium=true may_connect=true allowed incl WINDOWS/LINUX → eligible=true
4. `account` → ..6087 email akamai@… verified; promo expires 2027-06-18
5. `connect --dry-run --location NL --protocol vless_reality` → resolve 200 node 2963, fallback_configs=0
6. `connect --dry-run --location NL --mode stealth` → resolve 200 fallback_configs=1, candidates=2; preflight probed 2 endpoints reachable=2 (skip lists empty)
7. `otp send akamai@…` → 200 email_masked `a****i@iamzulx.com`
8. `connect --socks 127.0.0.1:10850 --location NL --protocol vless_reality` → resolve 200 + route verified (dns ok; tls/443 ok 2046ms) + socks exit 181.214.120.121 + tunnel/connect + feedback ok + 60s mid-session feedback ok + tunnel/disconnect user_action + clean xray exit (5 API reqs)

Plus non-API: `probe 181.214.120.121 443` → reachable true;
`probe 127.0.0.1 1` → blocked; `dns show` detected_mode=resolved (`/etc/resolv.conf` systemd stub);
`dns apply --dry-run` actions recorded.

## 8b. Live validation wave6 (audit-fix wave; 11 API requests used, ≤15 budget)

Run with **default pin mode (Strict, no `--strict-pin` flag)**, direct ID egress, binary sha
`45dd0935…06f3`; every evidence file post-dates the wave6 release build (built 2026-12-20T07:30Z).

| # | request | result | evidence |
|---|---|---|---|
| 1 | (old pre-wave6 state, stale token) `servers` | 401 (106 B encrypted) → decrypted 30 B → classified **else** → `POST v1/auth/refresh` (2) → 401 (150 B encrypted) → decrypted 64 B "Invalid or expired refresh token" → session cleared | `live-w6-401-refresh.log` |
| 3 | fresh `login` (new 36-char device id `win-…81a251`) | 200, acct …6087, token last6 `4f5d7e`, refresh `ps/jb5`, pin chain validated pin[2] | `live-w6-login.log` |
| 4 | `servers --json` | 200 (28,150 B), client_country ID, tier moderate, pin[2] chain validated | `live-w6-servers.json` (+`.meta/.err`) |
| 5 | `connect --dry-run --location NL --mode stealth` + `POPVPN_DUMP_RESOLVE_RAW` | resolve 200 (1262 B), `fallback_configs` len **1**, preflight reachable=2; raw response captured | `live-w6-resolve-nl-stealth-raw.json`, `.log`, `.meta` |
| 6-10 | `connect --socks 127.0.0.1:10851 --location NL --protocol vless_reality` (lifecycle on) | resolve 200 (node 2988) + route verified `dns ok; tls/443 ok (2073 ms)` + tunnel/connect + feedback ok + 60s mid-session feedback ok + **curl through socks exit IP `151.245.213.121`** (ipinfo.io + api.ipify.org) + SIGINT → clean tunnel/disconnect `user_action` + xray exited cleanly, no xray left | `live-w6-connect-socks.log`, `live-w6-exit-ip.txt`, `live-w6-diagnostics-tail.txt` |
| — | offline `update verify PopVPN-Setup-arm64.exe --appcast … --arch arm64` | `verified: true`, sha match `af388737…f0d4`, size 84077103 | `live-w6-update-verify.txt` |
| — | offline `config export --official --json` | 19 official keys, nullable keys emit `null` (`LastSelectedNodeId:null`, `OriginCity:null`), no extensions | `live-w6-config-export-official.log` |
| 11 | independent re-verify on wave6 binary `servers --json` (default strict pin) | 200 (27,998 B), 470 locations, client_country ID, tier moderate, `SPKI pin matched + chain validated: pin[2]` | `live-w6-verify-servers.log` / `.json` / `.meta` |

**Note:** device id format changed to official 36-char `win-`+32 hex → sessions from wave5 builds
(old `win-…` 20-char id) are no longer the same device; wave5 live token became 401 and refresh
token expired, so wave6 did a fresh login (created a new device session).

## 9. Caveats / anomalies

1. Live `fallback_configs` entry had no distinct `transport_key` (both candidates show
   `vless_reality`); fallback config still rendered/validated/preflighted as second candidate.
2. `OtpSendResponse` live backend field is `email_masked` (not `masked_email`) — tolerated.
3. Crash-recovery backoff array values were not decodable from IL field RVA; conservative
   `[500,1500,3000] ms` with max 3 attempts (spec count/behaviour exact).
4. `ServerScorer` weighting constants exact; the internal linear score normalization is an
   approximation (Rank/RttFor opaque IL lambdas); ordering/hysteresis behaviours tested.
5. Backend `v1/app/version` still lags appcast (1.1.5 vs 1.1.6 build9) — unchanged anomaly.
6. `sessions` DTO platform/last_used_at null — unchanged.
7. `killswitch` live apply & TUN live run require root; `/usr/sbin/nft` present on box.
8. Wave6: `preferFallback`, cross-location failover, rollback and chunked envelope remain
   unit/synthetic-only (never triggered live). 409 `--evict` flow not exercised live.
9. Wave6: IPC peer-cred/0600/validation changes are offline-verified only (no live IPC client).
10. Wave6 live socks exit IP was `151.245.213.121` (not the same as earlier wave5 observed
    `181.214.120.121`; exit egress varies per session/node). Curl output saved with timestamps.
