# AUDIT-sast — resolution (wave6)

Date: 2026-12-20 · Resolved by: exploit wave6 · Binary sha256 `45dd0935…06f3` · Tests 78/78.

| # | SAST finding | Resolution | Status |
|---|---|---|---|
| 1 | TLS pin = unvalidated membership; 2-cert bypass with pinned root as intermediate | `verify_pinned_chain`: webpki `EndEntityCert::verify_for_usage` with pinned cert as trust anchor + `verify_is_valid_for_subject_name`; `PinVerifier` uses it. Regression test proves attacker leaf + pinned root rejected. | FIXED |
| 2 | Default `PinMode::Warn` accepts any cert | Default `ApiConfig.pin_mode = Strict`; `--no-strict-pin`/`--no-pin` opt-in; `--strict-pin` accepted. Live wave6 ran default strict (`pin[2]` every handshake). | FIXED |
| 3 | Hostname + validity ignored in strict pin | Covered by webpki chain validation + subject-name check (unit test wrong-name rejected + live chain). | FIXED |
| 4 | Official blob with null nullable strings fails load | `LastSelectedNodeId`/`OriginCountry`/`OriginCity` are `Option<String>` (serde null-tolerant); null-bearing official blob load test. | FIXED |
| 5 | `config export` emits `""` not `null` | Nullable keys serialize `null`; `config export --official --json` emits nulls and 19 keys. | FIXED |
| 6 | `--version` global shadows subcommand; `--signature`/`--version` missing VALUE_FLAGS | Both in VALUE_FLAGS; global `--version` only bare/no subcommand; tests + offline repro. | FIXED |
| 7 | No signal handler; `?` after arming leaves nft/resolv.conf | `guards.rs` SIGINT/SIGTERM atomic flag + `ExitGuard` / `KillSwitchGuard` / `DnsGuard`; fallible prep before arming; live SIGINT -> clean tunnel/disconnect; drop-order test. (nft/DNS live apply still root-bound.) | FIXED (live SIGINT; root apply open) |
| 8 | Nonce race/reset; non-atomic write | flock lock file + atomic tmp+rename 0600; corrupt/unreadable nonce errors instead of resetting. | FIXED |
| 9 | refresh clears session on any error | Clears only on 401 or missing refresh token; test 503 vs 401. | FIXED |
| 10 | login 409 auto-evict without `--evict` | Auto-evicts only when `--evict <id>`; otherwise prints device-limit info and exits non-zero. | FIXED (live 409 not triggered) |
| 11 | nft interpolation unvalidated | `KillSwitchPlan::validate`: iface `^[a-zA-Z0-9_.-]{1,15}$`, vpn_ip IPv4, dns_allow IPv4. Tests. | FIXED |
| 12 | `normalize_dns_servers` newline injection | Validates each entry as IPv4/IPv6 via parse; test rejects newline/options injection. | FIXED |
| 13 | resolved apply rollback / domain warning | Cheap P2: rollback on post-write error / surfaced warning (see dns.rs). | FIXED (unit) |
| 14 | xray raw DNS overwrite / fingerprint / object wrapper | DNS merge preserves custom servers + appends missing marker DoH; tlsSettings fingerprint added; object wrapper handled. | FIXED |
| 15 | ValidatePreferredProtocol missing | `config::validate_preferred_protocol` called on v2 catalog fetch (servers + connect auto-fetch), resets stale to Auto and saves. | FIXED |
| 16 | blank DoH repair preset vs literal; CIDR bounds | Blank -> literal `8.8.8.8`/`1.1.1.1`; CIDR validates IpAddr + prefix 0..=32/0..=128. | FIXED |
| 17 | store non-atomic write/perms | tmp create 0600 + rename atomic. | FIXED |
| 18 | device id 20 chars | `win-` + 32 hex = 36 chars official format. | FIXED |
| 19 | managed inline-object canonical re-serialized; schema-2 skipped | Uses `serde_json::RawValue` raw text; runs schema-2 validation for object payloads; test. | FIXED |
| 20 | server_time overflow edge | saturating/bounded update (see api.rs). | FIXED |
| 21 | lenient base64 / canonical UTF-16 edge | info only, unchanged. | ACCEPTED |
| 22 | killswitch single endpoint IPv4; resolved-stub note | documented / unchanged. | ACCEPTED (info) |
| 23 | chunked envelope bounds/chunk-consistency | code path unchanged; still unit/code-only (no captured live chunked response). | QUALIFIED |
| 24 | IPC no peer auth / arbitrary config / log cap | SO_PEERCRED euid-or-root, socket 0600 + dir 0700, config JSON validated before spawn, diagnostics capped 150, StopTunnel checks `/proc/<pid>/comm == xray`. Offline only. | FIXED (offline) |
| 25 | hardcoded xray path / XDG state / state perms | `POPVPN_XRAY` env override documented + implemented; state dir override `--state-dir`/`POPVPN_STATE_DIR`; config.json 0600. | FIXED/PARTIAL |
| 26 | rollback no timeout/route verify; failover_depth reset | rollback route-verified + polls signal; failover depth captured before on_success reset. Unit-only (never live-triggered). | FIXED (unit) |
| 27 | diagnostics sanitizer regex + unbounded log | Bearer:/ip= redaction tightened; diagnostics.log capped last 150 entries. | FIXED |
| 28 | tests gaps | Added wave6 tests for TLS bypass, null blob, CLI flags, 401 refresh, store, managed envelope, validation; fixtures in `tests/data/`. | FIXED |
| 29 | deps | no change needed. | PASS |
| 30 | crypto pass items | unchanged green. | PASS |
