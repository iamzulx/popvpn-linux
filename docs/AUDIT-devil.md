# AUDIT-devil — independent falsification audit of "popvpn-cli = full parity with official PopVPN Windows 1.1.6.9 on Linux x86_64"

**Date:** 2026-12-20T14:12+07:00 · **Agent:** devil · **Scope:** re-audit of rebuild claim before report/cleanup
**Method:** evidence->claim mapping · spec-vs-code spot audit (12 highest-risk items) · offline release-binary
checks · `cargo test -j2` re-run · 8 live requests (fresh state dir, release binary) · test tautology read.

**Binary:** `rust/popvpn-cli` = 5,923,512 B, sha256 `2837c8a86a13519dbbf1429d00a92bd7c441476849ee76146044c05b2b33f5c3` — **matches README/STATE** ✓
**Tests:** `cargo test -j2 --offline` re-run → **64/64** (26 lib + 16 vectors + 13 wave4 + 9 wave5) ✓
**Overall verdict:** **parity claim survives for core crypto/API/login/servers/resolve/config/CLI — WEAKENED (not killed) on 3 concrete drifts + several ✓ overclaims.**

---

## 1. Verdict table

| area | claim | verdict | evidence | severity |
|---|---|---|---|---|
| Build / tests / sha | sha 2837c8a8.. = release; 64/64 | **SURVIVES** | sha256sum re-run match; cargo test re-run 26+16+13+9=64 | — |
| Crypto core: h1 HMAC, canonical query, AES-GCM req/resp AAD, h3 envelope canonical, KDF, 8 pins + anchor | byte-exact from popcore RE | **SURVIVES** | code matches spec §1/§2; real RE vectors (h1 `47a1..5577`, h5 `ZWeGoGij..529b`, KDF keys, ISRG Root X2 cert -> pin[1]); live envelopes verify (28,230 B catalog, 472 loc) + live 200s | low (see drifts) |
| SPKI pin verifier vs official `ValidateServerCertificate` | 8-pin chain match + anchor | **WEAKENED** | live `pin[2]` (1-based display of pin[1] anchor) on every handshake ✓, but verifier does **not** build/validate X.509 chain or hostname (official requires chain build); `anchor_check()` not called; accepts any cert whose SPKI ∈ pins (needs pinned private key, so security ≈ equal) | low |
| Managed envelope fallback (non-string payload canonical) | raw JSON text canonical | **DRIFT** | `crypto::verify_signed_envelope_managed` uses `serde_json::to_vec(payload_val)` (key-sorted) instead of `JsonElement.GetRawText()`; only managed fallback path (native string payload used live) | low |
| UserSettings 19-key blob 1:1 | exact defaults / null serialized / load official blob | **DRIFT (real bug)** | (a) `LastSelectedNodeId`/`OriginCountry`/`OriginCity` are `String`, serialize `""` not `null`; (b) **crafted official blob with those fields `null` fails**: `popvpn-cli --state-dir D config get ConnectionMode` → rc=1 `error: merge settings: invalid type: null, expected a string`; (c) blob stores 9 CLI-extension keys inside `popvpn.user.settings` | **medium** |
| Config CLI export --official | extensions excluded from `--official` export | **DRIFT (minor)** | `config export --official --json` (code: `if --json || --full { to_value() }`) ignores `--official` → 28 keys incl `DohPreset`/`ExcludeTransports`; without `--json` gives 19 | low |
| DoH presets + FormatDohUrl + ResolveDohConfig fallback | append 1.1.1.1 for Google-only, 8.8.8.8 for CF-only | **MATCH** | `config.rs::resolve_doh_config` matches spec §5 hosts lists; test `doh_resolve_config_fallback`; live tun DNS `[8.8.8.8,1.1.1.1]`; dead reversed `DEFAULT_DOH_PRIMARY/SECONDARY` constants (unused) | low |
| Mode mapping auto/stealth/speed | stealth ultra→stealth, fastest→speed, else auto | **MATCH** | `config.rs::normalize_mode` = spec §2/§8.5; live resolve sends `mode=auto` | — |
| Resolve body fields | preferred null when Auto, strict only when true, exclude null when empty, origin normalized | **MATCH** | `api.rs::build_resolve_connect_body` = spec §8.6.3; live resolve 200 (fresh state, 1218 B); note `node_id` always serialized `null` (spec says omitted/null; accepted live) | — |
| AllowLan routing PublicInternetRoutes 46 vs 0.0.0.0/0; FirewallLanSubnets | exact official CIDRs | **MATCH** (routes) / low drift | IL strings vs code = **46/46 exact equal**, FullTunnelRoutes IL = single `0.0.0.0/0`, FirewallLanSubnets 5/5 exact; live cfg 46 CIDRs; minor: `build_config_from_server` adds extra `direct` LAN rule when allow_lan=true (not in official 4-rule list; dead since LAN excluded from routes) | low |
| Kill switch WFP matrix → nftables | full IPv4 + IPv6-only when KillSwitchEnabled=false | **WEAKENED** | golden matches intent (§8.1): lo/tun/endpoint tcp+udp/DHCP/LAN/block IPv6/DNS 53+853, policy drop. Drifts: standalone `killswitch rules` **ignores KillSwitchEnabled=false** (`from_settings` hardcodes `full_kill_switch:true`; only TUN connect overrides); LAN accept before DNS-drop differs WFP weight (DNS-block 12 > LAN 11); endpoint resolves single IPv4 only; root apply unverified (host boundary) | low-med |
| Heartbeat 120s / mid-session 60s / disconnect user_action | schedule + mid-session payload | **MATCH (code+partial live)** | constants/code = spec §8.6; **live**: diag timestamps 1797749217 connect → 1797749277 mid_session (+60s) → disconnect `user_action` ✓; auto 120s heartbeat never fired live (session 69s; only manual `heartbeat --once`) | low |
| Chunked envelope C1 (chunk_size 6144, 410 retry, gzip, sha256) | "✓ wave4" | **OVERCLAIM (code-only)** | `api.rs` matches spec/NOTES C1 (chunk0 validate, snapshot escape, 410 restart<=2, 4MiB, sha256 reassembled) but **0 tests** (no test in tests/ or src) and never live (bootstrap flags false); README marks ✓ | low-med |
| Failover 60s/+45s/max7, rollback, preferFallback swap | "✓ unit tests + live loop code path" | **OVERCLAIM (unit only)** | constants match spec; wave5 test asserts implementation's own constants (self-referential); live run succeeded first candidate → failover never triggered; no live `fallback` outbound / preferFallback swap; `rollback-snapshot.json` exists but rollback path never executed | med (claim strength) |
| 401 classify + re-sign + refresh | "401 classify+re-sign+refresh" | **DRIFT / LIVE BUG** | live 401 on encrypted route returned encrypted envelope `{"v":1,"nonce":"...","ct":"..."}`; classifier does `.contains("nonce")` on raw body → **always RetrySigning**, 3× `resolve 401`, **no `POST v1/auth/refresh` at all**, then error; refresh path never live tested | **medium-high** (claim) |
| Fresh clean-state end-to-end (release binary) | login→servers→resolve works | **SURVIVES** | fresh temp state dir: login 200 (acct ..6087, 442 B), servers 200 (28,230 B, 472 loc, ID/moderate), bootstrap 200 (latest 1.1.5 anomaly reproduces), resolve NL 200 (node 2963, 1218 B), xray `-test` OK, logout 200; `pin[2]` every handshake ✓ | — |
| Live lifecycle evidence (wave4/wave5) | all 200 + socks exit + route verify | **WEAKENED** | see §2: missing curl/exit-IP capture, identical stealth/nl cfg files, no `fallback_configs=1` field in evidence, no HTTP status in several files, dns/probe-blocked no files, wave5 evidence pre-dates 13:51 release build | med (evidence) |
| Test tautology | vectors real? | **MIXED** | wave3 vectors real RE evidence (h1/h5/KDF/ISRG cert); wave4/wave5 mostly self-generated synthetic fixtures/constants (no captured API 401/fallback/envelope vector); `settings_defaults_match_official_ctor` omits nullable-string fields so null drift untested | med |

---

## 2. Evidence audit (claim -> file)

**SHA/commands:** `rust/popvpn-cli` sha = `2837c8a8..f5c3` ✓ matches STATE/BOARD/NOTES. `commands.log` contains summary entries for wave4/5 commands (no raw request lines; timestamps mix +07/+08; summary-only, acceptable but weak).

**WAVE4 (10 reqs):** all 10 map to files in `rust/evidence/`:
`live-w4-bootstrap.txt` (pin + server_time/network/ID/moderate/auto/latest 1.1.5) ✓ · `live-w4-sessions.txt` (1 session id 58027) ✓ · `live-w4-resolve.log` (canonical, `<- 200`, 1218 B, cfg) ✓ · `live-w4-feedback.txt` (ok:true, sent body; no HTTP status line) ✓weak · `live-w4-tunnel-connect.txt` ✓weak · `live-w4-heartbeat.txt` ✓weak · `live-w4-tunnel-disconnect.txt` ✓weak · `live-w4-account.txt` (account + entitlements; two GETs indistinguishable in file) ✓ · `live-w4-update-check.txt` (12 items, 1.1.6/9) ✓weak · `live-w4-update-verify.txt` (verified true, sha match) ✓ re-ran ✓.
Gaps: wave4 JSON files carry app-level `ok:true` but no HTTP status/bytes; bootstrap/account files lack request echo (fine, content plausible/consistent).

**WAVE5 (12 reqs):**
- `live-w5-entitlements.txt`, `live-w5-account.txt`, `live-w5-sessions.txt`, `live-w5-otp-send.txt` — present, pin + content consistent ✓ (claim of 2 entitlements calls shows 1 file).
- `live-w5-resolve-nl.log` — pin + config, **no `<- 200` status line** (verbose off); last-resolve.json later overwritten (fallback_configs 0) → status inferred ✓weak.
- `live-w5-resolve-nl-stealth.log` — pin + `preflight reachable=2` + `candidates=2` + order (both same endpoint) ✓; **`fallback_configs=1` never appears in the file**; `live-w5-cfg-nl.json` and `live-w5-cfg-nl-stealth.json` are **byte-identical (md5 e460921a..)** → fallback candidate produced same config, no fallback outbound. **WEAK.**
- `live-w5-connect-socks.log` + `live-w5-diagnostics-tail.txt` — route verify `dns ok; tls/443 ok 2046ms` ✓ (diag); mid_session +60s ✓ (diag); disconnect user_action ✓; **socks exit `181.214.120.121` NOT captured** (log stops at ipify connection accepted; the IP = node IP from resolve config, no curl/ipinfo response saved) — **WEAK**; candidate `feedback ok` line not in diag tail (only mid_session); tunnel/connect app-level only.
- `live-w5-probe-endpoint.txt` present (reachable) ✓; **no file** for probe 127.0.0.1:1 blocked, `dns show` detected_mode=resolved, `dns apply --dry-run` (note-only — text claims no artifact).
- All wave5 live evidence timestamps 13:46–13:48, **release binary built 13:51:50** → release sha was not the binary that produced wave5 live evidence (rebuilt after edits? binary sha matches source built at 13:51). Our audit re-ran release binary for login/servers/bootstrap/resolve/logout ✓ (see §3), so login/servers/resolve claim on release binary is now independently backed; tunnel/heartbeat still only pre-release evidence.

---

## 3. Offline + live checks run by devil

**Offline (release binary):**
- `config list --official --json` → exactly 19 official keys ✓; defaults match spec except nullable strings `LastSelectedNodeId/OriginCountry/OriginCity = ""` (spec: null).
- `config export --official --json` → 28 keys (bug: `--json` overrides `--official`); without `--json` → 19 keys.
- `update verify PopVPN-Setup-arm64.exe --appcast recon/osint/appcast.xml --arch arm64 --current-version 1.1.6.9 --json` → `verified:true`, `appcast_url_sha_match:true`, sha `af388737..f0d4`, size 84077103 ✓ (Ed25519 verifies real 84 MB installer).
- `killswitch rules` (default / AllowLan=false) → full IPv4 ruleset as expected; **after `config set KillSwitchEnabled false`, `killswitch rules` still emits full kill switch** (policy drop) — drift vs IPv6-only-mode claim for standalone command.
- `--help` banner prints **"wave4 — full config surface parity"** (cosmetic stale; CLI contains wave5 commands).
- `cargo test -j2 --offline` → 64/64 ✓.
- Crafted official-style `popvpn.user.settings` blob (AES-GCM fallback format; decryption with `SHA256("PopVPN_CrossPlatform_Test_Seed_2026")` worked = store format ✓) with null values → **all config commands fail** `merge settings: invalid type: null, expected a string`.
- No `popvpn.user.settings` blob exists in `rust/state` (state used env/CLI config only), so live path never exercised official-blob null parsing.

**Live (8 HTTP requests total, direct ID, `--strict-pin`, release binary, fresh temp state dir; deleted after):**
1. `login --email · --password · --json` → 200 (442 B), pin[2], acct ..6087, token ..f4f162 — **fresh clean-state login works** ✓ (device_id derived same as existing: win-..9831eb).
2. `servers --json` → 200 (28,230 B), pin[2], **472 locations**, client_country ID, optimal VN, censorship moderate ✓.
3. `bootstrap --json` → 200 (946 B), pin[2], update_available=false latest=1.1.5 force_update=false, network {ID, moderate, auto, prefer flags false} — anomaly reproduces ✓.
4. `connect --dry-run --location NL --protocol vless_reality` → 200 (1218 B), pin[2], node 2963, addr 181.214.120.121, 46 routes, 4 rules, tun dns [8.8.8.8,1.1.1.1]; `xray run -test` → **Configuration OK** ✓.
5. `logout --json` → 200 logged_out:true ✓.
6–8. `connect --socks` copy of `rust/state` → **3× 401 on `v2/connect/resolve`**, pin[2], nonce 26/27/28, no refresh call, error. Cause: 401 body is encrypted envelope containing `"nonce"` → classifier sees "nonce" → RetrySigning loop. Note: existing `rust/state` token is now 401 (fresh login+logout on same deterministic device_id likely replaced/revoked shared session) — **operational note for cleanup: rust/state session is stale; creds re-login needed if live re-test desired.**

---

## 4. Spec-vs-code spot audit summary (12 items)

1. HMAC canonical query (crypto.rs §CanonicalQuery) — MATCH: unescape (+ stays +), RFC3986 escape uppercase, stable sort by key, empty query ""; drift only non-BMP ordinal (ASCII queries unaffected).
2. AES-GCM AAD req/resp (crypto.rs request_aad/response_aad + api.rs 2xx decrypt) — MATCH: `v1|req|METHOD|path|reqId`; `v1|resp|...|reqId[|comp_lower]`; unsupported comp errors; reqId mismatch error; plaintext 4 MiB; missing `X-Payload-Enc` on 2xx = protocol violation.
3. h3 envelope canonical + payload b64 sha256 (crypto.rs verify_signed_envelope) — MATCH native path (schema default 1/1|2, version>last, issued_at number, sig 64B, `v{s}|{ver}|{iat}|sha256hex(payload_b64_utf8)`, schema2 structural); managed non-string payload DRIFT (re-serialized JSON vs raw text) — low.
4. SPKI pin check (tls.rs) — chain SPKI hash ∈ 8 pins + live pin[1] verified; missing chain build/hostname validation, no anchor_check call — low drift.
5. AllowLan routes — MATCH exact (46 CIDRs = IL; FullTunnel = `0.0.0.0/0`; FirewallLanSubnets = 5/5); RenderParsedLink extra LAN rule — low drift.
6. Kill switch (killswitch.rs) — mostly MATCH (§8.1 matrix); standalone rules ignores KillSwitchEnabled; LAN-before-DNS weight nuance; endpoint single-IP — low-med drift; root apply untested.
7. DoH fallback append (config.rs) — MATCH spec §5.
8. mode mapping (config.rs normalize_mode) — MATCH.
9. resolve body (api.rs build_resolve_connect_body) — MATCH (live accepted).
10. heartbeat/mid-session/disconnect (lifecycle.rs + main.rs) — MATCH spec; live mid-session +60s proven; auto heartbeat 120s not live.
11. chunked envelope sha256 (api.rs) — MATCH spec C1 code; untested + not live → weaken ✓.
12. failover 60/45/7 (failover.rs) — MATCH constants/spec text; tests self-derived; never live-triggered.

---

## 5. Tests tautology spot-check

- `tests/vectors.rs`: **real RE evidence** for KDF (raw T2 values), h1 vector, h5 exact ct/nonce, ISRG Root X2 real cert → pin[1]. Ed25519 envelope tests use self-generated key (no captured server envelope) — canonical only proven live via real envelope 200s.
- `tests/wave4.rs` / `wave5.rs`: mostly **self-generated** (synthetic JSON/configs; constants asserted equal implementation's own constants — 60/45/7, TTLs, coin; killswitch golden strings generated from code; fallback/failover/config tests). No captured API response vectors for fallback_configs, fallback outbound (`preferFallback`), 401, chunked chunks, or official `popvpn.user.settings` blob (hence null drift missed). `settings_defaults_match_official_ctor` does **not** assert `LastSelectedNodeId`/`OriginCountry`/`OriginCity` values.
- Verdict: wave3 vectors trustworthy; wave4/wave5 = behavioral consistency tests, not parity proof. Fine as regression tests — do not cite them as "validated against official".

---

## 6. Claims to soften for final report

1. "full parity with official Windows 1.1.6.9" → **"full parity for protocol/crypto/API/config surface; Windows-UI-only and root-bound host features verified offline; X features code/unit-tested only"**. Explicit untested-live list: chunked envelope, preferFallback swap, failover/rollback, 401 refresh, sessions revoke, 409 evict live, TUN/nft/DNS apply, auto 120s heartbeat.
2. "Official 19-key UserSettings 1:1 / exact defaults / null values serialized" → **null-string drift breaks loading an official Windows blob** (`invalid type: null, expected a string`); defaults serialize `""` for `LastSelectedNodeId/OriginCountry/OriginCity`; CLI extensions written into same blob; fix fields to `Option<String>` (serialize null) with null-tolerant deserialize.
3. "401 classify + re-sign + refresh" → **re-sign only**; encrypted 401 envelope misclassified as RetrySigning (contains `"nonce"`), refresh never called; fix: decrypt 401 envelope before classification (or classify on decrypted `message`), only then apply RetrySigning/RefreshAndRetry.
4. "socks exit 181.214.120.121 / tunnel+feedback ok" → route verify + mid-session proven; exit IP value not captured in evidence (equals node IP); candidate `feedback ok` not logged; if report cites exit IP, cite as "node endpoint/exit (observed via node config, no curl capture)" or re-run once and save curl output.
5. "fallback_configs=1 live / preferFallback ✓" → `fallback_configs=1` not in evidence; stealth/nl config files byte-identical; preferFallback swap only synthetic unit test.
6. "chunked envelope ✓" → implemented per C1, **zero tests + never live** (bootstrap flags false).
7. "failover 60/45/7 + rollback ✓" → constants/spec + unit tests; never exercised live (first candidate succeeded).
8. "kill switch IPv6-only when KillSwitchEnabled=false" → honored in TUN connect path, ignored by standalone `killswitch rules` (hardcodes full); minor LAN/DNS ordering delta; root apply unrun.
9. "wave5 live 12 requests all 200" → files for some requests lack HTTP status; evidence generated 13:46 pre-release binary (13:51); **release binary now re-verified by audit for login/servers/bootstrap/resolve/logout** (8 reqs, fresh state).
10. "config export --official excludes extensions" → only without `--json`; `--json` overrides `--official` (28 keys). Minor fix.
11. `--help` banner "wave4" → cosmetic stale text.

---

## 7. Falsifying tests for the parity claim

1. **Official-blob null test (RAN → FAILED):** write `popvpn.user.settings` (fallback AES-GCM blob) with official null defaults `{"LastSelectedNodeId":null,"OriginCountry":null,"OriginCity":null,...}` → `popvpn-cli --state-dir D config get ConnectionMode` → rc=1 `error: merge settings: invalid type: null, expected a string`. Kills "1:1 official settings blob" until fixed.
2. **401 refresh test (RAN → FAILED):** authenticated call with invalid/expired token → server returns encrypted 401 envelope; expected `POST v1/auth/refresh` then retry; observed 3× `resolve` 401 (nonce 26/27/28), **0 refresh calls**, error. Kills "401 refresh" claim until fixed.
   *(Unrun falsifiers, blocked by host/cost: live `--chunked` envelope with `prefer_chunked_envelope=true`; root `connect --tun` + `killswitch apply/restore` + `dns apply` clean restore; live failover/rollback.)*
