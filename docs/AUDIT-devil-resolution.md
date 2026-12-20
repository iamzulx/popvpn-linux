# AUDIT-devil — resolution (wave6)

Date: 2026-12-20 · Resolved by: exploit wave6 · Binary sha256 `45dd0935…06f3` · Tests 78/78.

| Devil drift / overclaim | Wave6 resolution | Evidence |
|---|---|---|
| Official UserSettings blob with null fields fails load (`invalid type: null`) | Nullable keys are `Option<String>`; null blob loads; exports null; test. | `tests/wave6.rs::config_official_null_blob_loads_and_extensions_separate` |
| CLI extensions stored inside official blob | Moved to separate store key `popvpn.cli.ext.json`; official blob = 19 keys marked ext excluded. | same test; `live-w6-config-export-official.log` |
| `config export --official --json` ignores `--official` (28 keys) | Honors `--official`; offline verified 19 keys. | test + offline repro |
| 401 encrypted envelope misclassified as RetrySigning; refresh never called | Decrypt 401 envelope before classify; live stale-token call produced 401 -> decrypt -> `POST v1/auth/refresh` -> 401 decrypt -> session cleared. | `tests/wave6.rs::encrypted_401_is_decrypted_and_refresh_is_called`; `live-w6-401-refresh.log` |
| Managed inline-object canonical uses re-serialized JSON | Raw JSON text via `RawValue` + schema-2 validation. | `tests/wave6.rs::managed_inline_object_uses_raw_json_text_and_schema2_validation` |
| `killswitch rules` ignores `KillSwitchEnabled=false` | Honors setting (full vs IPv6-only mode); test. | `tests/wave6.rs::killswitch_validation_and_ipv6_only_mode` |
| `--version` shadows `update check --version`; `--signature` ignored | Fixed VALUE_FLAGS + global version only bare; offline repro confirmed. | `tests/wave6.rs::cli_version_and_parsing_fixes` |
| TLS pin chain membership-only + default Warn | Real webpki chain validation anchored on pinned root; default Strict; 2-cert bypass test; live default-strict pin[2]. | `tests/wave6.rs::tls_real_chain_validates_and_two_cert_pin_bypass_rejected`; live logs |
| No SIGINT cleanup | Signal flag handler + RAII guards; live SIGINT produced disconnect + clean xray exit. | `live-w6-diagnostics-tail.txt`; `guards.rs` tests |
| 401 refresh live claim | **Now live-proven** (refresh POST called; old refresh token expired -> 401). | `live-w6-401-refresh.log` |
| Exit IP not curl-captured | **Now curl-captured** through socks: both ipinfo.io/ip and api.ipify.org returned `151.245.213.121` via socks5-hostname 127.0.0.1:10851. | `live-w6-exit-ip.txt` |
| `fallback_configs=1` absent from evidence; cfg files identical | Raw resolve response captured post-binary (`live-w6-resolve-nl-stealth-raw.json`, `fallback_configs` len=1, node 2988, preflight reachable=2). | `live-w6-resolve-nl-stealth-raw.json` + `.log` + `.meta` |
| Wave5 evidence pre-dated release binary | All wave6 evidence timestamps 14:30–14:33 / 14:52 local, binary built 14:30:38; hashes recorded in `.meta` files. | `live-w6-*.meta`, `live-w6-verify-servers.meta` |
| Overclaims: chunked envelope, failover/rollback, preferFallback | README §7 softened: chunked = code/unit only (0 live), failover/rollback = unit-only, preferFallback = unit/synthetic only. | `rust/README.md` §0/§7 |
| `--help` banner stale wave4 | Updated to wave6 — audit-fix wave. | `popvpn-cli --help` |

**Still open / qualified (documented, not code gaps):** live TUN + nft apply/restore + system DNS
apply (root host); chunked envelope live; failover/rollback/preferFallback live; 409 evict live;
sessions revoke on spare; logout live burn; IPC live client (offline-only); Windows-only UI/tray/
theme/WFP/WinRT.
