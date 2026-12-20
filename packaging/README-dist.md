# popvpn-cli — PopVPN Linux CLI (Rust rebuild of the PopVPN Windows 1.1.6.9 protocol)

Single-binary CLI client for PopVPN. Works from **any directory** — binary, `xray`, and the
`pvpn` wrapper live side by side; state defaults to `~/.local/state/popvpn`.

## Layout

```
popvpn-cli-<ver>-linux-x86_64/
├── popvpn-cli     # the CLI (Rust, static musl)
├── xray           # Xray-core 26.10.31 sidecar (matched to PopVPN's engine, static)
├── geoip.dat      # Xray geodata (required by the generated config)
├── geosite.dat    # Xray geodata
├── pvpn           # 1-command wrapper (socks / tun / login / status …)
├── README.md
├── LICENSE
└── popvpn-account.txt.example
```

## Quick start (3 lines)

```bash
cd popvpn-cli-*-linux-x86_64
cp popvpn-account.txt.example popvpn-account.txt   # edit: email + password (optional — or set env)
./pvpn                                             # login otomatis + connect SOCKS 127.0.0.1:1080
```

On connect you get one clean summary (location, node, proxy, exit IP, log path):

```
✔ connected  NL · Amsterdam · vless_reality · node 2988
  proxy   SOCKS5 127.0.0.1:1080
  exit    151.245.213.121 (Amsterdam, NL — DigitalOcean)
  logs    ~/.local/state/popvpn/xray.log
  stop    Ctrl+C
```

Xray chatter goes to `<state_dir>/xray.log` (created 0600; truncated per connect, appended
within the same connect on candidate failover / crash-restart / rollback; if the log cannot
be opened connect continues with xray output discarded). `--quiet`/`-q` prints **one line
only** (no `disconnected` line on Ctrl+C) for scripts; `--verbose`/`-v` streams xray + debug
logs to the terminal. Default mode prints `disconnected` after Ctrl+C cleanup. If connect
fails, one concise error line is printed to stderr even in default/quiet:
`error: unable to establish a verified encrypted route (last: <detail>)`.

## pvpn wrapper

```
pvpn                    connect via SOCKS 127.0.0.1:1080 (default: NL, vless_reality)
PVPN_VERBOSE=1 pvpn     also show wrapper progress lines (default is quiet; only `=1` enables)
PVPN_SOCKS=127.0.0.1:1080 pvpn   override SOCKS listen address
pvpn <LOC> [MODE]       e.g. pvpn US:Chicago speed · pvpn NL stealth
sudo pvpn --tun <LOC>   full tunnel popvpn0 + killswitch + DNS takeover (root)
pvpn login | status | servers | logout | ip | help
pvpn <cmd> ...          pass-through to popvpn-cli (e.g. pvpn account, pvpn config list)
```

Creds: env `POPVPN_EMAIL`/`POPVPN_PASSWORD`, `popvpn-account.txt` next to the binary, or prompt.
State: `~/.local/state/popvpn` (override `POPVPN_STATE_DIR`). Xray: next to binary (override `POPVPN_XRAY`).

## Raw CLI highlights (`./popvpn-cli --help` for all)

```
popvpn-cli login                      # TLS SPKI pin + chain validation (strict by default)
popvpn-cli servers                    # v2 signed/encrypted server envelope (Ed25519 verified)
popvpn-cli connect --socks 127.0.0.1:1080 --location NL --protocol vless_reality
popvpn-cli connect --tun   --location NL --protocol vless_reality --kill-switch
popvpn-cli config list --official     # official UserSettings 19 keys 1:1
popvpn-cli diagnostics                # redacted support report
popvpn-cli update check               # Sparkle appcast + Ed25519 verify
```

## Notes

- `--strict-pin` is the default (X.509 chain + 8-pin SPKI). `--no-strict-pin` opt-in.
- Modes: `auto` / `stealth` (Stealth Ultra) / `speed` (Fastest). Protocols: `vless_reality`,
  `vless_grpc`, `vmess_tls`, `shadowsocks_alt`, `vless`, `vmess`, `shadowsocks`.
- TUN/full-tunnel + kill switch (nftables) + system-DNS takeover need root (Linux-only features).
  The TUN summary line reflects the flags actually applied (e.g. `TUN popvpn0 (kill switch on,
  DNS takeover resolved)`; shows kill switch off / DNS takeover off or failed when applicable).
- `popvpn-cli` is a **static musl binary** (runs on any Linux x86_64, no glibc dependency); `xray` is static too.
- Platform: CLI is POSIX-portable by design; TUN/kill-switch/DNS implementations are Linux-first.
  SOCKS mode is the rootless cross-distro path.
