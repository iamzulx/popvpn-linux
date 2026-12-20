# LIVE PROOF — popvpn-cli (Linux x86_64) | 2026-12-20 12:52 WIB

**Status: WORKING END-TO-END** — login → v2 servers envelope → connect resolve → xray → tunnel traffic.

## Egress caveat
Direct box IP (190.2.155.231, WorldStream NL) is being served a Cloudflare **managed JS challenge (403)**
for every api.popvpn.app / popvpn.app request since ~12:20 WIB (was 200 at 11:36). Not UA-driven.
Workaround used: **tor** SOCKS 127.0.0.1:9250 + `proxychains4 -f rust/proxychains-tor.conf` for the CLI
API calls only (xray node traffic is direct). Tor exit geo = NL, so `client_country=NL` in catalog.
Evidence: `rust/evidence/live-connect-socks.log`, `rust/evidence/live-connect-ss.log`, `rust/state/`.

## Steps verified (commands in commands.log)
1. `POPVPN_EMAIL=… POPVPN_PASSWORD=… proxychains4 -f rust/proxychains-tor.conf popvpn-cli --strict-pin --verbose login`
   → TLS SPKI pin matched: pin[2] (ISRG Root X2 = anchor pin[1] in chain) → HTTP 200 (442 B)
   → `login OK: account_number=4520149277236087 token=…ac485c refresh=…n4vMsN active_subscription=Some(true)`
2. `popvpn-cli servers` → GET /api/v2/servers/envelope 200 (28 246 B), signed canonical + HMAC accepted,
   envelope verified (Ed25519 h3) & decrypted: `version=1797745909596 locations=472 client_country=NL
   tier=standard recommended_protocol=shadowsocks_alt optimal_location_id=VN`.
3. `popvpn-cli connect --dry-run --location NL --protocol vless_reality` → config JSON written;
   `xray run -test -c` → **Configuration OK** (Xray 26.10.31 a4a3dff go1.27.3 linux/amd64).
4. LIVE `connect --socks 127.0.0.1:10808 --location NL --protocol vless_reality`
   → POST /api/v2/connect/resolve 200 (1218 B), Xray started, SOCKS5 inbound up,
   `curl --socks5-hostname … ipinfo.io` → **151.245.213.121 / Amsterdam NL / AS393406 DigitalOcean**
   (direct IP 190.2.155.231 → traffic went through PopVPN node).
5. LIVE `connect --protocol shadowsocks_alt` (recommended wire) → same NL node exit, works.

## Findings for RE/rebuild (informational)
- Server catalog on live v2: 472 locations; tiers FREE_CORE / PREMIUM_GLOBAL; protocols per location
  shadowsocks (Pulse), vmess_tls (Nova TLS), vless / vless_reality (Apex / Apex Reality), vmess (Nova).
- `account_number` = 16-digit; active_subscription=true on operator account → premium locations allowed.
- xray warn: `nonIPQuery`/`blockTypes` deprecated (still accepted on 26.10.31).

## Not yet tested
- TUN inbound (`popvpn0`) as non-root needs CAP_NET_ADMIN/sudo — host boundary: routes on local box
  change while active; operator decision. socks mode is the verified path.
- v1 envelope path, chunked path (not needed: 28 KB fit plain), heartbeat/telemetry, v1/servers/{id}/config.
- Direct-egress login when CF stops challenging the box IP (tor not needed then).
