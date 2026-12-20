# PopVPN Windows — FULL configuration & behavior spec (authoritative, for 1:1 Rust rebuild)

Date: 2026-12-20 · Scope: **all configurable state + behaviours exposed by the official Windows app**
(`PopVPN.exe` / `PopVPN.dll` 1.1.6.9, `PopVPN.Core.dll`, `PopVPNService.exe`) — static from IL; mac 1.1.5-19 and
Android 1.1.4 used as corroboration/oracle. Protocol wire/crypto details live in `vuln/spec-protocol.md`; this
document is the **settings/config/feature-parity contract**. Anything not listed in §14 "does NOT exist" must be
implemented for full parity; anything in §14 must NOT be invented.

Sources (new dumps this wave in `recon/`):
`il-settings-core.txt`, `il-usersettings-full.txt`, `il-ui-all.txt`, `il-service-settings.txt`,
`il-service-host-nested.txt`, `il-ui-settingsvm.txt`, `il-ui-settingsview.txt`, `il-ui-mainvm.txt`,
`il-ui-views.txt`, `il-ui-app.txt`, `il-ui-loginvm.txt`, `il-core-diag.txt`, `il-core-ip.txt`,
`il-core-probes.txt`, `il-PopServerModel.txt`, `il-transportpref.txt`, `il-core-history.txt`,
`il-core-appcast.txt`, `il-service-ipc.txt`, plus `il-PopServerRepository.txt`, `il-PopTunnelConfig.txt`,
`il-PopAuthService.txt`, `il-PopUpdateManager.txt`, `core-dto.txt`.

---

## 1. Persistence model (everything the app stores)

**One store for everything (secrets + config + caches): `DpapiSecretStore`.**
- Dir: `%LOCALAPPDATA%\PopVPN\SecureStore` (`Environment.SpecialFolder.LocalApplicationData + "PopVPN/SecureStore"`).
- File per key: `<sha256hex_lower(UTF8(key))>.dat`.
- Value: DPAPI `ProtectedData.Protect(bytes, null, CurrentUser)` on Windows.
- Non-Windows fallback format (in same codebase): `nonce(12) || tag(16) || ciphertext` AES-256-GCM,
  key = `SHA256(UTF8("PopVPN_CrossPlatform_Test_Seed_2026"))`, empty AAD. (`LoadSecret`/`SaveSecret`.)
- Strings are UTF-8 encoded on save / decoded on load; missing/corrupt file ⇒ `null`.

### 1.1 Complete store-key inventory

| Key | Type (JSON/UTF-8 content) | Owner | Purpose / notes |
|---|---|---|---|
| `popvpn.user.settings` | JSON object (UserSettings, §2) | UI/Core | **All user preferences** (one blob) |
| `pop.auth.token` | string (JWT/bearer) | Auth | Saved on login/otp/evict & refresh; deleted on logout/expire |
| `pop.auth.refresh_token` | string | Auth | Saved on login/refresh; deleted on logout |
| `pop.auth.account_number` | string | Auth | Saved on login; deleted on logout |
| `pop.auth.account_secret` | string | Auth | Saved only when login request included a non-empty `account_secret` |
| `pop.auth.has_subscription` | `"true"` / `"false"` | Auth | Persisted entitlement flag; deleted on logout |
| `pop.device.id` | string `win-<32 hex>` | Core | Stable device id (see §3) |
| `pop.request.nonce` | int64 decimal string (actually stored as string via SaveString) | API | Monotonic nonce counter |
| `pop.server_list.version` | int64 decimal string | Servers | Last accepted v1 envelope version |
| `pop.server_list.version_v2` | int64 decimal string | Servers | Last accepted v2 envelope version |
| `pop.server_list.cached_json` | string (JSON payload) | Servers | Cached v1 `ServerNodeResponse` payload |
| `pop.server_list.v2_cached_json` | string (JSON payload) | Servers | Cached v2 catalog payload |
| `pop.transport_pref.v1` | JSON `StoreState` | Core | Adaptive transport preference/cooldown cache (§6) |
| `popvpn_conn_history` | JSON | Core | Per-server consecutive failures + lastGood (§6) |
| `popvpn_ping_cache` | string/JSON (see PopPingManager) | Core | Ping latency cache incl. tunnel-active flag (cache TTL 2700 s) |
| `popvpn_health_cache` | string/JSON | Core | Server health scores |
| `popvpn_ping_network_sig` | string | Core | Network signature for ping-cache invalidation |
| `pop.payload.key` | base32/String (managed fallback only) | API | 32-byte AES key seed; unused when popcore native loaded |
| `pop.hmac.secret` | string (managed fallback only) | API | 32-byte HMAC seed; unused when native |
| `pop.publisher.public_key` | base64 string (managed fallback only) | Servers | Ed25519 pubkey for managed envelope verify; native uses embedded key |
| `pop.transport_pref.v1` | see above | Core | (duplicate listing for clarity) |

Log files (outside store, `%LOCALAPPDATA%\PopVPN\logs\`):
- `startup.log` — UI startup/fatal log (Program.Log appends `[UTC ISO "O"] <message>\n`).
- `ui.log` — launcher log (strings reference it; same logs folder).
- `diagnostics-ring.json` — client diagnostics ring buffer (max **150** entries, oldest dropped; JSON list of
  `{id, timestamp, category, message}`; redacted with `Sanitize` on each `Record`: Bearer token,
  JWT `eyJ...`, Sanctum `\d+\|[A-Za-z0-9]{20,}`, IPv4 → `…`).
- Diagnostics export (user-triggered): `%LOCALAPPDATA%\PopVPN\logs\PopVPN-Windows-Diagnostics-<yyyyMMdd-HHmmss>.txt`.

DPAPI store has no user-visible "reset"; logout deletes only the 5 `pop.auth.*` keys. `popvpn.user.settings`,
server caches, transport prefs, ping/health caches, `pop.device.id`, `pop.request.nonce` survive logout.

---

## 2. User settings model (`PopVPN.Core.Storage.UserSettings`)

Store key: **`popvpn.user.settings`** (JSON via `System.Text.Json`, **no `JsonPropertyName` attributes → PascalCase
property names**, null values serialized, enums none). Loader `UserSettingsStore.Load()`:
- empty/missing or deserialize exception/null ⇒ `new UserSettings()` (defaults below);
- repair after load: `DohPrimary` whitespace ⇒ `"8.8.8.8"`; `DohSecondary` whitespace ⇒ `"1.1.1.1"`;
  `ThemePreference` whitespace ⇒ `"system"`.
- `Save(settings)` serializes and saves under the key, then raises `SettingsSaved(settings)`.
- `RecordRecentServer(nodeId)`: load → remove id if present → `Insert(0, nodeId)` → if count>10 keep first 10 →
  save (no event de-dup: it saves even if unchanged).

| Setting key (JSON name) | C# type | Default | Allowed / normalization | Behavior & where consumed | Source IL |
|---|---|---|---|---|---|
| `KillSwitchEnabled` | bool | **true** | true/false | Persisted by `MainViewModel.OnKillSwitchEnabledChanged`; pushed live to service via IPC `SetKillSwitch {enabled}` when pipe connected. Drives WFP full IPv4 kill switch (see §8.1). If false, service still blocks IPv6 only while connected. | UserSettings .ctor[640]; MainViewModel[913]; ServiceHost[29] |
| `AllowLan` | bool | **true** | true/false | Persisted by `OnAllowLanChanged`; pushed live via IPC `SetAllowLan {enabled}`. Controls: (a) WFP LAN permit filters (`10/8, 172.16/12, 192.168/16, 169.254/16, 224/4`), (b) xray tun `autoSystemRoutingTable` = `PublicInternetRoutes` (46 CIDRs) when true vs `["0.0.0.0/0"]` when false. Toggled live: service reloads routes via `ApplyAllowLanRoutes` + restarts backend with new config. | same; WfpController; PopTunnelConfig |
| `ConnectionMode` | string | **`"auto"`** | `auto` \| `stealth` \| `speed` (normalizer accepts `stealth ultra`→`stealth`, `fastest`/`speed`→`speed`, anything else→`auto`) | `v2/connect/resolve.mode`. UI labels: auto="Automatic", stealth="Stealth Ultra", speed="Fastest". Auto-overridden by server `recommended_mode` on catalog fetch **only while `HasExplicitConnectionMode==false`**. Changing while connected sets `HasPendingReconnect` (banner + ReconnectNow), not auto-applied until reconnect. | SettingsViewModel[1120],[1124],[1147]; MainViewModel[804]; ServerRepository TryFetchServersV2Async |
| `HasExplicitConnectionMode` | bool | **false** | true/false | Set `true` whenever user changes ConnectionMode in Settings (even to auto). Suppresses server `recommended_mode` auto-selection afterwards. | SettingsViewModel[1147]; TryFetchServersV2Async |
| `PreferredProtocol` | string | **`"Auto"`** | `"Auto"` (case-insens, or null/empty) or any display label/wire key: `vless_reality`/`Apex Reality`, `vless_grpc`/`Apex Stream`, `vmess_tls`/`Nova TLS`, `shadowsocks_alt`/`Pulse Stealth`, `vless`/`Apex`, `vmess`/`Nova`, `shadowsocks`/`Pulse` (also aliases `apex`, `apex (vless)`, `nova`, `nova (vmess)`, `pulse`, `ss`, `pulse (shadowsocks)`) | Stored as UI display label (e.g. `Apex Reality` / `Auto`). On catalog load `ValidatePreferredProtocol()`: if normalized value is not `auto` and not in `AvailableTransportKeys`, reset to `"Auto"` + save. If non-Auto ⇒ resolve request `preferred_protocol=wire`, `strict_protocol=true`; if Auto ⇒ `preferred_protocol=learnedHint|null`, `strict_protocol=false`. Changing while connected ⇒ HasPendingReconnect. | UserSettings; ServerRepository[326],[351],[157]; SettingsViewModel[1121],[1148] |
| `DohPrimary` | string | **`"8.8.8.8"`** | raw IP or https/http URL (preset pairs in §5) | Primary DoH server hint; consumed by `ResolveDohConfig`/`FormatDohUrl` and adapter DNS + NRPT. UI stores preset pair (`DohPresets.FromDisplayOrId`). | UserSettings[612],[640]; SettingsViewModel[1149]; PopTunnelConfig[404],[407] |
| `DohSecondary` | string | **`"1.1.1.1"`** | same | Secondary DoH server; de-duplicated if same as primary when building resolver list. | same |
| `ThemePreference` | string | **`"system"`** | `system` \| `light` \| `dark` (`NormalizeThemeWire`; else system) | WinUI `RequestedTheme` (system=Default, light=Light, dark=Dark) + tray icon theme + `SystemUsesLightTheme` registry for tray icon asset selection. | SettingsViewModel[1122],[1150]; MainWindow[29]; TrayIconController[1215] |
| `LanguagePreference` | string | **`"system"`** | `system`, `en`, `ar`, `fa`, `ur`, `es`, `pt-BR`, `de`, `fr`, `ru`, `tr`, `zh-Hans`, `zh-Hant`, `ja`, `ko`, `id`, `hi`, `vi` (18) | Resolves `system` via `CultureInfo.InstalledUICulture` → normalized supported code; unknown→`en`; aliases: `zh-Hant` for zh-hant/zh-tw/zh-hk/zh-mo, `zh-Hans` for zh*, `pt-BR` for pt*, `id` for in/id, first-segment match, else `en`. Catalog files `Assets/Locales/<code>.json`. Saved through `LocalizationService.SetLanguage` (persist=true). | SettingsViewModel[1123],[1151]; LocalizationService[1294]-[1304] |
| `AutomaticallyCheckForUpdates` | bool | **true** | true/false | Toggles hourly Sparkle check loop (loop starts after 2 s, delay 1 h, only calls `CheckForUpdatesAsync(isManual=false)` when true). Also sets `PopUpdateManager.AutomaticallyChecksForUpdates`. | SettingsViewModel[1152]; MainViewModel StartPeriodicUpdateLoop; PopUpdateManager .ctor |
| `LaunchOnStartup` | bool | **true** | true/false | Writes/removes HKCU `Software\Microsoft\Windows\CurrentVersion\Run` value `PopVPN` = `"<exe>"` (no arg) or `"<exe>" --minimized` if `StartMinimizedToTray`; when false deletes value. (**Note:** app actually uses the `StartMinimizedToTray` setting on launch; `--minimized` arg is appended but not parsed anywhere.) | SettingsViewModel[1153]; WindowsStartupManager[1306] |
| `StartMinimizedToTray` | bool | **false** | true/false | On app launch: if true and UI stage is dashboard (2) → MainWindow stays hidden in tray (no Activate). Changing it re-applies startup command line when `LaunchOnStartup` true. | App.OnLaunched; SettingsViewModel[1154]; App[g.cs] |
| `LastSelectedNodeId` | string | **null** | any string / null | **Dead/reserved**: only getter/setter; never read or written elsewhere in UI/Core/Service. | UserSettings; grep all IL |
| `OriginCountry` | string | **null** | 2-char ISO or null; normalizer: trim+upper, `XX`→null, `UK`→`GB`, non `[A-Z]{2}`→null | Real client country from first geo IP lookup while disconnected (or v2 catalog `client_country` when unset). Used as `origin_country` in `v2/connect/resolve` & feedback, transport-pref scope, and diagnostics "Origin Country". Saved only on change. | MainViewModel[818]; ServerRepository[350]; TryFetchServersV2Async |
| `OriginCity` | string | **null** | string/null | From geo IP `city` (trimmed). Used for map/UI origin display. | MainViewModel PersistRealOrigin |
| `OriginLatitude` | double? | **null** | double?/null | From geo IP `latitude` (only persisted if both lat & lon present). | same |
| `OriginLongitude` | double? | **null** | double?/null | From geo IP `longitude`. | same |
| `RecommendedProtocols` | List<string> | **[]** | list of wire strings from v2 catalog `recommended_protocols` | Cached server recommendation; reloaded into `PopServerRepository.RecommendedProtocols` on startup; not user-editable. Saved on v2 catalog fetch when non-empty. | TryFetchServersV2Async; ServerRepository .ctor |
| `RecentServerIds` | List<int> | **[]** | max 10, newest first | Populated by `RecordRecentServer(nodeId)` on manual server connect only (not auto/failover). Used by Servers UI "Recents" tab. | UserSettingsStore[645]; MainViewModel ConnectTunnelInternalAsync |

UI mutation semantics (`SettingsViewModel`, all changes load fresh copy, mutate, Save):
- Any field change saves immediately and fires `SettingsSaved`; `MainViewModel.OnSettingsSaved` compares
  ConnectionMode/PreferredProtocol/DohPrimary/DohSecondary against last-applied values: if changed while **not
  disconnected** → `HasPendingReconnect=true` (UI prompts "Reconnect now"); if disconnected → updates
  last-applied values and clears banner. Theme/Language/allowLan/killSwitch/update/startup flags don't trigger reconnect.
- `HasExplicitConnectionMode=true` is set only in `OnSelectedConnectionModeChanged`.

---

## 3. Device identity & platform markers

- `DeviceIdentifier.GetOrCreate()`: read `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` (64-bit view or
  WOW6432); `"win-" + lowercase_hex(SHA256(UTF8("popvpn:win:v1:" + trim(lower(guid))))[0:16])`
  (= `win-` + 32 hex chars). If differs from stored `pop.device.id` → save. Fallback: stored `pop.device.id` if
  length 16..128, else `"win-" + Guid.NewGuid("N")` saved.
- Login/OTP/evict request `device_name = Environment.MachineName` (literal `platform:"windows"`).
- HTTP headers platform markers: `X-Platform: windows`, `X-Pop-Platform: windows`, `X-Channel: direct`,
  `X-App-Version`/`X-Pop-App-Version` = assembly version (1.1.6.9), `User-Agent`:
  - API client: **`PopVPN-Windows/1.0`** (IPLocationService also uses this UA).
  - Sparkle appcast fetch: **`PopVPN-Windows/<ver> (Sparkle)`**.
- API base `https://api.popvpn.app/api/`; Sparkle feed env override `POPVPN_SPARKLE_FEED_URL`, key override
  `POPVPN_SPARKLE_PUBLIC_ED_KEY`.

---

## 4. External URLs / endpoints config

| Purpose | Value |
|---|---|
| API base | `https://api.popvpn.app/api/` |
| Geo (authenticated client path, GET `v1/geo` via PopApiClient) | same API pipeline |
| Geo fallback 1 | `GET https://api.popvpn.app/api/v1/geo` (`Accept: application/json`, UA PopVPN-Windows/1.0) |
| Geo fallback 2 | `GET https://ipwho.is/` |
| Geo fallback 3 | `GET https://speed.cloudflare.com/meta` (`clientIp`, `city`, `region`, …) |
| Sparkle feed (Windows) | `https://dl.popvpn.app/windows/appcast.xml` (env `POPVPN_SPARKLE_FEED_URL`) |
| Sparkle Ed25519 key (Windows) | `HpwfviTdoszcHwegbTQatzNtmgvo3ccdd+8Hn0Frn5k=` (=raw `1e9c1fbe…9f99`) |
| Backend version check | `GET v1/app/version?platform=windows&current_version=<ver>` (unauth, encrypted) |
| Download page fallback | `https://popvpn.app/download/windows` |
| Privacy | `https://popvpn.app/privacy` (also string `https://popvpn.app/privacy-policy`), Terms `https://popvpn.app/terms-of-service` |
| Account portal (Manage subscription / TV handoff target on mobile) | `https://account.popvpn.app/` |

---

## 5. DNS & DoH (presets, resolution, system DNS, NRPT)

**Presets (`PopVPN.Core.Storage.DohPresets`)** — stored settings hold raw primary/secondary strings; UI resolves
preset by `(primary, secondary)` or display/id:

| Id | DisplayName | Primary | Secondary |
|---|---|---|---|
| `automatic` | `Automatic (8.8.8.8 / 1.1.1.1)` | `8.8.8.8` | `1.1.1.1` |
| `cloudflare` | `Cloudflare (1.1.1.1)` | `1.1.1.1` | `1.0.0.1` |
| `google` | `Google (8.8.8.8)` | `8.8.8.8` | `8.8.4.4` |
| `quad9` | `Quad9 (9.9.9.9)` | `9.9.9.9` | `149.112.112.112` |

`DohPresets.Resolve(primary, secondary)`: exact pair match → preset; else legacy single-value matches:
`1.1.1.1`+empty→Cloudflare, `8.8.8.8`+empty→Google, `9.9.9.9`→Quad9; else Automatic.
`FromDisplayOrId(value)`: matches Id or DisplayName (Ordinal), empty→Automatic, unknown→Automatic.

**DoH URL formatting (`PopTunnelConfig.FormatDohUrl(raw, fallbackIp)`):**
- empty raw → fallbackIp; if starts `http://`/`https://` keep verbatim; if contains `:` and not `[` → `https://[raw]/dns-query` (IPv6); else `https://<raw>/dns-query`.
- Defaults (no settings override): primary `8.8.8.8`→`https://8.8.8.8/dns-query`, secondary `1.1.1.1`→`https://1.1.1.1/dns-query`.

**`ResolveDohConfig(dohPrimary, dohSecondary)`** → `(url1, url2, ip1, ip2, servers[])`:
- default primary=`8.8.8.8`, secondary=`1.1.1.1`; url1/url2 via FormatDohUrl with those fallbacks;
  ip1/ip2 = host part if valid IPv4 else fallback (`8.8.8.8`/`1.1.1.1`).
- `servers` (xray `dns.servers`) starts `[url1, url2]` (dedup case-insensitive).
- **Censorship fallback DoH**: if every host in `servers` is a Google host (`8.8.8.8`, `8.8.4.4`, `dns.google`)
  → append `https://1.1.1.1/dns-query`; else if every host is a Cloudflare host (`1.1.1.1`, `1.0.0.1`,
  `cloudflare-dns.com`) → append `https://8.8.8.8/dns-query`. Mixed/unknown hosts → no extra.

**xray DNS block** (rendered into config): `"dns": {"queryStrategy":"UseIPv4","servers":[...]}` (see §9).
**TUN inbound DNS** (`inbounds[0].settings.dns`): `[ip1, ip2]` (from ResolveDohConfig).

**Windows system DNS / leak guard (service-side):**
- Adapter `PopVPN-TUN` DNS set with `netsh interface ipv4 set dnsservers name="<iface>" source=static address=<dns[0]> register=none validate=no` + `add dnsservers ... index=2..` (fallback PowerShell `Set-DnsClientServerAddress` if netsh fails). DNS list = `ExtractDnsServerIPs(config)` (must be IPv4; dedup) + `req.primary_dns_ip` + ip1/ip2; if empty → `8.8.8.8; 1.1.1.1`.
- **NRPT anti-leak rule** (`NrptManager`): rule comment `PopVPN Anti-Leak NRPT Rule`, namespace `"."`, NameServers = joined DNS list; applied via PowerShell `Get-DnsClientNrptRule | Where Comment eq ... | Remove` + `Add-DnsClientNrptRule -Namespace '.' -NameServers @(...) -Comment ...`; fallback legacy registry
  `HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig\{6C48B570-38AA-4E11-9A3A-7FE15512DF28}`
  (Version=2 DWORD, Comment, Namespace REG_MULTI_SZ ["."], GenericDNSServers REG_SZ, ConfigOptions=8 DWORD);
  then `DnsFlushResolverCache()`. Removed on teardown/dispose. Non-Windows = no-op success.
- Adapter metric set to **1** (netsh IPv4+IPv6 `interface ipv4/ipv6 set interface "<iface>" metric=1`; fallback PowerShell `Set-NetIPInterface -InterfaceMetric 1`); on teardown restore `metric=automatic` + `source=dhcp` DNS.
- DNS probe: service preflight loopback probe uses `dns-probe-in` port and proxy probe port (see §10/§11) to verify DNS + HTTPS/443 through tunnel before declaring Connected.

---

## 6. Adaptive internal state (not user-settable, but persisted & affects behavior)

### 6.1 `TransportPreferenceStore` (`pop.transport_pref.v1`, JSON)
State: `{scopeKey -> {PreferredTransport, PreferredRecordedAtUnix, FailedAtUnix:{transport->unix}, FailedNodesAtUnix:{nodeId->unix}}}`
plus in-memory `_transportFailureNodesByKey` (not persisted).
- Scope key = `COUNTRY|networkKey` (country upper, `UK`→`GB`, empty→`XX`; networkKey lower: one of `wifi`/`wired`/`cellular`/`other`, default `default` if empty).
- TTLs: **PreferredTtl 24 h**, **CooldownTtl 10 min**, **FailedNodeCooldownTtl 5 min**;
  `MaxPersistedFailedNodes 40`, `DefaultReturnedFailedNodes 25` (per scope max failed nodes persisted; returned list capped 25).
- API semantics: `RecordSuccess(transport,country,networkKey)` sets preferred (clears its failed entry/node failures);
  `RecordFailure` sets failedAt (clears preferred if it was that transport); `RecordNodeTransportFailure` = failure
  recorded plus node-scoped failure set; `RecordFailedNode(nodeId,...)`; `RecordNodeSuccess`;
  `PreferredHint(country,networkKey)` returns preferred if within 24 h; `CoolingDownTransports` returns transports whose
  failedAt within 10 min; `RecentlyFailedNodeIds(country,net,maxCount=25)`; `IsCoolingDown`; `InvalidateForNetworkChange(newNet)`
  clears scopes not matching new network; `ClearAll`.
- Network key detection: inspect up/operational interfaces (skip virtual Wintun/PopVPN by name/desc), prefer active
  WiFi/Wired/Cellular, else `other`; `OnNetworkAddressChanged` invalidates on scope change.
- Transport names normalized via `NormalizeTransport` (lower/trim, `auto`→empty, canonical `vless_reality` etc.).

### 6.2 `ConnectionHistory` (`popvpn_conn_history`, JSON)
Per-server `{consecutiveFailures, lastFailureAt, ...}` + `_lastGood`. Cooldowns: 0/1 failures→0 s; 1→**1800 s**; 2→**7200 s**; ≥3→**21600 s** (function `CooldownSeconds`). Used for scoring/optimal-server selection.

### 6.3 Ping/health caches (`popvpn_ping_cache`, `popvpn_health_cache`, `popvpn_ping_network_sig`)
`PopPingManager`: `CacheTtlSeconds=2700`, `ProbeSampleCount=3`, `ProbeTimeoutMs=1000`, `MaxConcurrentProbes=8`,
`MaxPerLocation=8`, `FastPathLocations=10`, tunnel check TTL ~250 ms (2.5 M ticks). Dead-server set, location latency,
per-server health (`ServerHealth`), network signature invalidation. `ServerScorer` weights:
WLatency .62, WPool .08, WReliability .18, WLoad .12, LastGoodBonus .10, UnmeasuredLatencyScore .10,
WindowFactor 1.35, WindowSlackMs 25, HysteresisMinDeltaMs 20, HysteresisRatio .85, SuspectLowLoad 5.
`DerivedPing(loadPercent)` maps load to synthetic ping for sorting/UI.
`TunnelHealthMonitor` defaults: HealthyDownBytes 2048, StallMaxDownBytes 512, StallMinDemandBytes 16384,
StallAfter 12 s, ProbeCooldown 20 s (director-service stall watchdog; triggers route verification).

---

## 7. Updates (Sparkle + backend version)

### 7.1 Settings/UI
- Settings has toggle `AutomaticallyCheckForUpdates` (default true) and manual "Check for updates" (`isManual=true` in SettingsView).
- Version display: installed version from entry assembly (`GetCurrentVersion()` = `Major.Minor.Build` i.e. `1.1.6.9`; `FormatAssemblyVersion` uses 4 parts if Revision>0, else 3; build number = Revision).
- Update states: optional dialog (`PopUpdateDialog`: progress, title/short version, release notes, error) and
  forced screen (`PopForceUpdateView`). `PopUpdateManager` returns update info; `MainViewModel.OnSparkleUpdateAvailable` maps
  Sparkle item → `AppVersionCheckResponse` (`update_available=true`, latest_version=DisplayVersion, download_url, changelog=releaseNotesHtml, force_update=critical, update_type = "forced" if critical else "optional").
- Force update: `HandleForceUpdate` stores `ForceUpdateInfo`, `IsForceUpdateRequired=true`, fires `ForceUpdateRequired`;
  UI disconnects tunnel, sets stage=3 (force update view). Backend 426 also triggers `OnForceUpdateRequired`.

### 7.2 Behaviour / schedule
- Periodic loop (`MainViewModel.StartPeriodicUpdateLoop`): after 2 s initial delay, then every **1 h**:
  if `UserSettings.AutomaticallyCheckForUpdates` → `PopUpdateManager.CheckForUpdatesAsync(isManual:false)`
  (errors swallowed). Manual click → `isManual:true`.
- `CheckForUpdatesAsync`: guard `CanCheckForUpdates`; first `VerifyAppVersionAsync` = GET
  `v1/app/version?platform=windows&current_version=<urlencoded ver>` (encrypted, unauth); if response
  `update_type=="forced"` (or force_update) → HandleForceUpdate and return latest item. Then fetch Sparkle feed
  (UA `PopVPN-Windows/<ver> (Sparkle)`, 25 s cancel timeout, HttpClient infinite timeout), reject non-success
  (`Appcast feed returned HTTP <code>`); parse XML (Sparkle namespace `http://www.andymatuschak.org/xml-namespaces/sparkle`,
  dc namespace), select newest compatible item via `FindNewestUpdate(version, build, targetArch)`:
  - fields per item: enclosure url/length/type; title; sparkle:version (build number string);
    sparkle:shortVersionString; sparkle:minimumSystemVersion; sparkle:criticalUpdate; description;
    sparkle:releaseNotesLink; sparkle:edSignature; sparkle:pubDate; sparkle:os; sparkle:arch.
  - platform filter: `os` must be windows (or empty); arch accepted: `arm64`/`windows-arm64` for arm64 build,
    `x64`/`windows-x64` for x64 build (current process arch). Newest = max version (numeric tuple) / build; require newer than current.
- Download/verify (`DownloadAndVerifyUpdateAsync`):
  - target `%TEMP%\PopVPN\Updates\PopVPN-Setup-<ShortVersionString-or-version>-<arch>.exe` (string prefix `PopVPN-Setup-`);
    `.part` temp while downloading; progress via IProgress<int %>, per-chunk cancellation.
  - Enclosure length check (`Downloaded package size (...) does not match expected size (...)`).
  - **Ed25519 mandatory** (NSec `Ed25519Signer.VerifyFileAsync` over file bytes using `PopDistribution.SparklePublicEdKey`);
    missing `edSignature` → `Update rejected: Missing mandatory Ed25519 signature in appcast.`; mismatch → `Cryptographic Ed25519 signature verification FAILED! The update binary cannot be trusted.`
- Apply (`ApplyUpdateAndRestart`): `ProcessStartInfo` `UseShellExecute=true`, `Verb="runas"`, args
  `/SILENT /CLOSEAPPLICATIONS /RESTARTAPPLICATIONS=0` (silent) or `/CLOSEAPPLICATIONS` (non-silent); then `Environment.Exit(0)`.
- `UpdateCheckerService` wraps PopUpdateManager; exposes `LatestCheck`, `UpdateDetected` event, `OpenDownloadPage(url)`
  (fallback `https://popvpn.app/download/windows`).

---

## 8. Feature behaviours (exact semantics)

### 8.1 Kill Switch (Windows WFP) — portable to Linux nftables
State: `KillSwitchEnabled` (user setting, default ON). Applied ONLY while a tunnel session is active/started; the
service keeps fields `_killSwitchEnabled`, `_allowLan`, `_activeEndpointIp/Port`.

**WFP objects (service `PopVPN.Service.Wfp`):**
- Dynamic session (`FWPM_SESSION_FLAG_DYNAMIC=1`, name `PopVPN Kill Switch Session`, desc `Dynamic kernel filtering session for PopVPN`); all filters auto-removed on handle close.
- Sublayer GUID `5C05F7B8-4351-419F-BBD8-B4C1087F8674`, name `PopVPN Firewall Sublayer`, desc `Kernel-level leak protection and Kill Switch filters for PopVPN`, weight 32768.
- Layer ALE_AUTH_CONNECT_V4 `c38d57d1-05a7-4c33-904f-7fbceee60e82`, ALE_AUTH_CONNECT_V6 `4a72393b-319f-44bc-84c3-ba54dcb3b6b4`.
- Condition GUIDs: remote addr `b235ae9a-1d9c-44dc-a776-880be0e5b706`, remote port `0c1ba1af-5765-453f-af22-a8f791ac775b`,
  local addr `06b864a9-a67c-473d-82d1-2189679ec36a`, ip protocol `0da92c90-b620-4328-98e9-555fb7e8da92`,
  interface LUID `4cd62a49-59c3-4969-b7f3-bda5d32890a4`.

**Filter set when `fullKillSwitch=true` (`ReplaceFiltersLocked`):**
1. `PopVPN Permit Loopback` — permit, ALE_AUTH_CONNECT_V4, remote addr `127.0.0.1` (mask full), weight 15.
2. `PopVPN Permit DHCPv4` — permit, proto UDP(17) AND remote port 67, weight 14.
3. `PopVPN Permit Active Gateway` — permit, remote address `<server endpoint IP>` AND remote port `<server port>`
   (for hostname resolves to IPv4(s) via DNS; weight 14). This is the only non-TUN traffic allowed.
4. `PopVPN Permit Wintun Interface` — permit, condition interface LUID == `PopVPN-TUN` LUID (weight 13).
5. `PopVPN Permit LAN <cidr>` (one per subnet, only when `allowLan=true`) — permit, remote addr in
   `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `224.0.0.0/4` (weight 11).
6. `PopVPN Block Physical Port 53 DNS` / `... 853 DNS` — **block**, remote port 53 & 853 (weight 12),
   i.e. blocks DNS/DoT on physical NICs (TUN/loopback/endpoint/LAN permits win by lower weight).
7. `PopVPN Block Physical Outbound` — **block all outbound IPv4** at ALE_AUTH_CONNECT_V4 (weight 1, no conditions).
8. `PopVPN Permit IPv6 Loopback` — permit ::1 on V6.
9. `PopVPN Block Outbound IPv6 Leaks` — block all outbound IPv6 at ALE_AUTH_CONNECT_V6.

**Filter set when `fullKillSwitch=false` (`EnableIpv6BlockOnly`)** — used when KillSwitchEnabled==false while connected,
and during `HandleSetKillSwitchAsync(enabled=false)` while connected:
- `PopVPN Permit Loopback`, `PopVPN Permit Wintun Interface`, `PopVPN Block Physical Port 53/853 DNS`,
  `PopVPN Permit IPv6 Loopback`, `PopVPN Block Outbound IPv6 Leaks`.
  → **IPv6 is ALWAYS blocked while connected** (`IPv6 Leak Block: Always Active` in Diagnostics), even with KillSwitch OFF.
- Any `ReplaceFiltersLocked` deletes previous filter ids first (`FwpmFilterDeleteById0`).

**Lifecycle & on-disconnect:**
- `StartTunnel` (`ServiceHost.ExecuteStartTunnelAsync`): if `req.PreserveKillSwitch==false` → `WfpController.DisableKillSwitch()`
  before starting; if `req.KillSwitch && IsKillSwitchActive` (live switch with preserve=true) → re-arm
  `EnableKillSwitch(newEndpointIp,newPort,oldTunLuid,allowLan)` BEFORE backend switch (keeps leak protection during switch).
  After backend starts & TUN LUID obtained: if `req.KillSwitch` → `EnableKillSwitch(serverIp, serverPort, tunLuid, allowLan)`;
  else → `EnableIpv6BlockOnly(tunLuid)`.
- `SetKillSwitch {enabled}` (`HandleSetKillSwitchAsync`): updates `_killSwitchEnabled`; if currently **Connected** and
  active endpoint known: enabled→EnableKillSwitch(LUID current, allowLan), disabled→EnableIpv6BlockOnly(LUID);
  if not connected and enabled==false → DisableKillSwitch. (If not connected & enabled==true, nothing armed until next connect.)
- `TeardownInternalAsync` (stop, failure, crash-exhausted, swallow): backend.Stop → NrptManager.RemoveRule →
  RestoreAdapterMetric → **`WfpController.DisableKillSwitch()`** (filters all deleted, session closed) →
  WintunAdapterManager.ReleaseAdapter → clear state → broadcast Disconnected.
  → **On disconnect the kill switch is OFF** (no persistent blocking while disconnected). "Arms when you connect".
- `SetAllowLan {enabled}`: if connected, updates `_allowLan`, reloads config with `PopTunnelConfig.ApplyAllowLanRoutes`
  (changes tun `autoSystemRoutingTable` to PublicInternetRoutes/full), restarts xray backend, re-applies adapter DNS/metric + probes,
  bumps `networkEpoch`, broadcasts; if not connected just stores value.
- Crash recovery: `HandleUnexpectedCrashAsync` restarts xray in-place with stored prepared config, re-arms WFP
  (re-EnableKillSwitch), re-applies DNS/metric, probes; if all recovery attempts fail → Teardown releases WFP and broadcasts Error stage `crashed`.
- Managed predicate `WfpFilters.ShouldBlockOutbound(destIp, port, adapterName, isVpnServer, allowLan)`:
  loopback 127.0.0.1/::1 → allow; IPv6 dest → block; VPN server endpoint → allow; adapter `PopVPN-TUN` → allow;
  DNS port 53/853 on non-TUN → block; allowLan && IPv4 in FirewallLanSubnets → allow; else block.
- `WfpFilters.ShouldBlockDns(port, adapter)`: true if (port==53 or 853) and adapter != `PopVPN-TUN`.
- **Tiny "allowed leak" deltas for Linux parity:** loopback, DHCPv4 UDP 67, endpoint IP:port, popvpn0 interface, LAN
  subnets (if allowLan) are permitted; DNS 53/853 and all other outbound IPv4 blocked; all IPv6 except ::1 blocked.
- Linux mapping: nftables `inet` table / output+forward chains (or two tables); kill switch on at connect, IPv6 block
  always while connected, DNS leak guard on physical interfaces; allow-LAN rules per subnet; revert on disconnect.

### 8.2 Allow LAN
Boolean user setting (default true), also IPC `SetAllowLan` and `StartTunnelRequest.allow_lan`. Effects:
- WFP: permit LAN subnets (above) when kill switch full.
- Routing: tun inbound `autoSystemRoutingTable` = **PublicInternetRoutes** (46 CIDRs) when allowLan=true, else
  `["0.0.0.0/0"]`. PublicInternetRoutes (exact list, IPv4 public space excluding RFC1918/169.254/224/4 loops etc.):
  `1.0.0.0/8, 2.0.0.0/7, 4.0.0.0/6, 8.0.0.0/7, 11.0.0.0/8, 12.0.0.0/6, 16.0.0.0/4, 32.0.0.0/3, 64.0.0.0/3,
  96.0.0.0/4, 112.0.0.0/5, 120.0.0.0/6, 124.0.0.0/7, 126.0.0.0/8, 128.0.0.0/3, 160.0.0.0/5, 168.0.0.0/8,
  169.0.0.0/9, 169.128.0.0/10, 169.192.0.0/11, 169.224.0.0/12, 169.240.0.0/13, 169.248.0.0/14, 169.252.0.0/15,
  169.255.0.0/16, 170.0.0.0/7, 172.0.0.0/12, 172.32.0.0/11, 172.64.0.0/10, 172.128.0.0/9, 173.0.0.0/8,
  174.0.0.0/7, 176.0.0.0/4, 192.0.0.0/9, 192.128.0.0/11, 192.160.0.0/13, 192.169.0.0/16, 192.170.0.0/15,
  192.172.0.0/14, 192.176.0.0/12, 192.192.0.0/10, 193.0.0.0/8, 194.0.0.0/7, 196.0.0.0/6, 200.0.0.0/5,
  208.0.0.0/4` (46 entries; note 192.168.0.0/16 & 10/8 & 172.16/12 excluded).
- Live toggle while connected reloads xray config (`ApplyAllowLanRoutes` sets `inbounds[protocol=tun].settings.autoSystemRoutingTable`)
  and restarts backend (service) + re-applies adapter DNS/metric + probes; no need to reconnect in UI.

### 8.3 Split tunneling
**NOT PRESENT** in Windows 1.1.6.9 — no per-app include/exclude, no IP/CIDR custom lists, no domain rules UI,
no settings fields, no IPC fields (only `allow_lan` LAN bypass). (Marketing "split tunneling" is Linux-coming-soon only.)

### 8.4 Routing / tun / stats / MTU (xray config; official xray-core devel with tun)
Constants in `PopTunnelConfig` (`RenderParsedLink`/`NormalizeRawConfig`/`ApplyAllowLanRoutes`):
- log: `{"loglevel":"warning"}`.
- stats/policy: always present:
  `policy.levels["0"] = {statsUserUplink:true, statsUserDownlink:true}`, `policy.system = {statsInboundUplink:true,
  statsInboundDownlink:true, statsOutboundUplink:true, statsOutboundDownlink:true}`; `stats:{}`.
- api (only if `statsApiPort` non-null & >0): `{"tag":"api","listen":"127.0.0.1:<port>","services":["StatsService"]}`.
  **Current UI build passes `statsApiPort = null`** (stats come from Wintun adapter byte counters via AdapterTelemetryReader,
  service broadcasts every 1 s), so the api block is normally absent. Still support optional port for parity.
- inbounds: single tun inbound:
  `{"tag":"tun-in","protocol":"tun","settings":{"name":"PopVPN-TUN","mtu":1280,"gateway":["198.18.0.1/15"],
   "dns":[<ip1>,<ip2>],"autoSystemRoutingTable":<allowLan ? PublicInternetRoutes : ["0.0.0.0/0"]>,"autoOutboundsInterface":"auto"}}`
  Additional probe inbounds injected only inside service for route probe (`InjectProbeInbounds`): tags `dns-probe-in`
  & `probe-in` (dokodemo-door) appended to `inbounds`/routing; loopback proxy pair from `TunnelConnectivityProbe.AllocateProbePortPair()`.
- outbounds (order): `proxy` (server), `dns-out` (`{"tag":"dns-out","protocol":"dns","settings":{"nonIPQuery":"drop"}}`),
  `direct` (`{"tag":"direct","protocol":"freedom"}`), `block` (`{"tag":"block","protocol":"blackhole"}`).
  `preferFallback` handling in NormalizeRawConfig: if input has an outbound tagged `fallback` and preferFallback=true:
  clone it, set tag `proxy`, remove original `fallback`, and place clone into the `proxy` slot (or insert index 0 if
  no proxy exists). This is used by `TlsDpiPreflight.SelectReachablePreferFallbackAsync` when primary endpoint probe
  fails but fallback endpoint probe succeeds.
- dns: `{"queryStrategy":"UseIPv4","servers":[...]}` (see §5; honors existing custom servers by appending only missing
  Cloudflare/Google markers `1.1.1.1`/`cloudflare` and `8.8.8.8`/`dns.google` when DNS section already exists).
- routing: `{"domainStrategy":"AsIs","rules":[ ... ]}`. Rules added when missing (if rules array exists & non-empty,
  ensure required rules present by predicate on inboundTag tun-in/outbound tags; if empty array, fills all 4):
  1. `{type:"field", inboundTag:["tun-in"], outboundTag:"proxy"}`
  2. `{type:"field", inboundTag:["tun-in"], port:"53", network:"udp,tcp", outboundTag:"dns-out"}`
  3. `{type:"field", inboundTag:["tun-in"], network:"udp", port:"443", outboundTag:"block"}`  ← QUIC/UDP-443 block
  4. `{type:"field", inboundTag:["tun-in"], ip:["::/0"], outboundTag:"block"}` ← IPv6 leak block
  (RenderParsedLink emits same rules in different order: ::/0 block, udp443 block, DNS 53, proxy last).
- server outbound rendering (`RenderParsedLink`/`NormalizeRawConfig`):
  - vless: `protocol:"vless"`, `settings.vnext[0].users[0] = {id, encryption:"none", flow}` (level omitted/0),
    streamSettings: `network`: `tcp` (default) | `ws` | `grpc` | `xhttp` | `httpupgrade`; `security`: `none` | `tls` | `reality`.
    reality → `realitySettings{serverName, fingerprint(default "chrome"), publicKey, shortId, spiderX}`;
    tls → `tlsSettings{serverName, allowInsecure:false, fingerprint}` (`allowInsecure` forced false for line-
    derived configs; NormalizeRawConfig also forces allowInsecure=false on existing tlsSettings);
    ws → `wsSettings{path(default "/"), headers{Host}}`; grpc→`grpcSettings{serviceName}`; xhttp→`xhttpSettings{path(default "/")}`.
  - vmess: same vnext `{id, alterId:0, security:"auto"}` (tls stream).
  - shadowsocks: `protocol:"shadowsocks"`, `tag:"proxy"`, `settings:{servers:[{address,port,method:"aes-256-gcm"/input, password}]}`.
  - **trojan strictly rejected** (`Trojan protocol is strictly rejected.`); unknown scheme → `Unrecognized server link scheme.`;
    bad VLESS → `Bad VLESS link: ...`; raw JSON with no known shape → `Unsupported static config shape.`;
    JSON object accepted as static xray config (top-level `inbounds`/`outbounds`), or wrapper object with `config`/`static_config`.
  - share link input: first line/link (`FirstLink` strips comments/line endings), supports `vless://`, `vmess://`, `ss://`.
- `ExtractDnsServerIPs(json)`: reads `dns.servers` entries (string or `{address}`) → parse URI host; keep IPv4 only;
  if none → `["8.8.8.8","1.1.1.1"]`.
- `ExtractOutboundEndpoint(json)` → (host, port) of `proxy` (handles `vnext`/`servers`), used for WFP endpoint permit.

### 8.5 Protocol & mode selection
**Wire protocol names (canonical) and UI labels** (`NormalizeWireProtocol` / `DisplayNameForTransport`):

| Wire key | UI label | Aliases accepted |
|---|---|---|
| `vless_reality` | Apex Reality | `apex reality` |
| `vless_grpc` | Apex Stream | `apex stream` |
| `vmess_tls` | Nova TLS | `nova tls` |
| `shadowsocks_alt` | Pulse Stealth | `pulse stealth` |
| `vless` | Apex | `apex`, `apex (vless)` |
| `vmess` | Nova | `nova`, `nova (vmess)` |
| `shadowsocks` | Pulse | `pulse`, `ss`, `pulse (shadowsocks)` |
| `auto` | Automatic | `auto`, `automatic` |

Auto priority (`PopServerRepository.AutoProtocolPriority`): `vless_reality, vless_grpc, vmess_tls, shadowsocks_alt, shadowsocks, vless, vmess`.
`AvailableTransportKeys` = catalog-supported keys (normalized, excluding auto) ordered by AutoProtocolPriority, then any extra alphabetically; if catalog empty → AutoProtocolPriority list. `EffectiveProtocolDisplay`: "Auto · <wire-label>" when Auto (uses active transport/hint/recommended/first protocol), otherwise direct label.

**Mode ("Connection Mode"):** `auto` | `stealth` | `speed`.
- UI labels auto="Automatic", stealth="Stealth Ultra", speed="Fastest"; recommended label from server recommended_mode (`Stealth Ultra (Recommended)` / `Fastest (Recommended)` / `Automatic (Recommended)`).
- Wire impact: `v2/connect/resolve` `mode` field only (server maps mode → protocol family/transport). Mode does NOT change local xray template.
- Auto-selection: v2 catalog `recommended_mode` (if in {auto,stealth,speed}) overwrites stored `ConnectionMode` when
  `HasExplicitConnectionMode==false` and value differs; saved.
- `SettingsViewModel.NormalizeModeWire`: `stealth`/`stealth ultra`→stealth; `speed`/`fastest`→speed; else auto.
- `ResolveConnectV2Async` normalizes the same way; `preferred_protocol` normalized via `NormalizeWireProtocol`; `auto`→null; `strict_protocol` = (preferred_protocol != null) if caller didn't specify.

**Server catalog (v2 `V2ServerCatalogPayload`) fields used:** `locations[]` (location_id, representative_node_id,
country_code, country_name, city_name, tier, requires_premium, is_selectable, temporary_unlocked, lock_reason,
server_count, best_load, health_score, stealth_supported, available_protocols[], protocol_display[],
probe_targets[{ip,port}], latitude, longitude), `client_country, censorship_tier, censorship_score,
recommended_mode, recommended_protocol, recommended_protocols[], recommended_locations[], optimal_location_id`.
Client mapping (`MapLocationsV2`): id = FNV-1a 64-bit of `location_id` mod 800,000,000 + 100,000,000 (deterministic
pseudo node id for locations); representative probe target used as hostname/ip + `probe_port_override`; default
protocol if `available_protocols` empty = `vless_reality`; `DerivedPing = DerivePing(best_load)`;
order by DerivedPing. On catalog fetch (when tunnel disconnected): set `ClientCountry` from payload if origin country
not already set (save to user settings), save `RecommendedProtocols`, auto-select `RecommendedMode` as above, set
`OptimalNodeId` from `optimal_location_id`→matched location id, `RecommendedLocations`, `CensorshipTier`,
`RecommendedProtocol`; cache payload JSON.
Optimal server (`ResolveOptimalServer(isPremium, preferredProtocol)`): filter premium/selectable by isPremium; prefer
recommendedLocations set; filter by preferred protocol when not Auto; exclude cooling-down/health-bad/connection-history-cooling
servers; pick `ServerScorer.Best`, else `OptimalNodeId` if healthy/cooled, else `ServerScorer.Best`, else first.
`RecentServerIds` / `SortLowestLoad` (load asc, id asc) / `ReconnectOrder`.

### 8.6 Connection lifecycle (client + service)
1. **Bootstrap/version**: app start → `EvaluateAccessGate` (force update? auth? subscription?) → background
   `WarmUpServersAsync` (fetch v2 envelope; fallback v1; cache; `ValidatePreferredProtocol`; start ping probes),
   `VerifyAppVersionAsync` (backend version, 426 force update), `FetchIpLocationAsync`, update check loop.
   `BootstrapNetworkDto` (`client_country, censorship_tier, recommended_mode, prefer_fresh_http1,
   prefer_chunked_envelope`) from `v1/app/version`: `ApplyBootstrap` stores `server_time` clock offset and sets `_preferFreshHttp1`/
   `_preferChunkedEnvelope` if flag true **or** `censorship_tier in ("high","ultra")` **or** `client_country=="RU"`.
   (Chunked envelope protocol: `vuln/NOTES-reverse-parity.md` C1 / spec-protocol §1.6, chunk_size 6144.)
2. **Server envelope fetch** (`PopServerRepository.FetchServersInternalAsync`): single-flight lock; try v2
   `GET v2/servers/envelope` via adaptive (chunked if flag) → verify/parse; on 404 or empty/null fall back to v1
   `GET v1/servers/envelope`; cache + version; events `CatalogUpdated`; start pings. All signed with `popcore_h3`
   Ed25519 publisher key (fallback managed verify); versions `pop.server_list.version_v2` / `.version`.
3. **Connect** (`MainViewModel.ConnectTunnelInternalAsync`):
   - require active subscription; if already connecting return.
   - ensure service pipe (`EnsureConnectedAsync(2500ms)`), else error "PopVPN Windows Service is offline. Please ensure PopVPNService is running."
   - target = selected server or `SmartServer` (OptimalServer) or lowest load; if none error "No VPN servers available".
   - manual selection: `SelectedServer=target`, `RecordRecentServer(id)`; auto: keep `SelectedServer` null.
   - read fresh `UserSettings`. `attemptId = Guid "N"`.
   - **v2 path when target.LocationId non-empty**: compute wirePref=`NormalizeWireProtocol(PreferredProtocol)`;
     `isStrict = wirePref nonempty && != "auto"`;
     `learnedHint = isStrict ? null : TransportPreferenceStore.PreferredHint(clientCountry, networkKey)`;
     `coolingDown = isStrict ? [] : CoolingDownTransports(...)`;
     `excludeNodeIds = _excludedV2NodeIds ∪ RecentlyFailedNodeIds(country, networkKey, 25)` (ordered, Take(45));
     call `ResolveConnectV2Async(locationId, ConnectionMode, preferredProtocol: isStrict?wirePref:learnedHint,
       excludeNodeIds, strictProtocol: isStrict?true:(bool?)null? (passes null when not strict; request.strict_protocol only
       set when caller value true), excludeTransports: coolingDown, ct)`.
     Request DTO fields: `location_id`, `node_id` (always omitted/null from client), `mode`, `preferred_protocol` (null when auto),
     `strict_protocol` (serialized only when value provided; true when strict), `exclude_transports` (null when empty),
     `exclude_node_ids` (list, default empty), `origin_country` (normalized client country, nullable).
     On resolve failure while old tunnel still active (`wasConnectedBeforeSwitch`) & retryable: stop tunnel, retry on physical path.
     Response `V2ConnectResolveResponse` fields: `dispatch_token, node_id, location_id, country_code, city_name, mode,
     censorship_tier, protocol_fallback?, transport_key, display_label, primary_config, fallback_configs[{transport_key,
     display_label, sni, config}]`. Client sets `_activeV2NodeId`, `_activeDispatchToken`, builds candidate list
     `[(transport_key, primary_config)] + [(fb.transport_key, fb.config)]`; non-strict with >1 candidate reorders:
     preferred (not in coolingDown) first, others after. For each candidate render config:
     `RenderXrayJson(cfg, statsApiPort:null, allowLan, dohPrimary, dohSecondary, preferFallback:false)` → validate via
     `ExtractOutboundEndpoint` (fallback targetServer ip/hostname/name; port 443 if <=0). Empty → "All resolved transports failed validation".
     If non-strict & >1 candidates & not mid-session: **DPI preflight** `TlsDpiPreflight.PrioritizeAndFilterAsync(candidates,
     isStrict, 2500ms)` probes each endpoint (minimal TLS ClientHello; filters reset/blocked); report `blocked`/`timeout`
     feedback for skipped/timed-out transports; record failures in TransportPreferenceStore; use reachable candidates.
     `StartTunnelRequest`: attempt_id, config_json (candidate0), server_endpoint_ip, server_port, node_id,
     transport_key, kill_switch=settings.KillSwitchEnabled, allow_lan=settings.AllowLan,
     preserve_kill_switch=(wasConnectedBeforeSwitch && settings.KillSwitchEnabled), primary_dns_ip =
     first(ExtractDnsServerIPs(config)) ?? "8.8.8.8", candidates[]. Send via `NamedPipeClient.StartTunnelAsync`.
     Then `FetchServerConfigAsync(nodeId, target.Protocol)` (legacy warm call; `GET v1/servers/{id}/config?protocol=...`,
     EffectiveConfig = non-empty `config` ?? `static_config`); render `preRendered` with preferFallback=false; if not
     `wasConnectedBeforeSwitch`: `SelectReachablePreferFallbackAsync(preRendered, 2500ms)` — if primary probe fails but a
     `fallback` outbound succeeds, re-render with preferFallback=true and replace config; then `StartTunnel` again with updated request.
   - **v1 path when target has no LocationId**: fetch `v1/servers/{id}/config?protocol=<target.Protocol>`, render
     `RenderXrayJson(config, null, allowLan, dohPrimary, dohSecondary, false)`; preflight; build StartTunnelRequest
     (node_id=target.Id, transport_key=target.Protocol, endpoint from outbound, port default 443); StartTunnel.
   - Failure/failover: on retryable error (not 401/403/423/426/429, not OperationCanceled, not 403 `premium_required`):
     if connected && not user-stopped && not manual selection && pipe connected && network available && before deadline
     (`_v2ConnectDeadline` = +60 s; incremented failover count ≤7): pick next auto location via
     `PickNextAutoLocation(servers, failed)` (marks failed location id; `ReconnectOrder`), delay 250ms, recurse with
     isFailoverRetry=true. 403 premium_required → CheckSubscriptionStatusAsync; if still not active → stage 1 (premium gate) else show error.
     Existing-tunnel switch failure → `AttemptRollbackToPreviousTunnelAsync` restoring last verified snapshot
     (calm notice "Could not switch to <name> — kept your previous connection.").
   - **Success** (`TunnelStatusEvent.state=Connected`): clear failover counters, store `_lastVerifiedSnapshot`, flush attempt
     outcomes (report feedback ok/fail per candidate + record prefs/history), `StartTunnelSessionTelemetry(nodeId, protocol)`,
     snapshot status.
4. **Service start (`ServiceHost.ExecuteStartTunnelAsync`)**: acquire lifecycle lock; `PreserveKillSwitch` handling;
   broadcast Connecting stage (`connecting` or `switching_server` when previous state connected); for each candidate:
   - inject probe inbounds (loopback dns/proxy ports) → effective config; build NRPT/DNS list: DNS IPs from config +
     primaryDnsIp + ips; fallback `8.8.8.8; 1.1.1.1`; primaryDnsIp = join(';').
   - stop old backend; if KillSwitch && IsKillSwitchActive preserve: re-arm WFP w/ new endpoint + old tun LUID;
     start backend `xray-core.exe run -c stdin:` (write config JSON to stdin, close stdin; job object kill-on-close);
     wait for `PopVPN-TUN` LUID (5 s; error "Wintun adapter failed to initialize (tunLuid == 0)");
     `ConfigureAdapterDns("PopVPN-TUN", dnsList)`, `ConfigureAdapterMetric("PopVPN-TUN", 1)`,
     `NrptManager.AddRule(primaryDnsIp, ".")`;
     if KillSwitch → `EnableKillSwitch(endpointIp, endpointPort, tunLuid, allowLan)` else `EnableIpv6BlockOnly(tunLuid)`.
   - broadcast Connecting `verifying`; delay 250 ms; run loopback connectivity probe (`dns-probe-in` + `probe-in` via
     `TunnelConnectivityProbe`; 6000 ms timeout; probe verifies DNS and HTTPS/443 through tunnel).
     If pass → store prepared config, broadcast Connected (`stage "connected"`), log; if fail → teardown candidate, record
     outcome `blocked`/`timeout`, continue next candidate (delay 100 ms).
   - All fail → TeardownInternalAsync + broadcast Error stage `failed`, error "Unable to establish a verified route.".
   - `StartTunnelRequest.Candidates` empty ⇒ service synthesizes single candidate from top-level fields (transport default `"vless"`).
5. **Telemetry/session reporting** (UI `StartTunnelSessionTelemetry`):
   - `POST v1/tunnel/connect` `{node_id: int?, protocol_name: <activeTransportKey or protocol>}` — **`protocol_name` defaults to `"vless"` if null/blank**.
   - Background heartbeat loop: **first delay 120 s**, then `POST v1/tunnel/heartbeat` (empty body; no explicit interval
     after first — loop re-delays 120 s each iteration) while connected. On 401 where body message lacks
     `session_revoked`/`session_required`/`unauthenticated` and still authenticated → DisconnectTunnel + AuthService.LogoutAsync.
   - After **60 s** (second task): if still Connected && not cancelled → `POST v2/connect/feedback`
     `{node_id, transport_key, outcome:"ok", duration_ms:null, stage:"mid_session", origin_country, dispatch_token,
     session_duration_sec:60, failover_depth:null}`.
   - On stop/disconnect: cancel heartbeat, `POST v1/tunnel/disconnect` `{reason:"user_action"}` (duration_seconds omitted).
   - Candidate attempt feedback `POST v2/connect/feedback`: `{node_id, transport_key, outcome: ok|timeout|blocked
     (normalize: "ok"/"success"→ok, "timeout"→timeout, else blocked; if outcome != ok && !NetworkInterface.GetIsNetworkAvailable() skip send),
     duration_ms, stage: "connect"|"mid_session", origin_country, dispatch_token, session_duration_sec?, failover_depth?}`.
   - Note: `v1/tunnel/connect`/`v1/tunnel/disconnect` exist alongside v2 resolve; both are sent (v1 telemetry + v2 control).
6. **Stats & status events** (IPC broadcasts):
   - `StatsUpdated` every **1 s** while connected: `{up_bytes, down_bytes, up_speed, down_speed, duration_seconds}`
     from Wintun adapter byte counters (AdaptersTelemetryReader; reset at connect; speed = delta bytes/s).
   - `StatusChanged` on state transition: `TunnelState` 0 Disconnected, 1 Connecting, 2 Connected, 3 Disconnecting, 4 Error.
     Payload: `{state, error_message, attempt_id, active_transport_key, stage, node_id, network_epoch, probe_detail,
     attempt_outcomes:[{node_id, transport_key, outcome, duration_ms, stage}]}`. Stage values seen: `connecting`,
     `switching_server`, `switching_protocol`, `verifying`, `connected`, `disconnecting`, `disconnected`, `failed`,
     `stalled`, `crashed`. `network_epoch` bumps on physical network change/wake and triggers UI IP refresh + route check.
   - `DiagnosticsLogs`: service log ring (max 150 lines) requested by `GetDiagnosticsLogs`.
   - `VerifyRoute` request from UI (`{"reason":"..."}`) after network change/wake → service re-applies DNS/metric, probes; on failure stage `stalled`/`crashed`? (UI treats stalled/crashed as trigger for failover).
7. **Health/stall/failover (UI `HandleIpcStatus`)**:
   - On Error: record transport/node failure in TransportPreferenceStore (`stalled`/`crashed` counts as failure;
     outcomes != ok also recorded), add active node to exclude set + failed-node cooldown, connection history failure;
     if not userStopped and retries remain (`_v2ConnectDeadline` extended +45 s; `_routeFailoverCount` ≤7):
     consecutive failure count++, `HandleBackupNodeFailoverAsync` (switch to next candidate/location, mid-session flag).
     Otherwise if pending rollback snapshot → rollback; else disconnected + error "Unable to establish a verified
     encrypted route right now. Try reconnecting or switch to Fastest."
   - Crash recovery in service: up to 3 backoff attempts (array of 3 ints from static field) with stored prepared config;
     if recovered, re-arm WFP/DNS/metric, bump network epoch, broadcast Connected; else release WFP and broadcast Error stage `crashed`.
   - On wake (`WM_POWERBROADCAST` resume 18/7) or network address change while connected: bump networkEpoch, re-apply
     DNS/metric, probe route. `OnPhysicalNetworkOrWake`.
   - Physical network key change → `TransportPreferenceStore.InvalidateForNetworkChange`.
   - UI Refresh/Reconnect: `HasPendingReconnect` banner if settings changed while connected; `ReconnectNow` reconnects to
     selected/active server.
   - "Fastest" (`UseFastestAsync`): clear SelectedServer → auto connect (OptimalServer).
8. **Disconnect** (`DisconnectTunnelAsync` / `Remove`): `_userStopped=true`; stop telemetry (reports user_action);
   `StopTunnel` IPC; service Teardown (stop xray, remove NRPT, restore metric+dns=dhcp, DisableKillSwitch, release Wintun);
   broadcast Disconnecting→Disconnected; UI clears snapshot, status "Not Protected", refresh IP.
9. **Connect failure classes** (`IsTerminalNonRetryableError`): `OperationCanceledException` or `PopApiException` status
   **401, 403, 423, 426, 429** → no route failover.
10. **Auth / account lifecycle** (all account-level, not app config; see `vuln/spec-protocol.md` §1.4):
    - Login `POST v1/auth/login` `{account_number, password, account_secret?, device_id, device_name=MachineName, platform:"windows"}`
      → save `pop.auth.token`, `pop.auth.account_number`, `pop.auth.refresh_token` (if non-empty), `pop.auth.account_secret`
      (login only if provided), `pop.auth.has_subscription` "true"/"false". If `has_active_subscription=false` →
      `GET v1/entitlements/me` and promote if `IsWindowsEligible` true.
    - OTP: `POST v1/auth/otp/send {login}` → `{masked_email,...}`; `POST v1/auth/otp/verify {login, code, device_id,
      device_name, platform}`. Evict-and-login: `POST v1/auth/evict-and-login {kickout_token, evict_session_id, device_id,
      device_name, platform}`. 409 device limit → UI DeviceLimit flow (shows sessions + evict button).
    - Entitlement check: `GET v1/entitlements/me` → `IsWindowsEligible` = if `is_premium` present: false⇒false, true⇒then
      `may_connect != false`; if `is_premium` absent: `is_active && tier != "free"`; then if `allowed_platforms` non-empty
      and doesn't contain `"windows"` (case-insensitive) ⇒ false; else true. UI gate: no subscription → PremiumRequiredView
      (Refresh subscription / Switch account); `IsWindowsEligible` drives `has_subscription`.
    - Account UI: AccountSecurityView (email OTP link/verify, pending email cancel, set/change password ≥8 chars
      `POST v1/account/change-password {current_password?, password, password_confirmation}`, delete account
      `DELETE v1/account {account_number, confirm:"delete"}` with guard text "This account has an active paid
      subscription. Cancel it or contact support before deleting."; UpdateAccountEmail `PATCH v1/account` etc.);
      Sessions list from `GET v1/auth/sessions`, revoke `DELETE v1/auth/sessions/{id}`, current-session marked
      (`is_current`, "This PC · Active now"); Logout `POST v1/auth/logout` (best-effort) then ClearLocalSession deletes
      five `pop.auth.*` keys and resets AuthState (does not touch user settings/server cache). Session-expired 401
      triggers same state clear (without server logout? OnSessionExpired clears cached state only).
    - `RefreshAccountProfileAsync`: cache TTL (seconds; refresh if stale; uses monotonic guard); `RefreshSessionsAsync`
      similar with force flag; `GetAccountAsync` → `v1/account`; `v1/subscription/active` etc per spec.
    - IP location: `GET v1/geo` (authenticated API pipeline; `PopApiClient.SendAsync GET v1/geo`) → fallback direct
      `https://api.popvpn.app/api/v1/geo` → `https://ipwho.is/` → `https://speed.cloudflare.com/meta`; parsed fields
      ip, ip_type("IPv4"), city, region, country, country_code, isp, org, asn, latitude, longitude, fetched_at.
      `PersistRealOrigin` only from a fetch that started while disconnected and tunnel status still 0.

---

## 9. IPC contract (config-carrying fields; full wire in `vuln/spec-protocol.md` §5)
Pipe `PopVPN_Control` (named pipe, message mode, SDDL `D:(A;;GA;;;SY)(A;;GRGW;;;AU)(D;;GA;;;NU)`), newline JSON
`{"type":"<Type>","payload":"<JSON string>"}`.
Requests: `StartTunnel` (payload `StartTunnelRequest`), `StopTunnel`, `SetKillSwitch{enabled}`, `SetAllowLan{enabled}`,
`VerifyRoute{reason}`, `GetStatus`, `GetDiagnosticsLogs`.
`StartTunnelRequest` JSON keys (snake_case): `attempt_id, config_json, server_endpoint_ip, server_port, node_id,
transport_key, kill_switch, allow_lan, preserve_kill_switch, primary_dns_ip, candidates[{transport_key, config_json,
server_endpoint_ip, server_port}]`.
Notifications: `StatusChanged`, `StatsUpdated`, `DiagnosticsLogs`.

---

## 10. UI-exposed configuration / features (what the user can actually change & where)

`SettingsView` sections (shell nav): **Account**, **Security & Credentials**, **Connection**, **General**,
**Privacy & Diagnostics**, **How PopVPN Protects You**, **Diagnostics & Logs**.

| UI surface | Controls / actions | Backing setting / route |
|---|---|---|
| Home (DashboardShell/HomeView) | big Connect/Disconnect hero; connection mode pill; active protocol; Network location card (real IP/location); Quick servers: Auto / recent#1 / recent#2; Kill Switch toggle + pill (`On`/`Off`; `Standby`/`Active`; subtitle `Arms when you connect` / `WFP filter active` / `Protection disabled`); Allow LAN toggle; subscription plan title/expiry; update banner; fear/calm banner; pending reconnect banner | ConnectionMode, PreferredProtocol, KillSwitchEnabled, AllowLan, RecentServerIds |
| Settings → Connection | Connection Mode select (Automatic / Stealth Ultra / Fastest + "(Recommended)" label); Preferred Protocol select (Auto + catalog transport keys with display labels); DNS / DoH preset select (Automatic/Cloudflare/Google/Quad9); Reconnect-now banner when pending | ConnectionMode+HasExplicitConnectionMode, PreferredProtocol, DohPrimary/Secondary |
| Settings → General | Theme (System/Light/Dark); Language (System Default + 17 languages); Launch on startup; Start minimized to tray; Automatically check for updates; installed version + "Check for updates" (progress/status text) | ThemePreference, LanguagePreference, LaunchOnStartup, StartMinimizedToTray, AutomaticallyCheckForUpdates |
| Settings → Account | account number (copy), email display, subscription plan/expiry, Refresh subscription, Manage subscription (`account.popvpn.app`), active devices/sessions list with refresh + revoke (delete icon), Sign out | auth/account, `GET v1/auth/sessions`, `DELETE v1/auth/sessions/{id}`, logout |
| Settings → Security & Credentials (AccountSecurityView) | link email via OTP (send/verify/resend/cancel pending), set/change password (min 8 chars), delete account | account email/password routes |
| Settings → Privacy & Diagnostics / How PopVPN Protects You | Privacy policy (`popvpn.app/privacy`), Terms, privacy guide text; Diagnostics & Logs subpage | static URLs |
| Diagnostics & Logs | summary rows (App Version, Service Pipe Connected/Offline, Tunnel Status, Active Protocol, Connection Mode, Censorship Tier, Kill Switch Enabled/Off, Allow LAN, IPv6 Leak Block Always Active, Origin Country/Auto), category filter (All/VPN/Failover/Service), text filter, copy report to clipboard, **Export report** to `logs/PopVPN-Windows-Diagnostics-<ts>.txt`, clear logs, refresh, service logs from IPC | `TunnelDiagnosticsLog` + IPC `GetDiagnosticsLogs` |
| LoginView | password mode (account number + password) / OTP mode (email/login → code); device-limit screen (session list + Evict & login); error; loading | auth routes |
| ServersView / NetworkLocationView | server browser by country/city, tabs All / Recents, sorts Fastest / A→Z / Lowest load, search, show-cities toggle, fastest card, ping/load, premium locks, stealth badge | catalog + RecentServerIds; no custom list |
| Tray flyout | status icon/tooltip (`PopVPN – Protected (<city>)`, Connecting…, Disconnecting…, Not protected), duration, connect/disconnect, fastest/quick1/quick2, open app, quit | `TunnelStatus`/`SelectedServer`/QuickServers |
| Window chrome | close button hides to tray (cancel close unless quitting); second instance signals existing window (`SignaledExistingInstance` EventWaitHandle + PostMessage) and exits; single-instance mutex `Local\PopVPN_UI_SingleInstance_Mutex`; app icon state (tray-protected/connecting/off); window title updates | tray/App behavior |
| PremiumRequiredView | Refresh subscription / Switch account when authenticated but no eligible subscription | entitlements |
| PopForceUpdateView / PopUpdateDialog | forced/optional update; progress %, changelog, error, Update Now → download+verify+run installer | Sparkle/update |

---

## 11. Windows-only vs portable to Linux

| Windows feature | Windows implementation | Linux equivalent for Rust rebuild |
|---|---|---|
| Kill switch | WFP filters (ALE_AUTH_CONNECT_V4/V6), dynamic session + sublayer | nftables table (`inet popvpn`): output chain rules — allow loopback, DHCPv4 (udp 67), endpoint IP:port, tun iface, LAN subnets (if allowLan), block udp/tcp dport 53/853 on non-tun, block all IPv4, allow ::1, block IPv6. Arm on connect; remove on disconnect. (Keep IPv6-block-always while connected.) |
| IPv6 leak block | WFP V6 filters (loopback permit, block all) | nftables inet/ip6 output drop except ::1 (always while connected) |
| Allow LAN routing | xray tun `autoSystemRoutingTable` (PublicInternetRoutes CIDRs) | same xray tun JSON (Linux xray supports tun? if not: set kernel routes for those 46 CIDRs via tun, or route 0.0.0.0/0 and add LAN bypass routes) |
| TUN adapter | Wintun (`PopVPN-TUN`, `WintunCreateAdapter(name,"PopVPN",guid)`), MTU 1280, gateway 198.18.0.1/15 | Linux `tun` device (e.g. `/dev/net/tun`, name `popvpn0` or `PopVPN-TUN`), MTU 1280, address/gateway 198.18.0.1/15, set routes manually or use xray tun if available |
| DNS leak guard | NRPT rule via PowerShell/registry + adapter DNS via netsh | either rely on xray `dns` module + tun DNS 198.18.0.1 / `dns` inbound, or manage `/etc/resolv.conf` / systemd-resolved (set DNS to tun/dns servers, restore on disconnect; optionally nftables block 53/853 on physical ifaces) |
| Adapter metric 1 | netsh/Set-NetIPInterface | ip route metric on tun default route (or rely on xray tun) |
| Route verification probe | loopback dokodemo inbounds + HTTP CONNECT/DNS probe from service | same xray probe inbounds + local probe; or connect-time DNS/HTTPS via socks check |
| Startup on boot | HKCU Run `PopVPN` (`--minimized` when StartMinimizedToTray) | XDG autostart `.desktop` (systemd user unit optional); `--minimized`/hidden analogous |
| Tray / minimized | WinUI tray icon + hide window | optional CLI flag (`--minimized`, no tray) / daemonize |
| Theme / language | WinUI RequestedTheme / Win32 tray icons; localized catalogs | optional (config keep values for parity; CLI ignores theme) |
| Single instance / second launch | mutex + EventWaitHandle `Local\PopVPN_UI_ShowWindow_Event` | flock/unix socket to signal running daemon (optional) |
| Pipe IPC | Named pipe `PopVPN_Control` + SDDL/client process check | Unix domain socket `$XDG_RUNTIME_DIR/popvpn/control.sock` with same line-JSON protocol (optional for CLI/service split) |
| Secret store | DPAPI (`ProtectedData`) file per key | fallback format already defined: SHA256("PopVPN_CrossPlatform_Test_Seed_2026") AES-256-GCM nonce||tag||ct; or reuse exact fallback so a copied store is portable |
| Sparkle update | Sparkle appcast + runas Inno installer | same appcast XML/Ed25519/size verify; on Linux use update metadata only (no installer); appcast key is Windows-specific (don't use mac key) |
| Diagnostics export | clipboard + txt in `%LOCALAPPDATA%` | write txt under `~/.local/state/popvpn/logs/`; same redaction regexes |
| startup.log/ui.log/diagnostics-ring.json | `%LOCALAPPDATA%\PopVPN\logs` | `~/.local/state/popvpn/logs` |
| Device id | SHA256("popvpn:win:v1:"+MachineGuid)[:16] | keep `win-<32hex>` persisted (or derive from `/etc/machine-id` with same prefix to preserve format) |

---

## 12. Android / macOS extra fields — account-only vs app config

Cross-platform oracle facts (from `vuln/NOTES-mobile-apk.md`, `vuln/NOTES-reverse-parity.md`, `vuln/NOTES-research.md`):
- **App config parity**: same `popvpn.user.settings` concept; mac splits local prefs into UserDefaults keys
  (`pop.lastVersionV2`, `pop.install.seed`, `pop.entitlement.sealed`, `pop.hasExplicitConnectionMode`, `pop.dohSecondary`,
  `pop.appAppearance`, `pop.serverCountry`, `pop.recentServerIds`, `pop.selectedServerNodeId`, `pop.isManualServerSelection`,
  `POPCORE_*` env overrides). Semantics equivalent to Windows UserSettings fields, but names differ — **Windows blob is the
  canonical key set for 1:1 mirroring**. No new app-config item on mac/Android beyond the Windows list (mode/protocol/DoH/
  killswitch/allowLan/language/theme/recent/startup/update).
- **Account/API-only extras (not local config; do NOT add as settings)** — present in Android/mac route superset:
  - TV/login **handoff**: `v1/auth/handoff` (+ browser `https://account.popvpn.app/tv?code=POP-8492`)
  - **device login** flow: `v1/auth/device/code`, `/poll`, `/approve`, `v1/auth/device-login`, `v1/auth/register-anonymous`,
    `v1/auth/recover/password`, `v1/auth/password/email`, `v1/auth/password/reset`, `v1/accounts/*`, `v1/account/device-keys`,
    `v1/account/recovery-key`, `v1/devices/{register,unregister}`
  - **referral/rewards/monetisation**: `v1/referral/{apply,code,stats}`, `v1/rewards/{claim-daily,daily-status,history}`,
    `v1/credit/*`, `v1/promo/{redeem,validate}`, `v1/subscription/{cancel,purchase,purchase/play,request-refund}`,
    `v1/subscriptions`, `v1/store/products`, `v1/review/*`, `v1/ads/*`, `v1/notices`, `v1/notifications/config`,
    `v1/telemetry/{disconnect,funnel}`, `v1/vault/master-keys`, `v1/stats/sdk` (account/subscription/telemetry surface)
  - Account `referral_code` in AccountResponse is returned but not shown in Windows UI.
- Windows 1.1.6.9 is the authoritative config surface; mac 1.1.5-19 / Android 1.1.4 differences are platform/version not config drift.

---

## 13. Diagnostics report exact shape (`TunnelDiagnosticsLog.ExportReport`)
```
=== PopVPN Windows Diagnostics Report ===
Generated: <UTC ISO "O">

--- Runtime Summary ---
<key>: <value>   (one per summary row; raw summary keys: App Version, Service Pipe, Tunnel Status,
                  Active Protocol, Connection Mode, Censorship Tier, Kill Switch, Allow LAN,
                  IPv6 Leak Block, Origin Country)
--- Client Events (oldest -> newest) ---
[<ts O>] [<category>] <sanitized message>
(or "(no client events recorded)")
--- Service Events ---
<service lines>
(or "(no service events recorded)")
```
Sanitize regexes: Bearer `(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}` → `$1<redacted>`; JWT
`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b` → `<jwt-redacted>`; Sanctum
`\b\d+\|[A-Za-z0-9]{20,}\b` → `<token-redacted>`; IPv4 `\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b` → `…`.

---

## 14. What does NOT exist (do not invent)
- **Split tunnelling** (per-app include/exclude, IP/CIDR/domain custom lists) — none in Windows 1.1.6.9.
- **Favorites / pinned servers / custom server list** — only `RecentServerIds` (max 10) and catalog servers; `LastSelectedNodeId` is dead.
- **Auto-connect on app launch / always-on auto-connect** — none (user manually connects; auto-reconnect only after crash/network change of an already connected tunnel; auto-failover across locations).
- **Per-location mode/protocol setting** — mode/protocol are global settings; per-location only `stealth_supported`, `available_protocols`, `protocol_display`.
- **Custom DoH URL text field** — only 4 presets (though `DohPrimary/Secondary` are raw strings and FormatDohUrl supports arbitrary URL/IP).
- **Multi-hop, WireGuard/OpenVPN, SOCKS/HTTP proxy settings, port forwarding** — none.
- **Bandwidth/speed limits, MTU override** — MTU fixed 1280; no UI control; stats port not set (null).
- **Kill switch on disconnected state / boot-time kill switch** — only active while connected/connecting/switching; disarmed on teardown.
- **Settings sync across devices / cloud preferences** — all settings local (`popvpn.user.settings` store); account data is server-side only.
- **mac-only `X-Country` header, `POPCORE_*` env overrides, Sparkle mac key** — not in Windows build (do not cross-wire).
- **Windows tunnels for IPv6** — IPv6 always blocked; DNS queryStrategy UseIPv4.

---

## 15. Implementer quick checklist (Rust CLI parity)
1. Settings struct with exact defaults & JSON keys (`popvpn.user.settings`, store fallback AES-GCM format).
2. `ConnectionMode` (auto/stealth/speed) with server `recommended_mode` auto-follow until explicit change + `HasExplicitConnectionMode`.
3. `PreferredProtocol` label/wire normalization + strict_protocol / preferred hint / cooling-down exclusion logic.
4. DoH presets + FormatDohUrl + fallback-DoH rule + xray `dns.servers` + tun `dns=[ip1,ip2]` + adapter/system DNS & leak block.
5. Kill switch semantics: full IPv4 permit/block matrix + IPv6 always-block while connected + DNS 53/853 block on physical + allow-LAN subnets + disarm on disconnect + preserve on live switch.
6. `allow_lan` → PublicInternetRoutes vs 0.0.0.0/0.
7. xray config template exact (`PopVPN-TUN`, mtu 1280, gateway 198.18.0.1/15, 4 routing rules incl udp443 block & ::/0 block, dns-out/direct/block, fallback swap, trojan reject, allowInsecure=false, stats api optional).
8. Connection lifecycle: disk cache → v2/v1 envelope → catalog recommended_mode/protocols + client_country/origin persistence → resolve v2 (fields, strict, excludes) → preflight/DPI fallback → StartTunnel config + candidates → heartbeat 120s + mid-session feedback 60s + connect/disconnect telemetry.
9. Startup updates: app version bootstrap + prefer flags (fresh_http1/chunked envelope on high/ultra/RU) + Sparkle hourly check & Ed25519 verify.
10. Store keys & logs for diagnostics; export format/redaction.
