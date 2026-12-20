# PopVPN protocol & behavior spec (wave 2, for Rust/Linux rebuild)

Sources (all static, verified by IL disasm + arm64 emulation):
- `recon/il-PopApiClient.txt`, `il-PopAuthService.txt`, `il-PopServerRepository.txt`, `il-PopTunnelConfig.txt`,
  `il-core-all.txt`, `il-service-all.txt`, `il-core-dto.txt`, `recon/core-userstrings.txt`
- `recon/popcore-*.asm` + `tools/emu_popcore.py` (Unicorn AArch64 emulation of popcore.dll)
- test vectors in `vuln/popcore-derived-constants.txt`

## 0. Global constants

- API base: `https://api.popvpn.app/api/`
- Update feed (Sparkle): `https://dl.popvpn.app/windows/appcast.xml` (env `POPVPN_SPARKLE_FEED_URL`)
- Sparkle Ed25519 pubkey (b64): `HpwfviTdoszcHwegbTQatzNtmgvo3ccdd+8Hn0Frn5k=` (env `POPVPN_SPARKLE_PUBLIC_ED_KEY`)
  raw = `1e9c1fbe24dda2ccdc1f07a06d341ab7336d9a0be8ddc71d77ef079f416b9f99`
- App version used in headers: entry assembly version (this build 1.1.6.9); User-Agent `PopVPN-Windows/1.0`
- Media type for encrypted bodies: `application/vnd.popvpn.enc+json`
- IPC pipe name: `PopVPN_Control`
- Geo helpers: `https://api.popvpn.app/api/v1/geo`, `https://ipwho.is/`, `https://speed.cloudflare.com/meta`
- TUN adapter name: `PopVPN-TUN`; DNS presets `8.8.8.8`, `1.1.1.1`

## 1. HTTP request pipeline (PopApiClient)

Every API call goes `SendAsync<T>(method, path, bodyObj, requiresAuth, encrypt, ct, freshConnection)`:
1. `bodyBytes = JsonSerializer.SerializeToUtf8Bytes(bodyObj)` (null if no body).
2. URL = new Uri(baseUrl, path.TrimStart('/')) → absolute path is `/api/<path>`.
3. Always add headers:
   - `Accept: application/json`
   - `X-Platform: windows`, `X-Pop-Platform: windows`
   - `X-Channel: direct`
   - `X-App-Version: <ver>`, `X-Pop-App-Version: <ver>`
4. If `requiresAuth` and stored token (`pop.auth.token`) non-empty:
   - `Authorization: Bearer <token>`
   - `deviceId = DeviceIdentifier.GetOrCreate()` (see §7)
   - `ts = AdjustedUnixSeconds()` (unix seconds + server clock offset, see §1.4)
   - `nonce = NextNonce()` (monotonic int64 persisted under `pop.request.nonce`)
   - `bodyHashHex = bodyBytes? Sha256Hex(bodyBytes) : ""`
   - `canonPath = "/" + uri.AbsolutePath.TrimStart('/')`  (i.e. `/api/v1/auth/login`)
   - `canonical = string.Join("\n", [method.Method.ToUpperInvariant(), canonPath,
        CanonicalQuery(uri.Query), ts.ToString(), nonce, deviceId, bodyHashHex])`
   - `sigHex = HMAC-SHA256(key = HMAC_KEY, UTF8(canonical))` lowercase hex
     - native: `popcore_h1(canonical)` (already HMAC with embedded key); managed fallback: `DeriveSecret(pop.hmac.secret,"popvpn.hmac.secret.v1")` → HMAC-SHA256.
   - Headers: `X-Request-Timestamp`, `X-Request-Nonce`, `X-Request-Device-Id`, `X-Request-Signature`
   - CanonicalQuery: split query on `&`, split first `=`; `Uri.UnescapeDataString` key/value;
     order by key ordinal; each item = `Uri.EscapeDataString(key) + "=" + Uri.EscapeDataString(value)`; join `&`.
5. If `encrypt` and key material present:
   - `reqId = AesGcmEnvelope.NewRequestId()` = base64url(16 random bytes, no padding) (URL-safe: `-`/`_`, trim `=`)
   - Headers: `X-Payload-Enc: v1`, `X-Payload-Req-Id: <reqId>`, `X-Payload-Accept-Comp: gzip`
   - AAD = `RequestAad(method.Method, canonPath, reqId)` = UTF8(`"v1|req|" + METHOD_UPPER + "|" + canonPath + "|" + reqId`)
   - plaintext = bodyBytes (non-empty only). Cipher = AES-256-GCM(key=PAYLOAD_KEY, nonce=12 random bytes, aad=AAD,
     output = ciphertext||tag16). Body JSON = `{"v":1,"nonce":"<b64 12B>","ct":"<b64 ct||tag16>"}`
     content-type `application/vnd.popvpn.enc+json`. (native `popcore_h5` == managed `AesGcmEnvelope.Encrypt`)
   - Managed fallback key: `DeriveSecret(pop.payload.key (32B), "popvpn.payload.enc.v1")`; native key = PAYLOAD_KEY (§2).
6. Transport: HTTP client timeout 25s, no auto-redirect, no cookies, TLS cert validation = SPKI pin check (§2.3).
   - On timeout → PopApiException(408,"Connection timed out..."); other HttpRequestException → 503.
   - On transport failure/fresh-connection heuristics retries once on a fresh HTTP/1.1 socket (`Connection: close`,
     Version 1.1, VersionPolicy RequestVersionExact) for GET/HEAD or paths ending `v1/auth/login`, `v1/auth/refresh`,
     `v2/connect/resolve`, `v1/tunnel/heartbeat`.
7. Response:
   - If status 401: parse JSON `server_time` if present → clock offset update (§1.4); classify:
     - path starts `v1/auth/refresh` → None
     - lower(body) contains `nonce`|`timestamp`|`signature` → RetrySigning (retry same request after 150ms, up to 2 signing retries, decrement)
     - contains `integrity`|`attestation` → None
     - no Authorization header was sent → None
     - else → RefreshAndRetry: single-flight refresh (§1.2), then retry once (`isRetryAfterRefresh=true`)
   - If status 426 (Upgrade Required): body deserializes to `ApiResponse<AppVersionCheckResponse>` or
     `AppVersionCheckResponse`; set force_update=true, update_type="forced"; raise PopApiException(426,"UPGRADE_REQUIRED")
     and fire UpgradeRequired event.
   - If status 409: try deserialize `ApiResponse<DeviceLimitResponse>` or `DeviceLimitResponse`; if `kickout_token`
     non-empty → throw `DeviceLimitException` (UI handles eviction login).
   - If non-2xx: PopApiException(statusCode, message from body `message` ?? "HTTP <code>",
     errorCode from body `error` string or `code` string, retryAfterSeconds for 429).
     429: `Retry-After` (delta seconds or integer header) clamped 15..60; rateLimitedUntil = now+that.
   - If encrypted request (`X-Payload-Enc` was set) and response has `X-Payload-Enc: v1`:
     - `X-Payload-Req-Id` must equal sent reqId, else PopApiException("Decryption failed: mismatched X-Payload-Req-Id replay error")
     - `X-Payload-Comp` header (lower) may be `gzip` (anything else non-empty → error)
     - AAD = `ResponseAad(method, canonPath, reqId, comp)` = UTF8(`"v1|resp|" + METHOD_UPPER + "|" + canonPath + "|" + reqId + (comp!=null ? "|" + comp.Trim().ToLowerInvariant() : "")`)
     - decrypt AES-256-GCM(PAYLOAD_KEY, envelope JSON {"v":1,"nonce","ct"}, AAD); if comp=="gzip" gunzip with max 4 MiB (error "Decompressed payload exceeds 4194304 bytes")
     - if 2xx response but `X-Payload-Enc: v1` missing and request was encrypted → "Protocol violation: server did not encrypt 2xx response to encrypted request"
   - Success: deserialize `ApiResponse<T> {success,data,message,error}`; if null → "Failed to parse API response";
     if `!success` → PopApiException; if `data==null` → "API returned null data object".
   - Note: plain (unencrypted) response bodies are JSON of `ApiResponse<T>`.

### 1.1 Request body crypto header details
- When `encrypt=true` and body is empty (e.g. GET `/v1/servers/envelope`), headers `X-Payload-Enc`, `X-Payload-Req-Id`,
  `X-Payload-Accept-Comp` are still sent; server may answer encrypted (expected) using ResponseAad.
- `payload key` / `hmac secret` are native (popcore) on Windows; DPAPI store values are fallback only.

### 1.2 Token refresh
POST `v1/auth/refresh` body `{"refresh_token":"<pop.auth.refresh_token>"}` (requiresAuth=false, encrypt=true,
isRetryAfterRefresh=true, remainingSigningRetries=2, on 401 path classification returns None).
On 2xx + success: save `data.token` → `pop.auth.token`; if `data.refresh_token` non-empty save → `pop.auth.refresh_token`.
On 401: clear session secrets and fire SessionExpired. If refresh token missing: clear + SessionExpired.

### 1.3 Server clock offset
`UpdateServerTime(sec)`: delta = sec - now; if 10 < |delta| < 31536000 → offset=delta; else if |delta| <= 10 → offset=0 (else unchanged).
`AdjustedUnixSeconds = now + offset`. Applied from 401 body `server_time` and bootstrap/426/app-version `server_time`.

### 1.4 Endpoints (all relative to `/api/`)

| Name (ApiRoutes) | Method | Path | Auth | Enc | Request → Response |
|---|---|---|---|---|---|
| AuthLogin | POST | v1/auth/login | no | yes | LoginRequest → AuthResponse |
| AuthRegister | POST | v1/auth/register | ? | ? | (route constant, unused in Core) |
| AuthLogout | POST | v1/auth/logout | yes | yes | (empty) → PopEmpty |
| AuthRefresh | POST | v1/auth/refresh | no | yes | RefreshTokenRequest → RefreshTokenResponse |
| AuthOtpSend | POST | v1/auth/otp/send | no | yes | OtpSendRequest → OtpSendResponse |
| AuthOtpVerify | POST | v1/auth/otp/verify | no | yes | OtpLoginRequest → AuthResponse |
| AuthEvictAndLogin | POST | v1/auth/evict-and-login | no | yes | EvictAndLoginRequest → AuthResponse |
| AuthSessions | GET | v1/auth/sessions | yes | yes | → List<DeviceSession> |
| (revoke) | DELETE | v1/auth/sessions/{id} | yes | yes | → PopEmpty |
| InstallationsChallenge | POST | v1/installations/challenge | no | yes | ChallengeRequest{purpose} → ChallengeResponse{challenge_id,nonce,purpose} |
| InstallationsRegister | POST | v1/installations | no | yes | InstallationRegisterRequest → InstallationStatusResponse |
| InstallationsAuthenticate | POST | v1/installations/authenticate | no | yes | InstallationAuthenticateRequest → InstallationAuthResponse |
| InstallationsMe | GET | v1/installations/me | yes | yes | → InstallationStatusResponse |
| InstallationsRotateKey | POST | v1/installations/rotate-key | yes | yes | (unused in UI) |
| ServersEnvelope | GET | v1/servers/envelope | yes | yes | → {envelope:string} |
| ServerConfig | GET | v1/servers/{id}/config?protocol=<wire> | yes | yes | → ServerConfigResponse |
| ServersEnvelopeV2 | GET | v2/servers/envelope | yes | yes | → {envelope:string} |
| ConnectResolveV2 | POST | v2/connect/resolve | yes | yes | V2ConnectResolveRequest → V2ConnectResolveResponse |
| ConnectFeedbackV2 | POST | v2/connect/feedback | yes | yes | V2ConnectFeedbackRequest → PopEmpty |
| Plans | GET | v1/plans | yes | yes | (route constant) |
| EntitlementsMe | GET | v1/entitlements/me | yes | yes | → EffectiveEntitlement |
| Account | GET/PATCH/DELETE | v1/account | yes | yes | GET → AccountResponse; PATCH UpdateAccountEmailRequest; DELETE DeleteAccountRequest{account_number,confirm:"delete"} |
| AccountChangePassword | POST | v1/account/change-password | yes | yes | ChangePasswordRequest |
| AccountBindCredentials | POST | v1/account/bind-credentials | yes | yes | (route constant) |
| AccountEmailVerifyRequest | POST | v1/account/email/verify-request | yes | yes | (empty) |
| AccountEmailVerify | POST | v1/account/email/verify | yes | yes | VerifyEmailCodeRequest{code} |
| AccountEmailCancelPending | POST | v1/account/email/cancel-pending | yes | yes | (empty) |
| SubscriptionsActive | GET | v1/subscription/active | yes | yes | → ActiveSubResponse |
| TunnelConnect | POST | v1/tunnel/connect | yes | yes | TunnelConnectRequest{node_id?,protocol_name?} |
| TunnelHeartbeat | POST | v1/tunnel/heartbeat | yes | yes | (empty) |
| TunnelDisconnect | POST | v1/tunnel/disconnect | yes | yes | TunnelDisconnectRequest{reason?,duration_seconds?} |
| AppVersion | GET | v1/app/version?platform=windows&current_version=<ver> | no | yes | → AppVersionCheckResponse |

Login request fields (JSON keys): `account_number, password, account_secret, device_id, device_name, platform:"windows"`.
OtpLogin: `login, code, device_id, device_name, platform:"windows"`. EvictAndLogin: `kickout_token, evict_session_id, device_id, device_name, platform:"windows"`.
AuthResponse: `account_number, token, refresh_token, expires_at, has_active_subscription`.
RefreshTokenResponse: `token, refresh_token, expires_at`.
On login/otp/evict success: save `pop.auth.token`=token, `pop.auth.account_number`, `pop.auth.refresh_token` (if non-empty),
`pop.auth.account_secret` (login only, if provided), `pop.auth.has_subscription`="true"/"false". If `has_active_subscription` false → also GET `v1/entitlements/me` (CheckSubscriptionStatusAsync(force=true)) and if `is_active` true promote subscription.

### 1.5 JSON DTO schemas (field → JSON key)
- ApiResponse<T>: `success, data, message, error`.
- DeviceSession: `id:int, device_name, platform, last_used_at, is_current:bool`.
- DeviceLimitResponse: `active_devices_count:int, device_limit:int, kickout_token, sessions:[DeviceSession]`.
- EffectiveEntitlement: `is_active:bool, is_premium?:bool, may_connect?:bool, plan_name, tier, allowed_platforms:[], expires_at, max_devices:int`.
- ActiveSubResponse: `plan_name, expires_at, source`.
- AccountResponse: `account_number, email, has_email?, pending_email, has_pending_email?, is_email_verified:bool, has_password?, referral_code, has_active_subscription:bool, subscription_expires_at, active_subscription:ActiveSubResponse`.
- ChangePasswordRequest: `current_password, password, password_confirmation`.
- UpdateAccountEmailRequest: `email, current_password?` (ignored when null).
- DeleteAccountRequest: `account_number, confirm`.
- AppVersionCheckResponse: `update_available:bool, force_update:bool, update_type, should_prompt:bool, latest_version, min_version, download_url, changelog, optional_title, optional_message, force_title, force_message, is_blocked:bool, block_reason, network:BootstrapNetworkDto, server_time:int64?`.
- BootstrapNetworkDto: `client_country, censorship_tier, recommended_mode, prefer_fresh_http1?, prefer_chunked_envelope?`.
- IpLocationInfo: `ip, ip_type, city, region, country, country_code, isp, org, asn, latitude?, longitude?, fetched_at` (from ipwho.is/speed.cloudflare.com).
- ServerEnvelopeResponse: `{envelope: string}`.
- TunnelConnectRequest: `node_id:int?, protocol_name`. TunnelDisconnectRequest: `reason, duration_seconds:int?`.

### 1.6 Server list envelopes
`ServersEnvelopeResponse.envelope` is a JSON string (the envelope object) returned in `data.envelope`.
Envelope wire model: `{schema_version?:int (1|2, default 1), version:int64, issued_at:int64, payload:<string b64 | JSON>, signature:<b64 ed25519>}`.
Verification:
- Native (`popcore_h3`, used when popcore.dll loaded):
  - `schema_version` optional (default 1); accepted 1 or 2; `version` number > lastVersion (else "stale"); `issued_at` must be JSON number (not null).
  - `signature` base64 → 64 bytes; pubkey = PUBLISHER_PUBKEY (§2.2) embedded in popcore.
  - `payload` must be JSON string (base64):
    - canonical message = `"v{schema}|{version}|{issued_at}|" + hex_lowercase_sha256(UTF8(base64_string))`
    - verify Ed25519(pubkey, UTF8(canonical), sig).
    - decode base64 payload → `payloadBytes`; if schema==2, parse JSON and structural validate: root object has `locations` array;
      each item must be object with non-empty string `location_id` and non-empty string `country_code` (other fields optional).
  - returns (version, payloadBytes).
- Managed fallback (`ServerEnvelopeVerifier.Verify(rawJson, publisherPublicKeyB64, lastVersion)`):
  - schema 1/2; version > lastVersion; if schema1 & payload is string → same canonical as above; Ed25519 verify via NSec;
  - if payload is JSON object/array → schema ignored for canonical: Ed25519 over `UTF8(JsonElement.GetRawText())`.
  - returns (version, raw payload bytes: base64-decoded for string, raw JSON text for object).

Fetch flow (`PopServerRepository.FetchServersAsync`):
1. Try `GetServerEnvelopeAdaptiveAsync("v2/servers/envelope")`. Response 404 or empty list → fall back to v1.
2. v2 flow (`v2/servers/envelope`): envelope verify with lastVersion = store `pop.server_list.version_v2` (default 0).
   - Native: if `h3(envelopeBytes, lastVersion)` returns None → retry `h3(envelopeBytes, 0)`;
     if still None → return null (fallback). Managed fallback (when native unavailable): if `pop.publisher.public_key` set → verify
     on failure retry with lastVersion=0 (and save new version); if key empty → verify native or fail-closed.
   - Parse payload as `V2ServerCatalogPayload` (schema below); if null or locations empty → null.
   - Cache raw payload JSON-UTF8 under `pop.server_list.v2_cached_json`; save version under `pop.server_list.version_v2`.
3. v1 flow (`v1/servers/envelope`): same verify using lastVersion `pop.server_list.version`; payload is `ServerNodeResponse`
   (JSON `{optimal_node_id, recommended_locations, client_country, nodes:[ServerNodeRaw]}`); cache under `pop.server_list.cached_json`.
4. Verification is fail-closed if no key material (managed) and no native.

V2ServerCatalogPayload JSON:
`schema_version?, locations:[V2LocationItem], client_country, censorship_tier, censorship_score?, recommended_mode,
recommended_protocol, recommended_protocols:[], recommended_locations:[], optimal_location_id`.
V2LocationItem JSON: `location_id, representative_node_id?, country_code, country_name, city_name, tier, requires_premium,
is_selectable, temporary_unlocked?, lock_reason, server_count, best_load, health_score, stealth_supported,
available_protocols:[], protocol_display:[], probe_targets:[{ip,port}], latitude?, longitude?`.
ServerNodeRaw JSON: `id, name, hostname, ip_address, country_code, country_name, city, city_name, location_name, load,
load_percent?, protocol, supported_protocols:[], requires_premium, is_selectable, lock_reason`.
ServerConfigResponse JSON: `node_id, protocol, display_label, config, static_config` (EffectiveConfig = non-empty config ?? static_config).
V2ConnectResolveRequest: `location_id, node_id?, mode, preferred_protocol, strict_protocol?, exclude_transports:[], exclude_node_ids:[], origin_country`.
V2ConnectResolveResponse: `dispatch_token, node_id, location_id, country_code, city_name, mode, censorship_tier,
protocol_fallback?, transport_key, display_label, primary_config (xray JSON string), fallback_configs:[{transport_key,display_label,sni,config}]`.
V2ConnectFeedbackRequest: `node_id, transport_key, outcome, duration_ms?, stage, origin_country, dispatch_token,
session_duration_sec?, failover_depth?`.
(also see DTO table in recon/core-dto.txt).

## 2. Crypto (native popcore.dll exact)

Constants derived from popcore.dll (see `vuln/popcore-derived-constants.txt` for byte-exact derivation + test vectors):
- HMAC key (h1) `HMAC_KEY` = `2b4fcbe45f184a09398ce7a4463e62bbc0bbb02755d811ae8be75bdf36f1f18a`
  ( = SHA256(rawHmac[0:16] || "popvpn.hmac.secret.v1" || rawHmac[16:32]), rawHmac = `d1c9b5605a620763419ffbd969d1062f10d31a4220b19cff590239afa6e0ba4d` )
- Publisher Ed25519 public key (h3 verify) = `e84307124c8f87e7df278f2885beca0c5d420ceeafb76ce6b40e41179ec10833`
  (raw T2[1]; the string `"popvpn.publisher.key.v1"` is XOR'd in the same table but key1=SHA256(...)=ee1d... not used for verify)
- Payload AES-256-GCM key (h5/h6) `PAYLOAD_KEY` = `56cdebd668bac88949ec4c4dacbdaaf8a3568aaad5459d37c234302389e94b54`
  ( = SHA256(rawPayload[0:16] || "popvpn.payload.enc.v1" || rawPayload[16:32]), rawPayload = `b7bc75fcb59498bdf64a21966a9326a63f287af60202aacdd1c103e29fabe949` )
- APK cert anchor raw (h8 compare, unused by Core): `8eea67eb77c09036ad66ba23bafd6bd18854749da62856e6b75052babb76b473`
- SPKI pins (8) = raw SHA256(SPKI DER) bytes, identical to base64 strings in `PopApiClient.CloudflareRootPins`:
  1 `C5+lpZ7tcVwmwQIMcRtPbsQtWLABXhQzejna0wHFr8M=` → 0b9fa5a59eed715c26c1020c711b4f6ec42d58b0015e14337a39dad301c5afc3
  2 `diGVwiVYbubAI3RW4hB9xU8e/CH2GnkuvVFZE8zmgzI=` → 762195c225586ee6c0237456e2107dc54f1efc21f61a792ebd515913cce68332
  3 `hxqRlPTu1bMS/0DITB1SSu0vd4u/8l8TjPgfaAp63Gc=` → 871a9194f4eed5b312ff40c84c1d524aed2f778bbff25f138cf81f680a7adc67
  4 `mEflZT5enoR1FuXLgYYGqnVEoZvmf9c2bVBpiOjYQ0c=` → 9847e5653e5e9e847516e5cb818606aa7544a19be67fd7366d506988e8d84347
  5 `K89VOmb1cJAN3TK6bf4ezAbJGC1mLcG2Dh97dnwr3VQ=` → 2bcf553a66f570900ddd32ba6dfe1ecc06c9182d662dc1b60e1f7b767c2bdd54
  6 `G/ANXI8TwJTdF+AFBM8IiIUPEv0Gf6H5LA/b9guG4yE=` → 1bf00d5c8f13c094dd17e00504cf0888850f12fd067fa1f92c0fdbf60b86e321
  7 `Douxi77vs4G+Ib/BogbTFymEYq0QSFXwSgVCaZcI09Q=` → 0e8bb18bbeefb381be21bfc1a206d317298462ad104855f04a0542699708d3d4
  8 `sLVjNUaFYfW7n6EtgBeEpjOlcnBdNPMrZDRF36iwBdE=` → b0b56335468561f5bb9fa12d801784a633a572705d34f32b643445dfa8b005d1
- `popcore_flavor()` = "release"; `popcore_pin_count()` = 8; `popcore_anchor_check()` = 1 (checks pin[1] is in pin list).
- `popcore_h8(certSha256,len)`: len==0 → 1; ptr null → -1; returns 1 iff bytes == APK-cert anchor (and Windows KUSER_SHARED_DATA
  offset 0x2d4 (KdDebuggerEnabled) & 3 == 0, then anti-debug probes). Unused by current Windows Core.

### 2.1 Envelope payload encryption (h5/h6 == AesGcmEnvelope)
- AES-256-GCM, 12-byte random nonce, 16-byte tag appended to ciphertext.
- Envelope JSON (both native & managed): `{"ct":"<b64 ct||tag>","nonce":"<b64 12B>","v":1}`
  (serde_json BTreeMap → keys sorted `ct,nonce,v`; Java/System.Text.Json also same keys; field names: v:int=1, nonce, ct).
- Native h5 rejects plaintext > 4 MiB (`0x400000`).
- Decrypt validates: parse JSON, `v==1`, nonce b64 len 12, ct b64 len ≥16, AES-GCM tag; failure ⇒ None/"payload envelope malformed".
- Managed `AesGcmEnvelope` (fallback) same layout; body content-type `application/vnd.popvpn.enc+json`.

### 2.2 Envelope AADs (managed names; exact bytes)
- RequestAad(method, path, reqId) = UTF8(`"v1|req|" + method.ToUpperInvariant() + "|" + path + "|" + reqId`)
- ResponseAad(method, path, reqId, compression) = UTF8(`"v1|resp|" + method.ToUpperInvariant() + "|" + path + "|" + reqId`
  `+ (compression non-empty ? "|" + compression.Trim().ToLowerInvariant() : "")`)

### 2.3 TLS SPKI pinning (`PopApiClient.ValidateServerCertificate`)
- If PinningEnabled true (default): build X509Chain with RevocationMode=NoCheck, VerificationFlags=None; chain must build;
  iterate all chain elements (including root): get SPKI DER (`PublicKey.ExportSubjectPublicKeyInfo()`), SHA256, base64;
  if base64 ∈ 8 pins → accept, provided (native) `popcore_h2_pin(spkiDer)` returns 1 (redundant SHA256∈pins check) and `popcore_anchor_check()` true.
  Any failure → false. Pinning can only be disabled if BaseUrl host is 127.0.0.1/localhost.

### 2.4 DPAPI secret store (`DpapiSecretStore`)
- Dir: `%LOCALAPPDATA%\PopVPN\SecureStore` (`Environment.SpecialFolder.LocalApplicationData`=28 + `PopVPN/SecureStore`).
- File per key: `<sha256hex_lower(UTF8(key))>.dat`.
- Windows: `ProtectedData.Protect(bytes, null, CurrentUser)` / Unprotect.
- Non-Windows fallback (`FallbackProtect`): key = SHA256(UTF8("PopVPN_CrossPlatform_Test_Seed_2026")) (32B);
  blob = nonce(12) || tag(16) || ciphertext; AES-256-GCM with empty AAD. This makes cross-platform store trivial.
- Known store keys: `pop.auth.token`, `pop.auth.refresh_token`, `pop.auth.account_number`, `pop.auth.account_secret`,
  `pop.auth.has_subscription`, `pop.payload.key`, `pop.hmac.secret`, `pop.publisher.public_key`, `pop.request.nonce`,
  `pop.device.id`, `pop.server_list.version`, `pop.server_list.version_v2`, `pop.server_list.cached_json`,
  `pop.server_list.v2_cached_json`, `pop.transport_pref.v1`, `popvpn.user.settings`, `popvpn_conn_history`,
  `popvpn_ping_cache`, `popvpn_health_cache`, `popvpn_ping_network_sig`.

### 2.5 Key derivation helper (managed HmacSigner.DeriveSecret — matches native)
`DeriveSecret(raw32, domain)`: if len(raw32)!=32 return raw32; `SHA256(raw32[0:16] || UTF8(domain) || raw32[16:32])`.
Native KDF pads domain with prefixes/suffixes per key; all 4 native keys decoded in constants file.
`Sha256Hex(data)` = lowercase hex. `ComputeHmacHex(key32, utf8data)` = HMAC-SHA256 lowercase hex.

## 3. Device identifier
`DeviceIdentifier.GetOrCreate()`:
- On Windows: read `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` (WOW64 64 then 32 views); trim+lower;
  `"win-" + hex_lower(SHA256(UTF8("popvpn:win:v1:" + guid))[:16])`.
- If changed from stored `pop.device.id`, save it.
- Fallback: stored `pop.device.id` if length 16..128, else `"win-" + Guid.NewGuid("N")` saved.
- Linux port: generate/persist a stable `win-<32 hex>` or derive from /etc/machine-id using same salt pattern.

## 4. Update / appcast (Sparkle)
- Feed: GET SparkleFeedUrl with `User-Agent: PopVPN-Windows/<ver> (Sparkle)`; XML namespaces
  `http://www.andymatuschak.org/xml-namespaces/sparkle` (prefix sparkle) and dc.
- XML: `<channel><item>`; each item fields: enclosure[url,length,type], title, sparkle:version (build number string),
  sparkle:shortVersionString, sparkle:minimumSystemVersion, sparkle:criticalUpdate, description, sparkle:releaseNotesLink,
  sparkle:edSignature, sparkle:os, sparkle:arch, pubDate.
- Compatibility: arch arm64 accepts `arm64`/`windows-arm64`; x64 accepts `x64`/`windows-x64` (os windows).
- Newest item: compare version/build (`currentBuild` from assembly version build number).
- Update download: temp dir `%TEMP%\PopVPN\Updates`, file `PopVPN-Setup-<version>-<arch>.exe` (or `PopVPN-Setup-...`), `.part` while downloading;
  size must equal enclosure length (or Content-Length).
- **Verify download with Ed25519(SparklePublicEdKey, file_bytes, edSignature)** (NSec VerifyFileAsync → VerifyData). Reject if missing edSignature or verify fails.
- Launch installer via `runas` with args `/SILENT /CLOSEAPPLICATIONS /RESTARTAPPLICATIONS=0`; close-app flag `/CLOSEAPPLICATIONS`.
- Backend version check: GET `v1/app/version?platform=windows&current_version=<ver>` (requiresAuth=false, encrypt=true)
  → AppVersionCheckResponse; `ApplyBootstrap` stores server clock offset, sets `_preferFreshHttp1/_preferChunkedEnvelope` if
  `prefer_fresh_http1`/`prefer_chunked_envelope` or censorship_tier in ("high","ultra") or client_country=="RU".

## 5. Named-pipe IPC (`PopVPN_Control`)
- Server: `NamedPipeServerStream` message mode, max instances -1, in/out buffer 4096, SDDL
  `D:(A;;GA;;;SY)(A;;GRGW;;;AU)(D;;GA;;;NU)` (SYSTEM full, Authenticated Users read/write, Nobody deny).
- Client validation: GetNamedPipeClientProcessId → process name must be `PopVPN` or `PopVPN.UI` (dev: `dotnet`/`testhost` allowed);
  session id != 0 on Windows; exe Authenticode VerifyFile subject contains "PopVPN".
- Wire format: **one UTF-8 JSON line per message** (`StreamWriter/Reader` with `AutoFlush`, `ReadLineAsync`).
  Message envelope: `{"type":"<string>","payload":"<JSON string>"}` (payload is a JSON-encoded STRING containing the inner JSON).
- Requests (client → server):
  - `StartTunnel` payload = StartTunnelRequest JSON: `attempt_id, config_json, server_endpoint_ip, server_port, node_id,
    transport_key, kill_switch:bool, allow_lan:bool, preserve_kill_switch:bool, primary_dns_ip, candidates:[{transport_key,
    config_json, server_endpoint_ip, server_port}]`
  - `StopTunnel` payload (empty/`{}`/null)
  - `SetKillSwitch` payload `{"enabled":bool}`
  - `SetAllowLan` payload `{"enabled":bool}`
  - `VerifyRoute` payload `{"reason":"..."}` (client sends reason)
  - `GetStatus` payload (ignored)
  - `GetDiagnosticsLogs` payload (ignored)
- Notifications (server → all clients):
  - `StatusChanged` payload = JSON string of TunnelStatusEvent: `{state:int(0=Disconnected,1=Connecting,2=Connected,3=Disconnecting,4=Error), error_message, attempt_id, active_transport_key, stage, node_id, network_epoch, probe_detail, attempt_outcomes:[{node_id,transport_key,outcome,duration_ms,stage}]}`
  - `StatsUpdated` payload = JSON string of TunnelStatsEvent: `{up_bytes,down_bytes,up_speed,down_speed,duration_seconds}`
  - `DiagnosticsLogs` payload = JSON string of `[string]` lines
- Server behavior (`ServiceHost`/`NamedPipeServer`): on StartTunnel spawns/starts service state machine, creates Wintun adapter
  `PopVPN-TUN`, starts xray with config from stdin, sets routes/DNS/WFP; broadcasts state transitions. StopTunnel tears down.
  Xray backend: launch `Service/xray-core.exe run -c stdin:` with `UseShellExecute=false`, redirect stdin/stdout/stderr,
  CreateNoWindow; write config JSON string to stdin then **close stdin**; assign process to Job Object.

## 6. Xray config JSON shape (managed `PopTunnelConfig.NormalizeRawConfig`, used before IPC StartTunnel)
Input: raw config from API (`primary_config` for v2 `v2/connect/resolve`, or v1 `ServerConfigResponse.config/static_config`
which may be a share link vless://, vmess://, ss:// (trojan rejected: "Trojan protocol is strictly rejected.") or JSON),
plus flags: statsApiPort (ushort?), allowLan (bool), dohPrimary/dohSecondary (resolved DoH URIs), preferFallback.
Output (xray-core devel with TUN support — this build's xray-core has `tun` inbound):
```json
{
  "log": {"loglevel": "warning"},
  "stats": {},
  "policy": {"levels": {"0": {"statsUserUplink": true, "statsUserDownlink": true},
                        "8"?...}, "system": {"statsInboundUplink": true, "statsInboundDownlink": true,
                                             "statsOutboundUplink": true, "statsOutboundDownlink": true}},
  "api": {"tag": "api", "listen": "127.0.0.1:<statsApiPort>", "services": ["StatsService"]},
  "dns": {"servers": [{"address":"https://...doh...","domains":[...]}, "localhost", ...],
          "queryStrategy": "UseIPv4"},
  "inbounds": [
    {"tag":"tun-in","protocol":"tun","settings":{"name":"PopVPN-TUN","mtu":1280,
      "gateway":"198.18.0.1/15","dns":["..."],"autoSystemRoutingTable":true,"autoOutboundsInterface":"auto"}},
    (optionally probe inbounds: tag "probe-in"/"dns-probe-in" dokodemo-door for connectivity preflight)
  ],
  "outbounds": [
    {"tag":"proxy", ...server outbound (vless/vmess/shadowsocks) with streamSettings (tls/reality/xhttp/grpc/tcp)...},
    {"tag":"dns-out","protocol":"dns","settings":{"nonIPQuery":"drop"}},
    {"tag":"direct","protocol":"freedom"},
    {"tag":"block","protocol":"blackhole"}
    (+ fallback candidate outbound(s) when preferFallback)
  ],
  "routing": {"domainStrategy":"AsIs","rules":[
    {"type":"field","inboundTag":["tun-in"],"outboundTag":"proxy"},
    {"type":"field","inboundTag":["tun-in"],"port":"53","network":"udp,tcp","outboundTag":"dns-out"},
    {"type":"field","inboundTag":["tun-in"],"network":"udp","port":"443","outboundTag":"block"},
    {"type":"field","inboundTag":["tun-in"],"ip":["::/0"],"outboundTag":"block"}
    (LAN allow rules appended when allowLan)}
  ]
}
```
Server outbound details (from `ParsedServerLink` / `NormalizeRawConfig`):
- vless: `protocol:"vless"`, `settings:{vnext:[{address,port,users:[{id(uuid),encryption:"none",flow,level}]}]}`,
  streamSettings network tcp/httpupgrade/xhttp/grpc, security tls/reality, tlsSettings{serverName, fingerprint, allowInsecure:false},
  realitySettings{serverName, publicKey(pbk), shortId, spiderX, fingerprint}, xhttpSettings{path, host, mode...}.
- vmess: protocol vmess, settings vnext users [{id,alterId,security:"auto"}], streamSettings similar (tls).
- shadowsocks: method aes-256-gcm, password, server/port.
- JSON static config accepted directly (`config`/`static_config` may be nested JSON object/string; xray top-level JSON validated).
- Helper functions: `ApplyAllowLanRoutes`, `ExtractOutboundEndpoint`, `ExtractDnsServerIPs`, `InjectProbeInbounds`.
- `PopPingManager` uses probe targets / `TlsDpiPreflight` for connectivity testing before connect (HTTP CONNECT probe, DNS probe).

## 7. Linux port notes (implementation hints)
- Use Rust + `reqwest`/`hyper` with custom TLS cert verifier exposing SPKI DER (rustls) to reproduce pin check.
- Ed25519: `ed25519-dalek`; AES-GCM: `aes-gcm`; HMAC-SHA256: `hmac`+`sha2`.
- Secret store: SHA256("PopVPN_CrossPlatform_Test_Seed_2026") fallback AES-GCM format, or OS keyring (format above is simplest & compatible).
- TUN: either use same xray-core (Linux build with tun inbound) or run xray with socks inbound and a tun2socks/route manager;
  kill-switch → nftables; NRPT/DoH → systemd-resolved/resolv.conf or xray dns module (already injects DoH).
- IPC can be a unix socket with same line-JSON protocol for a Linux service/UI split.
- Note: `v1/installations/*` flow exists in API routes + DTOs + Ed25519Signer canonical message helpers, but no Core code calls it
  in this build (dead/prepared); key material & publisher key are embedded in popcore.dll. Only implement if server requires.
