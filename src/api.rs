//! PopVPN API client: signed + encrypted request pipeline, auth, servers envelope (v1/v2 +
//! chunked GET per parity note C1), connect resolve. Spec §1, §3, §4.

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::Value;

use crate::constants::{
    self, DEFAULT_APP_VERSION, DEFAULT_BASE_URL, ENC_MEDIA_TYPE, MAX_PAYLOAD_BYTES,
};
use crate::crypto;
use crate::dto::*;
use crate::envelope::{self, VerifiedEnvelope};
use crate::store::Store;
use crate::tls::{self, PinMode};
use crate::crypto::escape_data_string;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrKind {
    Http,
    RateLimited,
    DeviceLimit,
    UpgradeRequired,
    Protocol,
    Auth,
    Transport,
    Decode,
    Internal,
}

#[derive(Debug, Clone)]
pub struct ApiError {
    pub status: Option<u16>,
    pub kind: ErrKind,
    pub message: String,
    pub code: Option<String>,
    pub kickout_token: Option<String>,
    pub retry_after: Option<u64>,
    /// Parsed DeviceLimitResponse on 409 device-limit errors (spec §1.4).
    pub device_limit: Option<DeviceLimitResponse>,
}

impl ApiError {
    pub fn new(status: Option<u16>, kind: ErrKind, message: impl Into<String>) -> Self {
        Self {
            status,
            kind,
            message: message.into(),
            code: None,
            kickout_token: None,
            retry_after: None,
            device_limit: None,
        }
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.status {
            Some(s) => write!(f, "[{} {:?}] {}", s, self.kind, self.message),
            None => write!(f, "[{:?}] {}", self.kind, self.message),
        }
    }
}

impl std::error::Error for ApiError {}

pub fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn internal_err<E: fmt::Display>(e: E) -> ApiError {
    ApiError::new(None, ErrKind::Internal, e.to_string())
}

#[derive(Debug, Clone)]
pub struct ApiConfig {
    pub base_url: String,
    pub app_version: String,
    pub pin_mode: PinMode,
    pub verbose: bool,
    /// None = use stored preference (pop.prefer_chunked_envelope) or plain.
    pub chunked: Option<bool>,
    pub state_dir: Option<std::path::PathBuf>,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            base_url: std::env::var("POPVPN_BASE_URL")
                .ok()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| DEFAULT_BASE_URL.to_string()),
            app_version: std::env::var("POPVPN_APP_VERSION")
                .ok()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| DEFAULT_APP_VERSION.to_string()),
            pin_mode: PinMode::Strict,
            verbose: false,
            chunked: None,
            state_dir: None,
        }
    }
}

pub struct ApiClient {
    pub cfg: ApiConfig,
    pub http: reqwest::blocking::Client,
    pub store: Store,
    pub clock_offset: i64,
    pub chunked_pref: bool,
}

struct AttemptResult {
    status: u16,
    headers: reqwest::header::HeaderMap,
    body: Vec<u8>,
    req_id: Option<String>,
    canon_path: String,
    sent_auth: bool,
}

#[derive(Debug)]
pub enum ServerList {
    V2 {
        catalog: V2ServerCatalogPayload,
        raw: Value,
        version: i64,
        payload_bytes: Vec<u8>,
    },
    V1 {
        nodes: ServerNodeResponse,
        raw: Value,
        version: i64,
        payload_bytes: Vec<u8>,
    },
}

fn header_str(h: &reqwest::header::HeaderMap, name: &str) -> Option<String> {
    h.get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
}

fn find_key_recursive<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    match v {
        Value::Object(m) => {
            if let Some(x) = m.get(key) {
                if !x.is_null() {
                    return Some(x);
                }
            }
            for (_k, val) in m {
                if let Some(x) = find_key_recursive(val, key) {
                    return Some(x);
                }
            }
            None
        }
        Value::Array(a) => a.iter().find_map(|x| find_key_recursive(x, key)),
        _ => None,
    }
}

fn extract_server_time(body: &[u8]) -> Option<i64> {
    let v: Value = serde_json::from_slice(body).ok()?;
    let st = find_key_recursive(&v, "server_time")?;
    st.as_i64().or_else(|| st.as_f64().map(|f| f as i64))
}

fn extract_message(body: &[u8]) -> Option<String> {
    let v: Value = serde_json::from_slice(body).ok()?;
    find_key_recursive(&v, "message")
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
}

fn extract_error_code(body: &[u8]) -> Option<String> {
    let v: Value = serde_json::from_slice(body).ok()?;
    find_key_recursive(&v, "error")
        .and_then(|x| x.as_str())
        .map(|s| s.to_string())
        .or_else(|| {
            find_key_recursive(&v, "code")
                .and_then(|x| x.as_str())
                .map(|s| s.to_string())
        })
}

fn extract_kickout_token(body: &[u8]) -> Option<String> {
    let v: Value = serde_json::from_slice(body).ok()?;
    find_key_recursive(&v, "kickout_token")
        .and_then(|x| x.as_str())
        .map(|s| s.to_string())
}

/// Parse DeviceLimitResponse from 409 body (ApiResponse<DeviceLimitResponse> or raw object).
fn extract_device_limit(body: &[u8]) -> Option<DeviceLimitResponse> {
    let v: Value = serde_json::from_slice(body).ok()?;
    let candidate = v.get("data").cloned().unwrap_or_else(|| v.clone());
    let mut dl: DeviceLimitResponse = serde_json::from_value(candidate)
        .or_else(|_| serde_json::from_value(v.clone()))
        .ok()?;
    if dl.kickout_token.is_none() {
        dl.kickout_token = extract_kickout_token(body);
    }
    Some(dl)
}

fn parse_retry_after(h: &reqwest::header::HeaderMap) -> Option<u64> {
    let raw = header_str(h, "retry-after")?;
    let t = raw.trim();
    if let Ok(secs) = t.parse::<u64>() {
        return Some(secs);
    }
    // HTTP-date (RFC 9110 IMF-fixdate): parse with httpdate
    if let Ok(dt) = httpdate::parse_http_date(t) {
        let now = SystemTime::now();
        if let Ok(d) = dt.duration_since(now) {
            return Some(d.as_secs());
        } else {
            return Some(0);
        }
    }
    None
}

fn should_retry_transport(method: &str, path: &str) -> bool {
    let m = method.to_uppercase();
    let p = path.split('?').next().unwrap_or(path).trim_start_matches('/');
    m == "GET"
        || m == "HEAD"
        || p == "v1/auth/login"
        || p == "v1/auth/refresh"
        || p == "v2/connect/resolve"
        || p == "v1/tunnel/heartbeat"
}

/// True if bytes look like an encrypted payload envelope JSON ({"v":1,"nonce","ct"}).
pub fn looks_like_encrypted_envelope(body: &[u8]) -> bool {
    if let Ok(v) = serde_json::from_slice::<Value>(body) {
        if let Some(o) = v.as_object() {
            return o.contains_key("ct")
                && o.contains_key("nonce")
                && o.get("v").and_then(|x| x.as_i64()) == Some(1);
        }
    }
    false
}

/// Decrypt an encrypted API response envelope (used for 2xx and 401 responses alike).
fn decrypt_response_envelope(
    method: &str,
    att: &AttemptResult,
    status: u16,
) -> Result<Vec<u8>, ApiError> {
    let resp_enc = header_str(&att.headers, "x-payload-enc");
    let envelope_body = looks_like_encrypted_envelope(&att.body);
    if resp_enc.as_deref() != Some("v1") && !envelope_body {
        return Err(ApiError::new(
            Some(status),
            ErrKind::Protocol,
            "Protocol violation: server did not encrypt response to encrypted request",
        ));
    }
    let resp_req_id = header_str(&att.headers, "x-payload-req-id").unwrap_or_default();
    let sent_req_id = att.req_id.clone().unwrap_or_default();
    if !resp_req_id.is_empty() && resp_req_id != sent_req_id {
        return Err(ApiError::new(
            Some(status),
            ErrKind::Protocol,
            "Decryption failed: mismatched X-Payload-Req-Id replay error",
        ));
    }
    let comp_raw = header_str(&att.headers, "x-payload-comp")
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty());
    if let Some(c) = &comp_raw {
        if c != "gzip" {
            return Err(ApiError::new(
                Some(status),
                ErrKind::Protocol,
                format!("Unsupported X-Payload-Comp: {}", c),
            ));
        }
    }
    let req_id_for_aad = if resp_req_id.is_empty() { sent_req_id } else { resp_req_id };
    let aad = crypto::response_aad(method, &att.canon_path, &req_id_for_aad, comp_raw.as_deref());
    let mut p = crypto::decrypt_envelope(&constants::payload_key(), aad.as_bytes(), &att.body)
        .map_err(|e| ApiError::new(Some(status), ErrKind::Protocol, e.to_string()))?;
    if comp_raw.as_deref() == Some("gzip") {
        p = crypto::gunzip_bounded(&p, MAX_PAYLOAD_BYTES)
            .map_err(|e| ApiError::new(Some(status), ErrKind::Protocol, e.to_string()))?;
    }
    Ok(p)
}

impl ApiClient {
    pub fn new(cfg: ApiConfig) -> anyhow::Result<Self> {
        let http = tls::build_http_client(cfg.pin_mode, cfg.verbose)?;
        let store = match &cfg.state_dir {
            Some(d) => Store::open(d.clone())?,
            None => Store::open_default()?,
        };
        let chunked_pref = match cfg.chunked {
            Some(b) => b,
            None => store
                .get_string("pop.prefer_chunked_envelope")
                .map(|s| s.trim().eq_ignore_ascii_case("true"))
                .unwrap_or(false),
        };
        let clock_offset = store
            .get_string("pop.clock_offset")
            .and_then(|s| s.trim().parse::<i64>().ok())
            .unwrap_or(0);
        Ok(Self {
            cfg,
            http,
            store,
            clock_offset,
            chunked_pref,
        })
    }

    pub fn token(&self) -> Option<String> {
        self.store
            .get_string("pop.auth.token")
            .filter(|s| !s.trim().is_empty())
    }

    pub fn refresh_token(&self) -> Option<String> {
        self.store
            .get_string("pop.auth.refresh_token")
            .filter(|s| !s.trim().is_empty())
    }

    /// Split a relative API path against base_url into (full_url, canon_path, raw_query).
    pub fn split_url(&self, path: &str) -> (String, String, String) {
        let base = self.cfg.base_url.trim_end_matches('/');
        let no_scheme = base.splitn(2, "://").nth(1).unwrap_or(base);
        let (base_path, _host) = match no_scheme.split_once('/') {
            Some((_h, p)) => (format!("/{}", p), no_scheme.split_once('/').unwrap().0),
            None => (String::new(), no_scheme),
        };
        let (p, q) = match path.split_once('?') {
            Some((p, q)) => (p, q.to_string()),
            None => (path, String::new()),
        };
        let p_trim = p.trim_start_matches('/');
        let canon_path = format!("{}/{}", base_path.trim_end_matches('/'), p_trim);
        let mut full = format!("{}/{}", base, p_trim);
        if !q.is_empty() {
            full.push('?');
            full.push_str(&q);
        }
        (full, canon_path, q)
    }

    fn update_server_time(&mut self, sec: i64) {
        let now = unix_now();
        if !(0..=4_000_000_000).contains(&sec) {
            return;
        }
        let delta = sec.saturating_sub(now);
        let ad = delta.saturating_abs();
        if ad > 10 && ad < 31_536_000 {
            self.clock_offset = delta;
            let _ = self.store.set_string("pop.clock_offset", &delta.to_string());
        } else if ad <= 10 {
            self.clock_offset = 0;
            let _ = self.store.set_string("pop.clock_offset", "0");
        }
    }

    fn attempt(
        &self,
        method: &str,
        path: &str,
        body_bytes: Option<&[u8]>,
        requires_auth: bool,
        encrypt: bool,
    ) -> Result<AttemptResult, ApiError> {
        let (full_url, canon_path, query) = self.split_url(path);
        let req_method = reqwest::Method::from_bytes(method.to_uppercase().as_bytes())
            .map_err(|e| ApiError::new(None, ErrKind::Internal, format!("bad method: {e}")))?;
        let mut rb = self.http.request(req_method, &full_url);
        rb = rb
            .header("Accept", "application/json")
            .header("X-Platform", "windows")
            .header("X-Pop-Platform", "windows")
            .header("X-Channel", "direct")
            .header("X-App-Version", &self.cfg.app_version)
            .header("X-Pop-App-Version", &self.cfg.app_version);
        if self.cfg.verbose {
            eprintln!("[api] -> {} {} (auth_req={}, enc={})", method, full_url, requires_auth, encrypt);
        }

        let token = self.token();
        let sent_auth = requires_auth && token.is_some();
        if sent_auth {
            let tok = token.unwrap();
            let device_id = self.store.get_or_create_device_id().map_err(internal_err)?;
            let ts = unix_now() + self.clock_offset;
            let nonce = self.store.next_nonce().map_err(internal_err)?;
            let canonical = crypto::canonical_request(
                method,
                &canon_path,
                &query,
                ts,
                nonce,
                &device_id,
                body_bytes,
            );
            let sig = crypto::popcore_h1_hex(canonical.as_bytes());
            if self.cfg.verbose {
                eprintln!(
                    "[api] signed canonical={:?} -> sig={}",
                    canonical, sig
                );
            }
            rb = rb
                .header("Authorization", format!("Bearer {}", tok))
                .header("X-Request-Timestamp", ts.to_string())
                .header("X-Request-Nonce", nonce.to_string())
                .header("X-Request-Device-Id", device_id)
                .header("X-Request-Signature", sig);
        }

        let mut req_id = None;
        let mut wire_body: Option<Vec<u8>> = None;
        if encrypt {
            let rid = crypto::new_request_id();
            let aad = crypto::request_aad(method, &canon_path, &rid);
            rb = rb
                .header("X-Payload-Enc", "v1")
                .header("X-Payload-Req-Id", &rid)
                .header("X-Payload-Accept-Comp", "gzip");
            if let Some(b) = body_bytes {
                if !b.is_empty() {
                    let env = crypto::encrypt_envelope(
                        &constants::payload_key(),
                        aad.as_bytes(),
                        b,
                    )
                    .map_err(internal_err)?;
                    wire_body = Some(env);
                }
            }
            req_id = Some(rid);
        } else if let Some(b) = body_bytes {
            wire_body = Some(b.to_vec());
        }

        if let Some(wb) = &wire_body {
            let ct = if encrypt {
                ENC_MEDIA_TYPE
            } else {
                "application/json"
            };
            rb = rb.header("Content-Type", ct).body(wb.clone());
        }

        let resp = rb.send().map_err(|e| {
            let timeout = e.is_timeout();
            let code = if timeout { 408u16 } else { 503u16 };
            let msg = if timeout {
                "Connection timed out...".to_string()
            } else {
                format!("HTTP transport error: {e}")
            };
            ApiError::new(Some(code), ErrKind::Transport, msg)
        })?;
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        let body = resp
            .bytes()
            .map_err(|e| ApiError::new(Some(status), ErrKind::Transport, format!("read body: {e}")))?
            .to_vec();
        if self.cfg.verbose {
            eprintln!(
                "[api] <- {} {} ({} bytes)",
                status,
                full_url,
                body.len()
            );
        }
        Ok(AttemptResult {
            status,
            headers,
            body,
            req_id,
            canon_path,
            sent_auth,
        })
    }

    /// Full request pipeline (spec §1). Returns `data` from ApiResponse<T>.
    pub fn send_request(
        &mut self,
        method: &str,
        path: &str,
        body_bytes: Option<&[u8]>,
        requires_auth: bool,
        encrypt: bool,
        allow_null_data: bool,
    ) -> Result<Value, ApiError> {
        let mut signing_retries: u32 = 2;
        let mut refreshed = false;
        let mut transport_retries: u32 = 1;

        loop {
            let att = match self.attempt(method, path, body_bytes, requires_auth, encrypt) {
                Ok(a) => a,
                Err(e) => {
                    if e.kind == ErrKind::Transport
                        && transport_retries > 0
                        && should_retry_transport(method, path)
                    {
                        transport_retries -= 1;
                        if self.cfg.verbose {
                            eprintln!("[api] transport retry: {}", e);
                        }
                        continue;
                    }
                    return Err(e);
                }
            };
            let status = att.status;

            if status == 401 {
                // The server encrypts 401 bodies too ({"v":1,"nonce":..,"ct":..}). Decrypt
                // BEFORE classifying, otherwise the envelope's own "nonce" field is
                // misread as a signing error and refresh is never attempted.
                let mut body_plain = att.body.clone();
                let encrypted = header_str(&att.headers, "x-payload-enc").as_deref() == Some("v1")
                    || looks_like_encrypted_envelope(&att.body);
                if encrypted {
                    match decrypt_response_envelope(method, &att, 401) {
                        Ok(p) => {
                            if self.cfg.verbose {
                                eprintln!("[api] 401 envelope decrypted ({} bytes)", p.len());
                            }
                            body_plain = p;
                        }
                        Err(e) => {
                            if self.cfg.verbose {
                                eprintln!("[api] 401 envelope decrypt failed: {}", e);
                            }
                        }
                    }
                }
                if let Some(st) = extract_server_time(&body_plain) {
                    self.update_server_time(st);
                }
                let body_txt = String::from_utf8_lossy(&body_plain).to_string();
                let lower = body_txt.to_lowercase();
                let p = path.split('?').next().unwrap_or(path).trim_start_matches('/');
                if p.starts_with("v1/auth/refresh") {
                    return Err(ApiError::new(Some(401), ErrKind::Auth, body_txt));
                }
                if lower.contains("nonce")
                    || lower.contains("timestamp")
                    || lower.contains("signature")
                {
                    if signing_retries > 0 {
                        signing_retries -= 1;
                        std::thread::sleep(Duration::from_millis(150));
                        continue;
                    }
                    return Err(ApiError::new(Some(401), ErrKind::Auth, body_txt));
                }
                if lower.contains("integrity") || lower.contains("attestation") {
                    return Err(ApiError::new(Some(401), ErrKind::Auth, body_txt));
                }
                if !att.sent_auth {
                    return Err(ApiError::new(Some(401), ErrKind::Auth, body_txt));
                }
                if !refreshed {
                    self.refresh()?;
                    refreshed = true;
                    continue;
                }
                return Err(ApiError::new(Some(401), ErrKind::Auth, body_txt));
            }

            if status == 426 {
                if let Some(st) = extract_server_time(&att.body) {
                    self.update_server_time(st);
                }
                let _ = self.store.set_string("pop.force_update", "true");
                let msg = extract_message(&att.body).unwrap_or_else(|| "UPGRADE_REQUIRED".into());
                return Err(ApiError::new(Some(426), ErrKind::UpgradeRequired, msg));
            }

            if status == 409 {
                let dl = extract_device_limit(&att.body);
                if let Some(k) = extract_kickout_token(&att.body).filter(|s| !s.is_empty()) {
                    let mut e = ApiError::new(
                        Some(409),
                        ErrKind::DeviceLimit,
                        extract_message(&att.body)
                            .unwrap_or_else(|| "Device limit reached".into()),
                    );
                    e.kickout_token = Some(k);
                    e.device_limit = dl;
                    return Err(e);
                }
                let txt = String::from_utf8_lossy(&att.body).to_string();
                let mut e = ApiError::new(
                    Some(409),
                    ErrKind::Http,
                    extract_message(&att.body).unwrap_or(txt),
                );
                e.device_limit = dl;
                return Err(e);
            }

            if status == 429 {
                let retry = parse_retry_after(&att.headers).map(|s| s.clamp(15, 60));
                let msg =
                    extract_message(&att.body).unwrap_or_else(|| format!("HTTP {}", status));
                let mut e = ApiError::new(Some(429), ErrKind::RateLimited, msg);
                e.retry_after = retry;
                return Err(e);
            }

            if !(200..300).contains(&status) {
                let msg =
                    extract_message(&att.body).unwrap_or_else(|| format!("HTTP {}", status));
                let mut e = ApiError::new(Some(status), ErrKind::Http, msg);
                e.code = extract_error_code(&att.body);
                return Err(e);
            }

            // 2xx: decode envelope if the request was encrypted
            let plain: Vec<u8> = if encrypt {
                decrypt_response_envelope(method, &att, status)?
            } else {
                att.body.clone()
            };

            let v: Value = serde_json::from_slice(&plain).map_err(|e| {
                ApiError::new(
                    Some(status),
                    ErrKind::Decode,
                    format!("Failed to parse API response: {e}"),
                )
            })?;

            if let Some(obj) = v.as_object() {
                let success = obj.get("success").and_then(|x| x.as_bool()).unwrap_or(false);
                if !success {
                    let msg = obj
                        .get("message")
                        .and_then(|x| x.as_str())
                        .filter(|s| !s.is_empty())
                        .unwrap_or("API request failed")
                        .to_string();
                    let code = obj
                        .get("error")
                        .and_then(|x| x.as_str())
                        .or_else(|| obj.get("code").and_then(|x| x.as_str()))
                        .map(|s| s.to_string());
                    let mut e = ApiError::new(Some(status), ErrKind::Http, msg);
                    e.code = code;
                    return Err(e);
                }
                let data = obj.get("data").cloned().unwrap_or(Value::Null);
                if data.is_null() {
                    if allow_null_data {
                        return Ok(Value::Null);
                    }
                    return Err(ApiError::new(
                        Some(status),
                        ErrKind::Decode,
                        "API returned null data object",
                    ));
                }
                return Ok(data);
            }
            if v.is_null() && allow_null_data {
                return Ok(Value::Null);
            }
            return Ok(v);
        }
    }

    pub fn get(&mut self, path: &str) -> Result<Value, ApiError> {
        self.send_request("GET", path, None, true, true, false)
    }

    /// Plain unencrypted GET /api/v1/geo (raw JSON object, not ApiResponse-wrapped).
    pub fn get_geo(&mut self) -> Result<Value, ApiError> {
        let att = self.attempt("GET", "v1/geo", None, false, false)?;
        if !(200..300).contains(&att.status) {
            return Err(ApiError::new(
                Some(att.status),
                ErrKind::Http,
                format!("HTTP {}", att.status),
            ));
        }
        serde_json::from_slice(&att.body)
            .map_err(|e| ApiError::new(Some(att.status), ErrKind::Decode, e.to_string()))
    }

    pub fn post_json(&mut self, path: &str, body: &Value) -> Result<Value, ApiError> {
        let bytes = serde_json::to_vec(body).map_err(internal_err)?;
        self.send_request("POST", path, Some(&bytes), true, true, false)
    }

    // -----------------------------------------------------------------------
    // Auth
    // -----------------------------------------------------------------------

    pub fn refresh(&mut self) -> Result<(), ApiError> {
        let rt = self.refresh_token().unwrap_or_default();
        if rt.is_empty() {
            self.store.clear_session();
            return Err(ApiError::new(None, ErrKind::Auth, "No refresh token stored"));
        }
        let body = serde_json::json!({"refresh_token": rt});
        let bytes = serde_json::to_vec(&body).map_err(internal_err)?;
        let res = self.send_request("POST", "v1/auth/refresh", Some(&bytes), false, true, false);
        match res {
            Ok(data) => {
                let r: RefreshTokenResponse =
                    serde_json::from_value(data).map_err(|e| internal_err(e))?;
                if !r.token.is_empty() {
                    let _ = self.store.set_string("pop.auth.token", &r.token);
                }
                if let Some(rt2) = r.refresh_token.as_ref().filter(|s| !s.is_empty()) {
                    let _ = self.store.set_string("pop.auth.refresh_token", rt2);
                }
                Ok(())
            }
            Err(e) => {
                // Clear local session only on 401 (invalid refresh) or missing refresh token
                // (handled above); transient timeout/503/429 must not log the user out.
                if e.status == Some(401) {
                    self.store.clear_session();
                }
                Err(e)
            }
        }
    }

    pub fn login(
        &mut self,
        account_number: &str,
        password: &str,
        account_secret: Option<&str>,
        device_name: &str,
    ) -> Result<AuthResponse, ApiError> {
        let device_id = self.store.get_or_create_device_id().map_err(internal_err)?;
        let req = LoginRequest {
            account_number: account_number.to_string(),
            password: password.to_string(),
            account_secret: account_secret.map(|s| s.to_string()),
            device_id,
            device_name: device_name.to_string(),
            platform: "windows".to_string(),
        };
        let body = serde_json::json!({
            "account_number": req.account_number,
            "password": req.password,
            "account_secret": req.account_secret,
            "device_id": req.device_id,
            "device_name": req.device_name,
            "platform": req.platform
        });
        let bytes = serde_json::to_vec(&body).map_err(internal_err)?;
        let data = self.send_request("POST", "v1/auth/login", Some(&bytes), false, true, false)?;
        let auth: AuthResponse = serde_json::from_value(data).map_err(|e| internal_err(e))?;
        self.store_auth_success(&auth, account_secret);
        Ok(auth)
    }

    /// Save AuthResponse + entitlement promotion (official OnLogin/OTP/Evict success path).
    fn store_auth_success(&mut self, auth: &AuthResponse, account_secret: Option<&str>) {
        if !auth.token.is_empty() {
            let _ = self.store.set_string("pop.auth.token", &auth.token);
        }
        if !auth.account_number.is_empty() {
            let _ = self
                .store
                .set_string("pop.auth.account_number", &auth.account_number);
        }
        if let Some(rt) = auth.refresh_token.as_ref().filter(|s| !s.is_empty()) {
            let _ = self.store.set_string("pop.auth.refresh_token", rt);
        }
        if let Some(sec) = account_secret.filter(|s| !s.is_empty()) {
            let _ = self.store.set_string("pop.auth.account_secret", sec);
        }
        let has_sub = auth.has_active_subscription.unwrap_or(false);
        let _ = self
            .store
            .set_string("pop.auth.has_subscription", if has_sub { "true" } else { "false" });
        if !has_sub {
            // spec §1.4: check entitlements/me and promote if active/eligible
            if let Ok(data) = self.get("v1/entitlements/me") {
                if let Ok(ent) = serde_json::from_value::<EffectiveEntitlement>(data) {
                    let eligible = is_windows_eligible(&ent);
                    if ent.is_active == Some(true) && eligible {
                        let _ = self.store.set_string("pop.auth.has_subscription", "true");
                    }
                }
            }
        }
    }

    /// POST v1/auth/otp/send {login} -> OtpSendResponse (unauthenticated, encrypted).
    pub fn otp_send(&mut self, login: &str) -> Result<OtpSendResponse, ApiError> {
        let body = serde_json::json!({"login": login});
        let bytes = serde_json::to_vec(&body).map_err(internal_err)?;
        let data = self
            .send_request("POST", "v1/auth/otp/send", Some(&bytes), false, true, true)?;
        if data.is_null() {
            return Ok(OtpSendResponse::default());
        }
        serde_json::from_value(data).map_err(|e| internal_err(e))
    }

    /// POST v1/auth/otp/verify {login, code, device_id, device_name, platform:"windows"}.
    pub fn otp_verify(
        &mut self,
        login: &str,
        code: &str,
        device_name: &str,
    ) -> Result<AuthResponse, ApiError> {
        let device_id = self.store.get_or_create_device_id().map_err(internal_err)?;
        let body = serde_json::json!({
            "login": login,
            "code": code,
            "device_id": device_id,
            "device_name": device_name,
            "platform": "windows"
        });
        let bytes = serde_json::to_vec(&body).map_err(internal_err)?;
        let data = self.send_request("POST", "v1/auth/otp/verify", Some(&bytes), false, true, false)?;
        let auth: AuthResponse = serde_json::from_value(data).map_err(|e| internal_err(e))?;
        self.store_auth_success(&auth, None);
        Ok(auth)
    }

    /// POST v1/auth/evict-and-login {kickout_token, evict_session_id, device_id, device_name, platform}.
    pub fn evict_and_login(
        &mut self,
        kickout_token: &str,
        evict_session_id: i64,
        device_name: &str,
    ) -> Result<AuthResponse, ApiError> {
        let device_id = self.store.get_or_create_device_id().map_err(internal_err)?;
        let body = serde_json::json!({
            "kickout_token": kickout_token,
            "evict_session_id": evict_session_id,
            "device_id": device_id,
            "device_name": device_name,
            "platform": "windows"
        });
        let bytes = serde_json::to_vec(&body).map_err(internal_err)?;
        let data = self
            .send_request("POST", "v1/auth/evict-and-login", Some(&bytes), false, true, false)?;
        let auth: AuthResponse = serde_json::from_value(data).map_err(|e| internal_err(e))?;
        self.store_auth_success(&auth, None);
        Ok(auth)
    }

    /// POST v1/auth/register (route constant, unused in Core): pass-through body; reloads
    /// auth state if the response carries a token.
    pub fn register(&mut self, body: &Value) -> Result<Value, ApiError> {
        let bytes = serde_json::to_vec(body).map_err(internal_err)?;
        let data = self.send_request("POST", "v1/auth/register", Some(&bytes), false, true, false)?;
        if let Ok(auth) = serde_json::from_value::<AuthResponse>(data.clone()) {
            if !auth.token.is_empty() {
                self.store_auth_success(&auth, None);
            }
        }
        Ok(data)
    }

    /// POST v1/account/change-password {current_password?, password, password_confirmation}.
    pub fn change_password(
        &mut self,
        current_password: Option<&str>,
        password: &str,
        confirmation: &str,
    ) -> Result<(), ApiError> {
        let body = serde_json::json!({
            "current_password": current_password,
            "password": password,
            "password_confirmation": confirmation
        });
        let bytes = serde_json::to_vec(&body).map_err(internal_err)?;
        self.send_request("POST", "v1/account/change-password", Some(&bytes), true, true, true)
            .map(|_| ())
    }

    /// PATCH v1/account UpdateAccountEmailRequest {email, current_password?}.
    pub fn update_email(&mut self, email: &str, current_password: Option<&str>) -> Result<Value, ApiError> {
        let body = serde_json::json!({
            "email": email,
            "current_password": current_password
        });
        let bytes = serde_json::to_vec(&body).map_err(internal_err)?;
        self.send_request("PATCH", "v1/account", Some(&bytes), true, true, true)
    }

    /// DELETE v1/account {account_number, confirm:"delete"}.
    pub fn delete_account(&mut self, account_number: &str) -> Result<(), ApiError> {
        let body = serde_json::json!({
            "account_number": account_number,
            "confirm": "delete"
        });
        let bytes = serde_json::to_vec(&body).map_err(internal_err)?;
        self.send_request("DELETE", "v1/account", Some(&bytes), true, true, true)
            .map(|_| ())
    }

    /// GET v1/subscription/active.
    pub fn active_subscription(&mut self) -> Result<Value, ApiError> {
        self.get("v1/subscription/active")
    }

    pub fn logout(&mut self) -> Result<(), ApiError> {
        let res = if self.token().is_some() {
            self.send_request("POST", "v1/auth/logout", None, true, true, true)
                .map(|_| ())
        } else {
            Ok(())
        };
        self.store.clear_session();
        let _ = self.store.delete("pop.auth.account_secret");
        let _ = self.store.delete("pop.force_update");
        res
    }

    pub fn check_entitlements(&mut self) -> Result<EffectiveEntitlement, ApiError> {
        let data = self.get("v1/entitlements/me")?;
        serde_json::from_value(data).map_err(|e| internal_err(e))
    }

    // -----------------------------------------------------------------------
    // App version / bootstrap
    // -----------------------------------------------------------------------

    pub fn check_app_version(&mut self) -> Result<AppVersionCheckResponse, ApiError> {
        let path = format!(
            "v1/app/version?platform=windows&current_version={}",
            escape_data_string(&self.cfg.app_version)
        );
        let data = self.send_request("GET", &path, None, false, true, false)?;
        let resp: AppVersionCheckResponse = serde_json::from_value(data).map_err(internal_err)?;
        self.apply_bootstrap(&resp);
        Ok(resp)
    }

    /// PopApiClient.ApplyBootstrap (IL): server_time, bootstrap network flags, chunked/fresh pref.
    pub fn apply_bootstrap(&mut self, resp: &AppVersionCheckResponse) -> crate::lifecycle::BootstrapRules {
        if let Some(st) = resp.server_time {
            if st > 0 {
                self.update_server_time(st);
            }
        }
        let rules = crate::lifecycle::compute_bootstrap_rules(resp.network.as_ref());
        if !rules.client_country.is_empty() {
            let _ = self.store.set_string("pop.bootstrap.client_country", &rules.client_country);
        }
        if !rules.censorship_tier.is_empty() {
            let _ = self.store.set_string("pop.bootstrap.censorship_tier", &rules.censorship_tier);
        }
        if !rules.recommended_mode.is_empty() {
            let _ = self.store.set_string("pop.bootstrap.recommended_mode", &rules.recommended_mode);
        }
        if rules.prefer_fresh_http1 {
            let _ = self.store.set_string("pop.prefer_fresh_http1", "true");
        }
        if rules.prefer_chunked_envelope {
            self.chunked_pref = true;
            let _ = self.store.set_string("pop.prefer_chunked_envelope", "true");
        }
        if let Some(b) = resp
            .network
            .as_ref()
            .and_then(|n| n.get("prefer_chunked_envelope"))
            .and_then(|x| x.as_bool())
        {
            // Explicit false only wins when no forced rule applies.
            if !rules.prefer_chunked_envelope && !b {
                self.chunked_pref = false;
                let _ = self.store.set_string("pop.prefer_chunked_envelope", "false");
            }
        }
        rules
    }

    // -----------------------------------------------------------------------
    // Servers envelope (v2 / v1 + chunked C1)
    // -----------------------------------------------------------------------

    fn fetch_envelope_adaptive(&mut self, route: &str) -> Result<String, ApiError> {
        if self.chunked_pref {
            return self.fetch_chunked_envelope(route, 6144);
        }
        let res = self.send_request("GET", route, None, true, true, false);
        match res {
            Ok(data) => extract_envelope_string(&data),
            Err(e)
                if matches!(e.status, Some(400) | Some(404) | Some(405) | Some(422) | Some(500)) =>
            {
                if self.cfg.verbose {
                    eprintln!("[api] plain envelope GET failed ({}); trying chunked mode", e);
                }
                self.fetch_chunked_envelope(route, 6144)
            }
            Err(e) => Err(e),
        }
    }

    /// Chunked envelope GET (parity note C1): max 2 attempts on 410 snapshot expiry.
    pub fn fetch_chunked_envelope(
        &mut self,
        route: &str,
        chunk_size: usize,
    ) -> Result<String, ApiError> {
        let mut last_err: Option<ApiError> = None;
        for attempt in 1..=2 {
            match self.fetch_chunked_once(route, chunk_size) {
                Ok(s) => return Ok(s),
                Err(e) => {
                    let expired = e.status == Some(410);
                    if self.cfg.verbose {
                        eprintln!("[api] chunked envelope attempt {} failed: {}", attempt, e);
                    }
                    last_err = Some(e);
                    if !expired {
                        break;
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| {
            ApiError::new(Some(410), ErrKind::Http, "Server envelope snapshot expired")
        }))
    }

    fn fetch_chunked_once(
        &mut self,
        route: &str,
        chunk_size: usize,
    ) -> Result<String, ApiError> {
        let url0 = format!("{}?chunk=0&chunk_size={}", route, chunk_size);
        let data0 = self.send_request("GET", &url0, None, true, true, false).map_err(|mut e| {
            if e.status == Some(410) {
                e.message = "Server envelope snapshot expired".into();
            } else if e.status.is_some() {
                e.message = format!("Failed to fetch server envelope chunk 0: {}", e.message);
            }
            e
        })?;
        let c0: EnvelopeChunkDto =
            serde_json::from_value(data0).map_err(|_| {
                ApiError::new(None, ErrKind::Protocol, "Malformed server envelope chunk 0")
            })?;
        if c0.snapshot.trim().is_empty()
            || !(1..=64).contains(&c0.total_chunks)
            || !c0.encoding.eq_ignore_ascii_case("gzip")
            || c0.envelope_sha256.trim().len() != 64
            || c0.chunk_data.is_empty()
            || c0.chunk_index != 0
        {
            return Err(ApiError::new(
                None,
                ErrKind::Protocol,
                "Malformed server envelope chunk 0",
            ));
        }
        let mut gz: Vec<u8> = STANDARD
            .decode(&c0.chunk_data)
            .map_err(|_| ApiError::new(None, ErrKind::Protocol, "Malformed server envelope chunk 0"))?;
        if gz.len() > MAX_PAYLOAD_BYTES {
            return Err(ApiError::new(
                None,
                ErrKind::Protocol,
                "Chunked server envelope exceeds size limit",
            ));
        }
        let snapshot = c0.snapshot.clone();
        let total = c0.total_chunks;
        for i in 1..total {
            let url = format!(
                "{}?chunk={}&chunk_size={}&snapshot={}",
                route,
                i,
                chunk_size,
                escape_data_string(&snapshot)
            );
            let data = self.send_request("GET", &url, None, true, true, false).map_err(|mut e| {
                if e.status == Some(410) {
                    e.message = "Server envelope snapshot expired".into();
                } else if e.status.is_some() {
                    e.message = format!("Failed to fetch server envelope chunk {}: {}", i, e.message);
                }
                e
            })?;
            let ci: EnvelopeChunkDto = serde_json::from_value(data).map_err(|_| {
                ApiError::new(
                    None,
                    ErrKind::Protocol,
                    format!("Malformed server envelope chunk {}", i),
                )
            })?;
            if ci.chunk_index != i || ci.chunk_data.is_empty() {
                return Err(ApiError::new(
                    None,
                    ErrKind::Protocol,
                    format!("Malformed server envelope chunk {}", i),
                ));
            }
            let part = STANDARD.decode(&ci.chunk_data).map_err(|_| {
                ApiError::new(
                    None,
                    ErrKind::Protocol,
                    format!("Malformed server envelope chunk {}", i),
                )
            })?;
            gz.extend_from_slice(&part);
            if gz.len() > MAX_PAYLOAD_BYTES {
                return Err(ApiError::new(
                    None,
                    ErrKind::Protocol,
                    "Chunked server envelope exceeds size limit",
                ));
            }
        }
        let plain = crypto::gunzip_bounded(&gz, MAX_PAYLOAD_BYTES).map_err(|e| {
            ApiError::new(None, ErrKind::Protocol, format!("Chunked server envelope gunzip: {e}"))
        })?;
        let got = crypto::sha256_hex(&plain);
        let expect = c0.envelope_sha256.trim().to_lowercase();
        if got != expect {
            return Err(ApiError::new(
                Some(500),
                ErrKind::Protocol,
                "Reassembled server envelope SHA-256 mismatch",
            ));
        }
        String::from_utf8(plain)
            .map_err(|_| ApiError::new(None, ErrKind::Protocol, "Chunked server envelope not UTF-8"))
    }

    fn fetch_envelope_verified(
        &mut self,
        route: &str,
        version_key: &str,
        cache_key: &str,
        validate_v2: bool,
    ) -> Result<VerifiedEnvelope, ApiError> {
        let raw_env = self.fetch_envelope_adaptive(route)?;
        let last = self
            .store
            .get_string(version_key)
            .and_then(|s| s.trim().parse::<i64>().ok())
            .unwrap_or(0);
        let verified = match envelope::verify_and_parse_envelope(&raw_env, last) {
            Ok(v) => v,
            Err(e1) => {
                if self.cfg.verbose {
                    eprintln!(
                        "[api] envelope verify (last_version={}) failed: {}; retrying with 0",
                        last, e1
                    );
                }
                envelope::verify_and_parse_envelope(&raw_env, 0)
                    .map_err(|e2| ApiError::new(None, ErrKind::Protocol, format!("{e1} / {e2}")))?
            }
        };
        if validate_v2 {
            envelope::parse_v2_catalog(&verified.payload)
                .map_err(|e| ApiError::new(None, ErrKind::Protocol, e.to_string()))?;
        }
        let _ = self
            .store
            .set_string(version_key, &verified.version.to_string());
        let _ = self
            .store
            .set(cache_key, &verified.payload_bytes);
        Ok(verified)
    }

    /// Fetch servers list: try v2/envelope then fall back to v1/envelope (spec §1.6).
    pub fn fetch_servers(&mut self, force_v1: bool) -> Result<ServerList, ApiError> {
        if !force_v1 {
            match self.fetch_envelope_verified(
                "v2/servers/envelope",
                "pop.server_list.version_v2",
                "pop.server_list.v2_cached_json",
                true,
            ) {
                Ok(v) => {
                    let cat = envelope::parse_v2_catalog(&v.payload).map_err(|e| {
                        ApiError::new(None, ErrKind::Protocol, e.to_string())
                    })?;
                    return Ok(ServerList::V2 {
                        catalog: cat,
                        raw: v.payload,
                        version: v.version,
                        payload_bytes: v.payload_bytes,
                    });
                }
                Err(e) => {
                    // 404 / empty / verify failure -> fall back to v1; auth/rate/transport errors bubble up
                    let fallback = matches!(
                        e.kind,
                        ErrKind::Protocol | ErrKind::Decode
                    ) || e.status == Some(404)
                        || e.status == Some(410);
                    if !fallback {
                        return Err(e);
                    }
                    if self.cfg.verbose {
                        eprintln!("[api] v2 envelope failed ({}); falling back to v1", e);
                    }
                }
            }
        }
        let v = self.fetch_envelope_verified(
            "v1/servers/envelope",
            "pop.server_list.version",
            "pop.server_list.cached_json",
            false,
        )?;
        let nodes = envelope::parse_v1_nodes(&v.payload)
            .map_err(|e| ApiError::new(None, ErrKind::Protocol, e.to_string()))?;
        Ok(ServerList::V1 {
            nodes,
            raw: v.payload,
            version: v.version,
            payload_bytes: v.payload_bytes,
        })
    }

    // -----------------------------------------------------------------------
    // Connect / config
    // -----------------------------------------------------------------------

    pub fn get_server_config(
        &mut self,
        node_id: i64,
        protocol: &str,
    ) -> Result<ServerConfigResponse, ApiError> {
        let path = format!(
            "v1/servers/{}/config?protocol={}",
            node_id,
            escape_data_string(protocol)
        );
        let data = self.get(&path)?;
        serde_json::from_value(data).map_err(|e| internal_err(e))
    }

    /// Backwards-compatible wrapper (wave3 callers): sends mode normalized, preferred protocol
    /// as given (null if auto), strict_protocol=false, empty exclude lists.
    pub fn resolve_connect(
        &mut self,
        location_id: &str,
        node_id: Option<i64>,
        mode: &str,
        preferred_protocol: &str,
        origin_country: &str,
    ) -> Result<V2ConnectResolveResponse, ApiError> {
        let pref = crate::config::preferred_protocol_wire(preferred_protocol);
        self.resolve_connect_full(
            location_id,
            node_id,
            mode,
            pref.as_deref(),
            origin_country,
            None,
            &[],
            &[],
        )
    }

    /// PopServerRepository.ResolveConnectV2Async parity: mode normalized; preferred_protocol null
    /// when Auto; strict_protocol defaults to preferred_protocol.is_some(); origin country
    /// normalized (XX -> null, UK -> GB).
    #[allow(clippy::too_many_arguments)]
    pub fn resolve_connect_full(
        &mut self,
        location_id: &str,
        node_id: Option<i64>,
        mode: &str,
        preferred_protocol: Option<&str>,
        origin_country: &str,
        strict_protocol: Option<bool>,
        exclude_transports: &[String],
        exclude_node_ids: &[i64],
    ) -> Result<V2ConnectResolveResponse, ApiError> {
        let body = build_resolve_connect_body(
            location_id,
            node_id,
            mode,
            preferred_protocol,
            origin_country,
            strict_protocol,
            exclude_transports,
            exclude_node_ids,
        );
        let bytes = serde_json::to_vec(&body).map_err(internal_err)?;
        let data =
            self.send_request("POST", "v2/connect/resolve", Some(&bytes), true, true, false)?;
        if let Ok(p) = std::env::var("POPVPN_DUMP_RESOLVE_RAW") {
            if !p.trim().is_empty() {
                let _ = std::fs::write(
                    p.trim(),
                    serde_json::to_string_pretty(&data).unwrap_or_default(),
                );
            }
        }
        serde_json::from_value(data).map_err(|e| internal_err(e))
    }

    // -----------------------------------------------------------------------
    // Lifecycle endpoints (v1/tunnel/*, v2/connect/feedback, sessions, account)
    // -----------------------------------------------------------------------

    /// POST v1/tunnel/connect {node_id, protocol_name (default "vless")}.
    pub fn tunnel_connect(&mut self, node_id: Option<i64>, protocol_name: Option<&str>) -> Result<(), ApiError> {
        let proto = protocol_name
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "vless".to_string());
        let body = serde_json::json!({
            "node_id": node_id,
            "protocol_name": proto
        });
        let bytes = serde_json::to_vec(&body).map_err(internal_err)?;
        self.send_request("POST", "v1/tunnel/connect", Some(&bytes), true, true, true).map(|_| ())
    }

    /// POST v1/tunnel/heartbeat (empty body; PopEmpty response).
    pub fn tunnel_heartbeat(&mut self) -> Result<(), ApiError> {
        self.send_request("POST", "v1/tunnel/heartbeat", None, true, true, true)
            .map(|_| ())
    }

    /// POST v1/tunnel/disconnect {reason, duration_seconds?}.
    pub fn tunnel_disconnect(&mut self, reason: &str, duration_seconds: Option<i64>) -> Result<(), ApiError> {
        let body = serde_json::json!({
            "reason": reason,
            "duration_seconds": duration_seconds
        });
        let bytes = serde_json::to_vec(&body).map_err(internal_err)?;
        self.send_request("POST", "v1/tunnel/disconnect", Some(&bytes), true, true, true).map(|_| ())
    }

    /// POST v2/connect/feedback. Outcome normalized like SendConnectFeedbackV2Async:
    /// ok/success -> "ok"; timeout -> "timeout"; anything else -> "blocked".
    pub fn send_connect_feedback(&mut self, req: &V2ConnectFeedbackRequest) -> Result<(), ApiError> {
        let outcome = match req.outcome.trim().to_lowercase().as_str() {
            "ok" | "success" => "ok",
            "timeout" => "timeout",
            _ => "blocked",
        };
        let body = serde_json::json!({
            "node_id": req.node_id,
            "transport_key": req.transport_key,
            "outcome": outcome,
            "duration_ms": req.duration_ms,
            "stage": req.stage,
            "origin_country": req.origin_country.as_deref().and_then(|s| crate::config::normalize_origin_country(s)),
            "dispatch_token": req.dispatch_token,
            "session_duration_sec": req.session_duration_sec,
            "failover_depth": req.failover_depth
        });
        let bytes = serde_json::to_vec(&body).map_err(internal_err)?;
        self.send_request("POST", "v2/connect/feedback", Some(&bytes), true, true, true).map(|_| ())
    }

    /// GET v1/auth/sessions -> list of device sessions.
    pub fn sessions(&mut self) -> Result<Vec<DeviceSession>, ApiError> {
        let data = self.get("v1/auth/sessions")?;
        serde_json::from_value(data).map_err(|e| internal_err(e))
    }

    /// DELETE v1/auth/sessions/{id} -> PopEmpty.
    pub fn revoke_session(&mut self, session_id: i64) -> Result<(), ApiError> {
        let path = format!("v1/auth/sessions/{}", session_id);
        self.send_request("DELETE", &path, None, true, true, true).map(|_| ())
    }

    /// GET v1/account (raw JSON object, tolerant to extra fields).
    pub fn account(&mut self) -> Result<Value, ApiError> {
        self.get("v1/account")
    }
}

/// Build V2ConnectResolveRequest JSON (spec §8.6.3): mode normalized; preferred_protocol
/// null when Auto; strict_protocol serialized only when true; exclude_transports null when
/// empty; exclude_node_ids list; origin_country normalized (XX->null, UK->GB).
#[allow(clippy::too_many_arguments)]
pub fn build_resolve_connect_body(
    location_id: &str,
    node_id: Option<i64>,
    mode: &str,
    preferred_protocol: Option<&str>,
    origin_country: &str,
    strict_protocol: Option<bool>,
    exclude_transports: &[String],
    exclude_node_ids: &[i64],
) -> Value {
    let mode_n = crate::config::normalize_mode(mode);
    let pref_norm = preferred_protocol
        .map(|p| crate::config::normalize_protocol_setting(p))
        .filter(|p| !p.eq_ignore_ascii_case("auto") && !p.trim().is_empty());
    let strict = strict_protocol.unwrap_or(pref_norm.is_some());
    let origin = crate::config::normalize_origin_country(origin_country);
    let excl_t: Vec<String> = exclude_transports
        .iter()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let mut body = serde_json::json!({
        "location_id": location_id,
        "node_id": node_id,
        "mode": mode_n,
        "preferred_protocol": pref_norm,
        "exclude_transports": if excl_t.is_empty() { Value::Null } else { serde_json::json!(excl_t) },
        "exclude_node_ids": exclude_node_ids,
        "origin_country": origin
    });
    if strict {
        body["strict_protocol"] = serde_json::json!(true);
    }
    body
}

fn extract_envelope_string(data: &Value) -> Result<String, ApiError> {
    if let Some(s) = data.as_str() {
        return Ok(s.to_string());
    }
    data.get("envelope")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError::new(
                None,
                ErrKind::Decode,
                "envelope response missing envelope string",
            )
        })
}

/// IsWindowsEligible(EffectiveEntitlement) per spec §8.6.10:
/// - if is_premium present: false => false; true => may_connect != false
/// - else: is_active && tier != "free"
/// - then allowed_platforms non-empty and doesn't contain "windows" (case-insensitive) => false
pub fn is_windows_eligible(e: &EffectiveEntitlement) -> bool {
    let base = match e.is_premium {
        Some(false) => false,
        Some(true) => e.may_connect != Some(false),
        None => {
            e.is_active == Some(true)
                && !e
                    .tier
                    .as_deref()
                    .map(|t| t.trim().eq_ignore_ascii_case("free"))
                    .unwrap_or(false)
        }
    };
    if !base {
        return false;
    }
    if !e.allowed_platforms.is_empty()
        && !e
            .allowed_platforms
            .iter()
            .any(|p| p.trim().eq_ignore_ascii_case("windows"))
    {
        return false;
    }
    true
}

/// Default device name: /etc/hostname or HOSTNAME or "PopVPN-Linux".
pub fn default_device_name() -> String {
    if let Ok(h) = std::fs::read_to_string("/etc/hostname") {
        let t = h.trim();
        if !t.is_empty() {
            return t.to_string();
        }
    }
    if let Ok(h) = std::env::var("HOSTNAME") {
        if !h.trim().is_empty() {
            return h.trim().to_string();
        }
    }
    "PopVPN-Linux".to_string()
}
