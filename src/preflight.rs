//! DPI preflight + candidate ordering + `preferFallback` (spec-config-full §8.4/§8.6,
//! `PopVPN.Core.Tunnel.TlsDpiPreflight` IL).
//!
//! Official flow (v2 resolve path):
//!   candidate list = [(transport_key, primary_config)] + [(fb.transport_key, fb.config)]
//!   non-strict with >1 candidate reorders: preferred (not cooling down) first, others after;
//!   each candidate is rendered (`RenderXrayJson(..., preferFallback:false)`) and validated via
//!   `ExtractOutboundEndpoint` (empty endpoint => validation failure);
//!   non-strict with >1 candidate (and not mid-session) runs
//!   `PrioritizeAndFilterAsync(candidates, isStrict, 2500ms)`:
//!     probes each unique endpoint with a minimal TLS ClientHello (SNI from reality/tls
//!     settings or host), classifies Reachable / BlockedReset / TimedOut, filters
//!     reset/blocked candidates, and reports skipped transports in `SkippedBlockedTransports`
//!     / `SkippedTimedOutTransports`.
//!   `SelectReachablePreferFallbackAsync`: if the primary endpoint probe fails but an embedded
//!   outbound tagged `fallback` is reachable, re-render with preferFallback=true.
//!
//! Host boundary: preflight only opens short-lived TLS connections to candidate VPN endpoints
//! (2.5 s timeout); it never modifies host state.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use serde_json::Value;

pub const DEFAULT_PREFLIGHT_TIMEOUT_MS: u64 = 2500;
/// Official `PreflightAttemptPlan` lists only the first 4 skipped transports per list (IL
/// `Take(4)` observed around the list build); we keep all encountered and expose full lists.
pub const SKIPPED_TRANSPORT_REPORT_CAP: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PreflightEndpoint {
    pub host: String,
    pub port: u16,
    pub tls_sni: String,
}

impl PreflightEndpoint {
    pub fn new(host: impl Into<String>, port: u16, sni: Option<&str>) -> Self {
        let host = host.into();
        let tls_sni = sni
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| host.clone());
        Self {
            host,
            port: if port == 0 { 443 } else { port },
            tls_sni,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreflightProbeResult {
    Reachable,
    BlockedReset,
    TimedOut,
}

impl PreflightProbeResult {
    pub fn as_str(&self) -> &'static str {
        match self {
            PreflightProbeResult::Reachable => "reachable",
            PreflightProbeResult::BlockedReset => "blocked",
            PreflightProbeResult::TimedOut => "timeout",
        }
    }
    pub fn feedback_outcome(&self) -> &'static str {
        match self {
            PreflightProbeResult::Reachable => "ok",
            PreflightProbeResult::BlockedReset => "blocked",
            PreflightProbeResult::TimedOut => "timeout",
        }
    }
}

/// A rendered candidate (one resolved transport + rendered xray config).
#[derive(Debug, Clone)]
pub struct PreflightCandidate {
    pub transport_key: String,
    pub display_label: String,
    pub config_raw: String,
    pub config: Value,
    pub endpoint: Option<PreflightEndpoint>,
}

impl PreflightCandidate {
    pub fn from_raw(transport_key: &str, config_raw: &str, config: Value) -> Self {
        let endpoint = extract_endpoint_from_xray_json(&config);
        Self {
            transport_key: transport_key.trim().to_string(),
            display_label: crate::xray::display_label(transport_key).to_string(),
            config_raw: config_raw.to_string(),
            config,
            endpoint,
        }
    }
    pub fn endpoint_host(&self) -> Option<String> {
        self.endpoint.as_ref().map(|e| e.host.clone())
    }
    pub fn endpoint_port(&self) -> Option<u16> {
        self.endpoint.as_ref().map(|e| e.port)
    }
}

#[derive(Debug, Clone, Default)]
pub struct PreflightAttemptPlan {
    pub reachable: Vec<PreflightCandidate>,
    pub skipped_blocked: Vec<String>,
    pub skipped_timed_out: Vec<String>,
    /// All candidates that were filtered out (for feedback reporting with endpoint info).
    pub skipped_candidates: Vec<(PreflightCandidate, PreflightProbeResult)>,
}

/// `ExtractEndpointFromXrayJson(xrayJson, "proxy")` (IL type TlsDpiPreflight id=31):
/// find outbound tag `proxy` (or fallback to first non-aux outbound), read settings
/// `vnext[0]` / `servers[0]` address+port (port int or numeric string, default 443).
/// Returns None when JSON is invalid or endpoint host is empty.
pub fn extract_endpoint_from_xray_json(cfg: &Value) -> Option<PreflightEndpoint> {
    let (host, port) = crate::xray::outbound_endpoint(cfg, "*proxy*")?;
    let sni = crate::xray::outbound_sni(cfg, "*proxy*");
    Some(PreflightEndpoint::new(host, port, sni.as_deref()))
}

/// Extract endpoint for an arbitrary outbound tag (e.g. `fallback`).
pub fn extract_endpoint_for_tag(cfg: &Value, tag: &str) -> Option<PreflightEndpoint> {
    let (host, port) = crate::xray::outbound_endpoint(cfg, tag)?;
    let sni = crate::xray::outbound_sni(cfg, tag);
    Some(PreflightEndpoint::new(host, port, sni.as_deref()))
}

/// `BuildMinimalTlsClientHello(string sni)` (IL id=31 method 485): a minimal TLS 1.2/1.3
/// ClientHello record carrying SNI (when non-empty). We include TLS 1.3 supported_versions and
/// two cipher suites so modern Reality/TLS endpoints reply with ServerHello (or alert).
pub fn build_minimal_tls_client_hello(sni: &str) -> Vec<u8> {
    let sni = sni.trim();
    let mut body: Vec<u8> = Vec::with_capacity(64 + sni.len());

    // legacy_version = TLS 1.2
    body.extend_from_slice(&[0x03, 0x03]);
    // random (32 bytes) — deterministic-ish mix is fine; use simple LCG to avoid deps
    let mut seed: u64 = 0x9E37_79B9_7F4A_7C15 ^ (sni.len() as u64);
    for _ in 0..32 {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        body.push((seed >> 33) as u8);
    }
    // session_id length 0
    body.push(0x00);
    // cipher suites: TLS_AES_128_GCM_SHA256 (0x1301), TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (0xc02f)
    body.extend_from_slice(&[0x00, 0x04, 0x13, 0x01, 0xc0, 0x2f]);
    // compression methods: [null]
    body.extend_from_slice(&[0x01, 0x00]);

    // extensions
    let mut exts: Vec<u8> = Vec::new();
    if !sni.is_empty() && sni.len() <= 255 {
        let name = sni.as_bytes();
        // SNI extension: type 0x0000, ext_data = list_len(2) + type(1) + name_len(2) + name
        let ext_data_len = (2 + 1 + 2 + name.len()) as u16;
        exts.extend_from_slice(&[0x00, 0x00]);
        exts.extend_from_slice(&ext_data_len.to_be_bytes());
        exts.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
        exts.push(0x00);
        exts.extend_from_slice(&(name.len() as u16).to_be_bytes());
        exts.extend_from_slice(name);
    }
    // supported_groups: x25519 (0x001d), secp256r1 (0x0017)
    exts.extend_from_slice(&[0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17]);
    // supported_versions: TLS 1.3, TLS 1.2
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    // handshake header: ClientHello (0x01) + 3-byte length
    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x01);
    let bl = body.len();
    hs.push(((bl >> 16) & 0xff) as u8);
    hs.push(((bl >> 8) & 0xff) as u8);
    hs.push((bl & 0xff) as u8);
    hs.extend_from_slice(&body);

    // TLS record header: handshake (0x16), version 0x0301, length
    let mut rec = Vec::with_capacity(5 + hs.len());
    rec.push(0x16);
    rec.extend_from_slice(&[0x03, 0x01]);
    let hl = hs.len();
    rec.push(((hl >> 8) & 0xff) as u8);
    rec.push((hl & 0xff) as u8);
    rec.extend_from_slice(&hs);
    rec
}

/// `ProbeEndpointDetailedAsync` equivalent: TCP connect + send minimal ClientHello + wait for
/// any TLS record header from the peer (ServerHello/Alert = Reachable; EOF/RST/refused =
/// BlockedReset; no response in time = TimedOut).
pub fn probe_endpoint_detailed(ep: &PreflightEndpoint, timeout_ms: u64) -> PreflightProbeResult {
    let timeout = Duration::from_millis(timeout_ms.max(50));
    let deadline = Instant::now() + timeout;
    let addrs: Vec<_> = match (ep.host.as_str(), ep.port).to_socket_addrs() {
        Ok(it) => it.collect(),
        Err(_) => return PreflightProbeResult::BlockedReset,
    };
    if addrs.is_empty() {
        return PreflightProbeResult::BlockedReset;
    }
    let mut last_err_timeout = false;
    for addr in addrs {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            last_err_timeout = true;
            break;
        }
        let mut stream = match TcpStream::connect_timeout(&addr, rem) {
            Ok(s) => s,
            Err(e) => {
                if e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::WouldBlock
                {
                    last_err_timeout = true;
                }
                continue;
            }
        };
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return PreflightProbeResult::TimedOut;
        }
        let _ = stream.set_read_timeout(Some(rem));
        let _ = stream.set_write_timeout(Some(rem));
        let hello = build_minimal_tls_client_hello(&ep.tls_sni);
        if let Err(e) = stream.write_all(&hello) {
            match e.kind() {
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => {
                    return PreflightProbeResult::TimedOut;
                }
                _ => continue, // reset/refused -> blocked
            }
        }
        let mut hdr = [0u8; 5];
        match stream.read(&mut hdr) {
            Ok(0) => continue, // peer closed without responding => blocked/reset
            Ok(n) => {
                // Any valid TLS record type (handshake 0x16, alert 0x15, change_cipher 0x14,
                // appdata 0x17) means the TLS endpoint answered => reachable.
                if hdr[0] == 0x14 || hdr[0] == 0x15 || hdr[0] == 0x16 || hdr[0] == 0x17 {
                    return PreflightProbeResult::Reachable;
                }
                // Some middleboxes return HTTP/other bytes -> still reachable at TCP/TLS layer.
                if n > 0 {
                    return PreflightProbeResult::Reachable;
                }
                continue;
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::WouldBlock =>
            {
                return PreflightProbeResult::TimedOut;
            }
            Err(_) => continue, // ConnectionReset / BrokenPipe => blocked
        }
    }
    if last_err_timeout {
        PreflightProbeResult::TimedOut
    } else {
        PreflightProbeResult::BlockedReset
    }
}

/// `ProbeEndpointAsync` bool wrapper (Reachable only).
pub fn probe_endpoint(ep: &PreflightEndpoint, timeout_ms: u64) -> bool {
    probe_endpoint_detailed(ep, timeout_ms) == PreflightProbeResult::Reachable
}

/// Reorder candidates for non-strict auto selection (spec §8.6): preferred transport (not
/// cooling down) first, then other non-cooling-down candidates, then cooling-down ones.
/// Stable otherwise. Strict protocol leaves order unchanged.
pub fn order_candidates(
    candidates: Vec<PreflightCandidate>,
    preferred: Option<&str>,
    cooling_down: &[String],
    is_strict: bool,
) -> Vec<PreflightCandidate> {
    if is_strict || candidates.len() <= 1 {
        return candidates;
    }
    let is_cool = |tk: &str| cooling_down.iter().any(|c| c.eq_ignore_ascii_case(tk));
    let pref = preferred.map(|p| p.trim().to_lowercase());
    let mut bucket_pref: Vec<PreflightCandidate> = Vec::new();
    let mut bucket_ok: Vec<PreflightCandidate> = Vec::new();
    let mut bucket_cool: Vec<PreflightCandidate> = Vec::new();
    for c in candidates {
        let tk = c.transport_key.to_lowercase();
        if pref.as_deref() == Some(tk.as_str()) && !is_cool(&tk) {
            bucket_pref.push(c);
        } else if is_cool(&tk) {
            bucket_cool.push(c);
        } else {
            bucket_ok.push(c);
        }
    }
    bucket_pref.into_iter().chain(bucket_ok).chain(bucket_cool).collect()
}

/// `PrioritizeAndFilterAsync(candidates, isStrictProtocol, timeoutMs)`.
/// Probes each unique endpoint concurrently (bounded to 8 in-flight), classifies results,
/// and builds `PreflightAttemptPlan`. For non-strict mode unreachable candidates are moved
/// to `skipped_*` and only `reachable` remain — unless *all* are unreachable, in which case
/// the original candidates are kept as reachable (caller can still try; official error text is
/// only reported if all candidates failed validation earlier).
pub fn prioritize_and_filter(
    candidates: &[PreflightCandidate],
    is_strict: bool,
    timeout_ms: u64,
) -> PreflightAttemptPlan {
    let mut plan = PreflightAttemptPlan::default();
    if candidates.is_empty() {
        return plan;
    }
    // Deduplicate endpoints; candidates with no endpoint are treated as reachable (no probe).
    let mut unique: Vec<PreflightEndpoint> = Vec::new();
    for c in candidates {
        if let Some(ep) = &c.endpoint {
            if !unique.contains(ep) {
                unique.push(ep.clone());
            }
        }
    }
    // Probe in parallel with capped concurrency using scoped threads + mpsc.
    let mut results: HashMap<PreflightEndpoint, PreflightProbeResult> = HashMap::new();
    if !unique.is_empty() {
        let (tx, rx) = std::sync::mpsc::channel::<(PreflightEndpoint, PreflightProbeResult)>();
        let chunks: Vec<Vec<PreflightEndpoint>> = unique
            .chunks(8)
            .map(|c| c.to_vec())
            .collect();
        let mut handles = Vec::new();
        for chunk in chunks {
            let tx = tx.clone();
            let h = std::thread::spawn(move || {
                for ep in chunk {
                    let res = probe_endpoint_detailed(&ep, timeout_ms);
                    let _ = tx.send((ep, res));
                }
            });
            handles.push(h);
        }
        drop(tx);
        for (ep, res) in rx.iter() {
            results.insert(ep, res);
        }
        for h in handles {
            let _ = h.join();
        }
    }

    let mut ordered_reach: Vec<PreflightCandidate> = Vec::new();
    let mut ordered_other: Vec<PreflightCandidate> = Vec::new();
    plan.skipped_blocked = Vec::new();
    plan.skipped_timed_out = Vec::new();
    for c in candidates {
        let res = match &c.endpoint {
            Some(ep) => *results.get(ep).unwrap_or(&PreflightProbeResult::Reachable),
            None => PreflightProbeResult::Reachable,
        };
        match res {
            PreflightProbeResult::Reachable => ordered_reach.push(c.clone()),
            other => {
                if other == PreflightProbeResult::TimedOut {
                    plan.skipped_timed_out.push(c.transport_key.clone());
                } else {
                    plan.skipped_blocked.push(c.transport_key.clone());
                }
                plan.skipped_candidates.push((c.clone(), other));
                ordered_other.push(c.clone());
            }
        }
    }
    if ordered_reach.is_empty() {
        // All failed: keep original candidates so the caller can still attempt (official
        // service would try each; preflight is advisory when everything is blocked).
        plan.reachable = candidates.to_vec();
    } else if is_strict {
        // Strict protocol: keep all candidates but reachable first (do not drop alternatives).
        ordered_reach.extend(ordered_other);
        plan.reachable = ordered_reach;
    } else {
        plan.reachable = ordered_reach;
    }
    plan
}

/// `SelectReachablePreferFallbackAsync(xrayJson, timeoutMs)`: probe primary proxy endpoint;
/// if primary is unreachable and an outbound tagged `fallback` has a reachable endpoint,
/// return preference for `preferFallback=true`.
pub fn select_reachable_prefer_fallback(
    cfg: &Value,
    timeout_ms: u64,
) -> (bool, PreflightProbeResult, Option<PreflightProbeResult>) {
    let Some(primary) = extract_endpoint_from_xray_json(cfg) else {
        return (false, PreflightProbeResult::BlockedReset, None);
    };
    let p_res = probe_endpoint_detailed(&primary, timeout_ms);
    if p_res == PreflightProbeResult::Reachable {
        return (false, p_res, None);
    }
    let Some(fb_ep) = extract_endpoint_for_tag(cfg, "fallback") else {
        return (false, p_res, None);
    };
    let f_res = probe_endpoint_detailed(&fb_ep, timeout_ms);
    let prefer = f_res == PreflightProbeResult::Reachable;
    (prefer, p_res, Some(f_res))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn client_hello_shape_and_sni() {
        let h = build_minimal_tls_client_hello("example.popvpn.app");
        assert_eq!(h[0], 0x16); // handshake record
        assert_eq!(&h[1..3], &[0x03, 0x01]);
        let rec_len = u16::from_be_bytes([h[3], h[4]]) as usize;
        assert_eq!(rec_len, h.len() - 5);
        assert_eq!(h[5], 0x01); // ClientHello
        let body = &h[9..];
        assert_eq!(&body[0..2], &[0x03, 0x03]);
        // SNI bytes present
        let needle = b"example.popvpn.app";
        assert!(h.windows(needle.len()).any(|w| w == needle));
        // empty SNI still valid record
        let h2 = build_minimal_tls_client_hello("");
        assert_eq!(h2[0], 0x16);
    }

    #[test]
    fn probe_reachable_blocked_and_timeout() {
        // Reachable: server replies with a TLS ServerHello-like record header.
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let t = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut buf = [0u8; 256];
            let _ = s.read(&mut buf);
            let _ = s.write_all(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00]);
        });
        let ep = PreflightEndpoint::new("127.0.0.1", port, Some("x.test"));
        assert_eq!(probe_endpoint_detailed(&ep, 1500), PreflightProbeResult::Reachable);
        t.join().unwrap();

        // Blocked: accept then immediately close (RST/EOF).
        let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let port2 = l2.local_addr().unwrap().port();
        let t2 = std::thread::spawn(move || {
            let (s, _) = l2.accept().unwrap();
            drop(s);
        });
        let ep2 = PreflightEndpoint::new("127.0.0.1", port2, None);
        assert_eq!(probe_endpoint_detailed(&ep2, 1500), PreflightProbeResult::BlockedReset);
        t2.join().unwrap();

        // Timed out: accept and never reply.
        let l3 = TcpListener::bind("127.0.0.1:0").unwrap();
        let port3 = l3.local_addr().unwrap().port();
        let t3 = std::thread::spawn(move || {
            let (s, _) = l3.accept().unwrap();
            std::thread::sleep(Duration::from_millis(600));
            drop(s);
        });
        let ep3 = PreflightEndpoint::new("127.0.0.1", port3, Some("x.test"));
        assert_eq!(probe_endpoint_detailed(&ep3, 150), PreflightProbeResult::TimedOut);
        t3.join().unwrap();

        // Refused port -> blocked reset
        let l4 = TcpListener::bind("127.0.0.1:0").unwrap();
        let port4 = l4.local_addr().unwrap().port();
        drop(l4);
        let ep4 = PreflightEndpoint::new("127.0.0.1", port4, None);
        assert_eq!(probe_endpoint_detailed(&ep4, 500), PreflightProbeResult::BlockedReset);
    }

    fn cand(tk: &str, host: &str, port: u16) -> PreflightCandidate {
        PreflightCandidate {
            transport_key: tk.into(),
            display_label: tk.into(),
            config_raw: String::new(),
            config: Value::Null,
            endpoint: Some(PreflightEndpoint::new(host, port, None)),
        }
    }

    #[test]
    fn prioritizes_reachable_and_filters_blocked() {
        // reachable server
        let lr = TcpListener::bind("127.0.0.1:0").unwrap();
        let pr = lr.local_addr().unwrap().port();
        let tr = std::thread::spawn(move || {
            let (mut s, _) = lr.accept().unwrap();
            let mut b = [0u8; 256];
            let _ = s.read(&mut b);
            let _ = s.write_all(&[0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x00]);
        });
        // blocked server
        let lb = TcpListener::bind("127.0.0.1:0").unwrap();
        let pb = lb.local_addr().unwrap().port();
        let tb = std::thread::spawn(move || {
            let (s, _) = lb.accept().unwrap();
            drop(s);
        });
        let cands = vec![
            PreflightCandidate { transport_key: "vless_reality".into(), display_label: "".into(), config_raw: "".into(), config: Value::Null, endpoint: None },
            cand("shadowsocks_alt", "127.0.0.1", pb),
            cand("vless_grpc", "127.0.0.1", pr),
        ];
        let plan = prioritize_and_filter(&cands, false, 1500);
        let tks: Vec<_> = plan.reachable.iter().map(|c| c.transport_key.clone()).collect();
        assert!(tks.contains(&"vless_grpc".to_string()));
        assert!(tks.contains(&"vless_reality".to_string())); // no endpoint -> always kept
        assert!(plan.skipped_blocked.contains(&"shadowsocks_alt".to_string()));
        assert!(!tks.contains(&"shadowsocks_alt".to_string()));
        tr.join().unwrap();
        tb.join().unwrap();

        // strict keeps blocked candidates after reachable
        let lb2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let pb2 = lb2.local_addr().unwrap().port();
        let tb2 = std::thread::spawn(move || {
            let (s, _) = lb2.accept().unwrap();
            drop(s);
        });
        let lr2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let pr2 = lr2.local_addr().unwrap().port();
        let tr2 = std::thread::spawn(move || {
            let (mut s, _) = lr2.accept().unwrap();
            let mut b = [0u8; 256];
            let _ = s.read(&mut b);
            let _ = s.write_all(&[0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x00]);
        });
        let c2 = vec![cand("a_blocked", "127.0.0.1", pb2), cand("b_reach", "127.0.0.1", pr2)];
        let plan2 = prioritize_and_filter(&c2, true, 1500);
        assert_eq!(plan2.reachable.len(), 2);
        assert_eq!(plan2.reachable[0].transport_key, "b_reach");
        tb2.join().unwrap();
        tr2.join().unwrap();
    }

    #[test]
    fn order_candidates_preferred_and_cooling() {
        let mk = |tk: &str| PreflightCandidate {
            transport_key: tk.into(),
            display_label: String::new(),
            config_raw: String::new(),
            config: Value::Null,
            endpoint: None,
        };
        let list = vec![mk("vless_reality"), mk("vless_grpc"), mk("shadowsocks_alt")];
        let ordered = order_candidates(list.clone(), Some("vless_grpc"), &["vless_reality".into()], false);
        let tks: Vec<_> = ordered.iter().map(|c| c.transport_key.as_str()).collect();
        assert_eq!(tks, vec!["vless_grpc", "shadowsocks_alt", "vless_reality"]);
        // Strict leaves order unchanged
        let strict = order_candidates(list.clone(), Some("vless_grpc"), &[], true);
        assert_eq!(strict[0].transport_key, "vless_reality");
        // Preferred that is cooling down doesn't jump to front
        let ordered2 = order_candidates(list, Some("vless_reality"), &["vless_reality".into()], false);
        assert_eq!(ordered2[0].transport_key, "vless_grpc");
    }

    #[test]
    fn prefer_fallback_swap_and_select() {
        let mk_cfg = |proxy_port: u16, fb_port: u16| {
            serde_json::json!({
                "outbounds": [
                    {"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":proxy_port,"users":[{"id":"u"}]}]},
                     "streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"hide.example"}}},
                    {"tag":"fallback","protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":fb_port,"users":[{"id":"u"}]}]},
                     "streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"fb.example"}}},
                    {"tag":"direct","protocol":"freedom"}
                ]
            })
        };
        // blocked proxy (+ refused port), reachable fallback
        let lf = TcpListener::bind("127.0.0.1:0").unwrap();
        let pf = lf.local_addr().unwrap().port();
        let tf = std::thread::spawn(move || {
            let (mut s, _) = lf.accept().unwrap();
            let mut b = [0u8; 256];
            let _ = s.read(&mut b);
            let _ = s.write_all(&[0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x00]);
        });
        let lb = TcpListener::bind("127.0.0.1:0").unwrap();
        let pb = lb.local_addr().unwrap().port();
        let tb = std::thread::spawn(move || {
            let (s, _) = lb.accept().unwrap();
            drop(s);
        });
        let cfg = mk_cfg(pb, pf);
        let (prefer, p, f) = select_reachable_prefer_fallback(&cfg, 1500);
        assert_eq!(p, PreflightProbeResult::BlockedReset);
        assert_eq!(f, Some(PreflightProbeResult::Reachable));
        assert!(prefer);
        tf.join().unwrap();
        tb.join().unwrap();

        // preferFallback normalize swap
        let mut opts = crate::xray::XrayOpts::default();
        opts.prefer_fallback = true;
        let swapped = crate::xray::normalize_raw_config(&cfg, &opts).unwrap();
        let obs = swapped["outbounds"].as_array().unwrap();
        assert_eq!(obs[0]["tag"], "proxy");
        assert_eq!(obs[0]["settings"]["vnext"][0]["port"], pf);
        assert!(!obs.iter().any(|o| o["tag"] == "fallback"));
        // without prefer_fallback: fallback stays, proxy unchanged
        let mut opts2 = crate::xray::XrayOpts::default();
        opts2.prefer_fallback = false;
        let unswapped = crate::xray::normalize_raw_config(&cfg, &opts2).unwrap();
        assert_eq!(unswapped["outbounds"][0]["settings"]["vnext"][0]["port"], pb);
        assert!(unswapped["outbounds"].as_array().unwrap().iter().any(|o| o["tag"] == "fallback"));
    }
}
