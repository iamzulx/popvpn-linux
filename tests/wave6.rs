//! Wave6 audit-fix regression tests (offline):
//! - TLS pinned chain validation (real live chain + 2-cert bypass rejection)
//! - official null-bearing UserSettings blob load/save, extensions in separate store key
//! - encrypted-401 decrypt-before-classify + refresh called; transient refresh error keeps session
//! - store atomic nonce/locking/corrupt-fail + 36-char device id
//! - CLI arg parsing (--version/--signature), config export --official --json, killswitch rules
//! - managed inline-object raw JSON canonical + schema-2 validation
//! - killswitch/dns input validation; guard ordering

use popvpn_cli::api::{ApiClient, ApiConfig};
use popvpn_cli::config::{self, Settings};
use popvpn_cli::constants;
use popvpn_cli::crypto;
use popvpn_cli::dns;
use popvpn_cli::killswitch;
use popvpn_cli::store::Store;
use popvpn_cli::tls::PinVerifier;
use rustls::client::danger::ServerCertVerifier;
use popvpn_cli::tls;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn tmp_dir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "popvpn-w6-{}-{}-{}",
        tag,
        std::process::id(),
        rand::random::<u32>()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn pem_blocks(pem: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut inside = false;
    for line in pem.lines() {
        let l = line.trim();
        if l.starts_with("-----BEGIN CERTIFICATE-----") {
            inside = true;
            cur.clear();
            cur.push_str(l);
            cur.push('\n');
        } else if l.starts_with("-----END CERTIFICATE-----") {
            cur.push_str(l);
            cur.push('\n');
            out.push(tls::pem_to_der(&cur).unwrap());
            inside = false;
        } else if inside {
            cur.push_str(l);
            cur.push('\n');
        }
    }
    out
}

// ---------------------------------------------------------------------------
// #1 TLS pinned chain validation
// ---------------------------------------------------------------------------

#[test]
fn tls_real_chain_validates_and_two_cert_pin_bypass_rejected() {
    // now = 2026-12-20 (captured chain valid 2026-10-31 .. 2027-01-29)
    let now = UnixTime::since_unix_epoch(Duration::from_secs(1_797_750_931));
    let chain = pem_blocks(include_str!("data/api_popvpn_chain.pem"));
    assert_eq!(chain.len(), 4, "captured live chain must have 4 certs");
    let leaf = CertificateDer::from(chain[0].clone());
    let inter: Vec<CertificateDer<'static>> = chain[1..]
        .iter()
        .map(|c| CertificateDer::from(c.clone()))
        .collect();
    let name = ServerName::try_from("api.popvpn.app").unwrap();
    let v = PinVerifier::new(true);

    // Positive: real leaf -> YE1 -> Root YE -> pinned ISRG Root X2 (pin[1]) validates.
    let idx = v
        .check_validated_chain(&leaf, &inter, &name, now)
        .expect("real api.popvpn.app chain must validate against pinned root");
    assert_eq!(idx, 1, "pin index 1 (ISRG Root X2)");

    // Negative: hostname mismatch rejected even with valid chain.
    let wrong = ServerName::try_from("evil.example").unwrap();
    assert!(v.check_validated_chain(&leaf, &inter, &wrong, now).is_err());

    // Negative (SAST #1 bypass): attacker self-signed leaf for api.popvpn.app + the
    // pinned root appended as an extra "intermediate" (membership-only verifier accepted
    // this before wave6). WebPKI chain validation must reject it.
    let atk = pem_blocks(include_str!("data/attacker_leaf.pem"));
    assert_eq!(atk.len(), 1);
    let atk_leaf = CertificateDer::from(atk[0].clone());
    let root_x2 = pem_blocks(include_str!("data/isrg_root_x2.pem"));
    let pinned_root = CertificateDer::from(root_x2[0].clone());
    // sanity: root cert SPKI matches pin[1]
    assert_eq!(
        tls::spki_pin_hash(pinned_root.as_ref()),
        Some(constants::pins()[1])
    );
    let bypass = v.check_validated_chain(&atk_leaf, &[pinned_root.clone()], &name, now);
    assert!(
        bypass.is_err(),
        "attacker leaf + pinned root as intermediate must be rejected, got {:?}",
        bypass
    );
    // membership-only check still returns Some(1) for the same inputs (bug preserved in old helper)
    assert_eq!(tls::chain_pin_match([atk_leaf.as_ref(), pinned_root.as_ref()]), Some(1));

    // Direct ServerCertVerifier call (strict) must error for bypass chain.
    let res = v.verify_server_cert(&atk_leaf, &[pinned_root], &name, &[], now);
    assert!(res.is_err());
}

// ---------------------------------------------------------------------------
// #3 config: null-bearing official blob + separate extension store key
// ---------------------------------------------------------------------------

fn official_literal_blob() -> String {
    // Literal System.Text.Json-shaped UserSettings blob with null nullable fields.
    r#"{"KillSwitchEnabled":true,"AllowLan":true,"ConnectionMode":"auto","HasExplicitConnectionMode":false,"PreferredProtocol":"Auto","DohPrimary":"8.8.8.8","DohSecondary":"1.1.1.1","ThemePreference":"system","LanguagePreference":"system","AutomaticallyCheckForUpdates":true,"LaunchOnStartup":true,"StartMinimizedToTray":false,"LastSelectedNodeId":null,"OriginCountry":null,"OriginCity":null,"OriginLatitude":null,"OriginLongitude":null,"RecommendedProtocols":[],"RecentServerIds":[]}"#.to_string()
}

#[test]
fn config_official_null_blob_loads_and_extensions_separate() {
    let dir = tmp_dir("cfg-null");
    let store = Store::open(dir.clone()).unwrap();
    // 1) load literal official null-bearing blob
    store
        .set_string(config::SETTINGS_STORE_KEY, &official_literal_blob())
        .unwrap();
    let s = Settings::load(&store, None).expect("official null-bearing blob must load");
    assert_eq!(s.last_selected_node_id, None);
    assert_eq!(s.origin_country, None);
    assert_eq!(s.origin_city, None);
    assert_eq!(s.connection_mode, "auto");
    assert_eq!(s.doh_primary, "8.8.8.8");
    assert_eq!(s.doh_secondary, "1.1.1.1");

    // 2) official serializer emits null + exactly 19 keys, no extensions
    let s0 = Settings::default();
    let txt = s0.to_official_json_string();
    assert!(txt.contains("\"LastSelectedNodeId\":null"), "{}", txt);
    assert!(txt.contains("\"OriginCountry\":null"), "{}", txt);
    assert!(txt.contains("\"OriginCity\":null"), "{}", txt);
    let v: Value = serde_json::from_str(&txt).unwrap();
    let obj = v.as_object().unwrap();
    assert_eq!(obj.len(), 19);
    for k in config::OFFICIAL_KEYS {
        assert!(obj.contains_key(k), "missing {k}");
    }
    assert!(!obj.contains_key("Mtu"));
    assert!(!obj.contains_key("SplitTunnel"));

    // 3) save: store blob stays 19-key official; extensions go to EXT_STORE_KEY; config.json full
    let mut s1 = Settings::default();
    s1.mtu = 1400;
    s1.split_tunnel.enabled = true;
    s1.split_tunnel.cidrs = vec!["10.0.0.0/8".into()];
    let cpath = dir.join("config.json");
    s1.save(&store, Some(&cpath)).unwrap();
    let blob = store.get_string(config::SETTINGS_STORE_KEY).unwrap();
    let bv: Value = serde_json::from_str(&blob).unwrap();
    assert_eq!(bv.as_object().unwrap().len(), 19);
    assert!(!bv.get("Mtu").is_some());
    assert_eq!(bv["LastSelectedNodeId"], Value::Null);
    let ext = store.get_string(config::EXT_STORE_KEY).expect("ext store key");
    let ev: Value = serde_json::from_str(&ext).unwrap();
    assert_eq!(ev["Mtu"], 1400);
    assert_eq!(ev["SplitTunnel"]["Enabled"], true);
    assert!(ev.get("KillSwitchEnabled").is_none());
    // round-trip restores extension + official fields
    let loaded = Settings::load(&store, Some(&cpath)).unwrap();
    assert_eq!(loaded.mtu, 1400);
    assert_eq!(loaded.split_tunnel.cidrs, vec!["10.0.0.0/8".to_string()]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn config_nullable_set_null_repairs_validators() {
    let mut s = Settings::default();
    s.set_key("LastSelectedNodeId", "null").unwrap();
    assert_eq!(s.last_selected_node_id, None);
    s.set_key("LastSelectedNodeId", "node-42").unwrap();
    assert_eq!(s.last_selected_node_id.as_deref(), Some("node-42"));
    s.set_key("LastSelectedNodeId", "null").unwrap();
    assert_eq!(s.last_selected_node_id, None);

    // Blank DoH repair uses literal spec defaults (not preset pair)
    let mut s2 = Settings::default();
    s2.doh_preset = "quad9".into();
    s2.doh_primary = "".into();
    s2.doh_secondary = "  ".into();
    s2.normalize();
    assert_eq!(s2.doh_primary, "8.8.8.8");
    assert_eq!(s2.doh_secondary, "1.1.1.1");

    // ValidatePreferredProtocol resets stale value to Auto
    let mut s3 = Settings::default();
    s3.preferred_protocol = "foo_bar".into();
    let changed = config::validate_preferred_protocol(
        &mut s3,
        &["vless_reality".to_string(), "vless_grpc".to_string()],
    );
    assert!(changed);
    assert_eq!(s3.preferred_protocol, "Auto");
    s3.preferred_protocol = "vless_reality".into();
    assert!(!config::validate_preferred_protocol(
        &mut s3,
        &["vless_reality".to_string()]
    ));
    assert_eq!(s3.preferred_protocol, "vless_reality");

    // CIDR prefix bounds
    let mut st = config::SplitTunnel::default();
    st.enabled = true;
    st.cidrs = vec!["1.2.3.4/33".into()];
    assert!(config::validate_split_tunnel(&st).is_err());
    st.cidrs = vec!["1.2.3.4/24".into()];
    assert!(config::validate_split_tunnel(&st).is_ok());
    st.cidrs = vec!["2001:db8::/64".into()];
    assert!(config::validate_split_tunnel(&st).is_ok());
    st.cidrs = vec!["2001:db8::/129".into()];
    assert!(config::validate_split_tunnel(&st).is_err());
    st.cidrs = vec!["not-a-cidr/8".into()];
    assert!(config::validate_split_tunnel(&st).is_err());
}

// ---------------------------------------------------------------------------
// #5 encrypted 401 -> decrypt -> classify -> refresh
// ---------------------------------------------------------------------------

struct MockResp {
    status: u16,
    plain: Vec<u8>,
    encrypted: bool,
}

fn spawn_mock(responses: Vec<MockResp>) -> (String, Arc<Mutex<Vec<(String, String)>>>, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let log: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let log2 = log.clone();
    let handle = std::thread::spawn(move || {
        for resp in responses {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut buf: Vec<u8> = Vec::new();
            let mut tmp = [0u8; 4096];
            loop {
                match stream.read(&mut tmp) {
                    Ok(0) => break,
                    Ok(n) => {
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&buf[..pos]).to_string();
                            let headers_len = pos + 4;
                            let content_len: usize = head
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    if k.eq_ignore_ascii_case("content-length") {
                                        v.trim().parse().ok()
                                    } else {
                                        None
                                    }
                                })
                                .unwrap_or(0);
                            if buf.len() >= headers_len + content_len {
                                break;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
            let pos = buf
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .unwrap_or(buf.len());
            let head = String::from_utf8_lossy(&buf[..pos]).to_string();
            let mut lines = head.lines();
            let first = lines.next().unwrap_or("");
            let mut parts = first.split_whitespace();
            let method = parts.next().unwrap_or("GET").to_string();
            let pathq = parts.next().unwrap_or("/").to_string();
            let path = pathq.split('?').next().unwrap_or("/").to_string();
            let mut rid = String::new();
            for l in lines {
                if let Some((k, v)) = l.split_once(':') {
                    if k.eq_ignore_ascii_case("x-payload-req-id") {
                        rid = v.trim().to_string();
                    }
                }
            }
            log2.lock().unwrap().push((method.clone(), path.clone()));
            let (body, enc_hdr) = if resp.encrypted {
                let canon_path = path.clone();
                let aad = crypto::response_aad(&method, &canon_path, &rid, None);
                let ct =
                    crypto::encrypt_envelope(&constants::payload_key(), aad.as_bytes(), &resp.plain)
                        .unwrap();
                (ct, true)
            } else {
                (resp.plain.clone(), false)
            };
            let mut out = format!(
                "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                resp.status,
                if resp.status == 200 { "OK" } else { "ERR" },
                body.len()
            );
            if enc_hdr {
                out.push_str("X-Payload-Enc: v1\r\n");
                out.push_str(&format!("X-Payload-Req-Id: {}\r\n", rid));
            }
            out.push_str("\r\n");
            let _ = stream.write_all(out.as_bytes());
            let _ = stream.write_all(&body);
            let _ = stream.flush();
        }
    });
    (format!("http://127.0.0.1:{}/api/", port), log, handle)
}

fn make_client(base_url: String, dir: &std::path::Path) -> ApiClient {
    let cfg = ApiConfig {
        base_url,
        app_version: constants::DEFAULT_APP_VERSION.to_string(),
        pin_mode: tls::PinMode::NoPin,
        verbose: true,
        chunked: Some(false),
        state_dir: Some(dir.to_path_buf()),
    };
    let c = ApiClient::new(cfg).unwrap();
    c.store.set_string("pop.auth.token", "old-token-123456").unwrap();
    c.store
        .set_string("pop.auth.refresh_token", "old-refresh-123456")
        .unwrap();
    c
}

fn enc_json(v: Value) -> Vec<u8> {
    serde_json::to_vec(&v).unwrap()
}

#[test]
fn encrypted_401_is_decrypted_and_refresh_is_called() {
    let dir = tmp_dir("api-401-refresh");
    let responses = vec![
        MockResp {
            status: 401,
            plain: enc_json(json!({"success": false, "message": "token expired", "error": "TOKEN_EXPIRED"})),
            encrypted: true,
        },
        MockResp {
            status: 200,
            plain: enc_json(json!({"success": true, "data": {"token": "new-access-token", "refresh_token": "new-refresh-token"}})),
            encrypted: true,
        },
        MockResp {
            status: 200,
            plain: enc_json(json!({"success": true, "data": {"ok": true}})),
            encrypted: true,
        },
    ];
    let (base, log, handle) = spawn_mock(responses);
    let mut client = make_client(base, &dir);
    let data = client.get("v2/test").expect("401 -> decrypt -> refresh -> retry must succeed");
    assert_eq!(data["ok"], true);
    handle.join().unwrap();
    let reqs = log.lock().unwrap().clone();
    // server sees: GET test (401), POST v1/auth/refresh, GET test (200)
    let paths: Vec<&str> = reqs.iter().map(|(_, p)| p.as_str()).collect();
    assert_eq!(paths, vec!["/api/v2/test", "/api/v1/auth/refresh", "/api/v2/test"]);
    assert_eq!(
        client.store.get_string("pop.auth.token").as_deref(),
        Some("new-access-token")
    );
    assert_eq!(
        client.store.get_string("pop.auth.refresh_token").as_deref(),
        Some("new-refresh-token")
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn refresh_transient_503_keeps_session_but_401_clears_it() {
    // transient 503 during refresh must NOT clear local session
    let dir = tmp_dir("api-refresh-503");
    let responses = vec![
        MockResp {
            status: 401,
            plain: enc_json(json!({"success": false, "message": "token expired"})),
            encrypted: true,
        },
        MockResp {
            status: 503,
            plain: b"{\"success\":false,\"message\":\"service unavailable\"}".to_vec(),
            encrypted: false,
        },
    ];
    let (base, _log, handle) = spawn_mock(responses);
    let mut client = make_client(base, &dir);
    let err = client.get("v2/test").unwrap_err();
    assert_eq!(err.status, Some(503));
    handle.join().unwrap();
    assert_eq!(
        client.store.get_string("pop.auth.token").as_deref(),
        Some("old-token-123456")
    );
    assert_eq!(
        client.store.get_string("pop.auth.refresh_token").as_deref(),
        Some("old-refresh-123456")
    );
    let _ = std::fs::remove_dir_all(&dir);

    // 401 on refresh clears session
    let dir2 = tmp_dir("api-refresh-401");
    let responses = vec![
        MockResp {
            status: 401,
            plain: enc_json(json!({"success": false, "message": "token expired"})),
            encrypted: true,
        },
        MockResp {
            status: 401,
            plain: b"{\"success\":false,\"message\":\"refresh expired\"}".to_vec(),
            encrypted: false,
        },
    ];
    let (base2, _l2, h2) = spawn_mock(responses);
    let mut c2 = make_client(base2, &dir2);
    let err2 = c2.get("v2/test").unwrap_err();
    assert_eq!(err2.status, Some(401));
    h2.join().unwrap();
    assert!(c2.store.get_string("pop.auth.token").is_none());
    assert!(c2.store.get_string("pop.auth.refresh_token").is_none());
    let _ = std::fs::remove_dir_all(&dir2);
}

// ---------------------------------------------------------------------------
// #7 store: atomic 0600, locked nonce, corrupt nonce fails, 36-char device id
// ---------------------------------------------------------------------------

#[test]
fn store_nonce_locking_atomic_and_device_id_format() {
    let dir = tmp_dir("store-nonce");
    let store = Store::open(dir.clone()).unwrap();
    let p = store.key_path("pop.auth.token");
    store.set_string("pop.auth.token", "x").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "store file must be 0600");
    }
    assert_eq!(store.next_nonce().unwrap(), 1);
    assert_eq!(store.next_nonce().unwrap(), 2);

    // concurrent increment from 8 threads: all unique & monotonic up to 82
    let mut handles = Vec::new();
    let dirc = dir.clone();
    for _ in 0..8 {
        let d = dirc.clone();
        handles.push(std::thread::spawn(move || {
            let st = Store::open(d).unwrap();
            let mut vals = Vec::new();
            for _ in 0..10 {
                vals.push(st.next_nonce().unwrap());
            }
            vals
        }));
    }
    let mut all = Vec::new();
    for h in handles {
        all.extend(h.join().unwrap());
    }
    all.sort();
    assert_eq!(all.len(), 80);
    assert_eq!(all.first(), Some(&3));
    assert_eq!(all.last(), Some(&82));
    for w in all.windows(2) {
        assert!(w[1] > w[0], "duplicate nonce {:?}", w);
    }

    // corrupt/unreadable nonce must fail instead of resetting to 0/1
    store
        .set_string("pop.request.nonce", "not-a-number")
        .unwrap();
    assert!(store.next_nonce().is_err());
    let raw = store.get_string("pop.request.nonce").unwrap();
    assert_eq!(raw, "not-a-number");
    // nonce blob that fails decryption (garbage bytes) also fails
    let np = store.key_path("pop.request.nonce");
    std::fs::write(&np, b"not-a-valid-blob").unwrap();
    assert!(store.next_nonce().is_err());

    // device id is full official 36-char win- + 32 hex
    let id = store.get_or_create_device_id().unwrap();
    assert!(id.starts_with("win-"), "{}", id);
    assert_eq!(id.len(), 36, "{}", id);
    assert!(id[4..].chars().all(|c| c.is_ascii_hexdigit()));
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// #12 managed envelope: raw JSON text canonical + schema-2 validation
// ---------------------------------------------------------------------------

#[test]
fn managed_inline_object_uses_raw_json_text_and_schema2_validation() {
    use ed25519_dalek::Signer;
    let sk = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
    let pk = sk.verifying_key().to_bytes();

    // Pretty / non-sorted raw JSON payload (serde_json::to_vec(Value) would sort+compact
    // and mismatch this).
    let payload_raw = r#"{ "locations" : [ { "location_id": "NL", "country_code": "NL" } ] }"#;
    let canon = format!(
        "v2|5|1700000000|{}",
        crypto::sha256_hex(payload_raw.as_bytes())
    );
    let sig = sk.sign(canon.as_bytes());
    let b64 = {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(sig.to_bytes())
    };
    let raw = format!(
        "{{\"schema_version\":2,\"version\":5,\"issued_at\":1700000000,\"payload\":{},\"signature\":\"{}\"}}",
        payload_raw, b64
    );
    let (ver, out) = crypto::verify_signed_envelope_managed(raw.as_bytes(), &pk, 0).unwrap();
    assert_eq!(ver, 5);
    assert_eq!(out, payload_raw.as_bytes());

    // schema 2 structural validation runs for object payloads (missing locations -> error)
    let bad_payload = r#"{"nodes":[{"id":1}]}"#;
    let canon_bad = format!(
        "v2|6|1700000000|{}",
        crypto::sha256_hex(bad_payload.as_bytes())
    );
    let sig_bad = sk.sign(canon_bad.as_bytes());
    let b64_bad = {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(sig_bad.to_bytes())
    };
    let raw_bad = format!(
        "{{\"schema_version\":2,\"version\":6,\"issued_at\":1700000000,\"payload\":{},\"signature\":\"{}\"}}",
        bad_payload, b64_bad
    );
    assert!(crypto::verify_signed_envelope_managed(raw_bad.as_bytes(), &pk, 0).is_err());
}

// ---------------------------------------------------------------------------
// #10/#11 validation helpers
// ---------------------------------------------------------------------------

#[test]
fn killswitch_validation_and_ipv6_only_mode() {
    use popvpn_cli::killswitch::KillSwitchPlan;
    assert!(killswitch::valid_iface_name("popvpn0"));
    assert!(killswitch::valid_iface_name("tun0.1-a_b"));
    assert!(!killswitch::valid_iface_name(""));
    assert!(!killswitch::valid_iface_name("popvpn0\"; drop"));
    assert!(!killswitch::valid_iface_name(&"a".repeat(16)));

    let mut s = Settings::default();
    s.kill_switch_enabled = false;
    let p = KillSwitchPlan::from_settings(&s, Some("1.2.3.4".into()), Some(443));
    assert!(!p.full_kill_switch, "KillSwitchEnabled=false -> IPv6-only mode");
    let rules = killswitch::render_nft_ruleset(&p);
    assert!(rules.contains("policy accept"));
    assert!(rules.contains("ipv6 drop"));
    assert!(p.validate().is_ok());

    // invalid interpolated values rejected
    let mut bad = p.clone();
    bad.tun_iface = "popvpn0\" accept\n ip daddr 1.2.3.4".into();
    assert!(bad.validate().is_err());
    let mut bad2 = p.clone();
    bad2.vpn_ip = Some("1.2.3.4; drop".into());
    assert!(bad2.validate().is_err());
    let mut bad3 = p.clone();
    bad3.dns_allow = vec!["8.8.8.8\noptions ndots:1".into()];
    assert!(bad3.validate().is_err());
}

#[test]
fn dns_normalize_rejects_non_ip_injection() {
    let dir = tmp_dir("dns-validate");
    let mut t = dns::DnsTargets::new(dir.join("state"), "popvpn0");
    t.resolv_conf = dir.join("resolv.conf");
    t.resolved_dir = dir.join("none");
    std::fs::write(&t.resolv_conf, "nameserver 1.1.1.1\n").unwrap();
    let out = dns::apply_dns(
        &t,
        dns::DnsMode::ResolvConf,
        &["8.8.8.8\noptions ndots:1".to_string()],
    );
    assert!(out.is_err(), "newline injection must be rejected");
    assert_eq!(
        std::fs::read_to_string(&t.resolv_conf).unwrap(),
        "nameserver 1.1.1.1\n"
    );
    let ok = dns::apply_dns(&t, dns::DnsMode::ResolvConf, &["8.8.8.8".into()]).unwrap();
    assert_eq!(ok.servers, vec!["8.8.8.8"]);
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// #8/#9 CLI parsing, export --official --json, killswitch rules, 409 no auto-evict
// ---------------------------------------------------------------------------

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_popvpn-cli")
}

#[test]
fn cli_version_and_parsing_fixes() {
    // bare --version prints version
    let o = std::process::Command::new(bin()).arg("--version").output().unwrap();
    assert!(o.status.success());
    let s = String::from_utf8_lossy(&o.stdout);
    assert!(s.starts_with(&format!("popvpn-cli {}", env!("CARGO_PKG_VERSION"))), "{}", s);

    // `update check --version 1.1.5` must NOT be shadowed by global --version
    let appcast = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../recon/osint/appcast.xml");
    let o2 = std::process::Command::new(bin())
        .args([
            "update",
            "check",
            "--appcast",
            appcast.to_str().unwrap(),
            "--version",
            "1.1.5",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(o2.status.success(), "stderr={}", String::from_utf8_lossy(&o2.stderr));
    let out2 = String::from_utf8_lossy(&o2.stdout);
    assert!(out2.trim_start().starts_with('{'), "got {}", out2);
    let v: Value = serde_json::from_str(&out2).unwrap();
    assert_eq!(v["current_version"], "1.1.5");

    // --signature is a value flag: bogus explicit signature must be tried (not appcast match)
    let dir = tmp_dir("cli-verify");
    let f = dir.join("small.bin");
    std::fs::write(&f, b"hello").unwrap();
    let bogus_sig = {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode([0u8; 64])
    };
    let o3 = std::process::Command::new(bin())
        .args([
            "update",
            "verify",
            f.to_str().unwrap(),
            "--appcast",
            appcast.to_str().unwrap(),
            "--signature",
            &bogus_sig,
        ])
        .output()
        .unwrap();
    assert!(!o3.status.success());
    let err3 = String::from_utf8_lossy(&o3.stderr);
    assert!(
        !err3.contains("no appcast item matched"),
        "--signature was ignored: {}",
        err3
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_config_export_official_killswitch_rules_and_null_blob() {
    let dir = tmp_dir("cli-config");
    let d = dir.to_str().unwrap();
    // seed official null-bearing blob directly in the store
    let store = Store::open(dir.clone()).unwrap();
    store
        .set_string(config::SETTINGS_STORE_KEY, &official_literal_blob())
        .unwrap();

    // config list --official --json loads null blob and returns 19 keys
    let o = std::process::Command::new(bin())
        .args(["--state-dir", d, "config", "list", "--official", "--json"])
        .output()
        .unwrap();
    assert!(o.status.success(), "stderr={}", String::from_utf8_lossy(&o.stderr));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v.as_object().unwrap().len(), 19);
    assert_eq!(v["LastSelectedNodeId"], Value::Null);
    assert_eq!(v["OriginCountry"], Value::Null);
    assert_eq!(v["OriginCity"], Value::Null);

    // config export --official --json honors --official (19 keys, no extensions)
    let o2 = std::process::Command::new(bin())
        .args(["--state-dir", d, "config", "export", "--official", "--json"])
        .output()
        .unwrap();
    assert!(o2.status.success(), "stderr={}", String::from_utf8_lossy(&o2.stderr));
    let ev: Value = serde_json::from_slice(&o2.stdout).unwrap();
    assert_eq!(ev.as_object().unwrap().len(), 19);
    assert!(ev.get("Mtu").is_none());
    assert!(ev.get("SplitTunnel").is_none());
    assert_eq!(ev["OriginCity"], Value::Null);

    // config set nullable null works via CLI
    let o3 = std::process::Command::new(bin())
        .args(["--state-dir", d, "config", "set", "OriginCity", "null"])
        .output()
        .unwrap();
    assert!(o3.status.success());
    let o4 = std::process::Command::new(bin())
        .args(["--state-dir", d, "config", "get", "OriginCity", "--json"])
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&o4.stdout).trim(), "null");

    // killswitch rules honors KillSwitchEnabled=false (IPv6-only mode)
    let o5 = std::process::Command::new(bin())
        .args(["--state-dir", d, "config", "set", "KillSwitchEnabled", "false"])
        .output()
        .unwrap();
    assert!(o5.status.success());
    let o6 = std::process::Command::new(bin())
        .args(["--state-dir", d, "killswitch", "rules"])
        .output()
        .unwrap();
    assert!(o6.status.success());
    let rules = String::from_utf8_lossy(&o6.stdout);
    assert!(rules.contains("policy accept"), "{}", rules);
    assert!(!rules.contains("policy drop"), "{}", rules);

    // invalid --iface rejected by killswitch rules validation
    let o7 = std::process::Command::new(bin())
        .args([
            "--state-dir",
            d,
            "killswitch",
            "rules",
            "--iface",
            "bad\"iface",
        ])
        .output()
        .unwrap();
    assert!(!o7.status.success());

    let _ = std::fs::remove_dir_all(&dir);
}

// helper: keep unused import warning quiet on non-unix
#[allow(dead_code)]
fn _unused(_: &dyn Fn(&Value) -> Settings) {}
