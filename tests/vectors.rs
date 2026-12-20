//! Offline vector tests for popvpn-cli crypto / envelope / xray builder (wave3).
//! Vectors from vuln/popcore-derived-constants.txt and vuln/spec-protocol.md.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};

use popvpn_cli::constants;
use popvpn_cli::crypto::*;
use popvpn_cli::store::Store;
use popvpn_cli::tls;
use popvpn_cli::xray::{self, InboundMode, ServerSpec, XrayOpts};

fn b64(s: &str) -> Vec<u8> {
    STANDARD.decode(s).unwrap()
}

#[test]
fn kdf_derives_recovered_keys() {
    let raw_hmac: [u8; 32] =
        constants::hex32("d1c9b5605a620763419ffbd969d1062f10d31a4220b19cff590239afa6e0ba4d");
    let derived = constants::derive_secret(&raw_hmac, "popvpn.hmac.secret.v1");
    assert_eq!(derived, constants::hmac_key());

    let raw_payload: [u8; 32] =
        constants::hex32("b7bc75fcb59498bdf64a21966a9326a63f287af60202aacdd1c103e29fabe949");
    let derived_payload = constants::derive_secret(&raw_payload, "popvpn.payload.enc.v1");
    assert_eq!(derived_payload, constants::payload_key());

    assert_eq!(constants::FLAVOR, "release");
    assert_eq!(constants::PIN_COUNT, 8);
    assert!(constants::anchor_check());
    // publisher pubkey base64 from mac Info.plist must decode to the same 32 bytes
    let plist = b64("6EMHEkyPh+ffJ48ohb7KDF1CDO6vt2zmtA5BF57BCDM=");
    assert_eq!(plist.as_slice(), constants::publisher_pubkey().as_slice());
}

#[test]
fn h1_test_vector() {
    let data = b"v1|REQ|/v1/test|123|1|dev|abc";
    assert_eq!(
        popcore_h1_hex(data),
        "47a1f199dd7fa262e8d2af4ae464670e082485ddec5bb513834d0418ef105577"
    );
}

#[test]
fn aad_strings_exact() {
    assert_eq!(
        request_aad("POST", "/api/v1/test", "rid"),
        "v1|req|POST|/api/v1/test|rid"
    );
    assert_eq!(
        response_aad("post", "/api/v1/test", "rid", None),
        "v1|resp|POST|/api/v1/test|rid"
    );
    assert_eq!(
        response_aad("GET", "/api/v2/servers/envelope", "rid", Some(" GZIP ")),
        "v1|resp|GET|/api/v2/servers/envelope|rid|gzip"
    );
}

#[test]
fn canonical_query_and_request() {
    // RFC3986 escape/decode parity (.NET Uri.EscapeDataString / UnescapeDataString)
    assert_eq!(escape_data_string("a b/c?d=e&f"), "a%20b%2Fc%3Fd%3De%26f");
    assert_eq!(unescape_data_string("a%20b%2Fc"), "a b/c");
    assert_eq!(unescape_data_string("a+b"), "a+b");

    // sorted by key ordinal, stable for duplicate keys, values decoded then re-encoded
    let q = "protocol=vless_reality&x=1&a=hello%20world&a=2";
    assert_eq!(
        canonical_query(q),
        "a=hello%20world&a=2&protocol=vless_reality&x=1"
    );
    // query with key repeated and '+' preserved
    assert_eq!(canonical_query("b=a+b&a=%7E"), "a=~&b=a%2Bb");

    let canon = canonical_request(
        "post",
        "/api/v1/auth/login",
        "",
        123,
        1,
        "dev",
        Some(b"{\"hello\":\"world\"}"),
    );
    let expected_body_hash = sha256_hex(b"{\"hello\":\"world\"}");
    assert_eq!(
        canon,
        format!(
            "POST\n/api/v1/auth/login\n\n123\n1\ndev\n{}",
            expected_body_hash
        )
    );
    // GET with no body -> trailing empty body hash (two trailing newlines when query empty: ...\ndev\n)
    let get_canon = canonical_request("GET", "/api/v2/servers/envelope", "", 456, 7, "dev", None);
    assert_eq!(get_canon, "GET\n/api/v2/servers/envelope\n\n456\n7\ndev\n");
}

#[test]
fn h5_envelope_vector_exact() {
    let key = constants::payload_key();
    let aad = b"v1|POST|/v1/test|0";
    let nonce: [u8; 12] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
    let plain = b"{\"hello\":\"world\"}";
    let out = encrypt_envelope_with_nonce(&key, &nonce, aad, plain).unwrap();
    let expected = br#"{"ct":"ZWeGoGij5sM5+/YFdMybuazLp7Ocf2vrz0hfUb+e529b","nonce":"AQIDBAUGBwgJCgsM","v":1}"#;
    assert_eq!(String::from_utf8(out.clone()).unwrap(), String::from_utf8_lossy(expected));
    // inverse (popcore_h6)
    let dec = decrypt_envelope(&key, aad, &out).unwrap();
    assert_eq!(dec, plain);
    // wrong AAD fails
    assert!(decrypt_envelope(&key, b"v1|POST|/v1/test|1", &out).is_err());
}

#[test]
fn envelope_random_roundtrip() {
    let key = constants::payload_key();
    for sz in [0usize, 1, 1024, 65536] {
        let data: Vec<u8> = (0..sz).map(|i| (i % 251) as u8).collect();
        let aad = b"v1|req|GET|/api/x|rid";
        let env = encrypt_envelope(&key, aad, &data).unwrap();
        let v: Value = serde_json::from_slice(&env).unwrap();
        assert_eq!(v["v"], 1);
        let dec = decrypt_envelope(&key, aad, &env).unwrap();
        assert_eq!(dec, data);
    }
    // > 4 MiB rejected by h5
    let big = vec![0u8; constants::MAX_PAYLOAD_BYTES + 1];
    assert!(encrypt_envelope(&key, b"aad", &big).is_err());
}

#[test]
fn gzip_bounded() {
    let data = vec![b'A'; 100_000];
    let gz = gzip_compress(&data).unwrap();
    assert_eq!(gunzip_bounded(&gz, 100_000).unwrap(), data);
    // exceeds cap
    let err = gunzip_bounded(&gz, 99_999).unwrap_err().to_string();
    assert!(err.contains("Decompressed payload exceeds"), "{}", err);
}

fn mk_envelope(schema: i64, version: i64, issued_at: i64, payload: &Value) -> (Value, SigningKey) {
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let payload_json = serde_json::to_vec(payload).unwrap();
    let payload_b64 = STANDARD.encode(&payload_json);
    let mut env = sign_envelope(&sk, schema, version, issued_at, &payload_b64, schema >= 2);
    if schema == 2 {
        env["schema_version"] = json!(2);
    }
    (env, sk)
}

#[test]
fn signed_envelope_v1_v2() {
    let payload = json!({"locations": [{"location_id": "nl-1", "country_code": "NL"}]});
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let pk = sk.verifying_key().to_bytes();

    // schema 1 (no schema_version field, default 1) accepts any JSON payload, incl. locations
    let payload_bytes = serde_json::to_vec(&json!({"nodes": []})).unwrap();
    let b64p = STANDARD.encode(&payload_bytes);
    let env1 = sign_envelope(&sk, 1, 5, 1700000000, &b64p, false);
    let raw1 = serde_json::to_vec(&env1).unwrap();
    let (ver, out) = verify_signed_envelope(&raw1, &pk, 4).unwrap();
    assert_eq!(ver, 5);
    assert_eq!(out, payload_bytes);
    // stale
    assert!(verify_signed_envelope(&raw1, &pk, 5).unwrap_err().to_string().contains("stale"));

    // schema 2 with locations -> ok (explicit schema_version field)
    let (env2, _) = mk_envelope(2, 7, 1700000001, &payload);
    let raw2 = serde_json::to_vec(&env2).unwrap();
    let (ver, out) = verify_signed_envelope(&raw2, &pk, 5).unwrap();
    assert_eq!(ver, 7);
    assert_eq!(serde_json::from_slice::<Value>(&out).unwrap(), payload);

    // schema 2 missing country_code -> structural validation failure
    let bad = json!({"locations": [{"location_id": "nl-1"}]});
    let (env_bad, _) = mk_envelope(2, 8, 1700000002, &bad);
    let raw_bad = serde_json::to_vec(&env_bad).unwrap();
    assert!(verify_signed_envelope(&raw_bad, &pk, 0)
        .unwrap_err()
        .to_string()
        .contains("structural validation"));

    // tampered signature / payload
    let mut tampered = env2.clone();
    tampered["version"] = json!(99);
    let raw_t = serde_json::to_vec(&tampered).unwrap();
    assert!(verify_signed_envelope(&raw_t, &pk, 0)
        .unwrap_err()
        .to_string()
        .contains("signature invalid"));

    // issued_at as string is rejected (native requires JSON number)
    let mut env3 = env2.clone();
    env3["issued_at"] = json!("1700000001");
    let raw3 = serde_json::to_vec(&env3).unwrap();
    assert!(verify_signed_envelope(&raw3, &pk, 0).is_err());

    // wrong pubkey rejected
    let other_pk = SigningKey::from_bytes(&[9u8; 32]).verifying_key().to_bytes();
    assert!(verify_signed_envelope(&raw2, &other_pk, 0).is_err());
}

#[test]
fn managed_envelope_inline_payload() {
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let pk = sk.verifying_key().to_bytes();
    let payload = json!({"nodes": [{"id": 1}]});
    let payload_text = serde_json::to_vec(&payload).unwrap();
    let canon = format!(
        "v1|3|1700000000|{}",
        sha256_hex(&payload_text)
    );
    let sig = sk.sign(canon.as_bytes());
    let env = json!({
        "version": 3,
        "issued_at": 1700000000,
        "payload": payload,
        "signature": STANDARD.encode(sig.to_bytes())
    });
    let raw = serde_json::to_vec(&env).unwrap();
    let (ver, out) = verify_signed_envelope_managed(&raw, &pk, 0).unwrap();
    assert_eq!(ver, 3);
    assert_eq!(serde_json::from_slice::<Value>(&out).unwrap(), payload);
}

#[test]
fn spki_pin_extraction_live_root() {
    // tests/data/isrg_root_x2.pem = ISRG Root X2 cert served by api.popvpn.app chain (2026-12-20)
    let pem = include_str!("data/isrg_root_x2.pem");
    let der = tls::pem_to_der(pem).unwrap();
    let h = tls::spki_pin_hash(&der).expect("SPKI extraction");
    assert_eq!(
        hex::encode(h),
        constants::PINS_HEX[1],
        "ISRG Root X2 SPKI must equal pin[1] (anchor)"
    );
    let idx = tls::chain_pin_match([der.as_slice()]);
    assert_eq!(idx, Some(1));
    // anchor index constant consistency
    assert_eq!(constants::ANCHOR_PIN_INDEX, 1);
    // pin_check_spki_der (h2_pin) via extract
    let spki = tls::extract_spki_der(&der).unwrap();
    assert_eq!(pin_check_spki_der(&spki), Some(1));
}

#[test]
fn store_roundtrip_and_device_id() {
    let dir = std::env::temp_dir().join(format!(
        "popvpn-test-store-{}-{}",
        std::process::id(),
        rand::random::<u32>()
    ));
    let s = Store::open(dir.clone()).unwrap();
    assert!(s.get("pop.auth.token").is_none());
    s.set_string("pop.auth.token", "secret-token-1234567890").unwrap();
    assert_eq!(
        s.get_string("pop.auth.token").as_deref(),
        Some("secret-token-1234567890")
    );
    // file name is sha256hex(key).dat
    let path = s.key_path("pop.auth.token");
    assert_eq!(
        path.file_name().unwrap().to_str().unwrap(),
        format!("{}.dat", sha256_hex(b"pop.auth.token"))
    );
    // monotonic nonce persisted
    let n1 = s.next_nonce().unwrap();
    let n2 = s.next_nonce().unwrap();
    assert_eq!(n2, n1 + 1);

    // device id stable and formatted
    let d1 = s.get_or_create_device_id().unwrap();
    let d2 = s.get_or_create_device_id().unwrap();
    assert_eq!(d1, d2);
    assert!(d1.starts_with("win-"));
    assert!(d1.len() == 20 || d1.len() == 36, "device id: {}", d1);

    s.clear_session();
    assert!(s.get("pop.auth.token").is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn xray_builder_all_variants() {
    let opts_tun = XrayOpts::tun_default();
    for wire in [
        "vless_reality",
        "vless_grpc",
        "vmess_tls",
        "shadowsocks_alt",
        "vless",
        "vmess",
    ] {
        let spec = xray::synthetic_server(wire);
        let cfg = xray::build_config_from_server(&spec, &opts_tun).unwrap();
        assert_eq!(cfg["inbounds"][0]["tag"], "tun-in");
        assert_eq!(cfg["inbounds"][0]["protocol"], "tun");
        assert_eq!(cfg["inbounds"][0]["settings"]["name"], "popvpn0");
        assert_eq!(cfg["inbounds"][0]["settings"]["mtu"], 1280);
        assert_eq!(cfg["outbounds"][0]["tag"], "proxy");
        assert!(cfg["routing"]["rules"].as_array().unwrap().len() >= 4);
        assert!(cfg["dns"]["servers"].as_array().unwrap().len() >= 2);
        // no socks fields leaked
        assert_eq!(cfg.get("log").unwrap()["loglevel"], "warning");
    }

    // reality specifics
    let spec = xray::synthetic_server("vless_reality");
    let cfg = xray::build_config_from_server(&spec, &opts_tun).unwrap();
    let ob = &cfg["outbounds"][0];
    assert_eq!(ob["protocol"], "vless");
    assert_eq!(ob["streamSettings"]["security"], "reality");
    assert_eq!(ob["streamSettings"]["realitySettings"]["publicKey"], "A".repeat(43));
    assert_eq!(ob["streamSettings"]["realitySettings"]["shortId"], "0123abcd");
    assert_eq!(ob["streamSettings"]["realitySettings"]["fingerprint"], "chrome");
    assert_eq!(ob["settings"]["vnext"][0]["users"][0]["flow"], "xtls-rprx-vision");

    // grpc
    let cfg = xray::build_config_from_server(&xray::synthetic_server("vless_grpc"), &opts_tun).unwrap();
    assert_eq!(cfg["outbounds"][0]["streamSettings"]["network"], "grpc");
    assert_eq!(cfg["outbounds"][0]["streamSettings"]["grpcSettings"]["serviceName"], "grpc");
    assert_eq!(cfg["outbounds"][0]["streamSettings"]["security"], "tls");
    assert_eq!(cfg["outbounds"][0]["streamSettings"]["tlsSettings"]["allowInsecure"], false);

    // vmess tls
    let cfg = xray::build_config_from_server(&xray::synthetic_server("vmess_tls"), &opts_tun).unwrap();
    assert_eq!(cfg["outbounds"][0]["protocol"], "vmess");
    assert_eq!(cfg["outbounds"][0]["settings"]["vnext"][0]["users"][0]["security"], "auto");
    assert_eq!(cfg["outbounds"][0]["streamSettings"]["network"], "ws");
    assert!(cfg["outbounds"][0]["streamSettings"]["wsSettings"]["path"].is_string());

    // shadowsocks
    let cfg = xray::build_config_from_server(&xray::synthetic_server("shadowsocks_alt"), &opts_tun).unwrap();
    assert_eq!(cfg["outbounds"][0]["protocol"], "shadowsocks");
    assert_eq!(cfg["outbounds"][0]["settings"]["servers"][0]["method"], "aes-256-gcm");
    assert!(cfg["outbounds"][0].get("streamSettings").is_none());

    // socks inbound variant
    let opts_socks = XrayOpts::socks("127.0.0.1:1080");
    let cfg = xray::build_config_from_server(&xray::synthetic_server("vless"), &opts_socks).unwrap();
    assert_eq!(cfg["inbounds"][0]["protocol"], "socks");
    assert_eq!(cfg["inbounds"][0]["listen"], "127.0.0.1");
    assert_eq!(cfg["inbounds"][0]["port"], 1080);
    let rules = cfg["routing"]["rules"].as_array().unwrap();
    assert!(rules.iter().all(|r| r["inboundTag"][0] == "socks-in"));
}

#[test]
fn xray_share_link_parsing() {
    // VLESS REALITY link
    let link = "vless://9f8e7d6c-5b4a-3210-fedc-ba9876543210@apex.example.com:443?type=tcp&security=reality&sni=www.cloudflare.com&fp=chrome&pbk=abcDEF123&sid=0123abcd&spx=/&flow=xtls-rprx-vision#Apex";
    let spec = ServerSpec::from_share_link(link).unwrap();
    assert_eq!(spec.host, "apex.example.com");
    assert_eq!(spec.port, 443);
    assert_eq!(spec.security.as_deref(), Some("reality"));
    assert_eq!(spec.pbk.as_deref(), Some("abcDEF123"));
    let cfg = xray::render_config(link, &XrayOpts::tun_default()).unwrap();
    assert_eq!(cfg["outbounds"][0]["streamSettings"]["security"], "reality");
    assert_eq!(cfg["outbounds"][0]["streamSettings"]["realitySettings"]["serverName"], "www.cloudflare.com");

    // VMess base64 link
    let vmess_json = json!({
        "v": "2", "ps": "Nova", "add": "nova.example.com", "port": "443",
        "id": "9f8e7d6c-5b4a-3210-fedc-ba9876543210", "aid": "0", "scy": "auto",
        "net": "ws", "type": "none", "host": "nova.example.com", "path": "/vm",
        "tls": "tls", "sni": "nova.example.com"
    });
    let link = format!("vmess://{}", STANDARD.encode(serde_json::to_vec(&vmess_json).unwrap()));
    let spec = ServerSpec::from_share_link(&link).unwrap();
    assert_eq!(spec.host, "nova.example.com");
    assert_eq!(spec.port, 443);
    assert_eq!(spec.network.as_deref(), Some("ws"));
    let cfg = xray::render_config(&link, &XrayOpts::tun_default()).unwrap();
    assert_eq!(cfg["outbounds"][0]["protocol"], "vmess");
    assert_eq!(cfg["outbounds"][0]["streamSettings"]["wsSettings"]["path"], "/vm");

    // Shadowsocks SIP002 link
    let userinfo = STANDARD.encode("aes-256-gcm:my-password");
    let link = format!("ss://{}@pulse.example.com:8388#Pulse", userinfo);
    let spec = ServerSpec::from_share_link(&link).unwrap();
    assert_eq!(spec.host, "pulse.example.com");
    assert_eq!(spec.method.as_deref(), Some("aes-256-gcm"));
    assert_eq!(spec.password.as_deref(), Some("my-password"));
    let cfg = xray::render_config(&link, &XrayOpts::tun_default()).unwrap();
    assert_eq!(cfg["outbounds"][0]["protocol"], "shadowsocks");

    // trojan rejected
    assert!(ServerSpec::from_share_link("trojan://pw@t.example.com:443").is_err());
}

#[test]
fn xray_normalize_raw_config() {
    let raw = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{"tag": "tun-in", "protocol": "tun", "settings": {"name": "PopVPN-TUN"}}],
        "outbounds": [
            {"tag": "", "protocol": "vless", "settings": {"vnext": []}, "streamSettings": {"network": "tcp", "security": "tls"}},
            {"tag": "dns-out", "protocol": "dns"},
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"}
        ],
        "routing": {"rules": [{"type": "field", "inboundTag": ["tun-in"], "outboundTag": "proxy"}]}
    });
    let opts = XrayOpts::tun_default();
    let cfg = xray::normalize_raw_config(&raw, &opts).unwrap();
    assert_eq!(cfg["inbounds"][0]["settings"]["name"], "popvpn0");
    assert_eq!(cfg["inbounds"][0]["settings"]["autoOutboundsInterface"], "auto");
    assert_eq!(cfg["outbounds"][0]["tag"], "proxy");
    let rules = cfg["routing"]["rules"].as_array().unwrap();
    assert!(rules.iter().any(|r| r["port"] == "53" && r["outboundTag"] == "dns-out"));
    assert!(rules.iter().any(|r| r["network"] == "udp" && r["port"] == "443" && r["outboundTag"] == "block"));
    // trojan rejection
    let raw_t = json!({"outbounds": [{"tag": "proxy", "protocol": "trojan", "settings": {}}]});
    assert!(xray::normalize_raw_config(&raw_t, &opts)
        .unwrap_err()
        .to_string()
        .contains("Trojan"));
}

#[test]
fn api_url_and_header_constants() {
    // split_url parity with PopApiClient
    let cfg = popvpn_cli::api::ApiConfig::default();
    let client = popvpn_cli::api::ApiClient::new(cfg).unwrap();
    let (full, canon, q) = client.split_url("v1/servers/12/config?protocol=vless_reality");
    assert_eq!(full, "https://api.popvpn.app/api/v1/servers/12/config?protocol=vless_reality");
    assert_eq!(canon, "/api/v1/servers/12/config");
    assert_eq!(q, "protocol=vless_reality");
    let (full2, canon2, q2) = client.split_url("v2/servers/envelope");
    assert_eq!(full2, "https://api.popvpn.app/api/v2/servers/envelope");
    assert_eq!(canon2, "/api/v2/servers/envelope");
    assert_eq!(q2, "");
    assert_eq!(constants::USER_AGENT, "PopVPN-Windows/1.0");
    assert_eq!(constants::ENC_MEDIA_TYPE, "application/vnd.popvpn.enc+json");
}

#[test]
fn h8_and_pin_helper() {
    assert_eq!(constants::h8_check(&[]), 1);
    let anchor = constants::apk_cert_anchor();
    assert_eq!(constants::h8_check(&anchor), 1);
    assert_eq!(constants::h8_check(&[1u8; 32]), 0);
}
