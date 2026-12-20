//! Wave4 offline tests: full settings model, routing/killswitch generation, appcast verify,
//! bootstrap rules, heartbeat schedule, diagnostics redaction.

use popvpn_cli::config::{self, Settings, SplitTunnel};
use popvpn_cli::killswitch::{self, KillSwitchPlan};
use popvpn_cli::lifecycle;
use popvpn_cli::store::Store;
use popvpn_cli::xray::{self, InboundMode, XrayOpts};

fn tmp_store(tag: &str) -> (Store, std::path::PathBuf) {
    let d = std::env::temp_dir().join(format!(
        "popvpn-w4-{}-{}-{}",
        tag,
        std::process::id(),
        rand::random::<u32>()
    ));
    let s = Store::open(d.clone()).unwrap();
    (s, d)
}

#[test]
fn settings_defaults_match_official_ctor() {
    let s = Settings::default();
    assert!(s.kill_switch_enabled);
    assert!(s.allow_lan);
    assert_eq!(s.connection_mode, "auto");
    assert!(!s.has_explicit_connection_mode);
    assert_eq!(s.preferred_protocol, "Auto");
    assert_eq!(s.doh_primary, "8.8.8.8");
    assert_eq!(s.doh_secondary, "1.1.1.1");
    assert_eq!(s.doh_preset, "automatic");
    assert_eq!(s.theme_preference, "system");
    assert_eq!(s.language_preference, "system");
    assert!(s.automatically_check_for_updates);
    assert!(s.launch_on_startup);
    assert!(!s.start_minimized_to_tray);
    assert!(s.recommended_protocols.is_empty());
    assert!(s.recent_server_ids.is_empty());
    assert_eq!(s.mtu, 1280);
    assert_eq!(s.tun_interface, "popvpn0");

    // Official JSON export has exactly the 19 official keys in IL order.
    let off = s.to_official_json();
    let mut keys: Vec<&str> = off.as_object().unwrap().keys().map(|k| k.as_str()).collect();
    keys.sort();
    let mut expected = config::OFFICIAL_KEYS.to_vec();
    expected.sort();
    assert_eq!(keys, expected);
    assert_eq!(off.as_object().unwrap().len(), 19);
    assert_eq!(off["KillSwitchEnabled"], true);
    assert_eq!(off["AllowLan"], true);
    assert_eq!(off["ConnectionMode"], "auto");
    assert_eq!(off["PreferredProtocol"], "Auto");
    assert_eq!(off["DohPrimary"], "8.8.8.8");
    assert_eq!(off["DohSecondary"], "1.1.1.1");
    assert_eq!(off["AutomaticallyCheckForUpdates"], true);
    assert_eq!(off["LaunchOnStartup"], true);
    assert_eq!(off["StartMinimizedToTray"], false);
}

#[test]
fn settings_store_roundtrip_and_config_file_precedence() {
    let (store, dir) = tmp_store("cfg");
    let cfg_file = dir.join("custom-config.json");
    let mut s = Settings::default();
    s.connection_mode = "stealth".into();
    s.kill_switch_enabled = false;
    s.mtu = 1400;
    s.split_tunnel = SplitTunnel {
        enabled: true,
        mode: "exclude".into(),
        cidrs: vec!["10.0.0.0/8".into()],
        domains: vec!["corp.example".into()],
    };
    s.recent_server_ids = vec![5, 9];
    let written = s.save(&store, Some(&cfg_file)).unwrap();
    assert_eq!(written, cfg_file);
    // store key popvpn.user.settings written (official key, fallback blob format)
    assert!(store.get_string(config::SETTINGS_STORE_KEY).is_some());

    // load from store only
    let loaded = Settings::load(&store, None).unwrap();
    assert_eq!(loaded.connection_mode, "stealth");
    assert_eq!(loaded.mtu, 1400);
    assert_eq!(loaded.split_tunnel, s.split_tunnel);

    // config file overrides store
    std::fs::write(
        &cfg_file,
        r#"{"ConnectionMode":"speed","Mtu":1380,"SplitTunnel":{"Enabled":true,"Mode":"include","Cidrs":["1.1.1.1/32"]}}"#,
    )
    .unwrap();
    let loaded2 = Settings::load(&store, Some(&cfg_file)).unwrap();
    assert_eq!(loaded2.connection_mode, "speed");
    assert_eq!(loaded2.mtu, 1380);
    assert_eq!(loaded2.split_tunnel.mode, "include");
    assert_eq!(loaded2.split_tunnel.cidrs, vec!["1.1.1.1/32".to_string()]);
    // defaults preserved for missing fields (Doh still from store)
    assert_eq!(loaded2.doh_primary, "8.8.8.8");

    // get/set with type coercion + dotted nested key
    let mut s2 = Settings::default();
    s2.set_key("AllowLan", "false").unwrap();
    assert!(!s2.allow_lan);
    s2.set_key("Mtu", "1420").unwrap();
    assert_eq!(s2.mtu, 1420);
    s2.set_key("PreferredProtocol", "apex reality").unwrap();
    assert_eq!(s2.preferred_protocol, "vless_reality");
    s2.set_key("RecentServerIds", "4,2,9").unwrap();
    assert_eq!(s2.recent_server_ids, vec![4, 2, 9]);
    s2.set_key("SplitTunnel.Enabled", "true").unwrap();
    s2.set_key("SplitTunnel.Cidrs", "192.168.1.0/24,10.0.0.0/8").unwrap();
    assert!(s2.split_tunnel.enabled);
    assert_eq!(s2.split_tunnel.cidrs.len(), 2);
    assert_eq!(s2.get_key("dohprimary").unwrap(), serde_json::json!("8.8.8.8"));
    assert!(s2.set_key("DoesNotExist", "1").is_err());

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn normalizers_and_doh_presets() {
    assert_eq!(config::normalize_mode("auto"), "auto");
    assert_eq!(config::normalize_mode("stealth"), "stealth");
    assert_eq!(config::normalize_mode("Stealth Ultra"), "stealth");
    assert_eq!(config::normalize_mode("stealth ultra"), "stealth");
    assert_eq!(config::normalize_mode("speed"), "speed");
    assert_eq!(config::normalize_mode("Fastest"), "speed");
    assert_eq!(config::normalize_mode("weird"), "auto");

    assert_eq!(config::normalize_protocol_setting("Auto"), "Auto");
    assert_eq!(config::normalize_protocol_setting("Apex Reality"), "vless_reality");
    assert_eq!(config::normalize_protocol_setting("Nova TLS"), "vmess_tls");
    assert_eq!(config::preferred_protocol_wire("Auto"), None);
    assert_eq!(config::preferred_protocol_wire("vless_reality").as_deref(), Some("vless_reality"));

    assert_eq!(config::normalize_origin_country(" id ").as_deref(), Some("ID"));
    assert_eq!(config::normalize_origin_country("uk").as_deref(), Some("GB"));
    assert_eq!(config::normalize_origin_country("XX"), None);
    assert_eq!(config::normalize_origin_country("USA"), None);
    assert_eq!(config::normalize_theme("DARK"), "dark");

    // Official DoH presets exact
    assert_eq!(config::DOH_PRESETS.len(), 4);
    let auto = config::doh_preset_by_id("automatic").unwrap();
    assert_eq!(auto.display_name, "Automatic (8.8.8.8 / 1.1.1.1)");
    assert_eq!((auto.primary, auto.secondary), ("8.8.8.8", "1.1.1.1"));
    let cf = config::doh_preset_by_id("cloudflare").unwrap();
    assert_eq!((cf.primary, cf.secondary), ("1.1.1.1", "1.0.0.1"));
    let q9 = config::doh_preset_by_id("quad9").unwrap();
    assert_eq!((q9.primary, q9.secondary), ("9.9.9.9", "149.112.112.112"));
    let resolved = config::resolve_doh_preset("1.1.1.1", "1.0.0.1");
    assert_eq!(resolved.id, "cloudflare");
    assert_eq!(config::resolve_doh_preset("8.8.8.8", "1.1.1.1").id, "automatic");
    assert_eq!(config::format_doh_url("8.8.8.8", "1.1.1.1"), "https://8.8.8.8/dns-query");
    assert_eq!(config::format_doh_url("", "1.1.1.1"), "https://1.1.1.1/dns-query");
    assert_eq!(config::format_doh_url("https://dns.google/dns-query", "8.8.8.8"), "https://dns.google/dns-query");
    assert_eq!(config::format_doh_url("2606:4700:4700::1111", "1.1.1.1"), "https://[2606:4700:4700::1111]/dns-query");
    let (p, s) = config::effective_doh_urls("8.8.8.8", "1.1.1.1");
    assert_eq!(p, "https://8.8.8.8/dns-query");
    assert_eq!(s, "https://1.1.1.1/dns-query");
}

#[test]
fn location_selection_and_recent_servers() {
    let mut s = Settings::default();
    assert_eq!(config::normalize_mode("stealth ultra"), "stealth");
    // explicit wins
    assert_eq!(
        config::choose_location(Some("JP"), &s, Some("NL"), &[], &["US".into()]),
        Some("JP".into())
    );
    // catalog optimal wins over settings
    assert_eq!(
        config::choose_location(None, &s, Some("NL"), &[], &["US".into()]),
        Some("NL".into())
    );
    // settings optimal when catalog missing
    s.optimal_location_id = "SG".into();
    assert_eq!(
        config::choose_location(None, &s, None, &[], &["US".into()]),
        Some("SG".into())
    );
    // preferred order
    s.optimal_location_id.clear();
    s.preferred_locations = vec!["DE".into(), "FR".into()];
    assert_eq!(
        config::choose_location(None, &s, None, &[], &["US".into()]),
        Some("DE".into())
    );
    s.preferred_locations.clear();
    // recommended locations restricted to selectable
    assert_eq!(
        config::choose_location(None, &s, None, &["LOCKED".into(), "US".into()], &["US".into()]),
        Some("US".into())
    );
    // recent server dedupe/cap 10
    let mut ids = vec![1, 2, 3];
    for i in 10..25 {
        config::record_recent_server(&mut ids, i);
    }
    assert_eq!(ids.len(), 10);
    assert_eq!(ids[0], 24);
    config::record_recent_server(&mut ids, 20);
    assert_eq!(ids[0], 20);
    assert_eq!(ids.iter().filter(|x| **x == 20).count(), 1);
}

#[test]
fn routing_routes_and_split_tunnel_golden() {
    // Official AllowLan semantics (spec-config-full §8.2):
    // allow_lan=true -> PublicInternetRoutes (46 CIDRs); allow_lan=false -> ["0.0.0.0/0"].
    assert_eq!(xray::FULL_TUNNEL_ROUTES, ["0.0.0.0/0"]);
    assert_eq!(xray::routing_table_routes(false), vec!["0.0.0.0/0".to_string()]);
    let pub_routes = xray::routing_table_routes(true);
    assert_eq!(pub_routes.len(), 46);
    assert_eq!(pub_routes[0], "1.0.0.0/8");
    assert_eq!(pub_routes[45], "208.0.0.0/4");
    assert_eq!(
        xray::FIREWALL_LAN_SUBNETS,
        ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4"]
    );

    // exclude split tunnel: listed CIDR/domain -> direct, before proxy catch-all
    let split = SplitTunnel {
        enabled: true,
        mode: "exclude".into(),
        cidrs: vec!["203.0.113.0/24".into()],
        domains: vec!["corp.example".into()],
    };
    let rules = xray::base_rules_with_split("tun-in", true, &split);
    let v = serde_json::to_value(&rules).unwrap();
    let arr = v.as_array().unwrap();
    // LAN direct rule first with exact official subnets
    assert_eq!(arr[0]["outboundTag"], "direct");
    assert_eq!(arr[0]["ip"], serde_json::json!(xray::FIREWALL_LAN_SUBNETS));
    // split direct ip rule present
    assert!(arr.iter().any(|r| r["ip"] == serde_json::json!(["203.0.113.0/24"]) && r["outboundTag"] == "direct"));
    assert!(arr.iter().any(|r| r["domain"] == serde_json::json!(["domain:corp.example"]) && r["outboundTag"] == "direct"));
    // final rule proxy
    assert_eq!(arr.last().unwrap()["outboundTag"], "proxy");

    // include split tunnel: catch-all becomes direct, listed entries proxy
    let split_inc = SplitTunnel {
        enabled: true,
        mode: "include".into(),
        cidrs: vec!["198.51.100.0/24".into()],
        domains: vec!["full:work.example".into()],
    };
    let rules_inc = xray::base_rules_with_split("socks-in", false, &split_inc);
    let v2 = serde_json::to_value(&rules_inc).unwrap();
    let arr2 = v2.as_array().unwrap();
    assert!(arr2.iter().any(|r| r["ip"] == serde_json::json!(["198.51.100.0/24"]) && r["outboundTag"] == "proxy"));
    // domain with explicit xray prefix preserved
    assert!(arr2.iter().any(|r| r["domain"] == serde_json::json!(["full:work.example"]) && r["outboundTag"] == "proxy"));
    assert_eq!(arr2.last().unwrap()["outboundTag"], "direct");

    // xray tun config: allow_lan=true -> PublicInternetRoutes; allow_lan=false -> ["0.0.0.0/0"]
    let mut opts = XrayOpts {
        inbound: InboundMode::Tun { name: "popvpn0".into() },
        allow_lan: true,
        mtu: 1420,
        ..Default::default()
    };
    opts.split_tunnel = split.clone();
    let cfg = xray::build_config_from_server(&xray::synthetic_server("vless_reality"), &opts).unwrap();
    assert_eq!(cfg["inbounds"][0]["settings"]["mtu"], 1420);
    assert_eq!(
        cfg["inbounds"][0]["settings"]["autoSystemRoutingTable"].as_array().unwrap().len(),
        46
    );
    // tun dns = [ip1, ip2] official defaults (8.8.8.8 / 1.1.1.1)
    assert_eq!(
        cfg["inbounds"][0]["settings"]["dns"],
        serde_json::json!(["8.8.8.8", "1.1.1.1"])
    );
    let mut opts_no_lan = opts.clone();
    opts_no_lan.allow_lan = false;
    let cfg_nl = xray::build_config_from_server(&xray::synthetic_server("vless_reality"), &opts_no_lan).unwrap();
    assert_eq!(
        cfg_nl["inbounds"][0]["settings"]["autoSystemRoutingTable"],
        serde_json::json!(["0.0.0.0/0"])
    );
    // normalize_raw_config also applies split tunnel rules on raw API config
    let raw = serde_json::json!({
        "inbounds": [{"tag": "tun-in", "protocol": "tun", "settings": {"name": "PopVPN-TUN"}}],
        "outbounds": [{"tag": "proxy", "protocol": "vless", "settings": {}},
                      {"tag": "dns-out", "protocol": "dns"},
                      {"tag": "direct", "protocol": "freedom"},
                      {"tag": "block", "protocol": "blackhole"}],
        "routing": {"rules": [{"type": "field", "inboundTag": ["tun-in"], "outboundTag": "proxy"}]}
    });
    let cfg2 = xray::normalize_raw_config(&raw, &opts).unwrap();
    let rr = cfg2["routing"]["rules"].as_array().unwrap();
    assert!(rr.iter().any(|r| r["ip"] == serde_json::json!(["203.0.113.0/24"]) && r["outboundTag"] == "direct"));
    let _ = &mut opts;
}

#[test]
fn bootstrap_rules_exact() {
    // no network -> no forced flags
    let r = lifecycle::compute_bootstrap_rules(None);
    assert!(!r.prefer_fresh_http1 && !r.prefer_chunked_envelope);
    // tier high -> forced
    let r = lifecycle::compute_bootstrap_rules(Some(&serde_json::json!({
        "client_country": "id", "censorship_tier": "HIGH", "recommended_mode": "speed"
    })));
    assert_eq!(r.client_country, "ID");
    assert_eq!(r.censorship_tier, "high");
    assert_eq!(r.recommended_mode, "speed");
    assert!(r.prefer_fresh_http1 && r.prefer_chunked_envelope);
    // tier ultra
    let r = lifecycle::compute_bootstrap_rules(Some(&serde_json::json!({"censorship_tier": "ultra"})));
    assert!(r.prefer_chunked_envelope);
    // country RU
    let r = lifecycle::compute_bootstrap_rules(Some(&serde_json::json!({"client_country": "ru"})));
    assert!(r.prefer_fresh_http1 && r.prefer_chunked_envelope);
    // explicit flag
    let r = lifecycle::compute_bootstrap_rules(Some(&serde_json::json!({"prefer_fresh_http1": true})));
    assert!(r.prefer_fresh_http1 && r.prefer_chunked_envelope);
    // moderate tier no flags -> unforced
    let r = lifecycle::compute_bootstrap_rules(Some(&serde_json::json!({"client_country": "ID", "censorship_tier": "moderate"})));
    assert!(!r.prefer_fresh_http1 && !r.prefer_chunked_envelope);
}

#[test]
fn appcast_parse_select_and_verify_real_installer() {
    let xml = include_str!("../../recon/osint/appcast.xml");
    let items = lifecycle::parse_appcast(xml);
    assert_eq!(items.len(), 12);
    let arm_item = items
        .iter()
        .find(|i| i.architecture == "arm64" && i.version == "9")
        .expect("arm64 1.1.6 build9 item");
    assert_eq!(arm_item.short_version, "1.1.6");
    assert_eq!(arm_item.operating_system, "windows-arm64");
    assert_eq!(arm_item.file_length, 84077103);
    assert!(arm_item.download_url.contains("PopVPN-Setup-arm64-1.1.6-9.exe?sha=af388737"));
    assert_eq!(
        arm_item.ed25519_signature,
        "EKyM2lULtRFG1nXYFY9dZrNcE/MuLfxngMxVztxhR3pWUVrWTuLWIuVD41u78bdivWdwZnxCCo1RrkeBgkZHCg=="
    );
    assert!(!arm_item.release_notes_html.is_empty());

    // arch compatibility filters
    let x64_item = items
        .iter()
        .find(|i| i.architecture == "x64" && i.version == "9")
        .unwrap();
    assert!(lifecycle::is_compatible_for_architecture(arm_item, "arm64"));
    assert!(!lifecycle::is_compatible_for_architecture(arm_item, "x64"));
    assert!(lifecycle::is_compatible_for_architecture(x64_item, "x64"));
    assert!(!lifecycle::is_compatible_for_architecture(x64_item, "arm64"));

    // version compare + newest selection
    assert_eq!(lifecycle::compare_versions("1.1.6", "1.1.5"), 1);
    assert_eq!(lifecycle::compare_versions("v1.1.6", "1.1.6"), 0);
    assert_eq!(lifecycle::compare_versions("1.1.10", "1.1.9"), 1);
    assert_eq!(lifecycle::compare_versions("1.1.6", "1.1.6.1"), -1);
    assert_eq!(lifecycle::split_app_version("1.1.6.9"), ("1.1.6".to_string(), 9));
    assert_eq!(lifecycle::split_app_version("1.1.5.8"), ("1.1.5".to_string(), 8));

    let newest = lifecycle::find_newest_update(&items, "1.1.5", 8, "arm64").unwrap();
    assert_eq!(newest.version, "9");
    assert_eq!(newest.architecture, "arm64");
    let newest_x64 = lifecycle::find_newest_update(&items, "1.1.5", 8, "x64").unwrap();
    assert_eq!(newest_x64.architecture, "x64");
    // latest current -> none
    assert!(lifecycle::find_newest_update(&items, "1.1.6", 9, "arm64").is_none());
    // IL treats any non-"arm64" target arch as x64; no items newer than build 9 anyway.
    assert!(lifecycle::find_newest_update(&items, "1.1.6", 9, "mips").is_none());

    // Real Ed25519 verify: appcast arm64 signature over the 84 MB installer we possess.
    let exe = include_bytes!("../../PopVPN-Setup-arm64.exe");
    assert_eq!(exe.len() as i64, arm_item.file_length);
    lifecycle::verify_file_signature(&constants_pubkey(), exe, &arm_item.ed25519_signature)
        .expect("Sparkle Ed25519 signature must verify against real installer");
    // tampered data fails
    let mut bad = exe[..1024].to_vec();
    bad[0] ^= 0xff;
    assert!(lifecycle::verify_file_signature(&constants_pubkey(), &bad, &arm_item.ed25519_signature).is_err());
    // url ?sha= prefix matches sha256 of installer
    let sha = popvpn_cli::crypto::sha256_hex(exe);
    assert!(sha.starts_with("af388737"));
}

fn constants_pubkey() -> [u8; 32] {
    popvpn_cli::constants::sparkle_pubkey()
}

#[test]
fn heartbeat_schedule_and_mid_session() {
    assert_eq!(lifecycle::HEARTBEAT_INTERVAL_SECS, 120);
    assert_eq!(lifecycle::HEARTBEAT_INITIAL_DELAY_SECS, 120);
    assert_eq!(lifecycle::heartbeat_times(0), Vec::<u64>::new());
    assert_eq!(lifecycle::heartbeat_times(119), Vec::<u64>::new());
    assert_eq!(lifecycle::heartbeat_times(120), vec![120]);
    assert_eq!(lifecycle::heartbeat_times(370), vec![120, 240, 360]);
    // mid-session feedback fires once at 60s when connected/metadata present
    assert!(lifecycle::mid_session_feedback_due(59, false, true, 7, "tk", "dt").is_none());
    let m = lifecycle::mid_session_feedback_due(60, false, true, 7, "tk", "dt").unwrap();
    assert_eq!(m.node_id, 7);
    assert_eq!(m.outcome, "ok");
    assert_eq!(m.stage, "mid_session");
    assert_eq!(m.session_duration_sec, 60);
    assert!(lifecycle::mid_session_feedback_due(60, true, true, 7, "tk", "dt").is_none());
    assert!(lifecycle::mid_session_feedback_due(60, false, false, 7, "tk", "dt").is_none());
    assert!(lifecycle::mid_session_feedback_due(60, false, true, 0, "tk", "dt").is_none());
    assert!(lifecycle::mid_session_feedback_due(60, false, true, 7, "", "dt").is_none());
}

#[test]
fn killswitch_nft_ruleset_golden() {
    let plan = KillSwitchPlan {
        vpn_ip: Some("203.0.113.10".into()),
        vpn_port: Some(443),
        tun_iface: "popvpn0".into(),
        allow_lan: true,
        dns_allow: vec![],
        block_ipv6: true,
        dns_leak_guard: true,
        full_kill_switch: true,
    };
    let rules = killswitch::render_nft_ruleset(&plan);
    assert!(rules.contains("table inet popvpn {"));
    assert!(rules.contains("type filter hook output priority 0; policy drop;"));
    assert!(rules.contains("oifname \"lo\" accept"));
    assert!(rules.contains("oifname \"popvpn0\" accept"));
    assert!(rules.contains("ip daddr 203.0.113.10 tcp dport 443 accept"));
    assert!(rules.contains("ip daddr 203.0.113.10 udp dport 443 accept"));
    assert!(rules.contains("udp sport 68 udp dport 67 accept"));
    assert!(rules.contains("ip daddr 10.0.0.0/8 accept"));
    assert!(rules.contains("ip daddr 172.16.0.0/12 accept"));
    assert!(rules.contains("ip daddr 192.168.0.0/16 accept"));
    assert!(rules.contains("ip daddr 169.254.0.0/16 accept"));
    assert!(rules.contains("ip daddr 224.0.0.0/4 accept"));
    assert!(rules.contains("meta nfproto ipv6 drop"));
    assert!(rules.contains("udp dport 53 drop"));
    assert!(rules.contains("tcp dport 53 drop"));
    assert!(rules.contains("udp dport 853 drop"));
    assert!(rules.contains("tcp dport 853 drop"));
    assert!(rules.contains("policy drop"));
    // brace balance
    assert_eq!(rules.matches('{').count(), rules.matches('}').count());

    let mut plan2 = plan.clone();
    plan2.allow_lan = false;
    plan2.vpn_ip = None;
    plan2.vpn_port = None;
    let r2 = killswitch::render_nft_ruleset(&plan2);
    assert!(!r2.contains("ip daddr 10.0.0.0/8 accept"));
    assert!(!r2.contains("tcp dport 443 accept"));
    // fail-closed retained
    assert!(r2.contains("policy drop"));
    assert!(r2.contains("oifname \"popvpn0\" accept"));

    assert_eq!(killswitch::render_restore_script(), "delete table inet popvpn\n");
    // proxy endpoint extraction from config
    let cfg = xray::build_config_from_server(
        &xray::synthetic_server("vless_reality"),
        &XrayOpts::tun_default(),
    )
    .unwrap();
    let (host, port) = killswitch::extract_proxy_endpoint(&cfg, Some(8443));
    assert_eq!(host.as_deref(), Some("apex.example.popvpn.app"));
    assert_eq!(port, Some(8443));
}

#[test]
fn diagnostics_report_redacts_secrets() {
    let (store, dir) = tmp_store("diag");
    store
        .set_string("pop.auth.token", "SUPERSECRETTOKEN0123456789abcdef123456")
        .unwrap();
    store
        .set_string("pop.auth.account_number", "4520149277236087")
        .unwrap();
    store.set_string("pop.auth.refresh_token", "REFRESHSECRET999999999999").unwrap();
    store.set_string("pop.device.id", "win-0123456789abcdef").unwrap();
    let s = Settings::default();
    let report = lifecycle::build_diagnostics_report(&dir, &s, "1.1.6.9").unwrap();
    assert!(report.contains("=== PopVPN Windows Diagnostics Report ==="));
    assert!(report.contains("--- Runtime Summary ---"));
    assert!(report.contains("IPv6 Leak Block: Always Active"));
    assert!(report.contains("Kill Switch: On"));
    assert!(report.contains("Allow LAN: On"));
    assert!(report.contains("Token (last6): ef123456") || report.contains("Token (last6):"));
    assert!(!report.contains("SUPERSECRETTOKEN0123456789abcdef123456"));
    assert!(!report.contains("4520149277236087"));
    assert!(report.contains("Account Number (last6): 236087"));
    assert!(report.contains("KillSwitchEnabled"));
    assert!(report.contains("(no client events recorded)"));
    lifecycle::append_diag_log(&dir, "bearer abcdefgh12345678 eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijk 192.168.1.5  12|ABCDEFGHIJKLMNOPQRSTUVWX");
    let report2 = lifecycle::build_diagnostics_report(&dir, &s, "1.1.6.9").unwrap();
    assert!(report2.contains("<redacted>"));
    assert!(report2.contains("<jwt-redacted>"));
    assert!(report2.contains("<token-redacted>"));
    assert!(report2.contains("…"));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn doh_resolve_config_fallback() {
    // Google-only hosts -> append Cloudflare fallback DoH
    let dc = config::resolve_doh_config("8.8.8.8", "8.8.4.4");
    assert_eq!(dc.ip1, "8.8.8.8");
    assert_eq!(dc.ip2, "8.8.4.4");
    assert!(dc.servers.contains(&"https://1.1.1.1/dns-query".to_string()));
    // Cloudflare-only hosts -> append Google fallback DoH
    let dc2 = config::resolve_doh_config("1.1.1.1", "1.0.0.1");
    assert!(dc2.servers.contains(&"https://8.8.8.8/dns-query".to_string()));
    // Mixed default -> no extra
    let dc3 = config::resolve_doh_config("8.8.8.8", "1.1.1.1");
    assert_eq!(dc3.servers, vec!["https://8.8.8.8/dns-query".to_string(), "https://1.1.1.1/dns-query".to_string()]);
    // Dedup same primary/secondary
    let dc4 = config::resolve_doh_config("1.1.1.1", "1.1.1.1");
    assert_eq!(dc4.servers[0], "https://1.1.1.1/dns-query");
    // Hostname URL falls back ip
    let dc5 = config::resolve_doh_config("dns.google", "8.8.8.8");
    assert_eq!(dc5.ip1, "8.8.8.8");
}

#[test]
fn killswitch_ipv6_only_mode_and_catalog_recommendations() {
    let mut plan = KillSwitchPlan {
        vpn_ip: None,
        vpn_port: None,
        tun_iface: "popvpn0".into(),
        allow_lan: true,
        dns_allow: vec![],
        block_ipv6: true,
        dns_leak_guard: true,
        full_kill_switch: false,
    };
    let r = killswitch::render_nft_ruleset(&plan);
    assert!(r.contains("policy accept"));
    assert!(r.contains("oifname \"lo\" accept"));
    assert!(r.contains("oifname \"popvpn0\" accept"));
    assert!(r.contains("meta nfproto ipv6 drop"));
    assert!(r.contains("udp dport 853 drop"));
    assert!(!r.contains("ip daddr 10.0.0.0/8 accept"));
    plan.full_kill_switch = true;
    assert!(killswitch::render_nft_ruleset(&plan).contains("policy drop"));

    // catalog recommendation side-effects
    let mut s = Settings::default();
    let changed = config::apply_catalog_recommendations(
        &mut s,
        Some("stealth"),
        &["vless_reality".to_string()],
        Some("ID"),
    );
    assert!(changed);
    assert_eq!(s.connection_mode, "stealth");
    assert_eq!(s.recommended_protocols, vec!["vless_reality"]);
    assert_eq!(s.origin_country.as_deref(), Some("ID"));
    // explicit mode suppresses auto-follow
    s.has_explicit_connection_mode = true;
    let changed2 = config::apply_catalog_recommendations(&mut s, Some("speed"), &[], None);
    assert!(!changed2);
    assert_eq!(s.connection_mode, "stealth");
}

#[test]
fn transport_preference_store_behavior() {
    use popvpn_cli::config::TransportPreferenceState;
    let mut st = TransportPreferenceState::default();
    let now = 1_000_000i64;
    assert_eq!(config::transport_scope_key("uk", "wifi"), "GB|wifi");
    assert_eq!(config::transport_scope_key("", ""), "XX|default");
    st.record_success("vless_reality", "ID", "wifi", now);
    assert_eq!(st.preferred_hint("ID", "wifi", now + 100).as_deref(), Some("vless_reality"));
    // TTL 24h
    assert_eq!(st.preferred_hint("ID", "wifi", now + 24 * 3600 + 1), None);
    // failure clears preferred + sets 10 min cooldown
    st.record_failure("vless_grpc", "ID", "wifi", now);
    st.record_failure("vless_reality", "ID", "wifi", now + 10);
    assert_eq!(st.preferred_hint("ID", "wifi", now + 20), None);
    let cd = st.cooling_down_transports("ID", "wifi", now + 20);
    assert!(cd.contains(&"vless_reality".to_string()));
    assert!(cd.contains(&"vless_grpc".to_string()));
    // after cooldown expires
    assert!(st.cooling_down_transports("ID", "wifi", now + 10 + 601).is_empty());
    // roundtrip via store
    let (store, dir) = tmp_store("tpref");
    st.save(&store).unwrap();
    let loaded = TransportPreferenceState::load(&store);
    assert_eq!(loaded, st);
    let _ = std::fs::remove_dir_all(dir);
}
