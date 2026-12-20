//! Wave5 offline tests: DPI preflight + fallback_configs/preferFallback swap, failover budget,
//! system DNS takeover, probes/watchdog + stats, ping/health/connection-history caches,
//! resolve request body strict_protocol/null rules, OTP/evict/entitlements parity.

use popvpn_cli::api;
use popvpn_cli::config::{self, Settings};
use popvpn_cli::dns;
use popvpn_cli::dto;
use popvpn_cli::failover;
use popvpn_cli::health;
use popvpn_cli::preflight;
use popvpn_cli::store::Store;
use popvpn_cli::watchdog;
use popvpn_cli::xray::{self, InboundMode, XrayOpts};
use serde_json::{json, Value};

fn tmp_dir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "popvpn-w5-{}-{}-{}",
        tag,
        std::process::id(),
        rand::random::<u32>()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn xray_bin() -> Option<std::path::PathBuf> {
    let p = std::path::PathBuf::from(
        std::env::var("HOME").unwrap_or_else(|_| ".".into()),
    )
    .join("engagements/popvpn/loot/data/tools/xray/xray");
    if p.exists() {
        Some(p)
    } else {
        None
    }
}

fn raw_xray_vless(tag: &str, port: u16, sni: &str, fallback_tag: Option<&str>) -> Value {
    let ob = json!({
        "tag": tag,
        "protocol": "vless",
        "settings": {"vnext": [{"address": "127.0.0.1", "port": port, "users": [{"id": "11111111-1111-4111-8111-111111111111", "encryption": "none", "flow": ""}]}]},
        "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": sni, "allowInsecure": false}}
    });
    let mut obs = vec![ob];
    if let Some(ft) = fallback_tag {
        obs.push(json!({
            "tag": ft,
            "protocol": "vless",
            "settings": {"vnext": [{"address": "127.0.0.1", "port": 8443, "users": [{"id": "11111111-1111-4111-8111-111111111111", "encryption": "none", "flow": ""}]}]},
            "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "fallback.example", "allowInsecure": false}}
        }));
    }
    json!({"outbounds": obs})
}

#[test]
fn resolve_connect_body_official_field_rules() {
    // Auto/non-strict: strict_protocol omitted, exclude_transports null, preferred null.
    let b = api::build_resolve_connect_body("NL", None, "stealth ultra", None, "ID", Some(false), &[], &[]);
    assert_eq!(b["location_id"], "NL");
    assert_eq!(b["node_id"], Value::Null);
    assert_eq!(b["mode"], "stealth");
    assert_eq!(b["preferred_protocol"], Value::Null);
    assert!(b.as_object().unwrap().contains_key("strict_protocol") == false, "strict_protocol must be omitted when not strict: {b}");
    assert_eq!(b["exclude_transports"], Value::Null);
    assert_eq!(b["exclude_node_ids"], json!([]));
    assert_eq!(b["origin_country"], "ID");

    // Strict preferred protocol: strict_protocol true, preferred normalized wire, origin UK->GB,
    // cooling transports lowercase, exclude_node_ids preserved, empty origin -> null.
    let ex = vec!["Shadowsocks_Alt".to_string(), " ".to_string()];
    let b2 = api::build_resolve_connect_body(
        "nl-1",
        Some(2988),
        "Fastest",
        Some("Apex Reality"),
        "uk",
        Some(true),
        &ex,
        &[101, 202],
    );
    assert_eq!(b2["mode"], "speed");
    assert_eq!(b2["preferred_protocol"], "vless_reality");
    assert_eq!(b2["strict_protocol"], true);
    assert_eq!(b2["exclude_transports"], json!(["shadowsocks_alt"]));
    assert_eq!(b2["exclude_node_ids"], json!([101, 202]));
    assert_eq!(b2["origin_country"], "GB");

    // Wrapper legacy: strict_protocol=None + preferred wire -> strict inferred true.
    let b3 = api::build_resolve_connect_body("NL", None, "auto", Some("vless_reality"), "", None, &[], &[]);
    assert_eq!(b3["strict_protocol"], true);
    assert_eq!(b3["origin_country"], Value::Null);
    // strict_protocol Some(false) with preferred -> omitted (caller passed non-strict)
    let b4 = api::build_resolve_connect_body("NL", None, "auto", Some("vless_reality"), "XX", Some(false), &[], &[]);
    assert!(!b4.as_object().unwrap().contains_key("strict_protocol"));
    assert_eq!(b4["origin_country"], Value::Null);

    // Default settings are non-strict/Auto (strict-pin behavior unchanged).
    let s = Settings::default();
    assert_eq!(s.connection_mode, "auto");
    assert_eq!(s.preferred_protocol, "Auto");
    assert!(config::preferred_protocol_wire(&s.preferred_protocol).is_none());
}

#[test]
fn fallback_configs_typed_parse_and_candidate_rendering() {
    let resp_json = json!({
        "dispatch_token": "d6f0c1a2",
        "node_id": 2988,
        "location_id": "nl-1",
        "country_code": "NL",
        "mode": "auto",
        "transport_key": "vless_reality",
        "display_label": "Apex Reality",
        "primary_config": raw_xray_vless("proxy", 443, "reality.example", None).to_string(),
        "fallback_configs": [
            {
                "transport_key": "shadowsocks_alt",
                "display_label": "Pulse Stealth",
                "sni": "ss.example",
                "config": raw_xray_vless("proxy", 8443, "ss.example", None).to_string()
            },
            {
                "transport_key": "vless_grpc",
                "display_label": "Apex Stream",
                "sni": null,
                "config": raw_xray_vless("proxy", 9443, "grpc.example", None).to_string()
            },
            {
                "transport_key": "broken",
                "display_label": "Broken",
                "config": "{\"outbounds\":[]}"
            }
        ]
    });
    let resp: dto::V2ConnectResolveResponse = serde_json::from_value(resp_json).unwrap();
    assert_eq!(resp.fallback_configs.len(), 3);
    assert_eq!(resp.transport_key.as_deref(), Some("vless_reality"));
    assert_eq!(resp.fallback_configs[0].transport_key.as_deref(), Some("shadowsocks_alt"));
    assert!(resp.fallback_configs[0].config_string().unwrap().contains("127.0.0.1"));
    // object config tolerated
    let fb_obj: dto::FallbackConfig = serde_json::from_value(json!({
        "transport_key": "vmess_tls",
        "config": raw_xray_vless("proxy", 443, "x", None)
    })).unwrap();
    assert!(fb_obj.config_string().unwrap().contains("outbounds"));

    // Candidate build like main: render each, validate endpoint, drop broken, order for auto.
    let mut opts = XrayOpts::default();
    opts.inbound = InboundMode::Tun { name: "popvpn0".into() };
    opts.allow_lan = true;
    let mut raws: Vec<(String, String)> = vec![(resp.transport_key.clone().unwrap(), resp.primary_config.clone().unwrap())];
    for fb in &resp.fallback_configs {
        if let Some(c) = fb.config_string() {
            raws.push((fb.transport_key.clone().unwrap_or_default(), c));
        }
    }
    let mut candidates = Vec::new();
    for (tk, raw) in &raws {
        let rendered = xray::render_config(raw, &opts).unwrap();
        let cand = preflight::PreflightCandidate::from_raw(tk, raw, rendered);
        if cand.endpoint.is_some() {
            candidates.push(cand);
        }
    }
    assert_eq!(candidates.len(), 3, "broken candidate dropped (empty endpoint)");
    let ordered = preflight::order_candidates(candidates, Some("vless_grpc"), &["vless_reality".into()], false);
    let tks: Vec<_> = ordered.iter().map(|c| c.transport_key.as_str()).collect();
    assert_eq!(tks, vec!["vless_grpc", "shadowsocks_alt", "vless_reality"]);
    // ports preserved per candidate
    assert_eq!(ordered[0].endpoint.as_ref().unwrap().port, 9443);
    assert_eq!(ordered[2].endpoint.as_ref().unwrap().port, 443);
}

#[test]
fn prefer_fallback_swap_xray_config_ok() {
    let cfg = raw_xray_vless("proxy", 443, "main.example", Some("fallback"));
    assert!(xray::has_fallback_outbound(&cfg));
    assert_eq!(preflight::extract_endpoint_from_xray_json(&cfg).unwrap().port, 443);
    assert_eq!(preflight::extract_endpoint_for_tag(&cfg, "fallback").unwrap().port, 8443);

    let mut opts = XrayOpts::default();
    opts.inbound = InboundMode::Socks { listen: "127.0.0.1:1080".into() };
    opts.prefer_fallback = true;
    let swapped = xray::normalize_raw_config(&cfg, &opts).unwrap();
    let obs = swapped["outbounds"].as_array().unwrap();
    let proxy = obs.iter().find(|o| o["tag"] == "proxy").unwrap();
    assert_eq!(proxy["settings"]["vnext"][0]["port"], 8443);
    assert!(!obs.iter().any(|o| o["tag"] == "fallback"));
    assert_eq!(preflight::extract_endpoint_from_xray_json(&swapped).unwrap().port, 8443);

    if let Some(bin) = xray_bin() {
        let dir = tmp_dir("pf");
        let path = dir.join("swapped.json");
        std::fs::write(&path, serde_json::to_string_pretty(&swapped).unwrap()).unwrap();
        let out = std::process::Command::new(bin)
            .args(["run", "-test", "-c"])
            .arg(&path)
            .output()
            .unwrap();
        let txt = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(txt.contains("Configuration OK"), "xray -test failed: {}", txt);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn probe_inbounds_injected_config_passes_xray_test() {
    let mut opts = XrayOpts::default();
    opts.inbound = InboundMode::Tun { name: "popvpn0".into() };
    opts.allow_lan = true;
    let mut cfg = xray::build_config_from_server(&xray::synthetic_server("vless_reality"), &opts).unwrap();
    watchdog::inject_probe_inbounds(&mut cfg, 18153, 18154).unwrap();
    assert!(cfg["inbounds"].as_array().unwrap().iter().any(|i| i["tag"] == "dns-probe-in"));
    assert!(cfg["routing"]["rules"][0]["inboundTag"] == json!(["dns-probe-in"]));
    if let Some(bin) = xray_bin() {
        let dir = tmp_dir("probe");
        let path = dir.join("probe.json");
        std::fs::write(&path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
        let out = std::process::Command::new(bin)
            .args(["run", "-test", "-c"])
            .arg(&path)
            .output()
            .unwrap();
        let txt = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(txt.contains("Configuration OK"), "xray -test failed: {}", txt);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn failover_rollback_and_crash_recovery_flow() {
    let dir = tmp_dir("failover");
    // Snapshot saved on verified connect; rollback after failed switch.
    let snap = failover::RollbackSnapshot {
        location_id: "nl-1".into(),
        display_name: "Netherlands".into(),
        node_id: Some(2988),
        transport_key: "vless_reality".into(),
        dispatch_token: Some("tok123456".into()),
        origin_country: Some("ID".into()),
        config_json: "{\"outbounds\":[]}".into(),
        saved_at_unix: 1_000,
    };
    failover::save_snapshot(&dir, &snap).unwrap();
    let loaded = failover::load_snapshot(&dir).unwrap();
    assert_eq!(loaded.location_id, "nl-1");
    assert_eq!(loaded.message(), "Could not switch to Netherlands — kept your previous connection.");

    // Official budget: 60s deadline, +45s extension on failure, max 7 failovers.
    let mut b = failover::FailoverBudget::new(10_000);
    assert_eq!(b.remaining_secs(10_000), 60);
    assert!(b.can_failover(10_030));
    assert!(b.on_error(10_030));
    assert_eq!(b.remaining_secs(10_030), 45 + 30); // extended deadline = now+45? max(prev,now)+45
    // 7 failovers then exhausted
    for _ in 0..6 {
        b.on_error(10_030);
    }
    assert_eq!(b.failover_count, 7);
    assert!(!b.can_failover(10_031));
    // pick next auto location skips failed
    let rec = vec!["NL".to_string(), "SG".to_string()];
    let sel = vec!["NL".to_string(), "SG".to_string(), "US".to_string()];
    let next = failover::pick_next_auto_location(&rec, &sel, &["NL".to_string()]);
    assert_eq!(next.as_deref(), Some("SG"));
    // terminal errors: 401/403/423/426/429 not retried; 500 retried
    assert!(failover::is_terminal_non_retryable(Some(429), None));
    assert!(!failover::is_terminal_non_retryable(Some(500), None));
    // crash recovery up to 3 attempts
    let mut cr = failover::CrashRecovery::default();
    let mut waits = Vec::new();
    while let Some(ms) = cr.next_backoff() {
        waits.push(ms);
        cr.record_attempt(1);
    }
    assert_eq!(waits.len(), 3);
    assert!(cr.exhausted());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dns_takeover_modes_guard_and_config_extraction() {
    let dir = tmp_dir("dns");
    let resolv = dir.join("resolv.conf");
    std::fs::write(&resolv, "nameserver 10.0.0.1\nsearch home\n").unwrap();
    let original = std::fs::read_to_string(&resolv).unwrap();
    let mut targets = dns::DnsTargets::new(dir.join("state"), "popvpn0");
    targets.resolv_conf = resolv.clone();
    targets.resolved_dir = dir.join("absent-resolved");

    // compose DNS from xray config dns.servers + tun ips (spec §8.6.4)
    let cfg = json!({"dns":{"queryStrategy":"UseIPv4","servers":[
        {"address":"https://8.8.8.8/dns-query"}, "https://1.1.1.1/dns-query", "localhost"
    ]}});
    let ips = dns::compose_service_dns(&cfg, None, &["1.1.1.1".into(), "1.0.0.1".into()]);
    assert_eq!(ips, vec!["8.8.8.8", "1.1.1.1", "1.0.0.1"]);

    // apply with guard, simulate error path leaving scope -> Drop restores
    {
        let mut g = dns::DnsGuard::apply(targets.clone(), dns::DnsMode::Auto, &ips).unwrap();
        assert!(g.is_active());
        assert_eq!(g.outcome.as_ref().unwrap().mode_used, dns::DnsMode::ResolvConf);
        let content = std::fs::read_to_string(&resolv).unwrap();
        assert!(content.contains("nameserver 8.8.8.8"));
        assert!(content.contains("nameserver 1.1.1.1"));
        assert!(content.contains("nameserver 1.0.0.1"));
        // error path: explicit restore
        g.restore().unwrap();
    }
    assert_eq!(std::fs::read_to_string(&resolv).unwrap(), original);
    // explicit restore outside guard is idempotent
    assert!(dns::restore_dns(&targets).unwrap().is_empty());

    // None mode leaves resolver untouched and writes no marker
    let out = dns::apply_dns(&targets, dns::DnsMode::None, &ips).unwrap();
    assert_eq!(out.mode_used, dns::DnsMode::None);
    assert_eq!(std::fs::read_to_string(&resolv).unwrap(), original);
    assert!(!targets.marker_path().exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn caches_scoring_and_auto_filter_behavior() {
    let dir = tmp_dir("caches");
    let store = Store::open(dir.clone()).unwrap();
    let t0 = 5_000_000i64;
    let sig = "net-sig-A";

    // connection-history cooldown -> auto filter excludes, then success clears
    let mut hist = health::ConnectionHistory::load(&store);
    hist.record_failure(2988, t0);
    hist.save(&store).unwrap();
    let health_cache = health::HealthCache::load(&store);
    let mut ping = health::PingCache::load(&store);
    ping.mark_dead(4000, t0, sig);
    ping.save(&store).unwrap();
    assert!(health::is_server_excluded_for_auto(2988, &hist, &health_cache, &ping, t0 + 10, sig));
    assert!(health::is_server_excluded_for_auto(4000, &hist, &health_cache, &ping, t0 + 10, sig));
    assert!(!health::is_server_excluded_for_auto(3000, &hist, &health_cache, &ping, t0 + 10, sig));

    // TTL boundaries: history 30m/2h/6h; ping/health 45m; network sig invalidation
    assert_eq!(health::cooldown_seconds(1), 1800);
    assert_eq!(health::cooldown_seconds(2), 7200);
    assert_eq!(health::cooldown_seconds(3), 21600);
    assert!(hist.is_cooling_down(2988, t0 + 1799));
    assert!(!hist.is_cooling_down(2988, t0 + 1800));
    assert!(ping.is_valid(t0 + 2699, sig));
    assert!(!ping.is_valid(t0 + 2700, sig));
    assert!(!ping.is_valid(t0 + 1, "net-sig-B"));

    // Scorer: lower latency / better load / last-good ranks first
    let servers = vec![
        health::Scorable { id: 1, location: "A".into(), country_code: "NL".into(), server_count: 4, load_percent: 40, proven: true, rtt_ms: Some(90), best_rtt_ms: None, reliability: 1.0, last_good: false, suspect: false, selectable: true },
        health::Scorable { id: 2, location: "B".into(), country_code: "SG".into(), server_count: 4, load_percent: 10, proven: true, rtt_ms: Some(30), best_rtt_ms: None, reliability: 1.0, last_good: true, suspect: false, selectable: true },
        health::Scorable { id: 3, location: "C".into(), country_code: "US".into(), server_count: 4, load_percent: 10, proven: true, rtt_ms: Some(31), best_rtt_ms: None, reliability: 1.0, last_good: false, suspect: false, selectable: true },
    ];
    let ranked = health::rank_servers(&servers);
    assert_eq!(servers[ranked[0]].id, 2);
    // scored last-good bonus can place a slightly worse candidate first only when close
    let mut s2 = servers.clone();
    s2[1].last_good = false;
    s2[2].last_good = true;
    let ranked2 = health::rank_servers(&s2);
    assert_eq!(s2[ranked2[0]].id, 3);
    // unmeasured/suspect-low-load handling matches IL LoadScore
    assert!((health::load_score(2, false) - 0.5).abs() < 1e-9);
    assert!((health::load_score(2, true) - 0.98).abs() < 1e-9);
    // transport prefs TTLs wired in store (24h hint / 10m cooling / 5m node)
    let mut ps = config::TransportPreferenceState::load(&store);
    ps.record_success("vless_reality", "ID", "wifi", t0);
    ps.record_node_transport_failure("shadowsocks_alt", 2988, "ID", "wifi", t0);
    ps.save(&store).unwrap();
    let ps2 = config::TransportPreferenceState::load(&store);
    assert_eq!(ps2.preferred_hint("ID", "wifi", t0 + 23 * 3600).as_deref(), Some("vless_reality"));
    assert_eq!(ps2.preferred_hint("ID", "wifi", t0 + 24 * 3600), None);
    assert!(ps2.is_cooling_down("shadowsocks_alt", "ID", "wifi", t0 + 599));
    assert!(!ps2.is_cooling_down("shadowsocks_alt", "ID", "wifi", t0 + 600));
    assert!(ps2.recently_failed_node_ids("ID", "wifi", t0 + 1, 25).contains(&2988));
    assert!(ps2.recently_failed_node_ids("ID", "wifi", t0 + 301, 25).is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn otp_evict_dtos_and_entitlement_eligibility() {
    // OTP request/response + evict request JSON keys match spec-protocol §1.4.
    let otp_req = dto::OtpSendRequest { login: "dinda.pratiwi@example.web.id".into() };
    assert_eq!(serde_json::to_value(&otp_req).unwrap()["login"], "dinda.pratiwi@example.web.id");
    let evict = dto::EvictAndLoginRequest {
        kickout_token: "kick-abc".into(),
        evict_session_id: 58027,
        device_id: "win-0123456789abcdef0123456789abcdef".into(),
        device_name: "DESKTOP-X".into(),
        platform: "windows".into(),
    };
    let ev = serde_json::to_value(&evict).unwrap();
    assert_eq!(ev["kickout_token"], "kick-abc");
    assert_eq!(ev["evict_session_id"], 58027);
    assert_eq!(ev["platform"], "windows");
    let otp_login = dto::OtpLoginRequest {
        login: "x@y.z".into(), code: "123456".into(), device_id: "win-1".into(),
        device_name: "PC".into(), platform: "windows".into(),
    };
    let ol = serde_json::to_value(&otp_login).unwrap();
    assert_eq!(ol["code"], "123456");
    assert_eq!(ol["platform"], "windows");

    // DeviceLimitResponse parse from 409 body shape
    let dl: dto::DeviceLimitResponse = serde_json::from_value(json!({
        "active_devices_count": 3, "device_limit": 3, "kickout_token": "kt-1",
        "sessions": [{"id": 11, "device_name": "A", "is_current": true}, {"id": 22, "device_name": "B"}]
    })).unwrap();
    assert_eq!(dl.kickout_token.as_deref(), Some("kt-1"));
    assert_eq!(dl.sessions.len(), 2);
    assert_eq!(dl.sessions[1]["id"], 22);

    // IsWindowsEligible logic (spec §8.6.10)
    let mk = |premium: Option<bool>, may_connect: Option<bool>, active: Option<bool>, tier: Option<&str>, platforms: Vec<&str>| dto::EffectiveEntitlement {
        is_premium: premium,
        may_connect,
        is_active: active,
        tier: tier.map(String::from),
        allowed_platforms: platforms.into_iter().map(String::from).collect(),
        ..Default::default()
    };
    assert!(api::is_windows_eligible(&mk(Some(true), None, Some(true), Some("premium"), vec!["WINDOWS", "LINUX"])));
    assert!(api::is_windows_eligible(&mk(Some(true), Some(true), Some(true), None, vec![])));
    assert!(!api::is_windows_eligible(&mk(Some(true), Some(false), Some(true), None, vec![])));
    assert!(!api::is_windows_eligible(&mk(Some(false), Some(true), Some(true), Some("premium"), vec!["WINDOWS"])));
    assert!(!api::is_windows_eligible(&mk(Some(true), None, Some(true), None, vec!["ANDROID", "IOS"])));
    assert!(api::is_windows_eligible(&mk(None, None, Some(true), Some("plus"), vec![])));
    assert!(!api::is_windows_eligible(&mk(None, None, Some(true), Some("free"), vec![])));
    assert!(!api::is_windows_eligible(&mk(None, None, Some(false), Some("plus"), vec![])));
}

#[test]
fn watchdog_health_monitor_and_stats_broadcast_golden() {
    // TunnelHealthMonitor defaults from IL field values
    let m = watchdog::TunnelHealthMonitor::new();
    assert_eq!(m.healthy_down_bytes, 2048);
    assert_eq!(m.stall_max_down_bytes, 512);
    assert_eq!(m.stall_min_demand_bytes, 16384);
    assert_eq!(m.stall_after_secs, 12);
    assert_eq!(m.probe_cooldown_secs, 20);

    let mut mon = watchdog::TunnelHealthMonitor::new();
    assert_eq!(mon.observe(0, 0, 0), watchdog::HealthObservation::Healthy);
    assert_eq!(mon.observe(1, 2048, 0), watchdog::HealthObservation::Healthy); // healthy resets
    let obs = mon.observe(13, 2100, 20000); // delta down 52 <=512, demand 20000 >=16384, 12s
    assert_eq!(obs, watchdog::HealthObservation::Stall { trigger_probe: true });
    let obs2 = mon.observe(25, 2150, 40000);
    assert_eq!(obs2, watchdog::HealthObservation::Stall { trigger_probe: false }); // cooldown 20s
    let obs3 = mon.observe(40, 2200, 60000);
    assert_eq!(obs3, watchdog::HealthObservation::Stall { trigger_probe: true });

    // stats snapshot payload shape
    let snap = watchdog::compute_stats_snapshot(100, 200, 1100, 2200, 1.0, 7);
    let v = serde_json::to_value(&snap).unwrap();
    for k in ["up_bytes", "down_bytes", "up_speed", "down_speed", "duration_seconds"] {
        assert!(v.get(k).is_some(), "missing stats field {}", k);
    }
    assert_eq!(v["up_speed"], 1000);
    assert_eq!(v["down_speed"], 2000);
    assert_eq!(v["duration_seconds"], 7);
}
