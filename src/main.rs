//! popvpn-cli — Linux x86_64 PopVPN client rebuild (wave4: full parity config surface).

use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use popvpn_cli::api::{self, ApiClient, ApiConfig, ServerList};
use popvpn_cli::config::{self, Settings};
use popvpn_cli::constants;
use popvpn_cli::crypto;
use popvpn_cli::dns;
use popvpn_cli::dto::{self, V2ConnectFeedbackRequest};
use popvpn_cli::envelope;
use popvpn_cli::failover;
use popvpn_cli::guards;
use popvpn_cli::health;
use popvpn_cli::killswitch;
use popvpn_cli::lifecycle;
use popvpn_cli::preflight;
use popvpn_cli::store::Store;
use popvpn_cli::tls;
use popvpn_cli::watchdog;
use popvpn_cli::xray::{self, InboundMode, ServerSpec, XrayOpts};

const VALUE_FLAGS: &[&str] = &[
    "--state-dir",
    "--config",
    "--base-url",
    "--app-version",
    "--xray",
    "--account-number",
    "--email",
    "--password",
    "--account-secret",
    "--device-name",
    "--node",
    "--node-id",
    "--location",
    "--protocol",
    "--mode",
    "--origin-country",
    "--config-out",
    "--server-file",
    "--server",
    "--config-file",
    "--socks",
    "--iface",
    "--stats-port",
    "--mtu",
    "--doh-primary",
    "--doh-secondary",
    "--dns-preset",
    "--split-include",
    "--split-exclude",
    "--split-domains",
    "--split-mode",
    "--preferred-locations",
    "--exclude-transports",
    "--last-version",
    "--vpn-ip",
    "--vpn-port",
    "--heartbeat-interval",
    "--count",
    "--appcast",
    "--out",
    "--arch",
    "--current-version",
    "--reason",
    "--duration",
    "--outcome",
    "--duration-ms",
    "--stage",
    "--transport-key",
    "--dispatch-token",
    "--failover-depth",
    "--session-duration",
    "--session",
    "--value",
    "--socket",
    "--dns-mode",
    "--dns-ips",
    "--preflight-timeout",
    "--evict",
    "--kickout-token",
    "--evict-session",
    "--login",
    "--code",
    "--body",
    "--current-password",
    "--password-confirmation",
    "--confirm",
    "--host",
    "--port",
    "--sni",
    "--timeout",
    "--signature",
    "--version",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputMode {
    Default,
    Quiet,
    Verbose,
}

struct Cli {
    flags: HashMap<String, Option<String>>,
    pos: Vec<String>,
}

impl Cli {
    fn parse(args: Vec<String>) -> Self {
        let mut flags: HashMap<String, Option<String>> = HashMap::new();
        let mut pos = Vec::new();
        let mut i = 0;
        while i < args.len() {
            let a = args[i].clone();
            if a == "-h" {
                flags.insert("--help".into(), None);
                i += 1;
            } else if a == "-v" {
                flags.insert("--verbose".into(), None);
                i += 1;
            } else if a == "-q" {
                flags.insert("--quiet".into(), None);
                i += 1;
            } else if a.starts_with("--") {
                if let Some((k, v)) = a.split_once('=') {
                    flags.insert(k.to_string(), Some(v.to_string()));
                    i += 1;
                } else if a == "--socks" {
                    // optional value: accept next only if it looks like host:port and isn't a known flag
                    let mut val = None;
                    if i + 1 < args.len()
                        && !args[i + 1].starts_with('-')
                        && args[i + 1].contains(':')
                        && args[i + 1]
                            .rsplit_once(':')
                            .map(|(_, p)| p.parse::<u16>().is_ok())
                            .unwrap_or(false)
                    {
                        val = Some(args[i + 1].clone());
                        i += 1;
                    }
                    flags.insert("--socks".into(), val);
                    i += 1;
                } else if VALUE_FLAGS.contains(&a.as_str()) {
                    if i + 1 >= args.len() {
                        flags.insert(a.clone(), Some(String::new()));
                        i += 1;
                    } else {
                        flags.insert(a.clone(), Some(args[i + 1].clone()));
                        i += 2;
                    }
                } else {
                    flags.insert(a.clone(), None);
                    i += 1;
                }
            } else {
                pos.push(a);
                i += 1;
            }
        }
        Self { flags, pos }
    }

    fn has(&self, k: &str) -> bool {
        self.flags.contains_key(k)
    }

    fn get(&self, k: &str) -> Option<String> {
        self.flags
            .get(k)
            .and_then(|v| v.clone())
            .filter(|s| !s.is_empty())
    }

    fn get_any(&self, keys: &[&str]) -> Option<String> {
        keys.iter().find_map(|k| self.get(k))
    }

    fn json(&self) -> bool {
        self.has("--json")
    }

    fn output_mode(&self) -> OutputMode {
        if self.has("--verbose") {
            OutputMode::Verbose
        } else if self.has("--quiet") {
            OutputMode::Quiet
        } else {
            OutputMode::Default
        }
    }

    fn cmd(&self) -> Option<&str> {
        self.pos.first().map(|s| s.as_str())
    }

    fn api_config(&self) -> ApiConfig {
        let mut c = ApiConfig::default();
        if let Some(s) = self.get("--base-url") {
            c.base_url = s;
        }
        if let Some(s) = self.get("--app-version") {
            c.app_version = s;
        }
        // Default = Strict (parity with official PinningEnabled=true); opt out explicitly.
        if self.has("--no-pin") {
            c.pin_mode = tls::PinMode::NoPin;
        } else if self.has("--no-strict-pin") {
            c.pin_mode = tls::PinMode::Warn;
        } else {
            // default Strict; `--strict-pin` is accepted and remains Strict
            c.pin_mode = tls::PinMode::Strict;
        }
        c.verbose = self.has("--verbose");
        if self.has("--chunked") {
            c.chunked = Some(true);
        }
        if self.has("--no-chunked") {
            c.chunked = Some(false);
        }
        if let Some(s) = self.get("--state-dir") {
            c.state_dir = Some(PathBuf::from(s));
        }
        c
    }
}

fn mask(s: &str) -> String {
    let n = s.chars().count();
    if n == 0 {
        return "<empty>".into();
    }
    if n <= 6 {
        return format!("…{}", s);
    }
    let last: String = s.chars().skip(n - 6).collect();
    format!("…{}", last)
}

fn last6(s: &str) -> String {
    let n = s.chars().count();
    if n <= 6 {
        s.to_string()
    } else {
        s.chars().skip(n - 6).collect()
    }
}

fn print_help() {
    println!(
        r#"popvpn-cli (PopVPN Linux CLI — Rust rebuild of PopVPN Windows 1.1.6.9 protocol)

USAGE:
  popvpn-cli [GLOBAL FLAGS] <command> [ARGS]

GLOBAL FLAGS:
  --json              machine-readable JSON output on stdout
  --state-dir DIR     override state dir (default $POPVPN_STATE_DIR or ~/.local/state/popvpn)
  --config FILE       settings file (default $POPVPN_CONFIG or <state_dir>/config.json)
  --base-url URL      default {base}
  --app-version VER   default {ver}
  --strict-pin        TLS pin + X.509 chain validation (DEFAULT)
  --no-strict-pin     warn on pin/chain mismatch and continue (opt-in)
  --no-pin            disable SPKI pinning (system webpki roots only)
  --chunked / --no-chunked   force/disable chunked envelope GET (C1)
  --quiet, -q         connect: single-line summary only (for scripts; no exit line)
  --verbose, -v       show full connect logs (inherited xray output + debug lines; wins over --quiet)
  Env: POPVPN_STATE_DIR, POPVPN_XRAY (xray binary path), POPVPN_BASE_URL, POPVPN_CONFIG

CONFIG COMMANDS (official UserSettings keys 1:1, store key popvpn.user.settings):
  config get <key> | config set <key> <value> | config list [--official] [--json]
  config export [--out FILE] | config import <file> | config path | config reset

AUTH / SERVERS:
  login [--account-number X | --email X] [--password X] [--account-secret X] [--device-name X] [--evict SESSION_ID]
  otp send <login> | otp verify <login> <code>   (POST v1/auth/otp/send, v1/auth/otp/verify)
  evict-login <kickout_token> <evict_session_id>  (POST v1/auth/evict-and-login)
  register --body JSON | --login EMAIL --password PW   (POST v1/auth/register; unused in Core)
  servers [--v1] [--raw] [--check-version]
  sessions [list] | sessions revoke <id>
  account [--entitlements] | account entitlements | account subscription
  account change-password --password NEW [--current-password OLD] | account update-email EMAIL
  account delete --confirm delete --account-number N
  entitlements                    (GET v1/entitlements/me + IsWindowsEligible)
  logout
  bootstrap                       v1/app/version + ApplyBootstrap (426 force-update, server_time)
  update check [--appcast FILE] [--arch x64|arm64] [--current-version VER] [--all]
  update verify <FILE> [--signature B64 | --appcast FILE]  (Sparkle Ed25519 verify)
  heartbeat [--once] [--count N] [--heartbeat-interval S]
  feedback --node N --transport-key TK --outcome ok [--stage S] [--dispatch-token T]
  tunnel connect [--node N] [--protocol W] | tunnel disconnect [--reason R] [--duration S]

CONNECT:
  connect [--dry-run] [--socks [ADDR] | --tun] [--iface NAME] [--xray PATH]
          [--synthetic [WIRE]] [--server-file FILE | --server JSON | --config-file FILE]
          [--node ID] [--location ID] [--protocol WIRE] [--mode auto|stealth|stealth ultra|speed|fastest]
          [--origin-country CC] [--mtu N] [--stats-port N] [--allow-lan | --no-allow-lan]
          [--dns-preset automatic|cloudflare|google|quad9] [--doh-primary URL] [--doh-secondary URL]
          [--dns-mode auto|resolv|resolved|none] [--dns-dry-run]
          [--split-include CIDRS] [--split-exclude CIDRS] [--split-domains DOMAINS] [--no-split]
          [--kill-switch | --no-kill-switch] [--vpn-ip IP] [--vpn-port P]
          [--preferred-locations a,b] [--exclude-transports a,b] [--no-lifecycle]
          [--no-preflight] [--preflight-timeout MS] [--no-prefer-fallback]
          [--verify-route | --no-verify-route] [--no-crash-watchdog] [--no-failover]
          [--config-out FILE] [--quiet | --verbose]
        (Default output: xray logs go to <state_dir>/xray.log and connect prints one summary
         block with location/node, proxy, exit IP and log path. --quiet = one line only;
         --verbose = inherited xray logs + debug lines.)
        (TUN mode requires root; socks mode is rootless. DPI preflight + fallback_configs +
         preferFallback + failover(60s+45s, max7)+rollback + route verify + crash watchdog +
         system DNS takeover in TUN mode + 1s stats file are wired; lifecycle calls on live
         connect: v1/tunnel/connect, 120s heartbeat, 60s mid-session feedback, disconnect exit.)

PROBES / CACHES / DNS / STATS:
  probe <host> <port> [--sni NAME] [--timeout MS]   DPI TLS preflight probe (reachable/blocked/timeout)
  caches show | caches clear                         ping/health/conn-history/transport-pref caches
  stats [--json] | stats --watch [--iface IFACE]     1s stats snapshot / live loop
  dns show | dns apply [--dns-mode MODE] [--dns-ips a,b] [--dry-run] | dns restore

LINUX KILL SWITCH (nftables, fail-closed; root):
  killswitch rules [--vpn-ip IP --vpn-port P --allow-lan|--no-allow-lan]
  killswitch apply --vpn-ip IP --vpn-port P
  killswitch restore
  killswitch status

OFFLINE / DIAG:
  status
  geo                                                    plain GET /api/v1/geo (TLS pin smoke test)
  diagnostics [--out FILE]                               redacted diagnostics report
  decode-envelope <FILE|-> [--last-version N] [--json]   offline h3 verify of a signed envelope
  pin-check <cert.pem>                                   offline SPKI pin check"#
        ,
        base = constants::DEFAULT_BASE_URL,
        ver = constants::DEFAULT_APP_VERSION
    );
}

fn cmd_decode_envelope(cli: &Cli) -> Result<()> {
    let file = cli
        .pos
        .get(1)
        .ok_or_else(|| anyhow!("usage: decode-envelope <FILE|-> [--last-version N]"))?;
    let raw = if file == "-" {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s)?;
        s
    } else {
        std::fs::read_to_string(file).with_context(|| format!("read {}", file))?
    };
    let last: i64 = cli
        .get("--last-version")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let v = envelope::verify_and_parse_envelope(&raw, last)?;
    if cli.json() {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "verified": true,
                "schema": v.schema,
                "version": v.version,
                "payload": v.payload
            }))?
        );
    } else {
        println!(
            "OK: envelope verified (schema {}, version {})",
            v.schema, v.version
        );
        match &v.payload {
            Value::Object(m) if m.contains_key("locations") => {
                println!(
                    "v2 catalog: {} locations, optimal_location_id={:?}, recommended_protocol={:?}",
                    m.get("locations").and_then(|x| x.as_array()).map(|a| a.len()).unwrap_or(0),
                    m.get("optimal_location_id"),
                    m.get("recommended_protocol")
                );
            }
            Value::Object(m) if m.contains_key("nodes") => {
                println!(
                    "v1 nodes: {} nodes, optimal_node_id={:?}",
                    m.get("nodes").and_then(|x| x.as_array()).map(|a| a.len()).unwrap_or(0),
                    m.get("optimal_node_id")
                );
            }
            _ => println!("payload JSON parsed ({} bytes)", v.payload_bytes.len()),
        }
    }
    Ok(())
}

fn cmd_pin_check(cli: &Cli) -> Result<()> {
    let file = cli
        .pos
        .get(1)
        .ok_or_else(|| anyhow!("usage: pin-check <cert.pem>"))?;
    let content = std::fs::read(file).with_context(|| format!("read {}", file))?;
    let der = if content.starts_with(b"-----BEGIN") {
        tls::pem_to_der(&String::from_utf8_lossy(&content))?
    } else {
        content
    };
    let h = tls::spki_pin_hash(&der).ok_or_else(|| anyhow!("failed to parse certificate DER/SPKI"))?;
    let hexh = hex::encode(h);
    let pins = constants::pins();
    let idx = pins.iter().position(|p| *p == h);
    if cli.json() {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "spki_sha256": hexh,
                "matched": idx.is_some(),
                "pin_index": idx.map(|i| i + 1)
            }))?
        );
    } else {
        match idx {
            Some(i) => println!("MATCH pin[{}] ({})", i + 1, hexh),
            None => println!("NO MATCH ({})", hexh),
        }
    }
    Ok(())
}

fn cmd_login(cli: &Cli) -> Result<()> {
    let cfg = cli.api_config();
    let mut client = ApiClient::new(cfg)?;
    let account = cli
        .get_any(&["--account-number", "--email"])
        .or_else(|| std::env::var("POPVPN_EMAIL").ok().filter(|s| !s.is_empty()))
        .or_else(|| std::env::var("POPVPN_ACCOUNT_NUMBER").ok().filter(|s| !s.is_empty()))
        .ok_or_else(|| anyhow!("missing account: pass --account-number/--email or set POPVPN_EMAIL"))?;
    let password = cli
        .get("--password")
        .or_else(|| std::env::var("POPVPN_PASSWORD").ok().filter(|s| !s.is_empty()))
        .ok_or_else(|| anyhow!("missing password: pass --password or set POPVPN_PASSWORD"))?;
    let account_secret = cli
        .get("--account-secret")
        .or_else(|| std::env::var("POPVPN_ACCOUNT_SECRET").ok().filter(|s| !s.is_empty()));
    let device_name = cli
        .get("--device-name")
        .unwrap_or_else(api::default_device_name);

    let auth = match client.login(&account, &password, account_secret.as_deref(), &device_name) {
        Ok(a) => a,
        Err(e) if e.status == Some(409) => {
            let kt = e
                .kickout_token
                .clone()
                .or_else(|| e.device_limit.as_ref().and_then(|d| d.kickout_token.clone()));
            let evict_flag = match cli.get("--evict") {
                Some(v) => Some(
                    v.trim()
                        .parse::<i64>()
                        .map_err(|_| anyhow!("--evict expects a numeric session id, got '{}'", v))?,
                ),
                None => None,
            };
            let session_ids: Vec<i64> = e
                .device_limit
                .as_ref()
                .map(|d| {
                    d.sessions
                        .iter()
                        .filter_map(|s| s.get("id").and_then(|x| x.as_i64()))
                        .collect()
                })
                .unwrap_or_default();
            if let Some(sid) = evict_flag {
                // Only evict when the operator explicitly asked (official dialog parity).
                if !session_ids.contains(&sid) && !session_ids.is_empty() {
                    eprintln!(
                        "[login] note: --evict {} not in reported sessions {:?}; attempting anyway",
                        sid, session_ids
                    );
                }
                match kt.clone() {
                    Some(kt) => {
                        eprintln!(
                            "[login] 409 device limit: evicting session {} and retrying (--evict)",
                            sid
                        );
                        client
                            .evict_and_login(&kt, sid, &device_name)
                            .map_err(|e2| anyhow!("evict-and-login failed: {}", e2))?
                    }
                    None => {
                        return Err(anyhow!(
                            "login failed: 409 device limit ({}) — --evict {} given but no kickout_token in response",
                            e.message, sid
                        ));
                    }
                }
            } else {
                let sessions = session_ids.len();
                eprintln!(
                    "[login] device limit reached (409: {}); kickout_token_present={} sessions={:?}",
                    e.message,
                    kt.is_some(),
                    session_ids
                );
                return Err(anyhow!(
                    "login failed: 409 device limit — pass --evict <session_id> to evict one session (kickout_token={}, sessions={})",
                    kt.is_some(),
                    sessions
                ));
            }
        }
        Err(e) => return Err(anyhow!("login failed: {}", e)),
    };

    let show_secrets = cli.has("--show-secrets");
    if cli.json() {
        let mut out = json!({
            "logged_in": !auth.token.is_empty(),
            "account_number": if auth.account_number.is_empty() { Value::Null } else { json!(auth.account_number) },
            "token_last6": last6(&auth.token),
            "refresh_token_last6": auth.refresh_token.as_deref().map(last6),
            "expires_at": auth.expires_at,
            "has_active_subscription": auth.has_active_subscription,
            "device_id_last6": last6(&client.store.get_or_create_device_id().unwrap_or_default()),
        });
        if show_secrets {
            out["token"] = json!(auth.token);
            out["refresh_token"] = json!(auth.refresh_token);
        }
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        println!(
            "login OK: account_number={} token={} refresh={} active_subscription={:?}",
            if auth.account_number.is_empty() { "<none>" } else { &auth.account_number },
            mask(&auth.token),
            mask(auth.refresh_token.as_deref().unwrap_or("")),
            auth.has_active_subscription
        );
        if show_secrets {
            println!("token (secret): {}", auth.token);
        }
    }
    Ok(())
}

fn cmd_servers(cli: &Cli) -> Result<()> {
    let cfg = cli.api_config();
    let mut client = ApiClient::new(cfg)?;
    if cli.has("--check-version") {
        match client.check_app_version() {
            Ok(v) => eprintln!(
                "[bootstrap] latest={:?} force_update={:?} update_available={:?} chunked_pref={}",
                v.latest_version, v.force_update, v.update_available, client.chunked_pref
            ),
            Err(e) => eprintln!("[bootstrap] app/version check failed (ignored): {}", e),
        }
    }
    let list = client
        .fetch_servers(cli.has("--v1"))
        .map_err(|e| anyhow!("fetch servers failed: {}", e))?;

    // Official catalog side effects: auto-follow recommended_mode until explicit, cache
    // RecommendedProtocols, fill OriginCountry from client_country if unset. Persist on change.
    if let ServerList::V2 { catalog, .. } = &list {
        let mut settings = Settings::load(&client.store, cli_config_path(cli).as_deref())?;
        let mut avail: Vec<String> = Vec::new();
        for loc in &catalog.locations {
            for p in &loc.available_protocols {
                if !avail.iter().any(|x| x.eq_ignore_ascii_case(p)) {
                    avail.push(p.clone());
                }
            }
        }
        let proto_changed = config::validate_preferred_protocol(&mut settings, &avail);
        let changed = proto_changed
            | config::apply_catalog_recommendations(
                &mut settings,
                catalog.recommended_mode.as_deref(),
                &catalog.recommended_protocols,
                catalog.client_country.as_deref(),
            );
        if changed {
            match settings.save(&client.store, cli_config_path(cli).as_deref()) {
                Ok(_) => {
                    if cli.has("--verbose") {
                        eprintln!("[catalog] applied recommendations: mode={} origin={:?} protocols={:?}", settings.connection_mode, settings.origin_country, settings.recommended_protocols);
                    }
                }
                Err(e) => eprintln!("[catalog] WARN: failed to save catalog recommendations: {}", e),
            }
        }
    }

    match &list {
        ServerList::V2 { catalog, raw, version, payload_bytes } => {
            if cli.json() {
                let out = if cli.has("--raw") {
                    json!({"v": 2, "version": version, "payload": raw})
                } else {
                    json!({
                        "v": 2,
                        "version": version,
                        "payload_bytes": payload_bytes.len(),
                        "client_country": catalog.client_country,
                        "censorship_tier": catalog.censorship_tier,
                        "recommended_mode": catalog.recommended_mode,
                        "recommended_protocol": catalog.recommended_protocol,
                        "recommended_protocols": catalog.recommended_protocols,
                        "optimal_location_id": catalog.optimal_location_id,
                        "locations": catalog.locations,
                    })
                };
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                println!(
                    "V2 server catalog: version={} locations={} client_country={:?} tier={:?} recommended_protocol={:?} optimal_location_id={:?}",
                    version,
                    catalog.locations.len(),
                    catalog.client_country,
                    catalog.censorship_tier,
                    catalog.recommended_protocol,
                    catalog.optimal_location_id
                );
                for loc in &catalog.locations {
                    let prots = loc
                        .available_protocols
                        .iter()
                        .map(|p| format!("{} ({})", p, xray::display_label(p)))
                        .collect::<Vec<_>>()
                        .join(", ");
                    println!(
                        "  {:<22} {:<3} {:<20} tier={:<8} plain={:?} sel={:?} protos=[{}]",
                        loc.location_id,
                        loc.country_code,
                        loc.city_name.clone().unwrap_or_default(),
                        loc.tier.clone().unwrap_or_default(),
                        loc.requires_premium,
                        loc.is_selectable,
                        prots
                    );
                }
                let inline = envelope::extract_inline_server_specs(raw);
                if !inline.is_empty() {
                    println!("  inline server specs found: {}", inline.len());
                }
            }
        }
        ServerList::V1 { nodes, version, payload_bytes, .. } => {
            if cli.json() {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "v": 1,
                        "version": version,
                        "payload_bytes": payload_bytes.len(),
                        "optimal_node_id": nodes.optimal_node_id,
                        "client_country": nodes.client_country,
                        "recommended_locations": nodes.recommended_locations,
                        "nodes": nodes.nodes,
                    }))?
                );
            } else {
                println!(
                    "V1 server list: version={} nodes={} optimal_node_id={:?} client_country={:?}",
                    version,
                    nodes.nodes.len(),
                    nodes.optimal_node_id,
                    nodes.client_country
                );
                for n in &nodes.nodes {
                    println!(
                        "  id={} {:<24} host={:<34} cc={:<3} proto={:<16} supported=[{}]",
                        n.id,
                        n.name.clone().unwrap_or_default(),
                        n.hostname.clone().or(n.ip_address.clone()).unwrap_or_default(),
                        n.country_code.clone().unwrap_or_default(),
                        n.protocol.clone().unwrap_or_default(),
                        n.supported_protocols.join(",")
                    );
                }
            }
        }
    }
    Ok(())
}

fn resolve_xray_path(cli: &Cli) -> Result<PathBuf> {
    if let Some(p) = cli.get("--xray") {
        let pb = PathBuf::from(&p);
        if pb.exists() {
            return Ok(pb);
        }
        bail!("--xray path not found: {}", p);
    }
    if let Ok(p) = std::env::var("POPVPN_XRAY") {
        let pb = PathBuf::from(&p);
        if pb.exists() {
            return Ok(pb);
        }
    }
    // portable layout: xray next to this executable (dist tarball / install dir), or ../libexec
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for cand in [dir.join("xray"), dir.join("bin").join("xray"), dir.join("..").join("libexec").join("popvpn").join("xray")] {
                if cand.exists() {
                    return Ok(cand);
                }
            }
        }
    }
    // legacy dev-tree location (engagement workspace)
    let default = PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".into()))
        .join("engagements/popvpn/loot/data/tools/xray/xray");
    if default.exists() {
        return Ok(default);
    }
    // PATH lookup
    if let Ok(path) = std::env::var("PATH") {
        for dir in path.split(':') {
            let cand = PathBuf::from(dir).join("xray");
            if cand.exists() {
                return Ok(cand);
            }
        }
    }
    bail!("xray binary not found: pass --xray PATH or set POPVPN_XRAY");
}

fn state_dir_of(cli: &Cli) -> PathBuf {
    if let Some(d) = cli.get("--state-dir") {
        PathBuf::from(d)
    } else {
        Store::default_dir()
    }
}

fn open_store(cli: &Cli) -> Result<Store> {
    Store::open(state_dir_of(cli))
}

fn cli_config_path(cli: &Cli) -> Option<PathBuf> {
    cli.get("--config").map(PathBuf::from)
}

fn load_settings(cli: &Cli) -> Result<(Settings, Store)> {
    let store = open_store(cli)?;
    let s = Settings::load(&store, cli_config_path(cli).as_deref())?;
    Ok((s, store))
}

fn split_list(v: &str) -> Vec<String> {
    v.split(',')
        .map(|x| x.trim().to_string())
        .filter(|x| !x.is_empty())
        .collect()
}

/// CLI flags override settings for this invocation only (not persisted).
fn apply_runtime_overrides(cli: &Cli, s: &mut Settings) {
    if let Some(v) = cli.get("--mode") {
        if !v.trim().is_empty() {
            s.connection_mode = config::normalize_mode(&v).to_string();
            s.has_explicit_connection_mode = true;
        }
    }
    if let Some(v) = cli.get("--protocol") {
        s.preferred_protocol = config::normalize_protocol_setting(&v);
    }
    if cli.has("--allow-lan") {
        s.allow_lan = true;
    }
    if cli.has("--no-allow-lan") {
        s.allow_lan = false;
    }
    if cli.has("--kill-switch") {
        s.kill_switch_enabled = true;
    }
    if cli.has("--no-kill-switch") {
        s.kill_switch_enabled = false;
    }
    if let Some(v) = cli.get("--mtu").and_then(|x| x.parse::<u16>().ok()) {
        s.mtu = v;
    }
    if let Some(v) = cli.get("--stats-port").and_then(|x| x.parse::<u16>().ok()) {
        s.stats_port = Some(v);
    }
    if let Some(v) = cli.get("--dns-preset") {
        if let Some(p) = config::doh_preset_by_id(&v) {
            s.doh_preset = p.id.to_string();
            s.doh_primary = p.primary.to_string();
            s.doh_secondary = p.secondary.to_string();
        }
    }
    if let Some(v) = cli.get("--doh-primary") {
        s.doh_primary = v;
    }
    if let Some(v) = cli.get("--doh-secondary") {
        s.doh_secondary = v;
    }
    if let Some(v) = cli.get("--origin-country") {
        s.origin_country = Some(v);
    }
    if let Some(v) = cli.get("--iface") {
        s.tun_interface = v;
    }
    if let Some(v) = cli.get("--socks") {
        if !v.is_empty() {
            s.socks_listen = v;
        }
    }
    if let Some(v) = cli.get("--preferred-locations") {
        s.preferred_locations = split_list(&v);
    }
    if let Some(v) = cli.get("--exclude-transports") {
        s.exclude_transports = split_list(&v);
    }
    if let Some(v) = cli.get("--split-include") {
        s.split_tunnel.enabled = true;
        s.split_tunnel.mode = "include".into();
        s.split_tunnel.cidrs = split_list(&v);
    }
    if let Some(v) = cli.get("--split-exclude") {
        s.split_tunnel.enabled = true;
        s.split_tunnel.mode = "exclude".into();
        s.split_tunnel.cidrs = split_list(&v);
    }
    if let Some(v) = cli.get("--split-mode") {
        s.split_tunnel.enabled = true;
        s.split_tunnel.mode = v;
    }
    if let Some(v) = cli.get("--split-domains") {
        s.split_tunnel.enabled = true;
        s.split_tunnel.domains = split_list(&v);
    }
    if cli.has("--no-split") {
        s.split_tunnel.enabled = false;
    }
    s.normalize();
}

fn opts_from_cli(cli: &Cli, settings: &Settings) -> XrayOpts {
    let mut opts = XrayOpts::default();
    if cli.has("--socks") {
        let addr = cli
            .get("--socks")
            .unwrap_or_else(|| settings.socks_listen.clone());
        opts.inbound = InboundMode::Socks { listen: addr };
    } else {
        let name = cli
            .get("--iface")
            .unwrap_or_else(|| settings.tun_interface.clone());
        opts.inbound = InboundMode::Tun { name };
    }
    opts.allow_lan = settings.allow_lan;
    opts.stats_api_port = cli
        .get("--stats-port")
        .and_then(|s| s.parse::<u16>().ok())
        .or(settings.stats_port);
    let (p, s2) = config::effective_doh_urls(&settings.doh_primary, &settings.doh_secondary);
    opts.doh_primary = p;
    opts.doh_secondary = s2;
    if let Some(d) = cli.get("--doh-primary") {
        opts.doh_primary = config::format_doh_url(&d, "8.8.8.8");
    }
    if let Some(d) = cli.get("--doh-secondary") {
        opts.doh_secondary = config::format_doh_url(&d, "1.1.1.1");
    }
    opts.mtu = settings.mtu;
    opts.split_tunnel = settings.split_tunnel.clone();
    if cli.has("--verbose") {
        opts.loglevel = "info".to_string();
    }
    opts
}

#[derive(Debug, Clone, Default)]
struct ConnectOutcome {
    cfg: Value,
    source: Option<String>,
    node_id: Option<i64>,
    transport_key: Option<String>,
    dispatch_token: Option<String>,
    origin_country: Option<String>,
    protocol_name: Option<String>,
    location_id: Option<String>,
    city_name: Option<String>,
    country_name: Option<String>,
    display_label: Option<String>,
    is_strict: bool,
    candidates: Vec<preflight::PreflightCandidate>,
    /// (transport_key, outcome "blocked"/"timeout") from DPI preflight.
    preflight_skipped: Vec<(String, String)>,
}

fn preflight_timeout_ms(cli: &Cli) -> u64 {
    cli.get("--preflight-timeout")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(preflight::DEFAULT_PREFLIGHT_TIMEOUT_MS)
        .clamp(200, 10_000)
}

fn is_strict_protocol_cli(cli: &Cli, settings: &Settings) -> bool {
    if cli.has("--strict-protocol") {
        return true;
    }
    let pref = cli
        .get("--protocol")
        .unwrap_or_else(|| settings.preferred_protocol.clone());
    config::preferred_protocol_wire(&pref).is_some()
}

/// Local/offline source -> single-candidate ConnectOutcome (candidate[0] == cfg).
fn local_outcome(cfg: Value, source: String, transport: Option<String>, cli: &Cli, settings: &Settings) -> ConnectOutcome {
    let tk = transport.clone().unwrap_or_else(|| "config-file".to_string());
    let cand = preflight::PreflightCandidate::from_raw(&tk, &cfg.to_string(), cfg.clone());
    ConnectOutcome {
        cfg,
        source: Some(source),
        protocol_name: transport,
        is_strict: is_strict_protocol_cli(cli, settings),
        candidates: vec![cand],
        ..Default::default()
    }
}

/// Official `SelectReachablePreferFallbackAsync`: if the config contains an embedded
/// `fallback` outbound and the primary endpoint probe fails while the fallback is reachable,
/// re-render with `preferFallback=true` (swapping the fallback outbound into the proxy slot).
fn maybe_prefer_fallback(cfg: Value, opts: &XrayOpts, cli: &Cli) -> Value {
    if cli.has("--no-preflight") || cli.has("--no-prefer-fallback") {
        return cfg;
    }
    if !xray::has_fallback_outbound(&cfg) {
        return cfg;
    }
    let timeout = preflight_timeout_ms(cli);
    let (prefer, _p, _f) = preflight::select_reachable_prefer_fallback(&cfg, timeout);
    if prefer {
        let mut o2 = opts.clone();
        o2.prefer_fallback = true;
        let mut swapped = xray::normalize_raw_config(&cfg, &o2).unwrap_or_else(|_| cfg.clone());
        if swapped.get("outbounds").is_some() {
            return swapped;
        }
        swapped = xray::normalize_raw_config(&cfg, opts).unwrap_or(swapped);
        swapped
    } else {
        cfg
    }
}

/// Build/config the xray JSON for `connect` from local sources or live API.
fn build_connect_config(
    cli: &Cli,
    client: Option<&mut ApiClient>,
    settings: &mut Settings,
    opts: &XrayOpts,
    forced_location: Option<&str>,
) -> Result<ConnectOutcome> {
    // 1) raw xray config file
    if let Some(f) = cli.get("--config-file") {
        let raw = std::fs::read_to_string(&f).with_context(|| format!("read {}", f))?;
        let cfg = xray::render_config(&raw, opts)?;
        return Ok(local_outcome(cfg, "config-file".into(), None, cli, settings));
    }
    // 2) --server-file / --server
    if let Some(f) = cli.get("--server-file") {
        let raw = std::fs::read_to_string(&f).with_context(|| format!("read {}", f))?;
        let cfg = build_from_local_source(&raw, opts)?;
        return Ok(local_outcome(cfg, "server-file".into(), None, cli, settings));
    }
    if let Some(s) = cli.get("--server") {
        let cfg = build_from_local_source(&s, opts)?;
        return Ok(local_outcome(cfg, "server-inline".into(), None, cli, settings));
    }
    // 3) --synthetic [WIRE]
    if cli.has("--synthetic") {
        let wire = cli
            .get("--synthetic")
            .or_else(|| cli.get("--protocol"))
            .unwrap_or_else(|| "vless_reality".to_string());
        let spec = xray::synthetic_server(&wire);
        let cfg = xray::build_config_from_server(&spec, opts)?;
        return Ok(local_outcome(
            cfg,
            format!("synthetic:{}", wire),
            Some(wire),
            cli,
            settings,
        ));
    }
    // 4) live API
    let client = client.ok_or_else(|| anyhow!("no local config source and API client unavailable"))?;
    if client.token().is_none() {
        bail!("not logged in: run `popvpn-cli login` first (or use --synthetic/--server-file/--config-file)");
    }
    let cli_proto = cli.get("--protocol");
    let mut proto_pref = cli_proto.clone().or_else(|| {
        if settings.preferred_protocol.eq_ignore_ascii_case("auto") {
            None
        } else {
            Some(settings.preferred_protocol.clone())
        }
    });
    let mut strict_flag = is_strict_protocol_cli(cli, settings);
    // v1 node config path (explicit --node with v1 fallback semantics like wave3)
    if let Some(node) = cli.get("--node").and_then(|s| s.parse::<i64>().ok()) {
        let proto = proto_pref
            .clone()
            .map(|p| config::normalize_protocol_setting(&p))
            .filter(|p| !p.eq_ignore_ascii_case("auto"))
            .unwrap_or_else(|| "vless_reality".into());
        let sc = client
            .get_server_config(node, &proto)
            .map_err(|e| anyhow!("v1 server config failed: {}", e))?;
        let raw = sc
            .effective_config()
            .ok_or_else(|| anyhow!("server config response has empty config/static_config"))?;
        let cfg = xray::render_config(raw, opts)?;
        let cfg = maybe_prefer_fallback(cfg, opts, cli);
        return Ok(local_outcome(
            cfg,
            format!("v1:node={}:{}", node, proto),
            Some(proto),
            cli,
            settings,
        ));
    }
    // v2 connect resolve: determine location using official preference order
    let mut location: Option<String> = forced_location.map(|s| s.to_string()).or_else(|| cli.get("--location"));
    let mut catalog_optimal: Option<String> = None;
    let mut recommended: Vec<String> = Vec::new();
    let mut selectable: Vec<String> = Vec::new();
    let mut catalog_country: Option<String> = None;
    let mut catalog_recommended_mode: Option<String> = None;
    let mut catalog_locations: Vec<dto::V2LocationItem> = Vec::new();
    let cached = client.store.get("pop.server_list.v2_cached_json");
    if let Some(c) = cached {
        if let Ok(v) = serde_json::from_slice::<Value>(&c) {
            catalog_optimal = v
                .get("optimal_location_id")
                .and_then(|x| x.as_str())
                .map(|s| s.to_string());
            catalog_recommended_mode = v
                .get("recommended_mode")
                .and_then(|x| x.as_str())
                .map(|s| s.to_string());
            recommended = v
                .get("recommended_locations")
                .and_then(|x| x.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                .unwrap_or_default();
            if let Some(locs) = v.get("locations").and_then(|x| x.as_array()) {
                for l in locs {
                    if let Ok(item) = serde_json::from_value::<dto::V2LocationItem>(l.clone()) {
                        if item.is_selectable != Some(false) && !item.location_id.is_empty() {
                            selectable.push(item.location_id.clone());
                        }
                        catalog_locations.push(item);
                    }
                }
            }
            catalog_country = v
                .get("client_country")
                .and_then(|x| x.as_str())
                .map(|s| s.to_string());
        }
    }
    if location.is_none() && catalog_optimal.is_none() {
        let list = client
            .fetch_servers(false)
            .map_err(|e| anyhow!("fetch servers failed: {}", e))?;
        match list {
            ServerList::V2 { catalog, .. } => {
                // ValidatePreferredProtocol against this catalog (reset stale -> Auto, save).
                let mut avail: Vec<String> = Vec::new();
                for loc in &catalog.locations {
                    for p in &loc.available_protocols {
                        if !avail.iter().any(|x| x.eq_ignore_ascii_case(p)) {
                            avail.push(p.clone());
                        }
                    }
                }
                if config::validate_preferred_protocol(settings, &avail) {
                    let _ = settings.save(&client.store, cli_config_path(cli).as_deref());
                }
                proto_pref = cli_proto.clone().or_else(|| {
                    if settings.preferred_protocol.eq_ignore_ascii_case("auto") {
                        None
                    } else {
                        Some(settings.preferred_protocol.clone())
                    }
                });
                strict_flag = is_strict_protocol_cli(cli, settings);
                catalog_optimal = catalog.optimal_location_id.clone();
                recommended = catalog.recommended_locations.clone();
                selectable = catalog
                    .locations
                    .iter()
                    .filter(|l| l.is_selectable.unwrap_or(true))
                    .map(|l| l.location_id.clone())
                    .collect();
                catalog_country = catalog.client_country.clone();
                catalog_recommended_mode = catalog.recommended_mode.clone();
                catalog_locations = catalog.locations.clone();
            }
            ServerList::V1 { nodes, .. } => {
                if let Some(id) = nodes.optimal_node_id.or_else(|| nodes.nodes.first().map(|n| n.id)) {
                    let proto = proto_pref
                        .clone()
                        .map(|p| config::normalize_protocol_setting(&p))
                        .filter(|p| !p.eq_ignore_ascii_case("auto"))
                        .unwrap_or_else(|| {
                            nodes
                                .nodes
                                .iter()
                                .find(|n| n.id == id)
                                .and_then(|n| n.protocol.clone())
                                .unwrap_or_else(|| "vless_reality".into())
                        });
                    let sc = client
                        .get_server_config(id, &proto)
                        .map_err(|e| anyhow!("v1 server config failed: {}", e))?;
                    let raw_cfg = sc
                        .effective_config()
                        .ok_or_else(|| anyhow!("server config response has empty config/static_config"))?;
                    let cfg = xray::render_config(raw_cfg, opts)?;
                    let cfg = maybe_prefer_fallback(cfg, opts, cli);
                    return Ok(local_outcome(
                        cfg,
                        format!("v1:node={}:{}", id, proto),
                        Some(proto),
                        cli,
                        settings,
                    ));
                }
            }
        }
    }
    // Auto-location filtering: drop locations whose representative node is cooling down by
    // ConnectionHistory, dead in PingCache, or bad in HealthCache (official ResolveOptimalServer).
    let network = config::detect_network_key();
    let now = api::unix_now();
    let net_sig = health::local_network_signature();
    if location.is_none() {
        let hist = health::ConnectionHistory::load(&client.store);
        let health_cache = health::HealthCache::load(&client.store);
        let ping_cache = health::PingCache::load(&client.store);
        let filtered: Vec<String> = selectable
            .iter()
            .filter(|lid| {
                // find representative node id for this location when catalog is cached
                let rep = catalog_locations
                    .iter()
                    .find(|l| l.location_id == **lid)
                    .and_then(|l| l.representative_node_id);
                match rep {
                    Some(node_id) => !health::is_server_excluded_for_auto(
                        node_id,
                        &hist,
                        &health_cache,
                        &ping_cache,
                        now,
                        &net_sig,
                    ),
                    None => true,
                }
            })
            .cloned()
            .collect();
        let rec_filtered: Vec<String> = recommended
            .iter()
            .filter(|r| filtered.iter().any(|f| f == *r))
            .cloned()
            .collect();
        // If all filtered out keep full list (avoid empty auto selection)
        let (rec_use, sel_use) = if filtered.is_empty() {
            (recommended.clone(), selectable.clone())
        } else {
            (rec_filtered, filtered)
        };
        location = config::choose_location(
            None,
            settings,
            catalog_optimal.as_deref(),
            &rec_use,
            &sel_use,
        );
    }
    let location = location.ok_or_else(|| anyhow!("could not determine location_id (pass --location)"))?;
    let preferred_wire = proto_pref.as_deref().and_then(config::preferred_protocol_wire);
    // Official auto-follow: catalog recommended_mode applies while HasExplicitConnectionMode==false.
    let effective_mode = if !settings.has_explicit_connection_mode && !cli.has("--mode") {
        match catalog_recommended_mode.as_deref() {
            Some(rm) if matches!(rm.trim().to_lowercase().as_str(), "auto" | "stealth" | "speed") => {
                config::normalize_mode(rm).to_string()
            }
            _ => settings.connection_mode.clone(),
        }
    } else {
        settings.connection_mode.clone()
    };
    let mode = cli
        .get("--mode")
        .unwrap_or(effective_mode);
    let origin = cli
        .get("--origin-country")
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            settings
                .origin_country
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .map(|s| s.to_string())
        })
        .or_else(|| client.store.get_string("pop.bootstrap.client_country"))
        .or_else(|| catalog_country.clone())
        .unwrap_or_default();
    let node_id = cli
        .get("--node-id")
        .or_else(|| cli.get("--node"))
        .and_then(|s| s.parse::<i64>().ok());
    // Adaptive transport preference store (auto mode only): preferred hint + cooling-down
    // excludes (scope COUNTRY|network), plus RecentlyFailedNodeIds (5m TTL, capped 25).
    let mut pref_state = config::TransportPreferenceState::load(&client.store);
    let (learned_hint, mut excludes) = if preferred_wire.is_none() {
        let hint = pref_state.preferred_hint(&origin, &network, now);
        let cooling = pref_state.cooling_down_transports(&origin, &network, now);
        (hint, cooling)
    } else {
        (None, Vec::new())
    };
    for t in &settings.exclude_transports {
        if !excludes.iter().any(|x| x.eq_ignore_ascii_case(t)) {
            excludes.push(t.clone());
        }
    }
    let exclude_node_ids: Vec<i64> = if preferred_wire.is_none() {
        pref_state.recently_failed_node_ids(&origin, &network, now, config::DEFAULT_RETURNED_FAILED_NODES)
    } else {
        Vec::new()
    };
    let req_pref: Option<String> = preferred_wire.clone().or(learned_hint);
    let strict = Some(strict_flag);
    let resolved = client
        .resolve_connect_full(
            &location,
            node_id,
            &mode,
            req_pref.as_deref(),
            &origin,
            strict,
            &excludes,
            &exclude_node_ids,
        )
        .map_err(|e| anyhow!("v2/connect/resolve failed: {}", e))?;

    // Candidate list = [(transport_key, primary_config)] + fallback_configs.
    let primary_tk = resolved
        .transport_key
        .clone()
        .filter(|t| !t.trim().is_empty())
        .unwrap_or_else(|| "vless_reality".to_string());
    let mut raw_candidates: Vec<(String, String)> = Vec::new();
    if let Some(pc) = resolved.primary_config.as_deref().filter(|s| !s.trim().is_empty()) {
        raw_candidates.push((primary_tk.clone(), pc.to_string()));
    }
    for fb in &resolved.fallback_configs {
        if let Some(c) = fb.config_string() {
            let tk = fb
                .transport_key
                .clone()
                .filter(|t| !t.trim().is_empty())
                .unwrap_or_else(|| "vless_reality".to_string());
            raw_candidates.push((tk, c));
        }
    }
    let mut candidates: Vec<preflight::PreflightCandidate> = Vec::new();
    let mut validation_errors: Vec<String> = Vec::new();
    for (tk, raw) in &raw_candidates {
        match xray::render_config(raw, opts) {
            Ok(rendered) => {
                let cand = preflight::PreflightCandidate::from_raw(tk, raw, rendered);
                if cand.endpoint.is_none() {
                    validation_errors.push(format!("{}: empty outbound endpoint", tk));
                } else {
                    candidates.push(cand);
                }
            }
            Err(e) => validation_errors.push(format!("{}: {}", tk, e)),
        }
    }
    if candidates.is_empty() {
        let detail = if validation_errors.is_empty() {
            "no configs in resolve response".to_string()
        } else {
            validation_errors.join("; ")
        };
        bail!("All resolved transports failed validation ({})", detail);
    }
    // Non-strict with >1 candidate: preferred (not cooling down) first, others after; then
    // DPI preflight (TlsDpiPreflight.PrioritizeAndFilterAsync) filters blocked/timeout.
    let mut preflight_skipped: Vec<(String, String)> = Vec::new();
    if !strict_flag && candidates.len() > 1 {
        candidates = preflight::order_candidates(candidates, req_pref.as_deref(), &excludes, false);
        if !cli.has("--no-preflight") && !cli.has("--no-dpi-preflight") {
            let timeout = preflight_timeout_ms(cli);
            let plan = preflight::prioritize_and_filter(&candidates, false, timeout);
            for (cand, res) in &plan.skipped_candidates {
                preflight_skipped.push((
                    cand.transport_key.clone(),
                    res.feedback_outcome().to_string(),
                ));
                pref_state.record_failure(&cand.transport_key, &origin, &network, now);
                if let Some(nid) = resolved.node_id {
                    pref_state.record_failed_node(nid, &origin, &network, now);
                }
                if cli.has("--verbose") {
                    eprintln!(
                        "[preflight] skipped transport={} endpoint={:?} result={}",
                        cand.transport_key,
                        cand.endpoint.as_ref().map(|e| format!("{}:{}", e.host, e.port)),
                        res.as_str()
                    );
                }
            }
            if !plan.reachable.is_empty() {
                candidates = plan.reachable;
            }
            if cli.has("--verbose") {
                eprintln!(
                    "[preflight] reachable={} skipped_blocked={:?} skipped_timeout={:?}",
                    candidates.len(), plan.skipped_blocked, plan.skipped_timed_out
                );
            }
        }
    }
    // SelectReachablePreferFallback on the chosen primary config when it embeds a `fallback`
    // outbound (v1-style warm configs / some primary configs).
    if let Some(first) = candidates.first_mut() {
        let cfg_cur = first.config.clone();
        let had_fb = xray::has_fallback_outbound(&cfg_cur);
        let cfg_swapped = maybe_prefer_fallback(cfg_cur, opts, cli);
        if had_fb && !xray::has_fallback_outbound(&cfg_swapped) {
            if let Some(ep) = preflight::extract_endpoint_from_xray_json(&cfg_swapped) {
                first.config = cfg_swapped;
                first.endpoint = Some(ep);
            }
        }
    }
    let selected_tk = candidates[0].transport_key.clone();
    pref_state.record_success(&selected_tk, &origin, &network, now);
    let _ = pref_state.save(&client.store);
    let meta = json!({
        "location_id": location,
        "node_id": resolved.node_id,
        "transport_key": selected_tk,
        "dispatch_token": resolved.dispatch_token,
        "display_label": resolved.display_label,
        "mode": resolved.mode,
        "origin_country": origin,
        "protocol_fallback": resolved.protocol_fallback,
        "fallback_configs": resolved.fallback_configs.len(),
        "candidate_transports": candidates.iter().map(|c| c.transport_key.clone()).collect::<Vec<_>>(),
        "preflight_skipped": preflight_skipped,
        "primary_config_present": resolved.primary_config.is_some(),
    });
    let _ = std::fs::write(
        client.store.dir().join("last-resolve.json"),
        serde_json::to_string_pretty(&meta).unwrap_or_default(),
    );
    let cfg_best = candidates[0].config.clone();
    let display_label = candidates[0].display_label.clone();
    let loc_meta = catalog_locations
        .iter()
        .find(|l| l.location_id.eq_ignore_ascii_case(&location) || l.country_code.eq_ignore_ascii_case(&location));
    let loc_city = loc_meta.and_then(|l| l.city_name.clone());
    let loc_country = loc_meta.and_then(|l| l.country_name.clone());
    Ok(ConnectOutcome {
        cfg: cfg_best,
        source: Some(format!(
            "v2:loc={}:transport={}",
            location, selected_tk
        )),
        node_id: resolved.node_id,
        transport_key: Some(selected_tk),
        dispatch_token: resolved.dispatch_token.clone(),
        origin_country: Some(origin),
        protocol_name: preferred_wire.clone(),
        location_id: Some(location),
        city_name: resolved.city_name.clone().or(loc_city),
        country_name: loc_country,
        display_label: Some(display_label),
        is_strict: strict_flag,
        candidates,
        preflight_skipped,
    })
}

fn build_from_local_source(raw: &str, opts: &XrayOpts) -> Result<Value> {
    let t = raw.trim();
    if t.starts_with('{') {
        let v: Value = serde_json::from_str(t).context("parse server json")?;
        // full xray config?
        if v.get("outbounds").is_some() || v.get("inbounds").is_some() {
            return xray::normalize_raw_config(&v, opts);
        }
        // wrapper with config/static_config (ServerConfigResponse) — string or object
        match v.get("config").or_else(|| v.get("static_config")) {
            Some(Value::String(inner)) if !inner.trim().is_empty() => {
                return xray::render_config(inner, opts);
            }
            Some(Value::Object(_)) => {
                return xray::render_config(&v.to_string(), opts);
            }
            _ => {}
        }
        // ServerSpec DTO
        let spec: ServerSpec = serde_json::from_value(v).context("deserialize ServerSpec DTO")?;
        if !spec.host.is_empty() {
            return xray::build_config_from_server(&spec, opts);
        }
        bail!("JSON does not look like a ServerSpec (missing host) or xray config")
    } else {
        xray::render_config(t, opts)
    }
}

fn apply_log_redirect(cmd: &mut Command, log_path: &std::path::Path, truncate: bool) -> Result<()> {
    let mut oo = std::fs::OpenOptions::new();
    oo.create(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        oo.mode(0o600);
    }
    if truncate {
        oo.truncate(true);
    } else {
        oo.append(true);
    }
    let f = oo
        .open(log_path)
        .with_context(|| format!("open xray log {}", log_path.display()))?;
    // `mode` only applies on creation; tighten pre-existing logs (e.g. old 0644 files) too.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
    }
    let f2 = f
        .try_clone()
        .with_context(|| format!("clone xray log fd {}", log_path.display()))?;
    cmd.stdout(Stdio::from(f)).stderr(Stdio::from(f2));
    Ok(())
}

fn spawn_xray(
    bin: &std::path::Path,
    cfg_path: &std::path::Path,
    log_path: Option<&std::path::Path>,
    truncate_log: bool,
    verbose: bool,
) -> Result<std::process::Child> {
    let mut cmd = Command::new(bin);
    cmd.arg("run").arg("-c").arg(cfg_path);
    if let Some(lp) = log_path {
        if let Err(e) = apply_log_redirect(&mut cmd, lp, truncate_log) {
            // Logging must never make connect fail (read-only dir / root-owned log / perms).
            if verbose {
                eprintln!(
                    "[log] open {} failed ({}); discarding xray output",
                    lp.display(),
                    e
                );
            }
            cmd.stdout(Stdio::null()).stderr(Stdio::null());
        }
    }
    cmd.spawn()
        .with_context(|| format!("spawn {}", bin.display()))
}

fn spawn_xray_cfg(
    bin: &std::path::Path,
    cfg_json: &str,
    cfg_path: &std::path::Path,
    log_path: Option<&std::path::Path>,
    verbose: bool,
) -> Result<std::process::Child> {
    std::fs::write(cfg_path, cfg_json).with_context(|| format!("write {}", cfg_path.display()))?;
    spawn_xray(bin, cfg_path, log_path, false, verbose)
}

fn interim_line(mode: OutputMode, interim: &mut Vec<String>, line: String) {
    interim.push(line.clone());
    if mode == OutputMode::Verbose {
        println!("{}", line);
    }
}

/// Line printed after a clean shutdown (None in quiet = truly one-line output).
fn shutdown_line(mode: OutputMode) -> Option<&'static str> {
    match mode {
        OutputMode::Default => Some("disconnected"),
        OutputMode::Quiet => None,
        OutputMode::Verbose => Some("xray exited cleanly"),
    }
}

fn rollback_line(mode: OutputMode) -> Option<&'static str> {
    if mode == OutputMode::Quiet {
        None
    } else {
        Some("kept previous connection (rollback)")
    }
}

fn connect_failure_message(last_detail: &str) -> String {
    let detail = sanitize_display(last_detail);
    if detail.is_empty() {
        "unable to establish a verified encrypted route".to_string()
    } else {
        format!(
            "unable to establish a verified encrypted route (last: {})",
            detail
        )
    }
}

/// Accurate TUN proxy summary line reflecting the flags actually applied.
fn tun_proxy_line(
    name: &str,
    ks_on: bool,
    dns_applied: Option<&str>,
    dns_req: dns::DnsMode,
) -> String {
    let ks = if ks_on {
        "kill switch on"
    } else {
        "kill switch off"
    };
    let dns_s = match (dns_applied, dns_req) {
        (Some(mode), _) => format!("DNS takeover {}", mode),
        (None, dns::DnsMode::None) => "DNS takeover off".to_string(),
        (None, m) => format!("DNS takeover failed ({})", m.as_str()),
    };
    format!("TUN {} ({}, {})", name, ks, dns_s)
}

fn load_catalog_location_lists(store: &Store) -> (Vec<String>, Vec<String>) {
    let mut recommended: Vec<String> = Vec::new();
    let mut selectable: Vec<String> = Vec::new();
    if let Some(c) = store.get("pop.server_list.v2_cached_json") {
        if let Ok(v) = serde_json::from_slice::<Value>(&c) {
            if let Some(rec) = v.get("recommended_locations").and_then(|x| x.as_array()) {
                recommended = rec.iter().filter_map(|x| x.as_str().map(String::from)).collect();
            }
            if let Some(locs) = v.get("locations").and_then(|x| x.as_array()) {
                for l in locs {
                    if l.get("is_selectable").and_then(|x| x.as_bool()) != Some(false) {
                        if let Some(id) = l.get("location_id").and_then(|x| x.as_str()) {
                            selectable.push(id.to_string());
                        }
                    }
                }
            }
        }
    }
    (recommended, selectable)
}

fn ks_apply_for_candidate(
    cfg: &Value,
    settings: &Settings,
    cli: &Cli,
    store: &Store,
    is_tun: bool,
    ks_guard: &mut Option<killswitch::KillSwitchGuard>,
) -> Result<()> {
    if let Some(mut g) = ks_guard.take() {
        g.restore();
    }
    let explicit_ks = cli.has("--kill-switch");
    let want_ks = is_tun || (explicit_ks && settings.kill_switch_enabled);
    if !want_ks {
        return Ok(());
    }
    if !killswitch::is_root() {
        bail!("--kill-switch / TUN kill switch requires root (euid != 0)");
    }
    let (host_opt, port_opt) = killswitch::extract_proxy_endpoint(
        cfg,
        cli.get("--vpn-port").and_then(|s| s.parse::<u16>().ok()),
    );
    let vpn_ip = match cli.get("--vpn-ip") {
        Some(v) => Some(v),
        None => host_opt.as_deref().and_then(killswitch::resolve_ipv4),
    };
    let mut plan = killswitch::KillSwitchPlan::from_settings(settings, vpn_ip, port_opt);
    plan.full_kill_switch = if is_tun { settings.kill_switch_enabled } else { true };
    plan.block_ipv6 = true;
    if let Some(vp) = cli.get("--vpn-port").and_then(|s| s.parse::<u16>().ok()) {
        plan.vpn_port = Some(vp);
    }
    if plan.full_kill_switch && plan.vpn_ip.is_none() && cli.has("--verbose") {
        eprintln!("[killswitch] WARN: could not resolve VPN endpoint IP; tunnel-iface-only allow rules (still fail-closed)");
    }
    plan.validate()
        .map_err(|e| anyhow!("kill switch validation failed: {e}"))?;
    let guard = killswitch::KillSwitchGuard::apply(&plan, store.dir()).map_err(|e| {
        anyhow!("kill switch apply failed: {e} (use --no-kill-switch or install nftables)")
    })?;
    lifecycle::append_diag_log(
        store.dir(),
        &format!(
            "killswitch apply full={} vpn_ip={:?} port={:?} allow_lan={}",
            plan.full_kill_switch, plan.vpn_ip, plan.vpn_port, plan.allow_lan
        ),
    );
    if cli.has("--verbose") {
        println!(
            "kill switch active (nftables table inet popvpn; {})",
            if plan.full_kill_switch { "full IPv4 + IPv6 block" } else { "IPv6-only block" }
        );
    }
    *ks_guard = Some(guard);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn record_candidate_failure(
    store: &Store,
    origin: &str,
    network: &str,
    transport: &str,
    node_id: Option<i64>,
    outcome: &str,
    depth: i64,
) {
    let now = api::unix_now();
    let mut ps = config::TransportPreferenceState::load(store);
    if let Some(nid) = node_id.filter(|n| *n > 0) {
        ps.record_node_transport_failure(transport, nid, origin, network, now);
    } else {
        ps.record_failure(transport, origin, network, now);
    }
    let _ = ps.save(store);
    if let Some(nid) = node_id.filter(|n| *n > 0) {
        let mut hist = health::ConnectionHistory::load(store);
        hist.record_failure(nid, now);
        let _ = hist.save(store);
        let sig = health::local_network_signature();
        let _ = health::save_network_sig(store, &sig);
        let mut ping = health::PingCache::load(store);
        ping.mark_dead(nid, now, &sig);
        let _ = ping.save(store);
        let mut hc = health::HealthCache::load(store);
        hc.record(nid, health::ServerHealthState::Suspect, 0, now, &sig);
        let _ = hc.save(store);
    }
    lifecycle::append_diag_log(
        store.dir(),
        &format!(
            "candidate failure transport={} node={:?} outcome={} depth={}",
            transport, node_id, outcome, depth
        ),
    );
}

fn record_candidate_success(
    store: &Store,
    origin: &str,
    network: &str,
    transport: &str,
    node_id: Option<i64>,
) {
    let now = api::unix_now();
    let mut ps = config::TransportPreferenceState::load(store);
    ps.record_success(transport, origin, network, now);
    if let Some(nid) = node_id.filter(|n| *n > 0) {
        ps.record_node_success(nid, origin, network);
    }
    let _ = ps.save(store);
    if let Some(nid) = node_id.filter(|n| *n > 0) {
        let mut hist = health::ConnectionHistory::load(store);
        hist.record_success(nid, now);
        let _ = hist.save(store);
        let sig = health::local_network_signature();
        let _ = health::save_network_sig(store, &sig);
        let mut hc = health::HealthCache::load(store);
        hc.record(nid, health::ServerHealthState::Healthy, 0, now, &sig);
        let _ = hc.save(store);
    }
    lifecycle::append_diag_log(
        store.dir(),
        &format!("connect verified transport={} node={:?} -> prefs/history updated", transport, node_id),
    );
}

#[allow(clippy::too_many_arguments)]
fn send_feedback_best_effort(
    client_opt: &mut Option<ApiClient>,
    node_id: Option<i64>,
    transport: &str,
    outcome: &str,
    origin: &str,
    dispatch: &str,
    stage: &str,
    session_duration: Option<i64>,
    failover_depth: i64,
    verbose: bool,
) {
    let Some(c) = client_opt.as_mut() else { return };
    let req = V2ConnectFeedbackRequest {
        node_id: node_id.unwrap_or(0),
        transport_key: transport.to_string(),
        outcome: outcome.to_string(),
        duration_ms: None,
        stage: stage.to_string(),
        origin_country: Some(origin.to_string()),
        dispatch_token: dispatch.to_string(),
        session_duration_sec: session_duration,
        failover_depth: Some(failover_depth),
    };
    if let Err(e) = c.send_connect_feedback(&req) {
        if verbose {
            eprintln!("[feedback] {} (ignored)", e);
        }
    }
}


#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct ExitInfo {
    ip: String,
    city: Option<String>,
    country: Option<String>,
    org: Option<String>,
}

const DISPLAY_MAX_CHARS: usize = 96;

/// Sanitize server/third-party controlled display strings: drop ANSI CSI/OSC escapes and
/// all control chars (C0/C1/newlines/tabs/DEL), then cap length. Terminal-injection defense.
fn sanitize_display(s: &str) -> String {
    let mut out = String::new();
    let mut count = 0usize;
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\u{1b}' {
            match it.peek() {
                Some('[') => {
                    // CSI: ESC [ ... final byte in 0x40..=0x7e
                    it.next();
                    while let Some(n) = it.next() {
                        if ('@'..='~').contains(&n) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    // OSC: ESC ] ... terminated by BEL or ST (ESC \)
                    it.next();
                    while let Some(n) = it.next() {
                        if n == '\u{07}' {
                            break;
                        }
                        if n == '\u{1b}' && it.peek() == Some(&'\\') {
                            it.next();
                            break;
                        }
                    }
                }
                _ => {}
            }
            continue;
        }
        if c.is_control() {
            continue;
        }
        out.push(c);
        count += 1;
        if count >= DISPLAY_MAX_CHARS {
            break;
        }
    }
    out.trim().to_string()
}

fn json_opt_str(v: Option<&Value>) -> Option<String> {
    v.and_then(|x| x.as_str())
        .map(sanitize_display)
        .filter(|s| !s.is_empty())
}

/// Parse an ipinfo `/ip` response line strictly as an IP address (reject HTML/garbage).
fn parse_ip_line(body: &str) -> Option<String> {
    let line = body.lines().next().unwrap_or("").trim();
    line.parse::<std::net::IpAddr>().ok().map(|ip| ip.to_string())
}

fn parse_ipinfo(json: &str) -> Option<ExitInfo> {
    let v: Value = serde_json::from_str(json.trim()).ok()?;
    let ip = json_opt_str(v.get("ip"))?
        .parse::<std::net::IpAddr>()
        .ok()?
        .to_string();
    Some(ExitInfo {
        ip,
        city: json_opt_str(v.get("city")),
        country: json_opt_str(v.get("country")),
        org: json_opt_str(v.get("org")),
    })
}

fn format_exit_info(e: &ExitInfo) -> String {
    let mut loc: Vec<String> = Vec::new();
    if let Some(c) = &e.city {
        let c = sanitize_display(c);
        if !c.is_empty() {
            loc.push(c);
        }
    }
    if let Some(c) = &e.country {
        let c = sanitize_display(c);
        if !c.is_empty() {
            loc.push(c);
        }
    }
    let mut inner = loc.join(", ");
    if let Some(org) = &e.org {
        let org = sanitize_display(org);
        if !org.is_empty() {
            if inner.is_empty() {
                inner = org;
            } else {
                inner = format!("{} \u{2014} {}", inner, org);
            }
        }
    }
    let ip = sanitize_display(&e.ip);
    if inner.is_empty() {
        ip
    } else {
        format!("{} ({})", ip, inner)
    }
}

fn curl_fetch(
    url: &str,
    socks_listen: Option<&str>,
    no_proxy: bool,
    max_secs: u64,
) -> Option<String> {
    let mut c = Command::new("curl");
    c.arg("-fs")
        .arg("--max-time")
        .arg(max_secs.max(1).to_string());
    if no_proxy {
        // TUN mode: ignore http_proxy/https_proxy/all_proxy env so the probe follows the tunnel.
        c.arg("--noproxy").arg("*");
    } else if let Some(addr) = socks_listen {
        c.arg("--socks5-hostname").arg(addr);
    }
    c.arg(url);
    let out = c.output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

/// Best-effort real exit IP lookup (<=4s total). Never fails the connect path.
fn lookup_exit_ip(inbound: &InboundMode) -> Option<ExitInfo> {
    let start = std::time::Instant::now();
    let (socks, no_proxy) = match inbound {
        InboundMode::Socks { listen } => (Some(listen.as_str()), false),
        InboundMode::Tun { .. } => (None, true),
    };
    if let Some(body) = curl_fetch("https://ipinfo.io/json", socks, no_proxy, 4) {
        if let Some(info) = parse_ipinfo(&body) {
            return Some(info);
        }
    }
    let elapsed = start.elapsed().as_secs_f64();
    if elapsed < 3.5 {
        let rem = ((4.0 - elapsed).ceil() as u64).clamp(1, 4);
        if let Some(body) = curl_fetch("https://ipinfo.io/ip", socks, no_proxy, rem) {
            if let Some(ip) = parse_ip_line(&body) {
                return Some(ExitInfo {
                    ip,
                    city: None,
                    country: None,
                    org: None,
                });
            }
        }
    }
    None
}

fn format_connect_summary(
    location: &str,
    place: Option<&str>,
    transport: &str,
    node_id: Option<i64>,
    proxy: &str,
    exit: Option<&ExitInfo>,
    log_path: Option<&str>,
    quiet: bool,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    let loc = sanitize_display(location);
    if !loc.is_empty() {
        parts.push(loc);
    }
    if let Some(p) = place.map(sanitize_display).filter(|p| !p.is_empty()) {
        if !parts.iter().any(|x| x.eq_ignore_ascii_case(&p)) {
            parts.push(p);
        }
    }
    let transport_s = sanitize_display(transport);
    if !transport_s.is_empty() {
        parts.push(transport_s);
    }
    if let Some(n) = node_id {
        parts.push(format!("node {}", n));
    }
    let title = format!("\u{2714} connected  {}", parts.join(" \u{00b7} "));
    if quiet {
        return match exit {
            Some(e) => format!(
                "{} \u{00b7} exit {}\n",
                title,
                sanitize_display(&e.ip)
            ),
            None => format!("{}\n", title),
        };
    }
    let mut out = String::new();
    out.push_str(&title);
    out.push('\n');
    let proxy_s = sanitize_display(proxy);
    if !proxy_s.is_empty() {
        out.push_str(&format!("  proxy   {}\n", proxy_s));
    }
    if let Some(e) = exit {
        out.push_str(&format!("  exit    {}\n", format_exit_info(e)));
    }
    if let Some(lp) = log_path {
        out.push_str(&format!("  logs    {}\n", lp));
    }
    out.push_str("  stop    Ctrl+C\n");
    out
}

fn cmd_connect(cli: &Cli) -> Result<()> {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    guards::install_signal_handlers();
    guards::reset_signal_flag();
    let mode = cli.output_mode();
    let mut interim: Vec<String> = Vec::new();
    let (mut settings, store_init) = load_settings(cli)?;
    apply_runtime_overrides(cli, &mut settings);
    config::validate_split_tunnel(&settings.split_tunnel)?;
    let opts = opts_from_cli(cli, &settings);
    let needs_local = cli.has("--config-file")
        || cli.has("--server-file")
        || cli.has("--server")
        || cli.has("--synthetic");
    let mut client_opt = if needs_local {
        None
    } else {
        Some(ApiClient::new(cli.api_config())?)
    };
    let is_tun = matches!(opts.inbound, InboundMode::Tun { .. });
    let manual_selection = cli.has("--location")
        || cli.has("--node")
        || cli.has("--node-id")
        || needs_local;
    let network = config::detect_network_key();

    let mut outcome = build_connect_config(cli, client_opt.as_mut(), &mut settings, &opts, None)?;

    if cli.has("--dry-run") {
        let pretty = serde_json::to_string_pretty(&outcome.cfg)?;
        if let Some(out) = cli.get("--config-out") {
            std::fs::write(&out, &pretty).with_context(|| format!("write {}", out))?;
        }
        if cli.json() {
            println!("{}", pretty);
        } else {
            println!(
                "xray config (dry-run, source={}, candidates={}):",
                outcome.source.clone().unwrap_or_else(|| "unknown".into()),
                outcome.candidates.len()
            );
            if !outcome.preflight_skipped.is_empty() {
                println!("  preflight skipped: {:?}", outcome.preflight_skipped);
            }
            if outcome.candidates.len() > 1 {
                let tks: Vec<String> = outcome
                    .candidates
                    .iter()
                    .map(|c| {
                        format!(
                            "{}[{}({})]",
                            c.transport_key,
                            c.endpoint.as_ref().map(|e| e.host.clone()).unwrap_or_default(),
                            c.endpoint.as_ref().map(|e| e.port).unwrap_or(0)
                        )
                    })
                    .collect();
                println!("  candidate order: {}", tks.join(" -> "));
            }
            println!("{}", pretty);
        }
        return Ok(());
    }

    if is_tun && !killswitch::is_root() {
        bail!(
            "tun mode requires root (euid != 0): run with sudo, or use --socks 127.0.0.1:1080 \
             (dry-run works as non-root)"
        );
    }
    let xray_bin = resolve_xray_path(cli)?;
    let store2 = client_opt.as_ref().map(|c| c.store.clone()).unwrap_or(store_init);
    std::fs::create_dir_all(store2.dir()).ok();
    let xray_log_path = store2.dir().join("xray.log");
    let mut first_spawn = true;

    let is_live_source = outcome
        .source
        .as_deref()
        .map(|s| s.starts_with("v2:") || s.starts_with("v1:"))
        .unwrap_or(false);
    let verify_enabled = if cli.has("--verify-route") {
        true
    } else if cli.has("--no-verify-route") {
        false
    } else {
        is_live_source
    };

    let dns_mode_req = match cli.get("--dns-mode") {
        Some(v) => dns::DnsMode::parse(&v),
        None => {
            if is_tun {
                dns::DnsMode::Auto
            } else {
                dns::DnsMode::None
            }
        }
    };

    let mut budget = failover::FailoverBudget::new(api::unix_now()).manual(manual_selection);
    let mut failed_locations: Vec<String> = Vec::new();
    // Declaration order matters: dns_guard drops before ks_guard (DNS restored first).
    let mut ks_guard: Option<killswitch::KillSwitchGuard> = None;
    let mut dns_guard: Option<dns::DnsGuard> = None;
    let mut last_probe_ports: Option<(u16, u16)> = None;
    let mut last_failure = String::new();

    'location_loop: loop {
        if guards::signal_received() {
            lifecycle::append_diag_log(store2.dir(), "signal received -> cleanup (failover loop)");
            bail!("interrupted by signal (cleaned up kill switch + DNS)");
        }
        let cand_total = outcome.candidates.len().max(1);
        let mut cand_idx = 0usize;
        while cand_idx < cand_total {
            if guards::signal_received() {
                lifecycle::append_diag_log(store2.dir(), "signal received -> cleanup (candidate loop)");
                bail!("interrupted by signal (cleaned up kill switch + DNS)");
            }
            let cand = if outcome.candidates.is_empty() {
                preflight::PreflightCandidate::from_raw(
                    outcome.transport_key.as_deref().unwrap_or("vless"),
                    &outcome.cfg.to_string(),
                    outcome.cfg.clone(),
                )
            } else {
                outcome.candidates[cand_idx].clone()
            };
            let cand_tk = cand.transport_key.clone();
            let cand_cfg = cand.config.clone();
            let origin = outcome.origin_country.clone().unwrap_or_default();

            // Prepare everything fallible BEFORE arming the kill switch (no `?` while armed;
            // RAII guards below cover any remaining error/signal path).
            let probe_ports = if verify_enabled || cli.has("--probe-inbounds") {
                Some(watchdog::allocate_probe_port_pair()?)
            } else {
                None
            };
            last_probe_ports = probe_ports;
            let mut runtime_cfg = cand_cfg.clone();
            if let Some((dp, pp)) = probe_ports {
                watchdog::inject_probe_inbounds(&mut runtime_cfg, dp, pp)?;
            }
            let cfg_path = store2.dir().join("xray-config.json");
            let pretty_runtime = serde_json::to_string_pretty(&runtime_cfg)?;
            std::fs::write(&cfg_path, &pretty_runtime)?;
            if let Some(out) = cli.get("--config-out") {
                std::fs::write(&out, &serde_json::to_string_pretty(&cand_cfg)?).ok();
            }
            if let Err(e) = ks_apply_for_candidate(&cand_cfg, &settings, cli, &store2, is_tun, &mut ks_guard) {
                eprintln!("[connect] killswitch: {}", e);
                return Err(e);
            }

            interim_line(
                mode,
                &mut interim,
                format!(
                    "starting {} run -c {} (source={}, transport={})",
                    xray_bin.display(),
                    cfg_path.display(),
                    outcome.source.clone().unwrap_or_else(|| "unknown".into()),
                    cand_tk
                ),
            );
            if let InboundMode::Socks { listen } = &opts.inbound {
                interim_line(mode, &mut interim, format!("SOCKS5 inbound: {}", listen));
            } else if let InboundMode::Tun { name } = &opts.inbound {
                interim_line(
                    mode,
                    &mut interim,
                    format!("TUN inbound: {} (mtu {})", name, opts.mtu),
                );
            }

            let spawn_log = if mode == OutputMode::Verbose {
                None
            } else {
                Some(xray_log_path.as_path())
            };
            let mut child = match spawn_xray(
                &xray_bin,
                &cfg_path,
                spawn_log,
                first_spawn,
                mode == OutputMode::Verbose,
            ) {
                Ok(c) => {
                    first_spawn = false;
                    c
                }
                Err(e) => {
                    last_failure = format!("spawn {} failed: {}", cand_tk, e);
                    if mode != OutputMode::Quiet {
                        eprintln!("[connect] spawn failed ({}): {}", cand_tk, e);
                    }
                    record_candidate_failure(&store2, &origin, &network, &cand_tk, outcome.node_id, "blocked", budget.failover_count as i64);
                    send_feedback_best_effort(&mut client_opt, outcome.node_id, &cand_tk, "blocked", &origin, outcome.dispatch_token.as_deref().unwrap_or(""), "connect", None, budget.failover_count as i64, mode == OutputMode::Verbose);
                    cand_idx += 1;
                    continue;
                }
            };
            let pid = child.id();
            let _ = store2.set_string("pop.connect.pid", &pid.to_string());
            let _ = store2.set_string("pop.connect.source", &outcome.source.clone().unwrap_or_default());
            let _ = store2.set_string("pop.connect.config_path", &cfg_path.display().to_string());
            if let Some(n) = outcome.node_id {
                let _ = store2.set_string("pop.connect.node_id", &n.to_string());
            }
            let _ = store2.set_string("pop.connect.transport_key", &cand_tk);
            lifecycle::append_diag_log(
                store2.dir(),
                &format!(
                    "connect start pid={} source={} transport={}",
                    pid,
                    outcome.source.clone().unwrap_or_default(),
                    cand_tk
                ),
            );

            // System DNS takeover (NRPT equivalent): apply after spawn, restore on any exit.
            if dns_mode_req != dns::DnsMode::None {
                if let Some(mut g) = dns_guard.take() {
                    let _ = g.restore();
                }
                let dc = config::resolve_doh_config(&settings.doh_primary, &settings.doh_secondary);
                let tun_ips = vec![dc.ip1.clone(), dc.ip2.clone()];
                let dns_ips = dns::compose_service_dns(&cand_cfg, None, &tun_ips);
                let mut targets = dns::DnsTargets::new(store2.dir(), &settings.tun_interface);
                targets.dry_run = cli.has("--dns-dry-run");
                match dns::DnsGuard::apply(targets, dns_mode_req, &dns_ips) {
                    Ok(g) => {
                        if let Some(o) = &g.outcome {
                            interim_line(
                                mode,
                                &mut interim,
                                format!(
                                    "system DNS takeover: mode={} servers={} ({} actions)",
                                    o.mode,
                                    o.servers.join(","),
                                    o.actions.len()
                                ),
                            );
                            lifecycle::append_diag_log(
                                store2.dir(),
                                &format!("dns takeover mode={} servers={}", o.mode, o.servers.join(",")),
                            );
                        }
                        dns_guard = Some(g);
                    }
                    Err(e) => {
                        if mode != OutputMode::Quiet {
                            eprintln!(
                                "[dns] takeover failed ({}), continuing with xray DNS + nft leak guard",
                                e
                            );
                        }
                        lifecycle::append_diag_log(store2.dir(), &format!("dns takeover failed: {}", e));
                    }
                }
            }

            // Route verification (dns-probe-in + probe-in; 6000 ms timeout).
            let mut route_ok = true;
            if verify_enabled {
                std::thread::sleep(std::time::Duration::from_millis(watchdog::ROUTE_VERIFY_SETTLE_MS));
                let (dp, pp) = probe_ports.expect("probe ports allocated when verify enabled");
                let probe = watchdog::verify_route(dp, pp, watchdog::ROUTE_VERIFY_TIMEOUT_MS);
                lifecycle::append_diag_log(
                    store2.dir(),
                    &format!(
                        "route probe ok={} dns={} tls={} detail={} {}ms",
                        probe.ok, probe.dns_ok, probe.tls_ok, probe.detail, probe.elapsed_ms
                    ),
                );
                if probe.ok {
                    interim_line(
                        mode,
                        &mut interim,
                        format!("route verified: {} ({} ms)", probe.detail, probe.elapsed_ms),
                    );
                } else {
                    last_failure = format!("route verification failed: {}", probe.detail);
                    if mode == OutputMode::Verbose {
                        eprintln!("[route] verification failed: {}", probe.detail);
                    }
                    route_ok = false;
                }
            } else {
                std::thread::sleep(std::time::Duration::from_millis(150));
                if let Ok(Some(st)) = child.try_wait() {
                    last_failure = format!("xray exited early: {}", st);
                    if mode == OutputMode::Verbose {
                        eprintln!("[connect] xray exited early: {}", st);
                    }
                    route_ok = false;
                } else {
                    interim_line(
                        mode,
                        &mut interim,
                        "route verify skipped (non-live source or --no-verify-route)".to_string(),
                    );
                }
            }
            if !route_ok {
                let _ = child.kill();
                let _ = child.wait();
                let _ = store2.delete("pop.connect.pid");
                let out_kind = "blocked";
                record_candidate_failure(&store2, &origin, &network, &cand_tk, outcome.node_id, out_kind, budget.failover_count as i64);
                send_feedback_best_effort(&mut client_opt, outcome.node_id, &cand_tk, out_kind, &origin, outcome.dispatch_token.as_deref().unwrap_or(""), "connect", None, budget.failover_count as i64, mode == OutputMode::Verbose);
                cand_idx += 1;
                continue;
            }

            // ---- Connected ----
            let connected_now = api::unix_now();
            let depth_before_success = budget.failover_count as i64;
            budget.on_success(connected_now);
            record_candidate_success(&store2, &origin, &network, &cand_tk, outcome.node_id);
            send_feedback_best_effort(&mut client_opt, outcome.node_id, &cand_tk, "ok", &origin, outcome.dispatch_token.as_deref().unwrap_or(""), "connect", None, depth_before_success, mode == OutputMode::Verbose);
            if let Some(loc) = &outcome.location_id {
                let snap = failover::RollbackSnapshot {
                    location_id: loc.clone(),
                    display_name: outcome.display_label.clone().unwrap_or_else(|| loc.clone()),
                    node_id: outcome.node_id,
                    transport_key: cand_tk.clone(),
                    dispatch_token: outcome.dispatch_token.clone(),
                    origin_country: outcome.origin_country.clone(),
                    config_json: cand_cfg.to_string(),
                    saved_at_unix: connected_now,
                };
                let _ = failover::save_snapshot(store2.dir(), &snap);
            }

            // Connected summary (exit IP lookup is best-effort, <=4s, live sources only).
            let exit_info = if is_live_source {
                lookup_exit_ip(&opts.inbound)
            } else {
                None
            };
            let place = outcome
                .city_name
                .clone()
                .or_else(|| exit_info.as_ref().and_then(|e| e.city.clone()))
                .or_else(|| outcome.country_name.clone());
            let proxy_line = match &opts.inbound {
                InboundMode::Socks { listen } => format!("SOCKS5 {}", listen),
                InboundMode::Tun { name } => {
                    let ks_on = ks_guard.is_some() && settings.kill_switch_enabled;
                    let dns_applied = dns_guard
                        .as_ref()
                        .and_then(|g| g.outcome.as_ref())
                        .map(|o| o.mode.as_str());
                    tun_proxy_line(name, ks_on, dns_applied, dns_mode_req)
                }
            };
            let log_display = if mode == OutputMode::Verbose {
                None
            } else {
                Some(xray_log_path.display().to_string())
            };
            print!(
                "{}",
                format_connect_summary(
                    outcome.location_id.as_deref().unwrap_or(""),
                    place.as_deref(),
                    &cand_tk,
                    outcome.node_id,
                    &proxy_line,
                    exit_info.as_ref(),
                    log_display.as_deref(),
                    mode == OutputMode::Quiet,
                )
            );

            // Telemetry: tunnel/connect + heartbeat 120s + mid-session feedback 60s.
            let lifecycle_on = is_live_source && !cli.has("--no-lifecycle") && client_opt.is_some();
            let mut lifecycle_node: Option<i64> = None;
            if lifecycle_on {
                let proto_name = outcome
                    .protocol_name
                    .clone()
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| outcome.transport_key.clone())
                    .unwrap_or_else(|| "vless".to_string());
                if let Some(c) = client_opt.as_mut() {
                    match c.tunnel_connect(outcome.node_id, Some(&proto_name)) {
                        Ok(()) => lifecycle::append_diag_log(store2.dir(), "tunnel/connect ok"),
                        Err(e) => {
                            if mode == OutputMode::Verbose {
                                eprintln!("[lifecycle] tunnel/connect failed (ignored): {}", e);
                            }
                            lifecycle::append_diag_log(store2.dir(), &format!("tunnel/connect error: {}", e));
                        }
                    }
                    lifecycle_node = outcome.node_id;
                }
                let hb_cfg = cli.api_config();
                let hb_dir = store2.dir().to_path_buf();
                std::thread::spawn(move || loop {
                    std::thread::sleep(std::time::Duration::from_secs(lifecycle::HEARTBEAT_INTERVAL_SECS));
                    let mut c = match ApiClient::new(hb_cfg.clone()) {
                        Ok(c) => c,
                        Err(_) => return,
                    };
                    match c.tunnel_heartbeat() {
                        Ok(()) => lifecycle::append_diag_log(&hb_dir, "heartbeat ok"),
                        Err(e) => {
                            lifecycle::append_diag_log(&hb_dir, &format!("heartbeat error: {}", e));
                            if e.status == Some(401) {
                                let m = e.message.to_lowercase();
                                if !m.contains("session_revoked")
                                    && !m.contains("session_required")
                                    && !m.contains("unauthenticated")
                                {
                                    let _ = c.logout();
                                    lifecycle::append_diag_log(&hb_dir, "heartbeat 401 -> logout");
                                }
                                return;
                            }
                        }
                    }
                });
                if let (Some(node_id), Some(dispatch)) = (outcome.node_id, outcome.dispatch_token.clone()) {
                    if let Some(m) = lifecycle::mid_session_feedback_due(
                        60,
                        false,
                        true,
                        node_id,
                        &cand_tk,
                        &dispatch,
                    ) {
                        let mid_cfg = cli.api_config();
                        let mid_origin = origin.clone();
                        let mid_dir = store2.dir().to_path_buf();
                        let mid_pid = pid;
                        std::thread::spawn(move || {
                            std::thread::sleep(std::time::Duration::from_secs(
                                lifecycle::MID_SESSION_FEEDBACK_DELAY_SECS,
                            ));
                            if !std::path::Path::new(&format!("/proc/{}", mid_pid)).exists() {
                                return;
                            }
                            let mut c = match ApiClient::new(mid_cfg) {
                                Ok(c) => c,
                                Err(_) => return,
                            };
                            let req = V2ConnectFeedbackRequest {
                                node_id: m.node_id,
                                transport_key: m.transport_key,
                                outcome: m.outcome,
                                duration_ms: None,
                                stage: m.stage,
                                origin_country: Some(mid_origin),
                                dispatch_token: m.dispatch_token,
                                session_duration_sec: Some(m.session_duration_sec),
                                failover_depth: None,
                            };
                            match c.send_connect_feedback(&req) {
                                Ok(()) => lifecycle::append_diag_log(&mid_dir, "mid_session feedback ok"),
                                Err(e) => lifecycle::append_diag_log(&mid_dir, &format!("mid_session feedback error: {}", e)),
                            }
                        });
                    }
                }
            }

            // 1 s stats broadcast + stall watchdog (TunnelHealthMonitor).
            let stop_stats = Arc::new(AtomicBool::new(false));
            let stall_flag = Arc::new(AtomicBool::new(false));
            let stats_dir = store2.dir().to_path_buf();
            let stats_iface = settings.tun_interface.clone();
            let stats_stop = stop_stats.clone();
            let stats_stall = stall_flag.clone();
            let stats_ports = probe_ports;
            let stats_handle = std::thread::spawn(move || {
                let mut prev = (0u64, 0u64);
                let mut prev_t = None;
                let since = std::time::Instant::now();
                let mut mon = watchdog::TunnelHealthMonitor::new();
                let mut tick: i64 = 0;
                while !stats_stop.load(Ordering::Relaxed) {
                    std::thread::sleep(std::time::Duration::from_millis(watchdog::STATS_INTERVAL_MS));
                    if stats_stop.load(Ordering::Relaxed) {
                        break;
                    }
                    tick += 1;
                    watchdog::write_stats_file(&stats_dir, &stats_iface, &mut prev, &mut prev_t, since);
                    // Monitor only when interface counters exist (TUN) and a probe is available.
                    if stats_ports.is_some() {
                        if let Some((up, down)) = watchdog::read_iface_counters(&stats_iface) {
                            match mon.observe(tick, down, up) {
                                watchdog::HealthObservation::Stall { trigger_probe } => {
                                    lifecycle::append_diag_log(&stats_dir, "tunnel stall detected");
                                    if trigger_probe {
                                        if let Some((dp, pp)) = stats_ports {
                                            let pr = watchdog::verify_route(dp, pp, watchdog::ROUTE_VERIFY_TIMEOUT_MS);
                                            lifecycle::append_diag_log(&stats_dir, &format!("stall route probe ok={} detail={}", pr.ok, pr.detail));
                                            if !pr.ok {
                                                stats_stall.store(true, Ordering::Relaxed);
                                            }
                                        }
                                    }
                                }
                                watchdog::HealthObservation::Healthy => {}
                            }
                        }
                    }
                }
            });

            // Child monitor: crash watchdog (up to 3 backoff restarts) + stall failover.
            let mut crash = failover::CrashRecovery::default();
            let mut child_alive = child;
            let mut route_lost = false;
            let mut clean_exit = false;
            loop {
                let mut exited: Option<std::process::ExitStatus> = None;
                for _ in 0..2 {
                    if guards::signal_received() {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(250));
                    if stall_flag.load(Ordering::Relaxed) {
                        break;
                    }
                    if let Ok(Some(st)) = child_alive.try_wait() {
                        exited = Some(st);
                        break;
                    }
                }
                if guards::signal_received() {
                    lifecycle::append_diag_log(store2.dir(), "SIGINT/SIGTERM received -> stopping tunnel");
                    let _ = child_alive.kill();
                    let _ = child_alive.wait();
                    clean_exit = true;
                    break;
                }
                if stall_flag.swap(false, Ordering::Relaxed) {
                    last_failure = format!("stall route probe failed on {}", cand_tk);
                    lifecycle::append_diag_log(store2.dir(), "stall route probe failed -> failover");
                    let _ = child_alive.kill();
                    let _ = child_alive.wait();
                    route_lost = true;
                    break;
                }
                let Some(st) = exited else { continue };
                if st.success() {
                    lifecycle::append_diag_log(store2.dir(), "xray exited cleanly");
                    clean_exit = true;
                    break;
                }
                lifecycle::append_diag_log(store2.dir(), &format!("xray crashed ({})", st));
                if cli.has("--no-crash-watchdog") {
                    route_lost = true;
                    break;
                }
                let mut recovered = false;
                loop {
                    let Some(ms) = crash.next_backoff() else { break };
                    std::thread::sleep(std::time::Duration::from_millis(ms));
                    crash.record_attempt(api::unix_now());
                    let restart_log = if mode == OutputMode::Verbose {
                        None
                    } else {
                        Some(xray_log_path.as_path())
                    };
                    if let Ok(mut new_child) =
                        spawn_xray(&xray_bin, &cfg_path, restart_log, false, mode == OutputMode::Verbose)
                    {
                        let npid = new_child.id();
                        let _ = store2.set_string("pop.connect.pid", &npid.to_string());
                        let mut ok = true;
                        if verify_enabled {
                            std::thread::sleep(std::time::Duration::from_millis(watchdog::ROUTE_VERIFY_SETTLE_MS));
                            if let Some((dp, pp)) = probe_ports {
                                ok = watchdog::verify_route(dp, pp, watchdog::ROUTE_VERIFY_TIMEOUT_MS).ok;
                            }
                        } else {
                            std::thread::sleep(std::time::Duration::from_millis(150));
                            ok = new_child.try_wait().ok().flatten().is_none();
                        }
                        if ok {
                            lifecycle::append_diag_log(
                                store2.dir(),
                                &format!("xray crash recovered attempt={} pid={}", crash.attempts, npid),
                            );
                            if mode != OutputMode::Quiet {
                                println!("\u{21bb} xray restart recovered (attempt {})", crash.attempts);
                            }
                            crash.reset();
                            child_alive = new_child;
                            recovered = true;
                            break;
                        } else {
                            let _ = new_child.kill();
                            let _ = new_child.wait();
                        }
                    }
                }
                if recovered {
                    continue;
                }
                lifecycle::append_diag_log(store2.dir(), "xray crash recovery exhausted (stage crashed)");
                last_failure = format!("transport {} lost (crash recovery exhausted)", cand_tk);
                route_lost = true;
                break;
            }
            stop_stats.store(true, Ordering::Relaxed);
            let _ = stats_handle.join();

            if clean_exit {
                let _ = store2.delete("pop.connect.pid");
                if lifecycle_on && lifecycle_node.is_some() {
                    if let Some(c) = client_opt.as_mut() {
                        match c.tunnel_disconnect("user_action", None) {
                            Ok(()) => lifecycle::append_diag_log(store2.dir(), "tunnel/disconnect ok (user_action)"),
                            Err(e) => lifecycle::append_diag_log(store2.dir(), &format!("tunnel/disconnect error: {}", e)),
                        }
                    }
                }
                lifecycle::append_diag_log(store2.dir(), "connect stop");
                if let Some(mut g) = dns_guard.take() {
                    let _ = g.restore();
                }
                if let Some(mut g) = ks_guard.take() {
                    g.restore();
                    lifecycle::append_diag_log(store2.dir(), "killswitch restore");
                }
                if let Some(line) = shutdown_line(mode) {
                    println!("{}", line);
                }
                return Ok(());
            }

            // route_lost (crash exhausted / stall): try next candidate, then location failover.
            if let Some(mut g) = dns_guard.take() {
                let _ = g.restore();
            }
            lifecycle::append_diag_log(store2.dir(), &format!("route lost on transport={}, trying next", cand_tk));
            record_candidate_failure(&store2, &origin, &network, &cand_tk, outcome.node_id, "blocked", budget.failover_count as i64);
            send_feedback_best_effort(&mut client_opt, outcome.node_id, &cand_tk, "blocked", &origin, outcome.dispatch_token.as_deref().unwrap_or(""), "connect", None, budget.failover_count as i64, mode == OutputMode::Verbose);
            cand_idx += 1;
        }

        // All candidates in this outcome failed -> cross-location failover (max 7, 60s+45s).
        if let Some(loc) = &outcome.location_id {
            if !failed_locations.iter().any(|x| x.eq_ignore_ascii_case(loc)) {
                failed_locations.push(loc.clone());
            }
        }
        let mut switched = false;
        while !cli.has("--no-failover") && budget.can_failover(api::unix_now()) {
            if !budget.on_error(api::unix_now()) {
                break;
            }
            let (rec, sel) = load_catalog_location_lists(&store2);
            let Some(nloc) = failover::pick_next_auto_location(&rec, &sel, &failed_locations) else {
                if mode == OutputMode::Verbose {
                    eprintln!("[failover] no untried auto location left");
                }
                break;
            };
            std::thread::sleep(std::time::Duration::from_millis(failover::FAILOVER_RETRY_DELAY_MS));
            if mode == OutputMode::Verbose {
                eprintln!(
                    "[failover] switching to auto location={} (depth={}, remaining={}s)",
                    nloc,
                    budget.failover_count,
                    budget.remaining_secs(api::unix_now())
                );
            }
            lifecycle::append_diag_log(
                store2.dir(),
                &format!("failover next_location={} depth={}", nloc, budget.failover_count),
            );
            match build_connect_config(cli, client_opt.as_mut(), &mut settings, &opts, Some(&nloc)) {
                Ok(new_out) => {
                    outcome = new_out;
                    switched = true;
                    break;
                }
                Err(e) => {
                    if mode == OutputMode::Verbose {
                        eprintln!("[failover] resolve failed for {}: {}", nloc, e);
                    }
                    lifecycle::append_diag_log(store2.dir(), &format!("failover resolve failed location={} error={}", nloc, e));
                    failed_locations.push(nloc);
                }
            }
        }
        if switched {
            continue 'location_loop;
        }

        // Rollback to previous verified snapshot (live-switch failure) if it differs.
        if let Some(snap) = failover::load_snapshot(&store2.dir()) {
            let snap_cfg_val = serde_json::from_str::<Value>(&snap.config_json).ok();
            let differs = snap.node_id != outcome.node_id
                || snap.transport_key != outcome.transport_key.clone().unwrap_or_default();
            if let (true, Some(snap_val)) = (differs, snap_cfg_val) {
                let rb_log = if mode == OutputMode::Verbose {
                    None
                } else {
                    Some(xray_log_path.as_path())
                };
                if let Ok(mut rb_child) = spawn_xray_cfg(
                    &xray_bin,
                    &snap.config_json,
                    &store2.dir().join("xray-rollback.json"),
                    rb_log,
                    mode == OutputMode::Verbose,
                ) {
                    if mode == OutputMode::Verbose {
                        eprintln!("[rollback] {}", snap.message());
                    }
                    lifecycle::append_diag_log(
                        store2.dir(),
                        &format!(
                            "rollback to location={} node={:?} transport={}",
                            snap.location_id, snap.node_id, snap.transport_key
                        ),
                    );
                    let _ = ks_apply_for_candidate(&snap_val, &settings, cli, &store2, is_tun, &mut ks_guard);
                    let _ = store2.set_string("pop.connect.pid", &rb_child.id().to_string());
                    let _ = store2.set_string("pop.connect.transport_key", &snap.transport_key);
                    if let Some(n) = snap.node_id {
                        let _ = store2.set_string("pop.connect.node_id", &n.to_string());
                    }
                    // Route-verify the rollback before declaring success; poll with signal check.
                    if verify_enabled {
                        if let Some((dp, pp)) = last_probe_ports {
                            std::thread::sleep(std::time::Duration::from_millis(watchdog::ROUTE_VERIFY_SETTLE_MS));
                            let pr = watchdog::verify_route(dp, pp, watchdog::ROUTE_VERIFY_TIMEOUT_MS);
                            lifecycle::append_diag_log(
                                store2.dir(),
                                &format!("rollback route verify ok={} detail={} {}ms", pr.ok, pr.detail, pr.elapsed_ms),
                            );
                            if !pr.ok {
                                last_failure = format!("rollback route verify failed: {}", pr.detail);
                                if mode == OutputMode::Verbose {
                                    eprintln!("[rollback] route verify failed: {}", pr.detail);
                                }
                                let _ = rb_child.kill();
                            }
                        }
                    }
                    loop {
                        if guards::signal_received() {
                            let _ = rb_child.kill();
                            break;
                        }
                        match rb_child.try_wait() {
                            Ok(Some(_)) => break,
                            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(250)),
                            Err(_) => break,
                        }
                    }
                    let _ = rb_child.wait();
                    let _ = store2.delete("pop.connect.pid");
                    if let Some(mut g) = dns_guard.take() {
                        let _ = g.restore();
                    }
                    if let Some(mut g) = ks_guard.take() {
                        g.restore();
                    }
                    if let Some(line) = rollback_line(mode) {
                        println!("{}", line);
                    }
                    return Ok(());
                }
            }
        }

        if let Some(mut g) = dns_guard.take() {
            let _ = g.restore();
        }
        if let Some(mut g) = ks_guard.take() {
            g.restore();
        }
        bail!("{}", connect_failure_message(&last_failure));
    }
}

fn cmd_status(cli: &Cli) -> Result<()> {
    let cfg = cli.api_config();
    let client = ApiClient::new(cfg)?;
    let store = &client.store;
    let token = client.token();
    let refresh = client.refresh_token();
    let pid = store
        .get_string("pop.connect.pid")
        .and_then(|s| s.parse::<u32>().ok());
    let pid_alive = pid
        .map(|p| std::path::Path::new(&format!("/proc/{}", p)).exists())
        .unwrap_or(false);
    let v2_version = store.get_string("pop.server_list.version_v2");
    let v1_version = store.get_string("pop.server_list.version");
    let force_update = store.get_string("pop.force_update");
    let chunked_pref = store.get_string("pop.prefer_chunked_envelope");

    if cli.json() {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "logged_in": token.is_some(),
                "account_number": store.get_string("pop.auth.account_number"),
                "token_last6": token.as_deref().map(last6),
                "refresh_token_last6": refresh.as_deref().map(last6),
                "has_active_subscription": store.get_string("pop.auth.has_subscription"),
                "device_id_last6": store.get_string("pop.device.id").as_deref().map(last6),
                "clock_offset_seconds": client.clock_offset,
                "server_list_version_v2": v2_version,
                "server_list_version_v1": v1_version,
                "prefer_chunked_envelope": chunked_pref,
                "force_update": force_update,
                "xray_pid": pid,
                "xray_alive": pid_alive,
                "xray_source": store.get_string("pop.connect.source"),
                "xray_config_path": store.get_string("pop.connect.config_path"),
                "state_dir": store.dir().display().to_string(),
            }))?
        );
    } else {
        println!(
            "logged_in={} account={:?} token={} refresh={} subscription={:?}",
            token.is_some(),
            store.get_string("pop.auth.account_number"),
            token.as_deref().map(mask).unwrap_or_else(|| "<none>".into()),
            refresh.as_deref().map(mask).unwrap_or_else(|| "<none>".into()),
            store.get_string("pop.auth.has_subscription")
        );
        println!(
            "device_id={} clock_offset={}s server_list(v2={:?}, v1={:?}) chunked_pref={:?} force_update={:?}",
            store.get_string("pop.device.id").as_deref().map(mask).unwrap_or_else(|| "<none>".into()),
            client.clock_offset,
            v2_version,
            v1_version,
            chunked_pref,
            force_update
        );
        println!(
            "xray pid={:?} alive={} source={:?}",
            pid,
            pid_alive,
            store.get_string("pop.connect.source")
        );
        println!("state_dir={}", store.dir().display());
    }
    Ok(())
}

fn cmd_logout(cli: &Cli) -> Result<()> {
    let mut client = ApiClient::new(cli.api_config())?;
    let res = client.logout();
    let _ = client.store.delete("pop.connect.pid");
    let _ = client.store.delete("pop.connect.source");
    match res {
        Ok(()) => {
            if cli.json() {
                println!("{}", serde_json::to_string_pretty(&json!({"logged_out": true}))?);
            } else {
                println!("logged out (local session cleared)");
            }
        }
        Err(e) => {
            eprintln!("[logout] server call failed (local session cleared anyway): {}", e);
            if cli.json() {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({"logged_out": true, "server_error": e.to_string()}))?
                );
            } else {
                println!("logged out (local session cleared)");
            }
        }
    }
    Ok(())
}

fn cmd_geo(cli: &Cli) -> Result<()> {
    let mut client = ApiClient::new(cli.api_config())?;
    let v = client.get_geo().map_err(|e| anyhow!("geo failed: {}", e))?;
    println!("{}", serde_json::to_string_pretty(&v)?);
    Ok(())
}

fn cmd_config(cli: &Cli) -> Result<()> {
    let action = cli.pos.get(1).map(|s| s.as_str()).unwrap_or("list");
    let store = open_store(cli)?;
    let cpath = cli_config_path(cli);
    let mut settings = Settings::load(&store, cpath.as_deref())?;
    match action {
        "get" => {
            let key = cli
                .pos
                .get(2)
                .ok_or_else(|| anyhow!("usage: popvpn-cli config get <key>"))?;
            let v = settings.get_key(key)?;
            if cli.json() {
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else if let Some(s) = v.as_str() {
                println!("{}", s);
            } else if v.is_boolean() || v.is_number() || v.is_null() {
                println!("{}", v);
            } else {
                println!("{}", serde_json::to_string_pretty(&v)?);
            }
        }
        "set" => {
            let key = cli
                .pos
                .get(2)
                .ok_or_else(|| anyhow!("usage: popvpn-cli config set <key> <value>"))?;
            let vals: Vec<String> = cli.pos.iter().skip(3).cloned().collect();
            let raw = if vals.is_empty() {
                cli.get("--value").unwrap_or_default()
            } else {
                vals.join(" ")
            };
            if raw.is_empty() {
                bail!("usage: popvpn-cli config set <key> <value>");
            }
            settings.set_key(key, &raw)?;
            config::validate_split_tunnel(&settings.split_tunnel)?;
            let path = settings.save(&store, cpath.as_deref())?;
            let newv = settings.get_key(key)?;
            if cli.json() {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": true, "key": key, "value": newv, "path": path.display().to_string(),
                        "store_key": config::SETTINGS_STORE_KEY
                    }))?
                );
            } else {
                println!("{} = {}", key, if newv.is_string() { newv.as_str().unwrap().to_string() } else { newv.to_string() });
                println!("saved to {} and store key {}", path.display(), config::SETTINGS_STORE_KEY);
            }
        }
        "list" => {
            if cli.json() {
                let out = if cli.has("--official") {
                    settings.to_official_json()
                } else {
                    settings.to_value()
                };
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else if cli.has("--official") {
                println!("{}", serde_json::to_string_pretty(&settings.to_official_json())?);
            } else {
                println!("# official UserSettings keys ({}):", config::OFFICIAL_KEYS.len());
                let full = settings.to_official_json();
                if let Value::Object(m) = full {
                    for k in config::OFFICIAL_KEYS {
                        if let Some(v) = m.get(k) {
                            let disp = match v {
                                Value::String(s) => s.clone(),
                                other => other.to_string(),
                            };
                            println!("{:<28} = {}", k, disp);
                        }
                    }
                }
                println!("# CLI extensions:");
                let vals = settings.to_value();
                if let Value::Object(m) = vals {
                    for (k, v) in m.iter() {
                        if !config::OFFICIAL_KEYS.iter().any(|o| o == k) {
                            let disp = match v {
                                Value::String(s) => s.clone(),
                                other => other.to_string(),
                            };
                            println!("{:<28} = {}", k, disp);
                        }
                    }
                }
            }
        }
        "export" => {
            let full = (cli.has("--json") || cli.has("--full")) && !cli.has("--official");
            let out = if full {
                settings.to_value()
            } else {
                settings.to_official_json()
            };
            let text = serde_json::to_string_pretty(&out)?;
            if let Some(path) = cli.get("--out") {
                std::fs::write(&path, &text)?;
                println!("wrote {}", path);
            } else {
                println!("{}", text);
            }
        }
        "import" => {
            let path = cli
                .pos
                .get(2)
                .cloned()
                .or_else(|| cli.get("--config"))
                .ok_or_else(|| anyhow!("usage: popvpn-cli config import <file.json>"))?;
            let raw = std::fs::read_to_string(&path).with_context(|| format!("read {}", path))?;
            let v: Value = serde_json::from_str(&raw)?;
            settings.apply_json(&v)?;
            settings.normalize();
            config::validate_split_tunnel(&settings.split_tunnel)?;
            let p = settings.save(&store, cpath.as_deref())?;
            println!("imported {} -> {}", path, p.display());
        }
        "path" => {
            let p = config::resolve_config_path(store.dir(), cpath.as_deref());
            println!("{}", p.display());
        }
        "reset" => {
            settings = Settings::default();
            settings.save(&store, cpath.as_deref())?;
            println!("settings reset to defaults");
        }
        other => bail!("unknown config action '{}' (get|set|list|export|import|path|reset)", other),
    }
    Ok(())
}

fn cmd_bootstrap(cli: &Cli) -> Result<()> {
    let mut client = ApiClient::new(cli.api_config())?;
    match client.check_app_version() {
        Ok(resp) => {
            let rules = client.apply_bootstrap(&resp);
            if cli.json() {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": true,
                        "update_available": resp.update_available,
                        "force_update": resp.force_update,
                        "update_type": resp.update_type,
                        "should_prompt": resp.should_prompt,
                        "latest_version": resp.latest_version,
                        "min_version": resp.min_version,
                        "download_url": resp.download_url,
                        "changelog": resp.changelog,
                        "is_blocked": resp.is_blocked,
                        "block_reason": resp.block_reason,
                        "server_time": resp.server_time,
                        "clock_offset": client.clock_offset,
                        "network": resp.network,
                        "rules": rules,
                        "stored": {
                            "pop.prefer_chunked_envelope": client.store.get_string("pop.prefer_chunked_envelope"),
                            "pop.bootstrap.client_country": client.store.get_string("pop.bootstrap.client_country"),
                            "pop.bootstrap.censorship_tier": client.store.get_string("pop.bootstrap.censorship_tier"),
                        }
                    }))?
                );
            } else {
                println!(
                    "bootstrap OK: latest={:?} update_available={:?} force_update={:?} blocked={:?} server_time={:?} clock_offset={}s",
                    resp.latest_version, resp.update_available, resp.force_update, resp.is_blocked, resp.server_time, client.clock_offset
                );
                println!(
                    "network: country={:?} tier={:?} recommended_mode={:?} -> prefer_fresh_http1={} prefer_chunked_envelope={}",
                    rules.client_country, rules.censorship_tier, rules.recommended_mode,
                    rules.prefer_fresh_http1, rules.prefer_chunked_envelope
                );
                if resp.is_blocked == Some(true) {
                    println!("BLOCKED: {:?}", resp.block_reason);
                }
                if resp.force_update == Some(true) {
                    println!("FORCE UPDATE REQUIRED: latest={:?} download={:?}", resp.latest_version, resp.download_url);
                }
            }
        }
        Err(e) if e.status == Some(426) => {
            // 426 Upgrade Required handling (force update)
            let _ = client.store.set_string("pop.force_update", "true");
            if cli.json() {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": false, "status": 426, "force_update": true,
                        "update_type": "forced", "message": e.message,
                        "stored_force_update": true
                    }))?
                );
            } else {
                println!("FORCE UPDATE REQUIRED (HTTP 426 UPGRADE_REQUIRED): {}", e.message);
            }
        }
        Err(e) => return Err(anyhow!("bootstrap failed: {}", e)),
    }
    Ok(())
}

fn load_appcast_items(cli: &Cli) -> Result<Vec<lifecycle::AppcastItem>> {
    if let Some(file) = cli.get("--appcast") {
        let raw = std::fs::read_to_string(&file).with_context(|| format!("read {}", file))?;
        return Ok(lifecycle::parse_appcast(&raw));
    }
    let url = config::sparkle_feed_url();
    let ver = cli
        .get("--current-version")
        .or_else(|| cli.get("--app-version"))
        .unwrap_or_else(|| constants::DEFAULT_APP_VERSION.to_string());
    let txt = lifecycle::fetch_appcast_text(&url, &ver)?;
    Ok(lifecycle::parse_appcast(&txt))
}

fn cmd_update(cli: &Cli) -> Result<()> {
    let action = cli.pos.get(1).map(|s| s.as_str()).unwrap_or("check");
    match action {
        "check" => {
            let items = load_appcast_items(cli)?;
            let cur = cli
                .get("--current-version")
                .or_else(|| cli.get("--version"))
                .or_else(|| cli.get("--app-version"))
                .unwrap_or_else(|| constants::DEFAULT_APP_VERSION.to_string());
            let (cur_ver, cur_build) = lifecycle::split_app_version(&cur);
            let arch = cli
                .get("--arch")
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| lifecycle::current_arch().to_string());
            let newest = lifecycle::find_newest_update(&items, &cur_ver, cur_build, &arch);
            if cli.json() {
                let out = json!({
                    "ok": true,
                    "current_version": cur,
                    "current_semver": cur_ver,
                    "current_build": cur_build,
                    "arch": arch,
                    "items": items.len(),
                    "update_available": newest.is_some(),
                    "latest": newest,
                    "all_items": if cli.has("--all") { json!(items) } else { Value::Null },
                });
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                println!(
                    "appcast: {} items | current={} (build {}) arch={} | update_available={}",
                    items.len(), cur, cur_build, arch, newest.is_some()
                );
                if let Some(it) = newest {
                    println!(
                        "  latest: {} (build {}) os={} arch={} len={} sig_present={}\n  url: {}",
                        it.display_version(),
                        it.version,
                        it.operating_system,
                        it.architecture,
                        it.file_length,
                        !it.ed25519_signature.is_empty(),
                        it.download_url
                    );
                } else {
                    println!("  no newer compatible update found");
                }
            }
        }
        "verify" => {
            let file = cli
                .pos
                .get(2)
                .ok_or_else(|| anyhow!("usage: popvpn-cli update verify <file> [--signature B64 | --appcast FILE]"))?;
            let data = std::fs::read(&file).with_context(|| format!("read {}", file))?;
            let sha = crypto::sha256_hex(&data);
            let mut sig = cli.get("--signature").unwrap_or_default();
            let mut matched_item: Option<lifecycle::AppcastItem> = None;
            if sig.is_empty() {
                let items = load_appcast_items(cli)?;
                // Prefer item matching file size and/or appcast ?sha= prefix, then arch/version.
                let arch = cli.get("--arch");
                let ver = cli.get("--version");
                let mut best: Option<lifecycle::AppcastItem> = None;
                for it in &items {
                    if let Some(a) = &arch {
                        if !lifecycle::is_compatible_for_architecture(it, a) {
                            continue;
                        }
                    }
                    if let Some(v) = &ver {
                        if it.display_version() != v && it.short_version != *v && it.version != *v {
                            continue;
                        }
                    }
                    let len_match = it.file_length == data.len() as i64;
                    let sha_match = it
                        .download_url
                        .split_once("sha=")
                        .map(|(_, s)| s.split('&').next().unwrap_or("").trim())
                        .map(|s| !s.is_empty() && sha.starts_with(s))
                        .unwrap_or(false);
                    let score = (len_match as u8) * 2 + (sha_match as u8) * 4;
                    if score > 0 {
                        let cur_score = best
                            .as_ref()
                            .map(|b| {
                                let bl = b.file_length == data.len() as i64;
                                let bs = b
                                    .download_url
                                    .split_once("sha=")
                                    .map(|(_, s)| s.split('&').next().unwrap_or("").trim())
                                    .map(|s| !s.is_empty() && sha.starts_with(s))
                                    .unwrap_or(false);
                                (bl as u8) * 2 + (bs as u8) * 4
                            })
                            .unwrap_or(0);
                        if best.is_none() || score > cur_score {
                            best = Some(it.clone());
                        }
                    }
                }
                if let Some(it) = best {
                    if it.ed25519_signature.trim().is_empty() {
                        bail!("Update rejected: Missing mandatory Ed25519 signature in appcast.");
                    }
                    sig = it.ed25519_signature.clone();
                    matched_item = Some(it);
                } else {
                    bail!("no appcast item matched file (pass --signature B64 explicitly)");
                }
            }
            let pk = config::sparkle_public_key();
            let res = lifecycle::verify_file_signature(&pk, &data, &sig);
            let verified = res.is_ok();
            let err_str = res.as_ref().err().map(|e| e.to_string());
            let url_sha_match = matched_item
                .as_ref()
                .and_then(|it| {
                    it.download_url
                        .split_once("sha=")
                        .map(|(_, s)| s.split('&').next().unwrap_or("").trim().to_string())
                })
                .map(|s| !s.is_empty() && sha.starts_with(&s));
            let out = json!({
                "ok": verified,
                "verified": verified,
                "file": file,
                "size": data.len(),
                "sha256": sha,
                "signature_present": !sig.is_empty(),
                "error": err_str,
                "appcast_url_sha_match": url_sha_match,
                "item": matched_item.as_ref().map(|it| json!({
                    "title": it.title, "version": it.version, "short_version": it.short_version,
                    "os": it.operating_system, "arch": it.architecture, "download_url": it.download_url,
                    "file_length": it.file_length
                })),
            });
            if cli.json() {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else if verified {
                println!("OK: Ed25519 signature verified (Sparkle key, {} bytes, sha256 {})", data.len(), sha);
                if let Some(m) = &matched_item {
                    println!("  matched appcast item: {} ({} / {})", m.title, m.operating_system, m.architecture);
                }
                if let Some(true) = url_sha_match {
                    println!("  appcast ?sha= prefix matches file sha256");
                }
            } else {
                println!("FAILED: {}", err_str.clone().unwrap_or_default());
            }
            res?;
        }
        other => bail!("unknown update action '{}' (check|verify)", other),
    }
    Ok(())
}

fn cmd_sessions(cli: &Cli) -> Result<()> {
    let action = cli.pos.get(1).map(|s| s.as_str()).unwrap_or("list");
    let mut client = ApiClient::new(cli.api_config())?;
    match action {
        "list" | "ls" => {
            let list = client.sessions().map_err(|e| anyhow!("sessions failed: {}", e))?;
            if cli.json() {
                println!("{}", serde_json::to_string_pretty(&list)?);
            } else {
                println!("sessions: {}", list.len());
                for s in &list {
                    println!(
                        "  id={:<8} device={:<24} platform={:<8} current={} last_used={}",
                        s.id,
                        s.device_name.clone().unwrap_or_default(),
                        s.platform.clone().unwrap_or_default(),
                        s.is_current.unwrap_or(false),
                        s.last_used_at.clone().unwrap_or_default()
                    );
                }
            }
        }
        "revoke" => {
            let id = cli
                .pos
                .get(2)
                .cloned()
                .or_else(|| cli.get("--session"))
                .and_then(|s| s.parse::<i64>().ok())
                .ok_or_else(|| anyhow!("usage: popvpn-cli sessions revoke <id>"))?;
            client.revoke_session(id).map_err(|e| anyhow!("revoke failed: {}", e))?;
            if cli.json() {
                println!("{}", serde_json::to_string_pretty(&json!({"ok": true, "revoked": id}))?);
            } else {
                println!("session {} revoked", id);
            }
        }
        other => bail!("unknown sessions action '{}' (list|revoke)", other),
    }
    Ok(())
}

fn cmd_account(cli: &Cli) -> Result<()> {
    let action = if cli.cmd() == Some("entitlements") {
        "entitlements"
    } else {
        cli.pos.get(1).map(|s| s.as_str()).unwrap_or("show")
    };
    let mut client = ApiClient::new(cli.api_config())?;
    match action {
        "change-password" | "password" => {
            let newpw = cli
                .get("--password")
                .or_else(|| cli.pos.get(2).cloned())
                .ok_or_else(|| anyhow!("usage: account change-password --password NEW [--current-password OLD] [--password-confirmation NEW]"))?;
            if newpw.chars().count() < 8 {
                bail!("password must be at least 8 characters (official AccountSecurityView rule)");
            }
            let confirm = cli
                .get("--password-confirmation")
                .unwrap_or_else(|| newpw.clone());
            if confirm != newpw {
                bail!("password and password_confirmation do not match");
            }
            client
                .change_password(cli.get("--current-password").as_deref(), &newpw, &confirm)
                .map_err(|e| anyhow!("change-password failed: {}", e))?;
            if cli.json() {
                println!("{}", serde_json::to_string_pretty(&json!({"ok": true, "changed": true}))?);
            } else {
                println!("password changed");
            }
            return Ok(());
        }
        "delete" => {
            let confirm = cli.get("--confirm").unwrap_or_default();
            if confirm != "delete" {
                bail!("account delete requires --confirm delete (official guard)");
            }
            let acct_num = cli
                .get("--account-number")
                .or_else(|| cli.get("--email"))
                .or_else(|| cli.pos.get(2).cloned())
                .or_else(|| client.store.get_string("pop.auth.account_number"))
                .ok_or_else(|| anyhow!("missing account_number (pass --account-number)"))?;
            client
                .delete_account(&acct_num)
                .map_err(|e| anyhow!("delete account failed: {}", e))?;
            client.store.clear_session();
            if cli.json() {
                println!("{}", serde_json::to_string_pretty(&json!({"ok": true, "deleted": true}))?);
            } else {
                println!("account deleted (local session cleared)");
            }
            return Ok(());
        }
        "update-email" | "email" => {
            let email = cli
                .get("--email")
                .or_else(|| cli.pos.get(2).cloned())
                .ok_or_else(|| anyhow!("usage: account update-email <email> [--current-password PW]"))?;
            let v = client
                .update_email(&email, cli.get("--current-password").as_deref())
                .map_err(|e| anyhow!("update-email failed: {}", e))?;
            if cli.json() {
                println!("{}", serde_json::to_string_pretty(&json!({"ok": true, "account": v}))?);
            } else {
                println!("email update requested: {}", email);
            }
            return Ok(());
        }
        "subscription" | "sub" => {
            let v = client
                .active_subscription()
                .map_err(|e| anyhow!("subscription/active failed: {}", e))?;
            if cli.json() {
                println!("{}", serde_json::to_string_pretty(&json!({"ok": true, "active_subscription": v}))?);
            } else {
                println!("active subscription: {}", serde_json::to_string_pretty(&v)?);
            }
            return Ok(());
        }
        "entitlements" | "entitlement" => {
            let ent = client
                .check_entitlements()
                .map_err(|e| anyhow!("entitlements failed: {}", e))?;
            let eligible = api::is_windows_eligible(&ent);
            if cli.json() {
                println!("{}", serde_json::to_string_pretty(&json!({"ok": true, "entitlements": ent, "is_windows_eligible": eligible}))?);
            } else {
                println!("is_windows_eligible={} is_active={:?} is_premium={:?} may_connect={:?} tier={:?} plan={:?}",
                    eligible, ent.is_active, ent.is_premium, ent.may_connect, ent.tier, ent.plan_name);
                println!("allowed_platforms={:?} expires_at={:?}", ent.allowed_platforms, ent.expires_at);
            }
            return Ok(());
        }
        _ => {}
    }

    // default: show account (+ optional --entitlements)
    let acct = client.account().map_err(|e| anyhow!("account failed: {}", e))?;
    let mut out = json!({"ok": true, "account": acct});
    if cli.has("--entitlements") || action == "show-entitlements" {
        let ent = client.check_entitlements().map_err(|e| anyhow!("entitlements failed: {}", e))?;
        let eligible = api::is_windows_eligible(&ent);
        out["entitlements"] = serde_json::to_value(&ent)?;
        out["is_windows_eligible"] = json!(eligible);
    }
    if cli.json() {
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        let a = &out["account"];
        println!(
            "account_number={:?} email={:?} verified={:?} subscription={:?} expires={:?}",
            a.get("account_number"), a.get("email"), a.get("is_email_verified"),
            a.get("has_active_subscription"), a.get("subscription_expires_at")
        );
        if let Some(sub) = a.get("active_subscription") {
            if !sub.is_null() {
                println!("active_subscription: {}", sub);
            }
        }
        if let Some(e) = out.get("entitlements") {
            println!("entitlements: {}", e);
        }
        if let Some(el) = out.get("is_windows_eligible") {
            println!("is_windows_eligible={}", el);
        }
        println!("raw: {}", serde_json::to_string_pretty(a)?);
    }
    Ok(())
}

fn cmd_otp(cli: &Cli) -> Result<()> {
    let action = cli.pos.get(1).map(|s| s.as_str()).unwrap_or("send");
    let mut client = ApiClient::new(cli.api_config())?;
    let login = cli
        .get("--login")
        .or_else(|| cli.get("--email"))
        .or_else(|| cli.get("--account-number"))
        .or_else(|| cli.pos.get(2).cloned())
        .or_else(|| std::env::var("POPVPN_EMAIL").ok().filter(|s| !s.is_empty()))
        .ok_or_else(|| anyhow!("missing login: otp send <login> | otp verify <login> <code>"))?;
    match action {
        "send" | "request" => {
            let r = client
                .otp_send(&login)
                .map_err(|e| anyhow!("otp/send failed: {}", e))?;
            if cli.json() {
                println!("{}", serde_json::to_string_pretty(&json!({"ok": true, "otp_sent": true, "login": login, "response": r}))?);
            } else {
                let masked = r
                    .masked_email
                    .clone()
                    .or_else(|| r.email_masked.clone())
                    .or_else(|| r.masked_login.clone())
                    .or_else(|| r.extra.get("email_masked").and_then(|v| v.as_str()).map(String::from))
                    .unwrap_or_default();
                println!("OTP sent to {:?} (login={})", masked, login);
            }
        }
        "verify" | "login" => {
            let code = cli
                .get("--code")
                .or_else(|| cli.pos.get(3).cloned())
                .ok_or_else(|| anyhow!("usage: popvpn-cli otp verify <login> <code>"))?;
            let device_name = cli.get("--device-name").unwrap_or_else(api::default_device_name);
            let auth = client
                .otp_verify(&login, &code, &device_name)
                .map_err(|e| anyhow!("otp/verify failed: {}", e))?;
            if cli.json() {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": true,
                        "logged_in": !auth.token.is_empty(),
                        "account_number": if auth.account_number.is_empty() { Value::Null } else { json!(auth.account_number) },
                        "token_last6": last6(&auth.token),
                        "refresh_token_last6": auth.refresh_token.as_deref().map(last6),
                        "has_active_subscription": auth.has_active_subscription,
                    }))?
                );
            } else {
                println!(
                    "OTP verify OK: account_number={} token={} active_subscription={:?}",
                    if auth.account_number.is_empty() { "<none>" } else { &auth.account_number },
                    mask(&auth.token),
                    auth.has_active_subscription
                );
            }
        }
        other => bail!("unknown otp action '{}' (send|verify)", other),
    }
    Ok(())
}

fn cmd_evict_login(cli: &Cli) -> Result<()> {
    let mut client = ApiClient::new(cli.api_config())?;
    let kickout = cli
        .get("--kickout-token")
        .or_else(|| cli.pos.get(1).cloned())
        .ok_or_else(|| anyhow!("usage: popvpn-cli evict-login <kickout_token> <evict_session_id>"))?;
    let session_id = cli
        .get("--evict-session")
        .or_else(|| cli.pos.get(2).cloned())
        .and_then(|s| s.parse::<i64>().ok())
        .ok_or_else(|| anyhow!("usage: popvpn-cli evict-login <kickout_token> <evict_session_id>"))?;
    let device_name = cli.get("--device-name").unwrap_or_else(api::default_device_name);
    let auth = client
        .evict_and_login(&kickout, session_id, &device_name)
        .map_err(|e| anyhow!("evict-and-login failed: {}", e))?;
    if cli.json() {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "logged_in": !auth.token.is_empty(),
                "evicted_session": session_id,
                "account_number": if auth.account_number.is_empty() { Value::Null } else { json!(auth.account_number) },
                "token_last6": last6(&auth.token),
                "has_active_subscription": auth.has_active_subscription,
            }))?
        );
    } else {
        println!(
            "evict-and-login OK (evicted session {}): account_number={} token={}",
            session_id,
            if auth.account_number.is_empty() { "<none>" } else { &auth.account_number },
            mask(&auth.token)
        );
    }
    Ok(())
}

fn cmd_register(cli: &Cli) -> Result<()> {
    let mut client = ApiClient::new(cli.api_config())?;
    let body: Value = if let Some(b) = cli.get("--body") {
        serde_json::from_str(&b).context("parse --body JSON")?
    } else if let Some(f) = cli.get("--config-file").or_else(|| cli.pos.get(1).cloned()) {
        let raw = std::fs::read_to_string(&f).with_context(|| format!("read {}", f))?;
        serde_json::from_str(&raw).context("parse register body JSON file")?
    } else {
        let login = cli
            .get("--login")
            .or_else(|| cli.get("--email"))
            .or_else(|| cli.get("--account-number"))
            .ok_or_else(|| anyhow!("usage: register --body JSON | --login EMAIL --password PW"))?;
        let pw = cli
            .get("--password")
            .ok_or_else(|| anyhow!("register requires --password or --body JSON"))?;
        let device_id = client.store.get_or_create_device_id()?;
        let device_name = cli.get("--device-name").unwrap_or_else(api::default_device_name);
        json!({
            "login": login,
            "email": login,
            "account_number": login,
            "password": pw,
            "device_id": device_id,
            "device_name": device_name,
            "platform": "windows"
        })
    };
    let v = client
        .register(&body)
        .map_err(|e| anyhow!("register failed: {}", e))?;
    if cli.json() {
        println!("{}", serde_json::to_string_pretty(&json!({"ok": true, "data": v}))?);
    } else {
        println!("register OK: {}", serde_json::to_string_pretty(&v)?);
    }
    Ok(())
}

fn cmd_probe(cli: &Cli) -> Result<()> {
    let host = cli
        .get("--host")
        .or_else(|| cli.pos.get(1).cloned())
        .ok_or_else(|| anyhow!("usage: popvpn-cli probe <host> <port> [--sni NAME] [--timeout MS]"))?;
    let port: u16 = cli
        .get("--port")
        .or_else(|| cli.pos.get(2).cloned())
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| anyhow!("missing/invalid port"))?;
    let timeout = cli
        .get("--timeout")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(preflight::DEFAULT_PREFLIGHT_TIMEOUT_MS);
    let ep = preflight::PreflightEndpoint::new(&host, port, cli.get("--sni").as_deref());
    let res = preflight::probe_endpoint_detailed(&ep, timeout);
    if cli.json() {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "host": ep.host, "port": ep.port, "sni": ep.tls_sni,
                "result": res.as_str(), "reachable": res == preflight::PreflightProbeResult::Reachable
            }))?
        );
    } else {
        println!(
            "preflight probe {}:{} sni={} => {}",
            ep.host, ep.port, ep.tls_sni, res.as_str()
        );
    }
    Ok(())
}

fn cmd_caches(cli: &Cli) -> Result<()> {
    let action = cli.pos.get(1).map(|s| s.as_str()).unwrap_or("show");
    let store = open_store(cli)?;
    match action {
        "show" | "list" => {
            let hist = health::ConnectionHistory::load(&store);
            let ping = health::PingCache::load(&store);
            let hc = health::HealthCache::load(&store);
            let prefs = config::TransportPreferenceState::load(&store);
            let sig = health::load_network_sig(&store);
            if cli.json() {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": true,
                        "connection_history": hist,
                        "ping_cache": ping,
                        "health_cache": hc,
                        "network_sig": sig,
                        "transport_prefs": prefs,
                        "network_key": config::detect_network_key(),
                        "local_sig": health::local_network_signature(),
                    }))?
                );
            } else {
                println!("connection_history: last_good={:?} records={}", hist.last_good_id(), hist.records.len());
                for (id, r) in &hist.records {
                    println!("  node={} failures={} last_fail={} cooling={}", id, r.consecutive_failures, r.last_failure_at_unix, hist.is_cooling_down(*id, api::unix_now()));
                }
                println!("ping_cache: updated_at={} sig={:?} locations={} servers={} dead={:?}", ping.updated_at_unix, ping.network_signature, ping.location_latencies.len(), ping.server_latencies.len(), ping.dead_server_ids);
                println!("health_cache: updated_at={} servers={} sig={:?}", hc.updated_at_unix, hc.servers.len(), hc.network_signature);
                println!("network_sig={:?} local_sig={:?} network_key={}", sig, health::local_network_signature(), config::detect_network_key());
            }
        }
        "clear" => {
            let _ = store.delete(health::CONN_HISTORY_KEY);
            let _ = store.delete(health::PING_CACHE_KEY);
            let _ = store.delete(health::HEALTH_CACHE_KEY);
            let _ = store.delete(health::NETWORK_SIG_KEY);
            let _ = store.delete(config::TRANSPORT_PREF_STORE_KEY);
            if cli.json() {
                println!("{}", serde_json::to_string_pretty(&json!({"ok": true, "cleared": true}))?);
            } else {
                println!("caches cleared (conn history, ping, health, network sig, transport prefs)");
            }
        }
        other => bail!("unknown caches action '{}' (show|clear)", other),
    }
    Ok(())
}

fn cmd_stats(cli: &Cli) -> Result<()> {
    let store = open_store(cli)?;
    let path = store.dir().join("stats.json");
    if cli.has("--once") || !cli.has("--watch") {
        let raw = std::fs::read_to_string(&path).unwrap_or_else(|_| "{}".into());
        let v: Value = serde_json::from_str(&raw).unwrap_or_else(|_| json!({}));
        if cli.json() {
            println!("{}", serde_json::to_string_pretty(&v)?);
        } else {
            println!("stats: {}", raw);
        }
        return Ok(());
    }
    let iface = cli.get("--iface").unwrap_or_else(|| "popvpn0".into());
    let mut prev = (0u64, 0u64);
    let mut prev_t = None;
    let since = std::time::Instant::now();
    loop {
        if let Some(s) = watchdog::write_stats_file(store.dir(), &iface, &mut prev, &mut prev_t, since) {
            println!("{}", serde_json::to_string(&s)?);
        }
        std::thread::sleep(std::time::Duration::from_millis(watchdog::STATS_INTERVAL_MS));
    }
}

fn cmd_dns(cli: &Cli) -> Result<()> {
    let action = cli.pos.get(1).map(|s| s.as_str()).unwrap_or("show");
    let (settings, store) = load_settings(cli)?;
    let mut targets = dns::DnsTargets::new(store.dir(), &settings.tun_interface);
    targets.dry_run = cli.has("--dns-dry-run") || cli.has("--dry-run");
    let mode = match cli.get("--dns-mode") {
        Some(m) => dns::DnsMode::parse(&m),
        None => dns::DnsMode::Auto,
    };
    match action {
        "show" | "status" => {
            let marker = std::fs::read_to_string(targets.marker_path()).unwrap_or_default();
            let resolv = std::fs::read_to_string(&targets.resolv_conf).unwrap_or_default();
            if cli.json() {
                println!("{}", serde_json::to_string_pretty(&json!({
                    "resolv_conf": targets.resolv_conf.display().to_string(),
                    "detected_mode": dns::detect_mode(mode, &targets).as_str(),
                    "marker": marker,
                    "marker_present": targets.marker_path().exists(),
                    "backup_present": targets.backup_path().exists(),
                    "resolv_conf_content": resolv,
                }))?);
            } else {
                println!("detected_mode={} marker_present={} backup_present={}", dns::detect_mode(mode, &targets).as_str(), targets.marker_path().exists(), targets.backup_path().exists());
                println!("resolv.conf:\n{}", resolv);
            }
        }
        "apply" => {
            let dc = config::resolve_doh_config(&settings.doh_primary, &settings.doh_secondary);
            let ips: Vec<String> = if let Some(list) = cli.get("--dns-ips") {
                list.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
            } else {
                vec![dc.ip1, dc.ip2]
            };
            let out = dns::apply_dns(&targets, mode, &ips)?;
            if cli.json() {
                println!("{}", serde_json::to_string_pretty(&json!({"ok": true, "mode": out.mode, "servers": out.servers, "actions": out.actions, "backup": out.backup.map(|p| p.display().to_string())}))?);
            } else {
                println!("dns applied mode={} servers={}", out.mode, out.servers.join(","));
                for a in &out.actions { println!("  {}", a); }
            }
        }
        "restore" => {
            let actions = dns::restore_dns(&targets)?;
            if cli.json() {
                println!("{}", serde_json::to_string_pretty(&json!({"ok": true, "actions": actions}))?);
            } else {
                println!("dns restored ({} actions)", actions.len());
                for a in &actions { println!("  {}", a); }
            }
        }
        other => bail!("unknown dns action '{}' (show|apply|restore)", other),
    }
    Ok(())
}

fn cmd_heartbeat(cli: &Cli) -> Result<()> {
    let mut client = ApiClient::new(cli.api_config())?;
    let count: u64 = if let Some(c) = cli.get("--count").and_then(|s| s.parse::<u64>().ok()) {
        c
    } else if cli.has("--once") {
        1
    } else {
        0 // infinite
    };
    let interval: u64 = cli
        .get("--heartbeat-interval")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(lifecycle::HEARTBEAT_INTERVAL_SECS)
        .max(1);
    let mut results = Vec::new();
    let mut i: u64 = 0;
    loop {
        if count > 0 && i >= count {
            break;
        }
        if i > 0 {
            std::thread::sleep(std::time::Duration::from_secs(interval));
        }
        match client.tunnel_heartbeat() {
            Ok(()) => {
                results.push(json!({"attempt": i + 1, "ok": true}));
                if !cli.json() {
                    println!("heartbeat {} ok", i + 1);
                }
                lifecycle::append_diag_log(client.store.dir(), "heartbeat ok (manual)");
            }
            Err(e) => {
                results.push(json!({"attempt": i + 1, "ok": false, "status": e.status, "message": e.message}));
                if !cli.json() {
                    println!("heartbeat {} error: {}", i + 1, e);
                }
                lifecycle::append_diag_log(client.store.dir(), &format!("heartbeat error (manual): {}", e));
                let m = e.message.to_lowercase();
                if e.status == Some(401) {
                    if !m.contains("session_revoked") && !m.contains("session_required") && !m.contains("unauthenticated") {
                        let _ = client.logout();
                    }
                    break;
                }
                if count == 1 || cli.has("--once") {
                    break;
                }
            }
        }
        i += 1;
    }
    if cli.json() {
        println!("{}", serde_json::to_string_pretty(&json!({"ok": true, "results": results}))?);
    }
    Ok(())
}

fn cmd_feedback(cli: &Cli) -> Result<()> {
    let mut client = ApiClient::new(cli.api_config())?;
    let node_id = cli
        .get("--node-id")
        .or_else(|| cli.get("--node"))
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);
    let req = V2ConnectFeedbackRequest {
        node_id,
        transport_key: cli.get("--transport-key").unwrap_or_default(),
        outcome: cli.get("--outcome").unwrap_or_else(|| "ok".into()),
        duration_ms: cli.get("--duration-ms").and_then(|s| s.parse::<i64>().ok()),
        stage: cli.get("--stage").unwrap_or_else(|| "connect".into()),
        origin_country: cli.get("--origin-country"),
        dispatch_token: cli.get("--dispatch-token").unwrap_or_default(),
        session_duration_sec: cli.get("--session-duration").and_then(|s| s.parse::<i64>().ok()),
        failover_depth: cli.get("--failover-depth").and_then(|s| s.parse::<i64>().ok()),
    };
    client.send_connect_feedback(&req).map_err(|e| anyhow!("feedback failed: {}", e))?;
    if cli.json() {
        println!("{}", serde_json::to_string_pretty(&json!({"ok": true, "sent": req}))?);
    } else {
        println!("connect feedback sent (node={} outcome={} stage={})", node_id, req.outcome, req.stage);
    }
    Ok(())
}

fn cmd_tunnel_action(cli: &Cli, action: &str) -> Result<()> {
    let mut client = ApiClient::new(cli.api_config())?;
    if action == "connect" {
        let node = cli
            .get("--node-id")
            .or_else(|| cli.get("--node"))
            .and_then(|s| s.parse::<i64>().ok());
        let proto = cli.get("--protocol");
        client
            .tunnel_connect(node, proto.as_deref())
            .map_err(|e| anyhow!("tunnel/connect failed: {}", e))?;
        if cli.json() {
            println!("{}", serde_json::to_string_pretty(&json!({"ok": true, "tunnel_connect": true, "node_id": node, "protocol_name": proto}))?);
        } else {
            println!("tunnel/connect ok (node={:?} protocol={:?})", node, proto);
        }
    } else {
        let reason = cli.get("--reason").unwrap_or_else(|| "user_action".into());
        let dur = cli.get("--duration").and_then(|s| s.parse::<i64>().ok());
        client
            .tunnel_disconnect(&reason, dur)
            .map_err(|e| anyhow!("tunnel/disconnect failed: {}", e))?;
        if cli.json() {
            println!("{}", serde_json::to_string_pretty(&json!({"ok": true, "tunnel_disconnect": true, "reason": reason, "duration_seconds": dur}))?);
        } else {
            println!("tunnel/disconnect ok (reason={} duration={:?})", reason, dur);
        }
    }
    Ok(())
}

fn cmd_tunnel(cli: &Cli) -> Result<()> {
    let action = cli.pos.get(1).map(|s| s.as_str()).unwrap_or("connect");
    let mut client = ApiClient::new(cli.api_config())?;
    match action {
        "connect" => {
            let node = cli
                .get("--node-id")
                .or_else(|| cli.get("--node"))
                .and_then(|s| s.parse::<i64>().ok());
            let proto = cli.get("--protocol");
            client
                .tunnel_connect(node, proto.as_deref())
                .map_err(|e| anyhow!("tunnel/connect failed: {}", e))?;
            if cli.json() {
                println!("{}", serde_json::to_string_pretty(&json!({"ok": true, "tunnel_connect": true, "node_id": node, "protocol_name": proto}))?);
            } else {
                println!("tunnel/connect ok (node={:?} protocol={:?})", node, proto);
            }
        }
        "disconnect" => {
            let reason = cli.get("--reason").unwrap_or_else(|| "user_action".into());
            let dur = cli.get("--duration").and_then(|s| s.parse::<i64>().ok());
            client
                .tunnel_disconnect(&reason, dur)
                .map_err(|e| anyhow!("tunnel/disconnect failed: {}", e))?;
            if cli.json() {
                println!("{}", serde_json::to_string_pretty(&json!({"ok": true, "tunnel_disconnect": true, "reason": reason, "duration_seconds": dur}))?);
            } else {
                println!("tunnel/disconnect ok (reason={} duration={:?})", reason, dur);
            }
        }
        other => bail!("unknown tunnel action '{}' (connect|disconnect)", other),
    }
    Ok(())
}

fn cmd_diagnostics(cli: &Cli) -> Result<()> {
    let (settings, store) = load_settings(cli)?;
    let ver = cli
        .get("--app-version")
        .unwrap_or_else(|| constants::DEFAULT_APP_VERSION.to_string());
    let report = lifecycle::build_diagnostics_report(store.dir(), &settings, &ver)?;
    if let Some(out) = cli.get("--out") {
        std::fs::write(&out, &report).with_context(|| format!("write {}", out))?;
        if cli.json() {
            println!("{}", serde_json::to_string_pretty(&json!({"ok": true, "written": out, "bytes": report.len()}))?);
        } else {
            println!("diagnostics report written to {}", out);
        }
    } else if cli.json() {
        println!("{}", serde_json::to_string_pretty(&json!({"ok": true, "report": report}))?);
    } else {
        println!("{}", report);
    }
    Ok(())
}

fn cmd_killswitch(cli: &Cli) -> Result<()> {
    let action = cli.pos.get(1).map(|s| s.as_str()).unwrap_or("rules");
    let (mut settings, store) = load_settings(cli)?;
    apply_runtime_overrides(cli, &mut settings);
    let vpn_ip = cli.get("--vpn-ip");
    let vpn_port = cli.get("--vpn-port").and_then(|s| s.parse::<u16>().ok());
    let mut plan = killswitch::KillSwitchPlan::from_settings(&settings, vpn_ip, vpn_port);
    if cli.has("--allow-lan") {
        plan.allow_lan = true;
    }
    if cli.has("--no-allow-lan") {
        plan.allow_lan = false;
    }
    match action {
        "rules" | "print" => {
            plan.validate()?;
            if cli.json() {
                println!("{}", serde_json::to_string_pretty(&json!({"plan": plan, "ruleset": killswitch::render_nft_ruleset(&plan)}))?);
            } else {
                print!("{}", killswitch::render_nft_ruleset(&plan));
            }
        }
        "apply" => {
            plan.validate()?;
            let script = killswitch::apply(&plan)?;
            killswitch::record_active(store.dir(), &plan);
            lifecycle::append_diag_log(store.dir(), "killswitch apply (manual)");
            if cli.json() {
                println!("{}", serde_json::to_string_pretty(&json!({"ok": true, "applied": true, "plan": plan, "ruleset": script}))?);
            } else {
                println!("kill switch applied (nftables table inet {})", killswitch::NFT_TABLE);
                print!("{}", script);
            }
        }
        "restore" | "stop" => {
            killswitch::restore()?;
            killswitch::clear_active(store.dir());
            lifecycle::append_diag_log(store.dir(), "killswitch restore (manual)");
            if cli.json() {
                println!("{}", serde_json::to_string_pretty(&json!({"ok": true, "restored": true}))?);
            } else {
                println!("kill switch restored (table inet {} removed)", killswitch::NFT_TABLE);
            }
        }
        "status" => {
            let active = killswitch::is_active();
            let plan = killswitch::active_plan(store.dir());
            if cli.json() {
                println!("{}", serde_json::to_string_pretty(&json!({
                    "ok": true, "active": active, "nft_available": killswitch::nft_available(),
                    "is_root": killswitch::is_root(), "recorded_plan": plan
                }))?);
            } else {
                println!(
                    "kill_switch active={} nft_available={} root={} recorded_plan={}",
                    active, killswitch::nft_available(), killswitch::is_root(),
                    plan.map(|p| serde_json::to_string(&p).unwrap_or_default()).unwrap_or_else(|| "<none>".into())
                );
            }
        }
        other => bail!("unknown killswitch action '{}' (rules|apply|restore|status)", other),
    }
    Ok(())
}

/// SO_PEERCRED uid check: accept only same euid as server or root (0).
fn ipc_peer_uid_allowed(stream: &std::os::unix::net::UnixStream) -> (bool, u32) {
    use std::os::unix::io::AsRawFd;
    let mut cred: libc::ucred = libc::ucred { pid: 0, uid: u32::MAX, gid: u32::MAX };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let r = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if r != 0 {
        return (false, u32::MAX);
    }
    let euid = unsafe { libc::geteuid() };
    (cred.uid == 0 || cred.uid == euid, cred.uid)
}

fn ipc_socket_path(cli: &Cli) -> PathBuf {
    if let Some(p) = cli.get("--socket") {
        return PathBuf::from(p);
    }
    if let Ok(d) = std::env::var("XDG_RUNTIME_DIR") {
        if !d.trim().is_empty() {
            return PathBuf::from(d).join("popvpn").join("PopVPN_Control.sock");
        }
    }
    state_dir_of(cli).join("PopVPN_Control.sock")
}

fn ipc_status_payload(cli: &Cli) -> Value {
    let store = open_store(cli).ok();
    let pid = store
        .as_ref()
        .and_then(|s| s.get_string("pop.connect.pid"))
        .and_then(|p| p.parse::<u32>().ok());
    let alive = pid
        .map(|p| std::path::Path::new(&format!("/proc/{}", p)).exists())
        .unwrap_or(false);
    let state = if alive { 2 } else { 0 };
    let tk = store
        .as_ref()
        .and_then(|s| s.get_string("pop.connect.transport_key"))
        .unwrap_or_default();
    let node_id = store
        .as_ref()
        .and_then(|s| s.get_string("pop.connect.node_id"))
        .and_then(|p| p.parse::<i64>().ok())
        .unwrap_or(0);
    json!({
        "state": state,
        "error_message": null,
        "attempt_id": "",
        "active_transport_key": tk,
        "stage": if alive { "connected" } else { "disconnected" },
        "node_id": node_id,
        "network_epoch": 0,
        "probe_detail": "",
        "attempt_outcomes": []
    })
}

/// One IPC request line -> zero or one response line (PopVPN_Control line-JSON protocol:
/// {"type":"<Type>","payload":"<JSON string>"}).
fn ipc_handle_line(line: &str, cli: &Cli) -> Option<String> {
    let req: Value = serde_json::from_str(line.trim()).ok()?;
    let typ = req.get("type").and_then(|x| x.as_str()).unwrap_or("");
    let payload = req.get("payload").and_then(|x| x.as_str()).unwrap_or("{}");
    let inner: Value = serde_json::from_str(payload).unwrap_or_else(|_| json!({}));
    let respond = |t: &str, v: Value| -> String {
        json!({"type": t, "payload": serde_json::to_string(&v).unwrap_or_default()}).to_string()
    };
    match typ {
        "GetStatus" => Some(respond("StatusChanged", ipc_status_payload(cli))),
        "GetStats" => {
            let raw = std::fs::read_to_string(state_dir_of(cli).join("stats.json")).unwrap_or_default();
            let v: Value = serde_json::from_str(&raw).unwrap_or_else(|_| json!({}));
            Some(respond("StatsUpdated", v))
        }
        "GetDiagnosticsLogs" => {
            let all: Vec<String> = std::fs::read_to_string(state_dir_of(cli).join("diagnostics.log"))
                .map(|s| s.lines().map(|l| l.to_string()).collect())
                .unwrap_or_default();
            let lines: Vec<String> = if all.len() > 150 {
                all[all.len() - 150..].to_vec()
            } else {
                all
            };
            Some(respond("DiagnosticsLogs", json!({"lines": lines, "truncated_to_last": 150})))
        }
        "SetKillSwitch" => {
            let enabled = inner.get("enabled").and_then(|x| x.as_bool()).unwrap_or(true);
            if let Ok(store) = open_store(cli) {
                let cp = cli_config_path(cli);
                if let Ok(mut s) = Settings::load(&store, cp.as_deref()) {
                    s.kill_switch_enabled = enabled;
                    let _ = s.save(&store, cp.as_deref());
                }
            }
            Some(respond("StatusChanged", ipc_status_payload(cli)))
        }
        "SetAllowLan" => {
            let enabled = inner.get("enabled").and_then(|x| x.as_bool()).unwrap_or(true);
            if let Ok(store) = open_store(cli) {
                let cp = cli_config_path(cli);
                if let Ok(mut s) = Settings::load(&store, cp.as_deref()) {
                    s.allow_lan = enabled;
                    let _ = s.save(&store, cp.as_deref());
                }
            }
            Some(respond("StatusChanged", ipc_status_payload(cli)))
        }
        "StopTunnel" => {
            if let Ok(store) = open_store(cli) {
                if let Some(pid) = store.get_string("pop.connect.pid").and_then(|p| p.parse::<u32>().ok()) {
                    // Only kill if the pid still belongs to xray (stale pid safety).
                    let comm = std::fs::read_to_string(format!("/proc/{}/comm", pid))
                        .map(|s| s.trim().to_string())
                        .unwrap_or_default();
                    if comm == "xray" {
                        let _ = Command::new("kill").arg(pid.to_string()).status();
                    } else {
                        eprintln!("[ipc] StopTunnel: pid {} comm={:?} (not xray) -> not killing", pid, comm);
                    }
                }
                let _ = store.delete("pop.connect.pid");
            }
            Some(respond("StatusChanged", json!({
                "state": 0, "error_message": null, "attempt_id": "", "active_transport_key": "",
                "stage": "disconnected", "node_id": 0, "network_epoch": 0, "probe_detail": "", "attempt_outcomes": []
            })))
        }
        "StartTunnel" => {
            let cfg_json = inner.get("config_json").and_then(|x| x.as_str()).unwrap_or("");
            if cfg_json.is_empty() {
                return Some(respond("StatusChanged", json!({
                    "state": 4, "error_message": "config_json is empty", "attempt_id": "", "active_transport_key": "",
                    "stage": "failed", "node_id": 0, "network_epoch": 0, "probe_detail": "", "attempt_outcomes": []
                })));
            }
            // Validate config_json structurally before spawning anything.
            let cfg_val: Value = match serde_json::from_str(cfg_json) {
                Ok(v) => v,
                Err(e) => {
                    return Some(respond("StatusChanged", json!({
                        "state": 4, "error_message": format!("invalid config_json: {e}"), "attempt_id": "", "active_transport_key": "",
                        "stage": "failed", "node_id": 0, "network_epoch": 0, "probe_detail": "", "attempt_outcomes": []
                    })));
                }
            };
            let cfg_ok = cfg_val
                .as_object()
                .and_then(|o| o.get("outbounds"))
                .and_then(|x| x.as_array())
                .map(|a| !a.is_empty() && a.iter().all(|o| o.is_object()))
                .unwrap_or(false);
            if !cfg_ok {
                return Some(respond("StatusChanged", json!({
                    "state": 4, "error_message": "invalid config_json: missing or empty outbounds", "attempt_id": "", "active_transport_key": "",
                    "stage": "failed", "node_id": 0, "network_epoch": 0, "probe_detail": "", "attempt_outcomes": []
                })));
            }
            let store = open_store(cli).ok();
            let dir = state_dir_of(cli);
            let cfg_path = dir.join("xray-config.json");
            let _ = std::fs::write(&cfg_path, cfg_json);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600));
            }
            let xray = resolve_xray_path(cli).unwrap_or_else(|_| {
                std::env::var("POPVPN_XRAY")
                    .map(PathBuf::from)
                    .ok()
                    .filter(|p| p.exists())
                    .unwrap_or_else(|| PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".into()))
                        .join("engagements/popvpn/loot/data/tools/xray/xray"))
            });
            let spawned = Command::new(&xray).arg("run").arg("-c").arg(&cfg_path).spawn();
            let mut state = 1;
            let mut err: Option<String> = None;
            match spawned {
                Ok(child) => {
                    if let Some(st) = &store {
                        let _ = st.set_string("pop.connect.pid", &child.id().to_string());
                    }
                }
                Err(e) => {
                    state = 4;
                    err = Some(format!("spawn xray failed: {e}"));
                }
            }
            Some(respond("StatusChanged", json!({
                "state": state,
                "error_message": err,
                "attempt_id": inner.get("attempt_id").and_then(|x| x.as_str()).unwrap_or(""),
                "active_transport_key": inner.get("transport_key").and_then(|x| x.as_str()).unwrap_or(""),
                "stage": if state == 4 { "failed" } else { "connecting" },
                "node_id": inner.get("node_id").and_then(|x| x.as_i64()).unwrap_or(0),
                "network_epoch": 0,
                "probe_detail": "",
                "attempt_outcomes": []
            })))
        }
        "VerifyRoute" => Some(respond("StatusChanged", ipc_status_payload(cli))),
        _ => None,
    }
}

/// Minimal Linux equivalent of the Windows `PopVPN_Control` named-pipe IPC service:
/// Unix domain socket, one JSON line per message (same envelope).
fn cmd_ipc(cli: &Cli) -> Result<()> {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    let path = ipc_socket_path(cli);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).ok();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    if path.exists() {
        let _ = std::fs::remove_file(&path);
    }
    let listener = UnixListener::bind(&path).with_context(|| format!("bind {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    println!("PopVPN_Control IPC listening on unix:{}", path.display());
    loop {
        let (stream, _) = match listener.accept() {
            Ok(x) => x,
            Err(e) => {
                eprintln!("[ipc] accept error: {}", e);
                continue;
            }
        };
        let (allowed, peer_uid) = ipc_peer_uid_allowed(&stream);
        if !allowed {
            eprintln!("[ipc] rejected client uid={} (euid={})", peer_uid, unsafe { libc::geteuid() });
            continue;
        }
        let reader = BufReader::new(stream.try_clone()?);
        let mut writer = stream;
        for line in reader.lines() {
            let line = match line {
                Ok(l) => l,
                Err(_) => break,
            };
            if line.trim().is_empty() {
                continue;
            }
            if let Some(resp) = ipc_handle_line(&line, cli) {
                let _ = writeln!(writer, "{}", resp);
                let _ = writer.flush();
            }
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cli = Cli::parse(args);
    // Global --version only when bare (no subcommand); `update check --version X` is a value.
    if cli.cmd() == Some("version")
        || (cli.pos.is_empty() && cli.has("--version") && !cli.has("--help"))
    {
        println!("popvpn-cli {} (PopVPN protocol {}, HMAC_KEY last6={})", env!("CARGO_PKG_VERSION"), constants::DEFAULT_APP_VERSION, last6(constants::HMAC_KEY_HEX));
        return;
    }
    if cli.pos.is_empty() || cli.has("--help") || cli.cmd() == Some("help") {
        print_help();
        return;
    }
    let res: Result<()> = match cli.cmd().unwrap() {
        "login" => cmd_login(&cli),
        "otp" => cmd_otp(&cli),
        "evict-login" | "evict-and-login" => cmd_evict_login(&cli),
        "register" => cmd_register(&cli),
        "servers" => cmd_servers(&cli),
        "connect" => cmd_connect(&cli),
        "status" => cmd_status(&cli),
        "logout" => cmd_logout(&cli),
        "geo" => cmd_geo(&cli),
        "config" => cmd_config(&cli),
        "bootstrap" => cmd_bootstrap(&cli),
        "update" | "update-check" => cmd_update(&cli),
        "sessions" | "devices" => cmd_sessions(&cli),
        "account" => cmd_account(&cli),
        "entitlements" => cmd_account(&cli),
        "probe" => cmd_probe(&cli),
        "caches" => cmd_caches(&cli),
        "stats" => cmd_stats(&cli),
        "dns" => cmd_dns(&cli),
        "heartbeat" => cmd_heartbeat(&cli),
        "feedback" => cmd_feedback(&cli),
        "tunnel" | "tunnel-connect" | "tunnel-disconnect" => {
            if cli.cmd() == Some("tunnel-connect") {
                cmd_tunnel_action(&cli, "connect")
            } else if cli.cmd() == Some("tunnel-disconnect") {
                cmd_tunnel_action(&cli, "disconnect")
            } else {
                cmd_tunnel(&cli)
            }
        }
        "diagnostics" => cmd_diagnostics(&cli),
        "killswitch" => cmd_killswitch(&cli),
        "ipc-serve" | "ipc" => cmd_ipc(&cli),
        "decode-envelope" => cmd_decode_envelope(&cli),
        "pin-check" => cmd_pin_check(&cli),
        other => Err(anyhow!(
            "unknown command '{}' (try `popvpn-cli --help`)",
            other
        )),
    };
    if let Err(e) = res {
        eprintln!("error: {:#}", e);
        std::process::exit(1);
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_formatter_default_quiet_tun_and_partial_exit() {
        let exit = ExitInfo {
            ip: "151.245.213.121".into(),
            city: Some("Amsterdam".into()),
            country: Some("NL".into()),
            org: Some("DigitalOcean".into()),
        };
        let block = format_connect_summary(
            "NL",
            Some("Amsterdam"),
            "vless_reality",
            Some(2988),
            "SOCKS5 127.0.0.1:1080",
            Some(&exit),
            Some("/tmp/state/xray.log"),
            false,
        );
        assert_eq!(
            block,
            "✔ connected  NL · Amsterdam · vless_reality · node 2988\n  \
             proxy   SOCKS5 127.0.0.1:1080\n  \
             exit    151.245.213.121 (Amsterdam, NL — DigitalOcean)\n  \
             logs    /tmp/state/xray.log\n  \
             stop    Ctrl+C\n"
        );

        let quiet = format_connect_summary(
            "NL",
            Some("Amsterdam"),
            "vless_reality",
            Some(2988),
            "SOCKS5 127.0.0.1:1080",
            Some(&exit),
            Some("/tmp/state/xray.log"),
            true,
        );
        assert_eq!(
            quiet,
            "✔ connected  NL · Amsterdam · vless_reality · node 2988 · exit 151.245.213.121\n"
        );

        // TUN line, no exit line for non-live/partial, no logs line when absent.
        let tun = format_connect_summary(
            "NL",
            None,
            "vless_reality",
            Some(2963),
            "TUN popvpn0 (kill switch on, DNS resolved)",
            None,
            None,
            false,
        );
        assert!(tun.starts_with("✔ connected  NL · vless_reality · node 2963\n"));
        assert!(tun.contains("  proxy   TUN popvpn0 (kill switch on, DNS resolved)\n"));
        assert!(!tun.contains("  exit "));
        assert!(!tun.contains("  logs "));
        assert!(tun.ends_with("  stop    Ctrl+C\n"));

        // Partial exit info: ip only -> just ip, no parentheses.
        assert_eq!(format_exit_info(&ExitInfo { ip: "1.2.3.4".into(), ..Default::default() }), "1.2.3.4");
        // Duplicate place equal to location is not repeated.
        let dup = format_connect_summary("SG", Some("sg"), "vless_reality", None, "", None, None, true);
        assert_eq!(dup, "✔ connected  SG · vless_reality\n");
    }

    #[test]
    fn ipinfo_parser_handles_full_partial_and_garbage() {
        let full = parse_ipinfo(
            r#"{"ip":"151.245.213.121","city":"Amsterdam","country":"NL","org":"AS14061 DigitalOcean, LLC"}"#,
        )
        .unwrap();
        assert_eq!(full.ip, "151.245.213.121");
        assert_eq!(full.city.as_deref(), Some("Amsterdam"));
        assert_eq!(full.country.as_deref(), Some("NL"));
        assert_eq!(full.org.as_deref(), Some("AS14061 DigitalOcean, LLC"));
        assert_eq!(
            format_exit_info(&full),
            "151.245.213.121 (Amsterdam, NL — AS14061 DigitalOcean, LLC)"
        );
        let partial = parse_ipinfo(r#"{"ip":"203.0.113.9","city":"","country":null}"#).unwrap();
        assert_eq!(partial.ip, "203.0.113.9");
        assert_eq!(partial.city, None);
        assert_eq!(format_exit_info(&partial), "203.0.113.9");
        assert!(parse_ipinfo("not json").is_none());
        assert!(parse_ipinfo(r#"{"city":"x"}"#).is_none());
    }

    #[test]
    fn cli_parses_quiet_and_verbose_modes() {
        let def = Cli::parse(vec!["connect".into(), "--location".into(), "NL".into()]);
        assert_eq!(def.output_mode(), OutputMode::Default);
        let q = Cli::parse(vec![
            "connect".into(),
            "--quiet".into(),
            "--socks".into(),
            "127.0.0.1:1085".into(),
            "--location".into(),
            "NL".into(),
            "--protocol".into(),
            "vless_reality".into(),
        ]);
        assert_eq!(q.output_mode(), OutputMode::Quiet);
        assert!(q.has("--quiet"));
        assert_eq!(q.get("--socks").as_deref(), Some("127.0.0.1:1085"));
        let q2 = Cli::parse(vec!["-q".into(), "connect".into()]);
        assert_eq!(q2.output_mode(), OutputMode::Quiet);
        let v = Cli::parse(vec!["connect".into(), "--verbose".into(), "--quiet".into()]);
        assert_eq!(v.output_mode(), OutputMode::Verbose);
        let v2 = Cli::parse(vec!["connect".into(), "-v".into()]);
        assert_eq!(v2.output_mode(), OutputMode::Verbose);
    }

    #[test]
    fn log_redirect_truncates_and_captures_stdout_and_stderr() {
        let dir = std::env::temp_dir().join(format!("popvpn-w7-logtest-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("xray.log");
        std::fs::write(&log, "stale-line\n").unwrap();
        let mut cmd = Command::new("sh");
        cmd.arg("-c").arg("echo out-line; echo err-line >&2");
        apply_log_redirect(&mut cmd, &log, true).unwrap();
        let st = cmd.status().unwrap();
        assert!(st.success());
        let body = std::fs::read_to_string(&log).unwrap();
        assert!(body.contains("out-line"), "{}", body);
        assert!(body.contains("err-line"), "{}", body);
        assert!(!body.contains("stale-line"), "{}", body);
        // Created with 0600 (not umask-dependent 0644).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&log).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sanitize_display_strips_ansi_controls_and_newlines() {
        assert_eq!(sanitize_display("Amster\x1b[31mdam\x1b[0m"), "Amsterdam");
        assert_eq!(sanitize_display("NL\nINJECT\t\x07x"), "NLINJECTx");
        assert_eq!(sanitize_display("a\x1b]52;c;b64\x07b"), "ab");
        assert_eq!(sanitize_display("  \x1b[2J \x00\x7f"), "");
        assert_eq!(sanitize_display("\x1b[38;5;196mRed\x1b[0m"), "Red");
        let long = "x".repeat(200);
        assert_eq!(sanitize_display(&long).chars().count(), DISPLAY_MAX_CHARS);
        // Server-controlled summary fields are sanitized before printing.
        let block = format_connect_summary(
            "NL\n",
            Some("Ams\x1b[31mterdam\x1b[0m"),
            "vless\x1b]0;x\x07_reality",
            Some(1),
            "",
            Some(&ExitInfo {
                ip: "203.0.113.9".into(),
                city: Some("City\nEvil".into()),
                country: Some("NL".into()),
                org: Some("AS\x1b[1m1".into()),
            }),
            None,
            false,
        );
        assert!(!block.contains('\x1b'), "{:?}", block);
        assert!(!block.contains('\x07'), "{:?}", block);
        assert_eq!(block.lines().count(), 3, "{:?}", block);
        assert!(block.starts_with("✔ connected  NL · Amsterdam · vless_reality · node 1\n"));
    }

    #[test]
    fn ip_validation_rejects_html_and_garbage() {
        // ipinfo json path: ip must parse as IpAddr
        assert!(parse_ipinfo(r#"{"ip":"<html>oops</html>","city":"X"}"#).is_none());
        assert!(parse_ipinfo(r#"{"ip":"not-an-ip"}"#).is_none());
        assert!(parse_ipinfo(r#"{"ip":"<html>\n1.2.3.4"}"#).is_none());
        let j = serde_json::json!({
            "ip": "203.0.113.9",
            "city": "Ams\u{1b}[31m",
            "org": "X\nY"
        })
        .to_string();
        let ok = parse_ipinfo(&j).unwrap();
        assert_eq!(ok.ip, "203.0.113.9");
        assert_eq!(ok.city.as_deref(), Some("Ams"));
        assert_eq!(ok.org.as_deref(), Some("XY"));
        // /ip text fallback: accept only a line that parses as an IP.
        assert_eq!(parse_ip_line("198.51.100.7\n").as_deref(), Some("198.51.100.7"));
        assert_eq!(parse_ip_line("2001:db8::1").as_deref(), Some("2001:db8::1"));
        assert!(parse_ip_line("<html><body>error</body></html>").is_none());
        assert!(parse_ip_line("   <html>short</html>").is_none());
        assert!(parse_ip_line("rate limit").is_none());
        assert!(parse_ip_line("").is_none());
    }

    #[test]
    fn quiet_gates_shutdown_rollback_and_failure_lines() {
        assert_eq!(shutdown_line(OutputMode::Default), Some("disconnected"));
        assert_eq!(shutdown_line(OutputMode::Quiet), None);
        assert_eq!(shutdown_line(OutputMode::Verbose), Some("xray exited cleanly"));
        assert_eq!(rollback_line(OutputMode::Quiet), None);
        assert_eq!(
            rollback_line(OutputMode::Default),
            Some("kept previous connection (rollback)")
        );
        let msg = connect_failure_message("route verification failed: dns timeout\n\x1b[31m");
        assert!(
            msg.starts_with("unable to establish a verified encrypted route (last: "),
            "{}",
            msg
        );
        assert!(!msg.contains('\x1b') && !msg.contains('\n'));
        assert_eq!(
            connect_failure_message(""),
            "unable to establish a verified encrypted route"
        );
        // TUN proxy line reflects actually applied flags (not hardcoded).
        assert_eq!(
            tun_proxy_line("popvpn0", true, Some("resolved"), dns::DnsMode::Resolved),
            "TUN popvpn0 (kill switch on, DNS takeover resolved)"
        );
        assert_eq!(
            tun_proxy_line("popvpn0", false, None, dns::DnsMode::None),
            "TUN popvpn0 (kill switch off, DNS takeover off)"
        );
        assert_eq!(
            tun_proxy_line("popvpn0", true, None, dns::DnsMode::Auto),
            "TUN popvpn0 (kill switch on, DNS takeover failed (auto))"
        );
    }

    #[test]
    fn log_redirect_tightens_existing_perms_and_spawn_degrades_on_open_failure() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = std::env::temp_dir().join(format!("popvpn-w8-logtest-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let log = dir.join("xray.log");
            std::fs::write(&log, "old\n").unwrap();
            std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o644)).unwrap();

            let mut cmd = Command::new("sh");
            cmd.arg("-c").arg("echo out");
            apply_log_redirect(&mut cmd, &log, true).unwrap();
            cmd.status().unwrap();
            assert_eq!(
                std::fs::metadata(&log).unwrap().permissions().mode() & 0o777,
                0o600
            );
            // Append mode keeps content and stays 0600.
            let mut cmd = Command::new("sh");
            cmd.arg("-c").arg("echo more");
            apply_log_redirect(&mut cmd, &log, false).unwrap();
            cmd.status().unwrap();
            let body = std::fs::read_to_string(&log).unwrap();
            assert!(body.contains("out") && body.contains("more"), "{}", body);
            assert_eq!(
                std::fs::metadata(&log).unwrap().permissions().mode() & 0o777,
                0o600
            );

            // Open failure (parent is a regular file -> ENOTDIR): spawn_xray degrades, still spawns.
            let blocker = dir.join("blocker");
            std::fs::write(&blocker, "x").unwrap();
            let bad = blocker.join("xray.log");
            let mut c3 = Command::new("sh");
            c3.arg("-c").arg("true");
            assert!(apply_log_redirect(&mut c3, &bad, true).is_err());
            let mut child = spawn_xray(
                std::path::Path::new("/bin/true"),
                std::path::Path::new("/tmp/nonexistent-cfg.json"),
                Some(&bad),
                true,
                false,
            )
            .expect("log open failure must not abort spawn");
            assert!(child.wait().unwrap().success());

            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}
