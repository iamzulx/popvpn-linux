//! Linux system DNS takeover — equivalent of Windows NRPT anti-leak rule + adapter DNS.
//!
//! Spec-config-full §5/§11:
//! - Windows service sets adapter DNS (`PopVPN-TUN`) + NRPT rule namespace "." with the DNS
//!   server list (`ExtractDnsServerIPs(config)` IPv4 + primaryDnsIp + ip1/ip2, fallback
//!   `8.8.8.8; 1.1.1.1`), plus adapter metric 1; removed on teardown.
//! - Linux mapping: set system resolver to the tunnel DNS values while connected and restore
//!   on disconnect. Two backends:
//!     * `resolv`  — rewrite `/etc/resolv.conf` (backup to `<state_dir>/resolv.conf.bak`,
//!                   restored on disconnect).
//!     * `resolved`— `resolvectl dns <iface> <ips...>` + `resolvectl domain <iface> "~."`
//!                   (per-link DNS + default-route domain, the closest to NRPT namespace ".")
//!                   and `resolvectl revert <iface>` on restore.
//!   `auto` picks `resolved` when `/run/systemd/resolve` + `resolvectl` exist, else `resolv`.
//!   `none` disables takeover (xray DNS module + nft 53/853 leak guard still apply).
//!
//! Host boundary: only active while connected. `DnsGuard` restores on Drop so an error or
//! early return after apply still restores the host resolver. `dry_run` only records actions.
//! Leak guard remains the nftables ruleset in killswitch.rs (blocks physical 53/853 while
//! connected); this module only redirects the resolver so queries use the tunnel DNS.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const DNS_MARKER_FILE: &str = "dns-active.json";
pub const DNS_BACKUP_FILE: &str = "resolv.conf.bak";
pub const DEFAULT_FALLBACK_DNS: [&str; 2] = ["8.8.8.8", "1.1.1.1"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DnsMode {
    #[default]
    Auto,
    ResolvConf,
    Resolved,
    None,
}

impl DnsMode {
    pub fn parse(s: &str) -> DnsMode {
        match s.trim().to_lowercase().as_str() {
            "resolv" | "resolv.conf" | "resolvconf" => DnsMode::ResolvConf,
            "resolved" | "systemd-resolved" | "systemd" => DnsMode::Resolved,
            "none" | "off" | "disabled" | "" => DnsMode::None,
            _ => DnsMode::Auto,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            DnsMode::Auto => "auto",
            DnsMode::ResolvConf => "resolv",
            DnsMode::Resolved => "resolved",
            DnsMode::None => "none",
        }
    }
}

#[derive(Debug, Clone)]
pub struct DnsTargets {
    pub resolv_conf: PathBuf,
    pub resolved_dir: PathBuf,
    pub state_dir: PathBuf,
    pub iface: String,
    pub resolvectl_bin: String,
    pub dry_run: bool,
}

impl DnsTargets {
    pub fn new(state_dir: impl AsRef<Path>, iface: &str) -> Self {
        Self {
            resolv_conf: PathBuf::from("/etc/resolv.conf"),
            resolved_dir: PathBuf::from("/run/systemd/resolve"),
            state_dir: state_dir.as_ref().to_path_buf(),
            iface: iface.to_string(),
            resolvectl_bin: "resolvectl".to_string(),
            dry_run: false,
        }
    }
    pub fn marker_path(&self) -> PathBuf {
        self.state_dir.join(DNS_MARKER_FILE)
    }
    pub fn backup_path(&self) -> PathBuf {
        self.state_dir.join(DNS_BACKUP_FILE)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DnsMarker {
    /// effective backend: "resolv" or "resolved"
    pub mode: String,
    pub servers: Vec<String>,
    pub iface: String,
    pub backup: Option<String>,
    pub applied_at_unix: i64,
}

#[derive(Debug, Clone, Default)]
pub struct DnsApplyOutcome {
    pub mode_used: DnsMode,
    pub mode: String,
    pub servers: Vec<String>,
    pub actions: Vec<String>,
    pub backup: Option<PathBuf>,
}

fn resolvectl_exists(targets: &DnsTargets) -> bool {
    if targets.resolvectl_bin.contains('/') {
        return Path::new(&targets.resolvectl_bin).exists();
    }
    if let Ok(path) = std::env::var("PATH") {
        for dir in path.split(':') {
            if Path::new(dir).join(&targets.resolvectl_bin).exists() {
                return true;
            }
        }
    }
    false
}

/// Resolve `auto` to a concrete backend. Auto = resolved when systemd-resolved runtime dir
/// and resolvectl are present, otherwise resolv.conf.
pub fn detect_mode(requested: DnsMode, targets: &DnsTargets) -> DnsMode {
    match requested {
        DnsMode::Auto => {
            if targets.resolved_dir.exists() && resolvectl_exists(targets) {
                DnsMode::Resolved
            } else {
                DnsMode::ResolvConf
            }
        }
        other => other,
    }
}

fn normalize_dns_servers(ips: &[String]) -> Result<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for ip in ips {
        let t = ip.trim();
        if t.is_empty() {
            continue;
        }
        // Strict IP validation: prevents newline/option injection into /etc/resolv.conf
        // (and non-IP tokens passed to resolvectl).
        if t.parse::<Ipv4Addr>().is_err() && t.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(anyhow!("invalid DNS server IP: {:?}", ip));
        }
        let key = t.to_lowercase();
        if !out.iter().any(|x| x.to_lowercase() == key) {
            out.push(t.to_string());
        }
    }
    if out.is_empty() {
        out = DEFAULT_FALLBACK_DNS.iter().map(|s| s.to_string()).collect();
    }
    Ok(out)
}

fn write_resolv(targets: &DnsTargets, servers: &[String]) -> Result<()> {
    let mut body = String::from("# PopVPN DNS (managed while connected; restored on disconnect)\n");
    for s in servers {
        body.push_str(&format!("nameserver {}\n", s));
    }
    std::fs::write(&targets.resolv_conf, body)
        .with_context(|| format!("write {}", targets.resolv_conf.display()))
}

fn run_command(bin: &str, args: &[String], dry_run: bool) -> Result<String> {
    let cmdline = format!("{} {}", bin, args.join(" "));
    if dry_run {
        return Ok(format!("[dry-run] {}", cmdline));
    }
    let out = Command::new(bin)
        .args(args)
        .output()
        .with_context(|| format!("exec {}", cmdline))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(anyhow!("{} exited {}: {}", cmdline, out.status, err));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Apply system DNS takeover. Idempotent-ish: if a marker already exists (previous active
/// session crashed), backup is preserved (original restored later) and new settings are
/// written on top.
pub fn apply_dns(
    targets: &DnsTargets,
    requested: DnsMode,
    ips: &[String],
) -> Result<DnsApplyOutcome> {
    let mode = detect_mode(requested, targets);
    let mut outcome = DnsApplyOutcome::default();
    outcome.mode_used = mode;
    if mode == DnsMode::None {
        outcome.mode = "none".into();
        return Ok(outcome);
    }
    let servers = normalize_dns_servers(ips)?;
    outcome.servers = servers.clone();
    std::fs::create_dir_all(&targets.state_dir)
        .with_context(|| format!("create {}", targets.state_dir.display()))?;

    let mut marker = DnsMarker {
        mode: mode.as_str().to_string(),
        servers: servers.clone(),
        iface: targets.iface.clone(),
        backup: None,
        applied_at_unix: crate::api::unix_now(),
    };

    match mode {
        DnsMode::ResolvConf => {
            // Keep original resolv.conf once (if previous marker/backup exists preserve it).
            let backup = targets.backup_path();
            if !targets.dry_run && targets.resolv_conf.exists() && !backup.exists() {
                std::fs::copy(&targets.resolv_conf, &backup)
                    .with_context(|| format!("backup {} -> {}", targets.resolv_conf.display(), backup.display()))?;
                outcome.actions.push(format!("backup {} -> {}", targets.resolv_conf.display(), backup.display()));
            }
            outcome.backup = Some(backup.clone());
            marker.backup = Some(backup.display().to_string());
            if targets.dry_run {
                outcome.actions.push(format!(
                    "[dry-run] write {} ({} nameservers: {})",
                    targets.resolv_conf.display(),
                    servers.len(),
                    servers.join(", ")
                ));
            } else {
                write_resolv(targets, &servers)?;
                outcome.actions.push(format!("wrote {} ({} nameservers)", targets.resolv_conf.display(), servers.len()));
            }
        }
        DnsMode::Resolved => {
            let iface = targets.iface.clone();
            let mut args = vec!["dns".to_string(), iface.clone()];
            args.extend(servers.iter().cloned());
            let mut fell_back_to_resolv = false;
            match run_command(&targets.resolvectl_bin, &args, targets.dry_run) {
                Ok(msg) => {
                    if targets.dry_run && !msg.is_empty() {
                        outcome.actions.push(msg);
                    } else {
                        outcome.actions.push(format!("resolvectl dns {} -> {} servers", iface, servers.len()));
                    }
                    let dom_args = vec!["domain".to_string(), iface.clone(), "~.".to_string()];
                    match run_command(&targets.resolvectl_bin, &dom_args, targets.dry_run) {
                        Ok(m) => {
                            if targets.dry_run && !m.is_empty() {
                                outcome.actions.push(m);
                            } else {
                                outcome.actions.push(format!("resolvectl domain {} ~.", iface));
                            }
                        }
                        Err(e) => outcome.actions.push(format!("resolvectl domain failed (ignored): {}", e)),
                    }
                }
                Err(e) => {
                    // Fallback to resolv.conf rewrite when resolvectl fails (permission/link).
                    outcome.actions.push(format!("resolvectl dns failed ({}); falling back to resolv.conf", e));
                    let backup = targets.backup_path();
                    if targets.resolv_conf.exists() && !backup.exists() {
                        std::fs::copy(&targets.resolv_conf, &backup).ok();
                    }
                    marker.mode = DnsMode::ResolvConf.as_str().to_string();
                    marker.backup = Some(backup.display().to_string());
                    outcome.mode_used = DnsMode::ResolvConf;
                    outcome.mode = "resolv".into();
                    outcome.backup = Some(backup.clone());
                    write_resolv(targets, &servers)?;
                    outcome.actions.push(format!("wrote {} (fallback)", targets.resolv_conf.display()));
                    fell_back_to_resolv = true;
                }
            }
            if !fell_back_to_resolv {
                outcome.mode = "resolved".into();
            }
        }
        _ => {}
    }
    if outcome.mode.is_empty() {
        outcome.mode = mode.as_str().to_string();
    }
    if !targets.dry_run {
        std::fs::write(
            targets.marker_path(),
            serde_json::to_string_pretty(&marker).unwrap_or_default(),
        )
        .with_context(|| format!("write {}", targets.marker_path().display()))?;
        outcome.actions.push(format!("recorded marker {}", targets.marker_path().display()));
    }
    Ok(outcome)
}

/// Restore host resolver state recorded by apply_dns. Safe/no-op when nothing was applied.
/// If a marker exists but the mode action fails, the marker is kept so a retry can restore.
pub fn restore_dns(targets: &DnsTargets) -> Result<Vec<String>> {
    let mut actions: Vec<String> = Vec::new();
    let marker: Option<DnsMarker> = std::fs::read_to_string(targets.marker_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok());
    match marker {
        Some(m) => {
            if m.mode == "resolv" {
                let backup = m
                    .backup
                    .as_ref()
                    .map(PathBuf::from)
                    .unwrap_or_else(|| targets.backup_path());
                if backup.exists() {
                    if targets.dry_run {
                        actions.push(format!(
                            "[dry-run] restore {} <- {}",
                            targets.resolv_conf.display(),
                            backup.display()
                        ));
                    } else {
                        std::fs::copy(&backup, &targets.resolv_conf).with_context(|| {
                            format!("restore {} <- {}", targets.resolv_conf.display(), backup.display())
                        })?;
                        let _ = std::fs::remove_file(&backup);
                        actions.push(format!("restored {}", targets.resolv_conf.display()));
                    }
                }
            } else if m.mode == "resolved" {
                let iface = if m.iface.is_empty() {
                    targets.iface.clone()
                } else {
                    m.iface.clone()
                };
                let args = vec!["revert".to_string(), iface.clone()];
                match run_command(&targets.resolvectl_bin, &args, targets.dry_run) {
                    Ok(msg) => {
                        if targets.dry_run && !msg.is_empty() {
                            actions.push(msg);
                        } else {
                            actions.push(format!("resolvectl revert {}", iface));
                        }
                    }
                    Err(e) => {
                        // If resolvectl is gone/broken, still fall back to resolv backup if any.
                        if targets.backup_path().exists() {
                            let _ = std::fs::copy(targets.backup_path(), &targets.resolv_conf);
                            let _ = std::fs::remove_file(targets.backup_path());
                            actions.push(format!("resolvectl revert failed ({}); restored resolv.conf backup", e));
                        } else {
                            return Err(e);
                        }
                    }
                }
            }
            if !targets.dry_run {
                let _ = std::fs::remove_file(targets.marker_path());
                actions.push("removed dns marker".to_string());
            }
        }
        None => {
            // No marker: still restore a stray backup if one exists (crash between backup and
            // marker write). Leak-safe.
            let backup = targets.backup_path();
            if backup.exists() && !targets.dry_run {
                std::fs::copy(&backup, &targets.resolv_conf).ok();
                let _ = std::fs::remove_file(&backup);
                actions.push("restored stray resolv.conf backup".to_string());
            }
        }
    }
    Ok(actions)
}

/// RAII guard: guarantees restore on drop (even on error/early return after apply).
pub struct DnsGuard {
    pub targets: DnsTargets,
    pub outcome: Option<DnsApplyOutcome>,
    active: bool,
}

impl DnsGuard {
    pub fn apply(targets: DnsTargets, requested: DnsMode, ips: &[String]) -> Result<Self> {
        let outcome = apply_dns(&targets, requested, ips)?;
        let active = outcome.mode_used != DnsMode::None;
        Ok(Self {
            targets,
            outcome: Some(outcome),
            active,
        })
    }
    pub fn is_active(&self) -> bool {
        self.active
    }
    pub fn restore(&mut self) -> Result<Vec<String>> {
        if !self.active {
            return Ok(Vec::new());
        }
        let actions = restore_dns(&self.targets)?;
        self.active = false;
        Ok(actions)
    }
}

impl Drop for DnsGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = restore_dns(&self.targets);
            self.active = false;
        }
    }
}

/// Extract IPv4 DNS server IPs from an xray config (`dns.servers` entries string or
/// `{address}`), per official `ExtractDnsServerIPs` (spec §8.4). If none -> defaults
/// `8.8.8.8`, `1.1.1.1`.
pub fn extract_dns_server_ips(cfg: &Value) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |raw: &str| {
        let t = raw.trim();
        if t.is_empty() {
            return;
        }
        let host = if let Some(rest) = t.strip_prefix("https://").or_else(|| t.strip_prefix("http://")) {
            let authority = rest.split('/').next().unwrap_or("");
            // strip port for host:port (IPv4) or [v6]
            if authority.starts_with('[') {
                authority.split(']').next().unwrap_or("").trim_start_matches('[')
            } else {
                authority.split(':').next().unwrap_or("")
            }
        } else if let Some((h, _)) = t.rsplit_once(':') {
            if h.chars().all(|c| c.is_ascii_digit() || c == '.') {
                h
            } else {
                t
            }
        } else {
            t
        };
        if host.parse::<Ipv4Addr>().is_ok() && !out.iter().any(|x| x == host) {
            out.push(host.to_string());
        }
    };
    if let Some(servers) = cfg.get("dns").and_then(|d| d.get("servers")).and_then(|s| s.as_array()) {
        for s in servers {
            match s {
                Value::String(st) => push(st),
                Value::Object(o) => {
                    if let Some(a) = o.get("address").and_then(|x| x.as_str()) {
                        push(a);
                    }
                }
                _ => {}
            }
        }
    }
    if out.is_empty() {
        out = DEFAULT_FALLBACK_DNS.iter().map(|s| s.to_string()).collect();
    }
    out
}

/// Service DNS list composition (spec §8.6.4): config DNS IPv4 + `primary_dns_ip` + tun
/// ip1/ip2; fallback `8.8.8.8; 1.1.1.1`. Deduplicated preserving order.
pub fn compose_service_dns(
    cfg: &Value,
    primary_dns_ip: Option<&str>,
    tun_ips: &[String],
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut add = |s: &str| {
        let t = s.trim();
        if !t.is_empty() && t.parse::<Ipv4Addr>().is_ok() && !out.iter().any(|x| x == t) {
            out.push(t.to_string());
        }
    };
    for ip in extract_dns_server_ips(cfg) {
        add(&ip);
    }
    if let Some(p) = primary_dns_ip {
        add(p);
    }
    for ip in tun_ips {
        add(ip);
    }
    if out.is_empty() {
        out = DEFAULT_FALLBACK_DNS.iter().map(|s| s.to_string()).collect();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn temp_targets(tag: &str) -> (DnsTargets, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "popvpn-dns-{}-{}-{}",
            tag,
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let resolv = dir.join("resolv.conf");
        std::fs::write(&resolv, "nameserver 192.168.1.1\nsearch lan\n").unwrap();
        let mut t = DnsTargets::new(dir.join("state"), "popvpn0");
        t.resolv_conf = resolv;
        t.resolved_dir = dir.join("no-systemd-resolved");
        (t, dir)
    }

    #[test]
    fn mode_parse_and_detect() {
        assert_eq!(DnsMode::parse("auto"), DnsMode::Auto);
        assert_eq!(DnsMode::parse("resolv"), DnsMode::ResolvConf);
        assert_eq!(DnsMode::parse("systemd-resolved"), DnsMode::Resolved);
        assert_eq!(DnsMode::parse("none"), DnsMode::None);
        assert_eq!(DnsMode::parse("bogus"), DnsMode::Auto);
        let (mut t, dir) = temp_targets("detect");
        assert_eq!(detect_mode(DnsMode::Auto, &t), DnsMode::ResolvConf);
        // resolved dir exists but resolvectl missing -> still resolv
        std::fs::create_dir_all(&t.resolved_dir).unwrap();
        t.resolvectl_bin = "definitely-not-a-real-binary-xyz".into();
        assert_eq!(detect_mode(DnsMode::Auto, &t), DnsMode::ResolvConf);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolv_apply_restore_and_guard_drop() {
        let (t, dir) = temp_targets("resolv");
        let original = std::fs::read_to_string(&t.resolv_conf).unwrap();
        // apply
        let out = apply_dns(&t, DnsMode::ResolvConf, &["9.9.9.9".into(), "8.8.8.8".into(), "9.9.9.9".into()]).unwrap();
        assert_eq!(out.mode_used, DnsMode::ResolvConf);
        assert_eq!(out.servers, vec!["9.9.9.9", "8.8.8.8"]);
        let written = std::fs::read_to_string(&t.resolv_conf).unwrap();
        assert!(written.contains("nameserver 9.9.9.9"));
        assert!(written.contains("nameserver 8.8.8.8"));
        assert!(written.contains("# PopVPN"));
        assert!(t.backup_path().exists());
        assert!(t.marker_path().exists());
        // restore
        let actions = restore_dns(&t).unwrap();
        assert!(!actions.is_empty());
        assert_eq!(std::fs::read_to_string(&t.resolv_conf).unwrap(), original);
        assert!(!t.backup_path().exists());
        assert!(!t.marker_path().exists());
        // idempotent restore no-op
        assert!(restore_dns(&t).unwrap().is_empty());

        // Guard restores even on early return (drop) without explicit restore.
        {
            let guard = DnsGuard::apply(t.clone(), DnsMode::ResolvConf, &["1.1.1.1".into()]).unwrap();
            assert!(guard.is_active());
            assert!(std::fs::read_to_string(&t.resolv_conf).unwrap().contains("1.1.1.1"));
            // drop without restore
        }
        assert_eq!(std::fs::read_to_string(&t.resolv_conf).unwrap(), original);
        assert!(!t.marker_path().exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn none_mode_and_dry_run_and_resolved_commands() {
        let (t, dir) = temp_targets("none");
        let original = std::fs::read_to_string(&t.resolv_conf).unwrap();
        let out = apply_dns(&t, DnsMode::None, &["1.1.1.1".into()]).unwrap();
        assert_eq!(out.mode_used, DnsMode::None);
        assert!(!t.marker_path().exists());
        assert_eq!(std::fs::read_to_string(&t.resolv_conf).unwrap(), original);

        // resolved backend dry-run: commands recorded, marker not written (dry-run)
        let mut dry = t.clone();
        dry.dry_run = true;
        let out2 = apply_dns(&dry, DnsMode::Resolved, &["8.8.8.8".into(), "1.1.1.1".into()]).unwrap();
        assert_eq!(out2.mode_used, DnsMode::Resolved);
        assert_eq!(out2.actions.len(), 2);
        assert!(out2.actions[0].contains("resolvectl dns popvpn0 8.8.8.8 1.1.1.1"));
        assert!(out2.actions[1].contains("resolvectl domain popvpn0 ~."));
        assert_eq!(std::fs::read_to_string(&t.resolv_conf).unwrap(), original);

        // resolved backend with bogus binary falls back to resolv.conf
        let mut bad = t.clone();
        bad.resolvectl_bin = "definitely-not-a-real-binary-xyz".into();
        let out3 = apply_dns(&bad, DnsMode::Resolved, &["8.8.8.8".into()]).unwrap();
        assert_eq!(out3.mode_used, DnsMode::ResolvConf);
        assert!(std::fs::read_to_string(&t.resolv_conf).unwrap().contains("8.8.8.8"));
        restore_dns(&bad).unwrap();
        assert_eq!(std::fs::read_to_string(&t.resolv_conf).unwrap(), original);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn extract_dns_ips_and_service_composition() {
        let cfg = json!({
            "dns": {"queryStrategy":"UseIPv4","servers":[
                {"address":"https://8.8.8.8/dns-query","domains":["geosite:geolocation-!cn"]},
                "https://1.1.1.1/dns-query",
                {"address":"localhost"},
                "https://[2606:4700:4700::1111]/dns-query"
            ]}
        });
        let ips = extract_dns_server_ips(&cfg);
        assert_eq!(ips, vec!["8.8.8.8", "1.1.1.1"]);
        // defaults when missing
        assert_eq!(
            extract_dns_server_ips(&json!({})),
            vec!["8.8.8.8", "1.1.1.1"]
        );
        // composition dedup + fallback primary + tun ips
        let comp = compose_service_dns(
            &cfg,
            Some("9.9.9.9"),
            &["1.1.1.1".to_string(), "1.0.0.1".to_string()],
        );
        assert_eq!(comp, vec!["8.8.8.8", "1.1.1.1", "9.9.9.9", "1.0.0.1"]);
        let comp2 = compose_service_dns(&json!({}), None, &[]);
        assert_eq!(comp2, vec!["8.8.8.8", "1.1.1.1"]);
    }
}
