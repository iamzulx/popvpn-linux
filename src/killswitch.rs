//! Linux Kill Switch (nftables) + TUN root check.
//!
//! Mirrors the official Windows WFP kill switch intent: outbound traffic is fail-closed — only
//! loopback, the TUN interface (`popvpn0`), the active VPN server endpoint (ip:port), DHCP, and
//! (when allow_lan=true) the official LAN subnets are permitted. All other outbound traffic is
//! dropped, plus an explicit IPv6 leak drop and a DNS leak guard (UDP/TCP 53 dropped unless it
//! matched an allowed rule above, e.g. out via the TUN interface).
//!
//! Host boundary: routes/nftables are only touched when running TUN mode (root) or explicit
//! `--kill-switch` (root). Socks mode without `--kill-switch` never touches the host firewall.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::config::Settings;

pub const NFT_TABLE: &str = "popvpn";
/// Official LanRoutes.FirewallLanSubnets (IL .cctor): 10/8, 172.16/12, 192.168/16, 169.254/16, 224/4.
pub const LAN_SUBNETS: [&str; 5] = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "224.0.0.0/4",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KillSwitchPlan {
    pub vpn_ip: Option<String>,
    pub vpn_port: Option<u16>,
    pub tun_iface: String,
    pub allow_lan: bool,
    /// Optional DNS guard: only allow DNS to these addresses outside the tun (e.g. tun gateway).
    pub dns_allow: Vec<String>,
    pub block_ipv6: bool,
    pub dns_leak_guard: bool,
    /// true = full IPv4 kill switch (policy drop); false = official EnableIpv6BlockOnly
    /// (IPv6 always blocked + physical DNS 53/853 blocked, IPv4 otherwise allowed).
    pub full_kill_switch: bool,
}

impl KillSwitchPlan {
    pub fn from_settings(s: &Settings, vpn_ip: Option<String>, vpn_port: Option<u16>) -> Self {
        Self {
            vpn_ip,
            vpn_port,
            tun_iface: if s.tun_interface.trim().is_empty() {
                "popvpn0".to_string()
            } else {
                s.tun_interface.clone()
            },
            allow_lan: s.allow_lan,
            dns_allow: Vec::new(),
            block_ipv6: true,
            dns_leak_guard: true,
            full_kill_switch: s.kill_switch_enabled,
        }
    }

    /// Validate all interpolated values before rendering/feeding nftables. Rejects quotes,
    /// whitespace, newlines and non-IP values that could break or inject rules.
    pub fn validate(&self) -> Result<()> {
        if !valid_iface_name(&self.tun_iface) {
            return Err(anyhow!(
                "invalid tun interface name {:?} (must match ^[a-zA-Z0-9_.-]{{1,15}}$)",
                self.tun_iface
            ));
        }
        if let Some(ip) = &self.vpn_ip {
            let t = ip.trim();
            if !t.is_empty() {
                if t != ip.as_str() || t.parse::<std::net::Ipv4Addr>().is_err() {
                    return Err(anyhow!("invalid vpn_ip {:?} (must be IPv4)", ip));
                }
            }
        }
        for d in &self.dns_allow {
            let t = d.trim();
            if !t.is_empty() && (t != d.as_str() || t.parse::<std::net::Ipv4Addr>().is_err()) {
                return Err(anyhow!("invalid dns_allow {:?} (must be IPv4)", d));
            }
        }
        Ok(())
    }
}

/// Interface name validation: ^[a-zA-Z0-9_.-]{1,15}$
pub fn valid_iface_name(iface: &str) -> bool {
    !iface.is_empty()
        && iface.len() <= 15
        && iface
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-')
}

/// Render the complete nftables ruleset (deterministic; golden-tested).
pub fn render_nft_ruleset(plan: &KillSwitchPlan) -> String {
    if plan.full_kill_switch {
        render_full_kill_switch(plan)
    } else {
        render_ipv6_only_block(plan)
    }
}

fn render_full_kill_switch(plan: &KillSwitchPlan) -> String {
    let mut out = String::new();
    out.push_str("# PopVPN Linux kill switch (generated; fail-closed, full IPv4)
");
    out.push_str(&format!("table inet {} {{\n", NFT_TABLE));
    out.push_str("  chain output {\n");
    out.push_str("    type filter hook output priority 0; policy drop;\n");
    // loopback (covers IPv4 127.0.0.1 and IPv6 ::1) & tun interface
    out.push_str("    oifname \"lo\" accept\n");
    out.push_str(&format!("    oifname \"{}\" accept\n", plan.tun_iface));
    // VPN endpoint (both tcp and udp to cover all transports)
    if let (Some(ip), Some(port)) = (
        plan.vpn_ip.as_ref().filter(|s| !s.trim().is_empty()),
        plan.vpn_port.filter(|p| *p > 0),
    ) {
        out.push_str(&format!(
            "    ip daddr {} tcp dport {} accept\n",
            ip, port
        ));
        out.push_str(&format!(
            "    ip daddr {} udp dport {} accept\n",
            ip, port
        ));
    }
    // DHCP client (bootp) — matches Windows Permit DHCPv4 filter
    out.push_str("    udp sport 68 udp dport 67 accept\n");
    // Optional explicit DNS allow (e.g. tun gateway resolver)
    for d in &plan.dns_allow {
        if !d.trim().is_empty() {
            out.push_str(&format!("    ip daddr {} udp dport 53 accept\n", d.trim()));
            out.push_str(&format!("    ip daddr {} tcp dport 53 accept\n", d.trim()));
        }
    }
    if plan.allow_lan {
        out.push_str("    # Allow LAN (official FirewallLanSubnets)\n");
        for net in LAN_SUBNETS {
            out.push_str(&format!("    ip daddr {} accept\n", net));
        }
    }
    if plan.block_ipv6 {
        out.push_str("    # Block outbound IPv6 leaks (IPv4-only tunnel; ::1 accepted above via lo)\n");
        out.push_str("    meta nfproto ipv6 drop\n");
    }
    if plan.dns_leak_guard {
        out.push_str("    # DNS leak guard (plain DNS 53 / DoT 853 outside tun/allowed rules)\n");
        out.push_str("    udp dport 53 drop\n");
        out.push_str("    tcp dport 53 drop\n");
        out.push_str("    udp dport 853 drop\n");
        out.push_str("    tcp dport 853 drop\n");
    }
    out.push_str("  }\n");
    out.push_str("}\n");
    out
}

/// Official EnableIpv6BlockOnly (KillSwitchEnabled=false while connected):
/// IPv6 always blocked (except ::1 via lo), physical DNS 53/853 blocked, IPv4 otherwise allowed.
/// Order: loopback/tun permits first, then DNS/DoT drops, then IPv6 drop, default accept.
fn render_ipv6_only_block(plan: &KillSwitchPlan) -> String {
    let mut out = String::new();
    out.push_str("# PopVPN Linux kill switch (generated; IPv6-only block, kill switch OFF)\n");
    out.push_str(&format!("table inet {} {{\n", NFT_TABLE));
    out.push_str("  chain output {\n");
    out.push_str("    type filter hook output priority 0; policy accept;\n");
    out.push_str("    oifname \"lo\" accept\n");
    out.push_str(&format!("    oifname \"{}\" accept\n", plan.tun_iface));
    out.push_str("    # DNS leak guard (plain DNS 53 / DoT 853 on physical ifaces)\n");
    out.push_str("    udp dport 53 drop\n");
    out.push_str("    tcp dport 53 drop\n");
    out.push_str("    udp dport 853 drop\n");
    out.push_str("    tcp dport 853 drop\n");
    if plan.block_ipv6 {
        out.push_str("    # Block outbound IPv6 leaks (always while connected)\n");
        out.push_str("    meta nfproto ipv6 drop\n");
    }
    out.push_str("  }\n");
    out.push_str("}\n");
    out
}

pub fn render_restore_script() -> String {
    format!("delete table inet {}\n", NFT_TABLE)
}

/// Returns true when running as root (`id -u` == 0). Never panics.
pub fn is_root() -> bool {
    if let Ok(out) = Command::new("id").arg("-u").output() {
        if out.status.success() {
            return String::from_utf8_lossy(&out.stdout).trim() == "0";
        }
    }
    false
}

pub fn nft_available() -> bool {
    Command::new("nft")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Apply the kill switch table (fail-closed). Requires root + nft.
pub fn apply(plan: &KillSwitchPlan) -> Result<String> {
    if !is_root() {
        return Err(anyhow!(
            "kill switch requires root (euid != 0); run with sudo or disable --kill-switch"
        ));
    }
    if !nft_available() {
        return Err(anyhow!("`nft` binary not found on PATH"));
    }
    plan.validate()?;
    let script = render_nft_ruleset(plan);
    // Replace any existing table atomically-ish: delete (ignore failure) then load new table.
    let _ = Command::new("nft")
        .arg("delete")
        .arg("table")
        .arg("inet")
        .arg(NFT_TABLE)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    run_nft_stdin(&script)?;
    Ok(script)
}

/// Restore/remove the kill switch table. Errors ignored if table absent.
pub fn restore() -> Result<()> {
    if !nft_available() {
        return Err(anyhow!("`nft` binary not found on PATH"));
    }
    let status = Command::new("nft")
        .arg("delete")
        .arg("table")
        .arg("inet")
        .arg(NFT_TABLE)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        // Table may not exist; treat as already restored.
        Ok(())
    }
}

/// Status: returns true when the kill switch table is present.
pub fn is_active() -> bool {
    if !nft_available() {
        return false;
    }
    Command::new("nft")
        .arg("list")
        .arg("table")
        .arg("inet")
        .arg(NFT_TABLE)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn run_nft_stdin(script: &str) -> Result<()> {
    let mut child = Command::new("nft")
        .arg("-f")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawn nft -f -")?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(script.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(anyhow!(
            "nft failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

/// Persist active kv marker for diagnostics/restore.
pub fn record_active(state_dir: &Path, plan: &KillSwitchPlan) {
    let p = state_dir.join("killswitch-active.json");
    if let Ok(js) = serde_json::to_string_pretty(plan) {
        let _ = std::fs::write(p, js);
    }
}

pub fn clear_active(state_dir: &Path) {
    let _ = std::fs::remove_file(state_dir.join("killswitch-active.json"));
}

pub fn active_plan(state_dir: &Path) -> Option<KillSwitchPlan> {
    let raw = std::fs::read_to_string(state_dir.join("killswitch-active.json")).ok()?;
    serde_json::from_str(&raw).ok()
}

/// Resolve the primary proxy endpoint IP from a rendered xray config (for kill switch allow rule).
pub fn extract_proxy_endpoint(cfg: &serde_json::Value, vpn_port_override: Option<u16>) -> (Option<String>, Option<u16>) {
    let outbounds = cfg.get("outbounds").and_then(|x| x.as_array()).cloned().unwrap_or_default();
    let proxy = outbounds
        .iter()
        .find(|o| o.get("tag").and_then(|x| x.as_str()) == Some("proxy"))
        .or_else(|| outbounds.first());
    let Some(ob) = proxy else {
        return (None, vpn_port_override);
    };
    let settings = ob.get("settings");
    let mut addr: Option<String> = None;
    let mut port: Option<u16> = None;
    if let Some(s) = settings {
        for key in ["vnext", "servers"] {
            if let Some(arr) = s.get(key).and_then(|x| x.as_array()) {
                if let Some(first) = arr.first() {
                    if let Some(a) = first.get("address").and_then(|x| x.as_str()) {
                        addr = Some(a.to_string());
                    }
                    port = first
                        .get("port")
                        .and_then(|x| x.as_u64())
                        .map(|p| p as u16);
                }
            }
        }
    }
    if let Some(vp) = vpn_port_override {
        port = Some(vp);
    }
    (addr, port)
}

/// Best-effort resolve a hostname to an IPv4 address (for kill switch allow rules).
pub fn resolve_ipv4(host: &str) -> Option<String> {
    use std::net::ToSocketAddrs;
    if host.trim().is_empty() {
        return None;
    }
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        return Some(host.to_string());
    }
    let addrs = (host, 0u16).to_socket_addrs().ok()?;
    for a in addrs {
        if let std::net::IpAddr::V4(v4) = a.ip() {
            return Some(v4.to_string());
        }
    }
    None
}


/// RAII guard for an applied kill switch: restores nft table + clears active marker on drop
/// (covers early returns, `?`, panics and signal-driven exits via the main loop).
pub struct KillSwitchGuard {
    active: bool,
    state_dir: PathBuf,
}

impl KillSwitchGuard {
    pub fn apply(plan: &KillSwitchPlan, state_dir: &Path) -> Result<Self> {
        let _script = apply(plan)?;
        record_active(state_dir, plan);
        Ok(Self {
            active: true,
            state_dir: state_dir.to_path_buf(),
        })
    }
    pub fn is_active(&self) -> bool {
        self.active
    }
    pub fn restore(&mut self) {
        if self.active {
            let _ = restore();
            clear_active(&self.state_dir);
            self.active = false;
        }
    }
}

impl Drop for KillSwitchGuard {
    fn drop(&mut self) {
        self.restore();
    }
}
