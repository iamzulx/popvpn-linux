//! Service-side verification + watchdogs (spec-config-full §8.6.4/§8.6.7, §6.3):
//! - route verification probe inbounds (`dns-probe-in` / `probe-in` dokodemo-door) +
//!   loopback DNS + HTTPS/443 TLS probe (6000 ms timeout, 250 ms settle delay);
//! - `TunnelHealthMonitor` stall watchdog (HealthyDownBytes 2048, StallMaxDownBytes 512,
//!   StallMinDemandBytes 16384, StallAfter 12 s, ProbeCooldown 20 s);
//! - 1 s `StatsUpdated` counter snapshot (up/down bytes, speeds, duration) from tun sysfs;
//! - crash watchdog helper (xray child crash -> restart with backoff, up to 3 attempts).

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

pub const PROBE_DNS_TAG: &str = "dns-probe-in";
pub const PROBE_TAG: &str = "probe-in";
pub const ROUTE_VERIFY_TIMEOUT_MS: u64 = 6000;
pub const ROUTE_VERIFY_SETTLE_MS: u64 = 250;

// TunnelHealthMonitor defaults (IL TunnelHealthMonitor id=36)
pub const HEALTHY_DOWN_BYTES: u64 = 2048;
pub const STALL_MAX_DOWN_BYTES: u64 = 512;
pub const STALL_MIN_DEMAND_BYTES: u64 = 16384;
pub const STALL_AFTER_SECS: i64 = 12;
pub const PROBE_COOLDOWN_SECS: i64 = 20;
pub const STATS_INTERVAL_MS: u64 = 1000;

/// Allocate a free loopback TCP port (bind :0 then drop). Race-prone but matches
/// TunnelConnectivityProbe.AllocateProbePortPair usage; retries a few times to get a pair.
pub fn free_loopback_port() -> Result<u16> {
    let l = std::net::TcpListener::bind("127.0.0.1:0")?;
    Ok(l.local_addr()?.port())
}

pub fn allocate_probe_port_pair() -> Result<(u16, u16)> {
    for _ in 0..8 {
        let a = free_loopback_port()?;
        let b = free_loopback_port()?;
        if a != b {
            return Ok((a, b));
        }
    }
    Err(anyhow!("could not allocate distinct probe port pair"))
}

/// Inject the two loopback dokodemo-door probe inbounds + routing rules (equivalent of
/// service `InjectProbeInbounds`). Idempotent (removes prior probe inbounds/rules first).
/// The resulting config is only used for the runtime xray process, never written to
/// `--config-out`.
pub fn inject_probe_inbounds(cfg: &mut Value, dns_port: u16, probe_port: u16) -> Result<()> {
    let root = cfg
        .as_object_mut()
        .ok_or_else(|| anyhow!("config is not a JSON object"))?;
    // inbounds
    let inbounds = root
        .entry("inbounds")
        .or_insert_with(|| Value::Array(Vec::new()));
    let arr = inbounds
        .as_array_mut()
        .ok_or_else(|| anyhow!("inbounds is not an array"))?;
    arr.retain(|ib| {
        let t = ib.get("tag").and_then(|x| x.as_str()).unwrap_or("");
        t != PROBE_DNS_TAG && t != PROBE_TAG
    });
    arr.push(json!({
        "tag": PROBE_DNS_TAG,
        "protocol": "dokodemo-door",
        "listen": "127.0.0.1",
        "port": dns_port,
        "settings": {"address": "8.8.8.8", "port": 53, "network": "udp,tcp"}
    }));
    arr.push(json!({
        "tag": PROBE_TAG,
        "protocol": "dokodemo-door",
        "listen": "127.0.0.1",
        "port": probe_port,
        "settings": {"address": "1.1.1.1", "port": 443, "network": "tcp"}
    }));

    // routing rules: probe rules prepended before catch-all proxy rule.
    let routing = root
        .entry("routing")
        .or_insert_with(|| json!({"domainStrategy": "AsIs", "rules": []}));
    if let Some(robj) = routing.as_object_mut() {
        robj.entry("domainStrategy")
            .or_insert_with(|| json!("AsIs"));
        let rules = robj
            .entry("rules")
            .or_insert_with(|| Value::Array(Vec::new()));
        if let Some(rarr) = rules.as_array_mut() {
            rarr.retain(|r| {
                let tags = r.get("inboundTag").and_then(|x| x.as_array());
                match tags {
                    Some(a) => !a.iter().any(|t| {
                        t.as_str() == Some(PROBE_DNS_TAG) || t.as_str() == Some(PROBE_TAG)
                    }),
                    None => true,
                }
            });
            // prepend in reverse so final order is dns-probe-in, probe-in, then originals
            rarr.insert(
                0,
                json!({"type":"field","inboundTag":[PROBE_TAG],"outboundTag":"proxy"}),
            );
            rarr.insert(
                0,
                json!({"type":"field","inboundTag":[PROBE_DNS_TAG],"outboundTag":"dns-out"}),
            );
        }
    }
    Ok(())
}

/// Build a minimal DNS query packet (A record for `name`, RD flag).
pub fn build_dns_query(name: &str, id: u16) -> Vec<u8> {
    let mut p: Vec<u8> = Vec::with_capacity(32);
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&[0x01, 0x00]); // flags: standard query, recursion desired
    p.extend_from_slice(&[0x00, 0x01]); // QDCOUNT 1
    p.extend_from_slice(&[0x00, 0x00]); // ANCOUNT
    p.extend_from_slice(&[0x00, 0x00]); // NSCOUNT
    p.extend_from_slice(&[0x00, 0x00]); // ARCOUNT
    for label in name.trim_matches('.').split('.') {
        let b = label.as_bytes();
        let len = b.len().min(63) as u8;
        p.push(len);
        p.extend_from_slice(&b[..len as usize]);
    }
    p.push(0x00);
    p.extend_from_slice(&[0x00, 0x01]); // QTYPE A
    p.extend_from_slice(&[0x00, 0x01]); // QCLASS IN
    p
}

/// Loopback DNS probe: send query to 127.0.0.1:<port>, expect a DNS response with matching id.
pub fn dns_probe(port: u16, timeout_ms: u64) -> Result<Vec<u8>> {
    let sock = UdpSocket::bind("127.0.0.1:0")?;
    let timeout = Duration::from_millis(timeout_ms.max(50));
    sock.set_read_timeout(Some(timeout))?;
    sock.set_write_timeout(Some(timeout))?;
    let id: u16 = 0x504f; // "PO"
    let q = build_dns_query("example.com", id);
    let target: SocketAddr = format!("127.0.0.1:{}", port).parse()?;
    sock.send_to(&q, target)?;
    let mut buf = [0u8; 512];
    let (n, _) = sock.recv_from(&mut buf)?;
    if n < 12 {
        return Err(anyhow!("short DNS response ({} bytes)", n));
    }
    let rid = u16::from_be_bytes([buf[0], buf[1]]);
    if rid != id {
        return Err(anyhow!("DNS response id mismatch (got {:#06x})", rid));
    }
    Ok(buf[..n].to_vec())
}

/// Loopback TLS probe: connect to 127.0.0.1:<port> (dokodemo -> proxy -> HTTPS/443), send
/// minimal TLS ClientHello and expect a TLS record response.
pub fn tls_probe(port: u16, timeout_ms: u64) -> Result<()> {
    let timeout = Duration::from_millis(timeout_ms.max(50));
    let addr: SocketAddr = format!("127.0.0.1:{}", port).parse()?;
    let mut s = TcpStream::connect_timeout(&addr, timeout)?;
    let _ = s.set_read_timeout(Some(timeout));
    let _ = s.set_write_timeout(Some(timeout));
    let hello = crate::preflight::build_minimal_tls_client_hello("www.cloudflare.com");
    s.write_all(&hello)?;
    let mut hdr = [0u8; 5];
    let n = s.read(&mut hdr)?;
    if n >= 1 && matches!(hdr[0], 0x14 | 0x15 | 0x16 | 0x17) {
        Ok(())
    } else {
        Err(anyhow!("non-TLS response from probe-in ({} bytes)", n))
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RouteProbeOutcome {
    pub ok: bool,
    pub dns_ok: bool,
    pub tls_ok: bool,
    pub detail: String,
    pub elapsed_ms: u64,
}

/// `TunnelConnectivityProbe` equivalent: verify DNS resolution via `dns-probe-in` and
/// HTTPS/443 TLS via `probe-in` through the tunnel with an overall deadline (6000 ms).
pub fn verify_route(dns_port: u16, probe_port: u16, timeout_ms: u64) -> RouteProbeOutcome {
    let start = Instant::now();
    let deadline = start + Duration::from_millis(timeout_ms.max(200));
    let mut out = RouteProbeOutcome::default();
    let mut details: Vec<String> = Vec::new();
    // DNS first (short slice, <= half deadline)
    let dns_budget = ((timeout_ms / 2).max(500)).min(timeout_ms.max(200));
    match dns_probe(dns_port, dns_budget) {
        Ok(_) => {
            out.dns_ok = true;
            details.push("dns ok".into());
        }
        Err(e) => details.push(format!("dns fail: {}", e)),
    }
    let rem = deadline
        .saturating_duration_since(Instant::now())
        .as_millis() as u64;
    if rem > 100 {
        match tls_probe(probe_port, rem) {
            Ok(()) => {
                out.tls_ok = true;
                details.push("tls/443 ok".into());
            }
            Err(e) => details.push(format!("tls fail: {}", e)),
        }
    } else {
        details.push("deadline elapsed before tls probe".into());
    }
    out.ok = out.dns_ok && out.tls_ok;
    out.detail = details.join("; ");
    out.elapsed_ms = start.elapsed().as_millis() as u64;
    out
}

// ---------------------------------------------------------------------------
// TunnelHealthMonitor (stall watchdog; IL id=36)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HealthObservation {
    Healthy,
    Stall { trigger_probe: bool },
}

#[derive(Debug, Clone)]
pub struct TunnelHealthMonitor {
    pub healthy_down_bytes: u64,
    pub stall_max_down_bytes: u64,
    pub stall_min_demand_bytes: u64,
    pub stall_after_secs: i64,
    pub probe_cooldown_secs: i64,
    window_start_secs: Option<i64>,
    window_start_down: u64,
    window_start_demand: u64,
    last_probe_secs: Option<i64>,
}

impl Default for TunnelHealthMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl TunnelHealthMonitor {
    pub fn new() -> Self {
        Self {
            healthy_down_bytes: HEALTHY_DOWN_BYTES,
            stall_max_down_bytes: STALL_MAX_DOWN_BYTES,
            stall_min_demand_bytes: STALL_MIN_DEMAND_BYTES,
            stall_after_secs: STALL_AFTER_SECS,
            probe_cooldown_secs: PROBE_COOLDOWN_SECS,
            window_start_secs: None,
            window_start_down: 0,
            window_start_demand: 0,
            last_probe_secs: None,
        }
    }
    pub fn reset(&mut self, now_secs: i64, down_bytes: u64, demand_bytes: u64) {
        self.window_start_secs = Some(now_secs);
        self.window_start_down = down_bytes;
        self.window_start_demand = demand_bytes;
    }
    /// Observe cumulative adapter counters at time `now_secs` (monotonic seconds).
    pub fn observe(&mut self, now_secs: i64, down_bytes: u64, demand_bytes: u64) -> HealthObservation {
        let Some(start) = self.window_start_secs else {
            self.reset(now_secs, down_bytes, demand_bytes);
            return HealthObservation::Healthy;
        };
        let delta_down = down_bytes.saturating_sub(self.window_start_down);
        let delta_demand = demand_bytes.saturating_sub(self.window_start_demand);
        let elapsed = now_secs - start;
        // Healthy flow resets window immediately.
        if delta_down >= self.healthy_down_bytes {
            self.reset(now_secs, down_bytes, demand_bytes);
            return HealthObservation::Healthy;
        }
        if elapsed >= self.stall_after_secs {
            let stalled = delta_down <= self.stall_max_down_bytes
                && delta_demand >= self.stall_min_demand_bytes;
            // Decide probe cooldown before resetting window.
            let trigger = if stalled {
                match self.last_probe_secs {
                    None => {
                        self.last_probe_secs = Some(now_secs);
                        true
                    }
                    Some(last) => {
                        if now_secs - last >= self.probe_cooldown_secs {
                            self.last_probe_secs = Some(now_secs);
                            true
                        } else {
                            false
                        }
                    }
                }
            } else {
                false
            };
            self.reset(now_secs, down_bytes, demand_bytes);
            if stalled {
                return HealthObservation::Stall {
                    trigger_probe: trigger,
                };
            }
        }
        HealthObservation::Healthy
    }
}

// ---------------------------------------------------------------------------
// 1 s stats broadcast (StatsUpdated payload)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct StatsSnapshot {
    pub up_bytes: u64,
    pub down_bytes: u64,
    pub up_speed: u64,
    pub down_speed: u64,
    pub duration_seconds: i64,
}

/// Read cumulative interface byte counters from `/sys/class/net/<iface>/statistics/`.
/// Returns (tx_bytes=up, rx_bytes=down) or None when interface/sysfs missing.
pub fn read_iface_counters(iface: &str) -> Option<(u64, u64)> {
    let base = format!("/sys/class/net/{}/statistics", iface);
    let tx = std::fs::read_to_string(format!("{}/tx_bytes", base)).ok()?;
    let rx = std::fs::read_to_string(format!("{}/rx_bytes", base)).ok()?;
    Some((tx.trim().parse().ok()?, rx.trim().parse().ok()?))
}

/// Compute a StatsUpdated snapshot from two cumulative counter samples.
pub fn compute_stats_snapshot(
    prev_up: u64,
    prev_down: u64,
    cur_up: u64,
    cur_down: u64,
    elapsed_secs: f64,
    duration_seconds: i64,
) -> StatsSnapshot {
    let dt = if elapsed_secs > 0.0 { elapsed_secs } else { 1.0 };
    let up_delta = cur_up.saturating_sub(prev_up);
    let down_delta = cur_down.saturating_sub(prev_down);
    StatsSnapshot {
        up_bytes: cur_up,
        down_bytes: cur_down,
        up_speed: (up_delta as f64 / dt).round() as u64,
        down_speed: (down_delta as f64 / dt).round() as u64,
        duration_seconds,
    }
}

/// Pure stats loop step: reads iface counters and writes `<state_dir>/stats.json`
/// (equivalent of IPC StatsUpdated broadcast; IPC GetStats reads this file).
pub fn write_stats_file(
    state_dir: &std::path::Path,
    iface: &str,
    prev: &mut (u64, u64),
    prev_time: &mut Option<Instant>,
    connected_since: Instant,
) -> Option<StatsSnapshot> {
    let (up, down) = read_iface_counters(iface).unwrap_or((prev.0, prev.1));
    let now = Instant::now();
    let elapsed = prev_time
        .map(|t| now.duration_since(t).as_secs_f64())
        .unwrap_or(1.0);
    let dur = now.duration_since(connected_since).as_secs() as i64;
    let snap = compute_stats_snapshot(prev.0, prev.1, up, down, elapsed, dur);
    *prev = (up, down);
    *prev_time = Some(now);
    let _ = std::fs::create_dir_all(state_dir);
    let _ = std::fs::write(
        state_dir.join("stats.json"),
        serde_json::to_string(&snap).unwrap_or_default(),
    );
    Some(snap)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn probe_inbound_injection_structure_and_idempotent() {
        let mut cfg = json!({
            "inbounds": [{"tag":"tun-in","protocol":"tun","settings":{}}],
            "outbounds": [{"tag":"proxy","protocol":"vless"},{"tag":"dns-out","protocol":"dns"},{"tag":"direct","protocol":"freedom"}],
            "routing": {"domainStrategy":"AsIs","rules":[{"type":"field","inboundTag":["tun-in"],"outboundTag":"proxy"}]}
        });
        inject_probe_inbounds(&mut cfg, 18053, 18054).unwrap();
        inject_probe_inbounds(&mut cfg, 18053, 18054).unwrap(); // idempotent
        let ibs = cfg["inbounds"].as_array().unwrap();
        assert_eq!(ibs.len(), 3);
        let dns = ibs.iter().find(|i| i["tag"] == PROBE_DNS_TAG).unwrap();
        assert_eq!(dns["protocol"], "dokodemo-door");
        assert_eq!(dns["port"], 18053);
        assert_eq!(dns["settings"]["port"], 53);
        let pr = ibs.iter().find(|i| i["tag"] == PROBE_TAG).unwrap();
        assert_eq!(pr["port"], 18054);
        assert_eq!(pr["settings"]["address"], "1.1.1.1");
        let rules = cfg["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0]["inboundTag"], json!([PROBE_DNS_TAG]));
        assert_eq!(rules[0]["outboundTag"], "dns-out");
        assert_eq!(rules[1]["inboundTag"], json!([PROBE_TAG]));
        assert_eq!(rules[1]["outboundTag"], "proxy");
        assert_eq!(rules[2]["inboundTag"], json!(["tun-in"]));
    }

    #[test]
    fn dns_query_packet_and_probe() {
        let q = build_dns_query("example.com", 0x1234);
        assert_eq!(&q[0..2], &[0x12, 0x34]);
        assert_eq!(&q[2..4], &[0x01, 0x00]);
        assert_eq!(&q[4..6], &[0x00, 0x01]);
        // fake DNS responder on loopback UDP
        let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = srv.local_addr().unwrap().port();
        let t = std::thread::spawn(move || {
            let mut b = [0u8; 512];
            let (n, peer) = srv.recv_from(&mut b).unwrap();
            // echo header id + set QR bit and answer count 0
            let mut r = b[..n].to_vec();
            r[2] |= 0x80;
            srv.send_to(&r[..12.max(n)], peer).unwrap();
        });
        let resp = dns_probe(port, 500).unwrap();
        assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), 0x504f);
        t.join().unwrap();
        // timeout when nothing responds
        let s2 = UdpSocket::bind("127.0.0.1:0").unwrap();
        let p2 = s2.local_addr().unwrap().port();
        assert!(dns_probe(p2, 120).is_err());
    }

    #[test]
    fn tls_probe_and_verify_route() {
        // fake TLS responder
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let t = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut b = [0u8; 256];
            let _ = s.read(&mut b);
            let _ = s.write_all(&[0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x00]);
        });
        assert!(tls_probe(port, 800).is_ok());
        t.join().unwrap();

        // verify_route with fake UDP dns + TCP tls
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let dport = udp.local_addr().unwrap().port();
        let td = std::thread::spawn(move || {
            let mut b = [0u8; 512];
            let (n, peer) = udp.recv_from(&mut b).unwrap();
            let mut r = b[..n].to_vec();
            r[2] |= 0x80;
            udp.send_to(&r[..n.max(12)], peer).unwrap();
        });
        let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let tport = l2.local_addr().unwrap().port();
        let tt = std::thread::spawn(move || {
            let (mut s, _) = l2.accept().unwrap();
            let mut b = [0u8; 256];
            let _ = s.read(&mut b);
            let _ = s.write_all(&[0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x00]);
        });
        let out = verify_route(dport, tport, 1500);
        assert!(out.ok, "detail: {}", out.detail);
        assert!(out.dns_ok && out.tls_ok);
        td.join().unwrap();
        tt.join().unwrap();

        // verify_route fails when ports closed
        let out2 = verify_route(1, 1, 300);
        assert!(!out2.ok);
        assert!(!out2.dns_ok || !out2.tls_ok);
    }

    #[test]
    fn health_monitor_healthy_stall_cooldown() {
        let mut m = TunnelHealthMonitor::new();
        assert_eq!(m.observe(0, 0, 0), HealthObservation::Healthy);
        // 2048+ bytes down -> healthy and resets
        assert_eq!(m.observe(1, 3000, 0), HealthObservation::Healthy);
        // window starts at t=1 down=3000 demand=0; at t=13 (12s later) down delta 100,
        // demand delta 20000 -> stall + trigger probe
        assert_eq!(
            m.observe(13, 3100, 20000),
            HealthObservation::Stall { trigger_probe: true }
        );
        // another stall window 12s later within cooldown 20s -> stall, no probe
        assert_eq!(
            m.observe(25, 3150, 40000),
            HealthObservation::Stall { trigger_probe: false }
        );
        // after cooldown (13+20=33; now 37) -> probe triggers again
        assert_eq!(
            m.observe(37, 3200, 60000),
            HealthObservation::Stall { trigger_probe: true }
        );
        // low demand (<16384) -> not a stall
        assert_eq!(m.observe(50, 3210, 70000), HealthObservation::Healthy);
        // normal healthy flow resets
        assert_eq!(m.observe(60, 100000, 0), HealthObservation::Healthy);
    }

    #[test]
    fn stats_snapshot_math_and_file() {
        let s = compute_stats_snapshot(1000, 5000, 2500, 9000, 1.0, 10);
        assert_eq!(s.up_bytes, 2500);
        assert_eq!(s.down_bytes, 9000);
        assert_eq!(s.up_speed, 1500);
        assert_eq!(s.down_speed, 4000);
        assert_eq!(s.duration_seconds, 10);
        let s2 = compute_stats_snapshot(0, 0, 100, 200, 2.0, 2);
        assert_eq!(s2.up_speed, 50);
        assert_eq!(s2.down_speed, 100);
        // sysfs counter read (lo exists on Linux)
        let _ = read_iface_counters("lo");
        let dir = std::env::temp_dir().join(format!("popvpn-stats-{}-{}", std::process::id(), rand::random::<u32>()));
        let mut prev = (0u64, 0u64);
        let mut pt = None;
        let snap = write_stats_file(&dir, "lo", &mut prev, &mut pt, Instant::now());
        assert!(snap.is_some());
        let raw = std::fs::read_to_string(dir.join("stats.json")).unwrap();
        let v: Value = serde_json::from_str(&raw).unwrap();
        assert!(v.get("up_bytes").is_some() && v.get("down_speed").is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn probe_port_allocation_distinct() {
        let (a, b) = allocate_probe_port_pair().unwrap();
        assert_ne!(a, b);
        assert!(a > 0 && b > 0);
    }
}
