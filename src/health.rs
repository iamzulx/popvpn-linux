//! Adaptive persistence + ping/health caches + connection history + server scoring
//! (spec-config-full §6.2/§6.3; IL `PopVPN.Core.Tunnel.ConnectionHistory`, `PopPingManager`,
//! `ServerScorer`).
//!
//! Store keys (official fallback store format):
//!   popvpn_conn_history      per-server consecutive failures + lastGood (cooldowns 30m/2h/6h)
//!   popvpn_ping_cache        location/server latencies, dead set, tunnel-active flag (TTL 2700 s)
//!   popvpn_health_cache      server health scores/states (TTL 2700 s)
//!   popvpn_ping_network_sig  network signature that invalidates ping/health caches
//!
//! These caches let auto-location / optimal-server selection match official behaviour:
//! exclude servers cooling down by connection history, dead/bad health servers, and use the
//! ServerScorer weights (WLatenly .62, WPool .08, WReliability .18, WLoad .12, LastGoodBonus
//! .10, UnmeasuredLatencyScore .10, WindowFactor 1.35, WindowSlackMs 25,
//! HysteresisMinDeltaMs 20, HysteresisRatio .85, SuspectLowLoad 5).

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::store::Store;

// ---------------------------------------------------------------------------
// Constants (exact from IL)
// ---------------------------------------------------------------------------

pub const CONN_HISTORY_KEY: &str = "popvpn_conn_history";
pub const PING_CACHE_KEY: &str = "popvpn_ping_cache";
pub const HEALTH_CACHE_KEY: &str = "popvpn_health_cache";
pub const NETWORK_SIG_KEY: &str = "popvpn_ping_network_sig";

pub const PING_CACHE_TTL_SECS: i64 = 2700; // 45 min (IL CacheTtlSeconds = 2700.0)
pub const TUNNEL_CHECK_TTL_MS: u64 = 250; // 2.5M ticks
pub const PROBE_SAMPLE_COUNT: u32 = 3;
pub const PROBE_TIMEOUT_MS: u64 = 1000;
pub const MAX_CONCURRENT_PROBES: usize = 8;
pub const MAX_PER_LOCATION: usize = 8;
pub const FAST_PATH_LOCATIONS: usize = 10;

pub const COOLDOWN_1_FAILURE_SECS: i64 = 1800; // 30 min
pub const COOLDOWN_2_FAILURES_SECS: i64 = 7200; // 2 h
pub const COOLDOWN_3PLUS_FAILURES_SECS: i64 = 21600; // 6 h

// ServerScorer weights (IL ServerScorer fields 179..188)
pub const W_LATENCY: f64 = 0.62;
pub const W_POOL: f64 = 0.08;
pub const W_RELIABILITY: f64 = 0.18;
pub const W_LOAD: f64 = 0.12;
pub const LAST_GOOD_BONUS: f64 = 0.10;
pub const UNMEASURED_LATENCY_SCORE: f64 = 0.10;
pub const WINDOW_FACTOR: f64 = 1.35;
pub const WINDOW_SLACK_MS: i32 = 25;
pub const HYSTERESIS_MIN_DELTA_MS: i32 = 20;
pub const HYSTERESIS_RATIO: f64 = 0.85;
pub const SUSPECT_LOW_LOAD: i32 = 5;

// ---------------------------------------------------------------------------
// ConnectionHistory (spec §6.2)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HistoryRecord {
    #[serde(default, rename = "ConsecutiveFailures", alias = "consecutiveFailures", alias = "consecutive_failures")]
    pub consecutive_failures: i32,
    #[serde(default, rename = "LastFailureAtUnix", alias = "lastFailureAtUnix", alias = "lastFailureAt", alias = "last_failure_at")]
    pub last_failure_at_unix: i64,
    #[serde(default, rename = "LastSuccessAtUnix", alias = "lastSuccessAtUnix", alias = "last_success_at")]
    pub last_success_at_unix: i64,
}

/// IL ConnectionHistory.CooldownSeconds(int consecutiveFailures):
/// <1 -> 0 s; 1 -> 1800 s; 2 -> 7200 s; >=3 -> 21600 s.
pub fn cooldown_seconds(consecutive_failures: i32) -> i64 {
    if consecutive_failures < 1 {
        0
    } else if consecutive_failures == 1 {
        COOLDOWN_1_FAILURE_SECS
    } else if consecutive_failures == 2 {
        COOLDOWN_2_FAILURES_SECS
    } else {
        COOLDOWN_3PLUS_FAILURES_SECS
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConnectionHistory {
    #[serde(default, rename = "Records", alias = "records")]
    pub records: BTreeMap<i64, HistoryRecord>,
    #[serde(default, rename = "LastGood", alias = "lastGood", alias = "last_good")]
    pub last_good: Option<i64>,
}

impl ConnectionHistory {
    pub fn load(store: &Store) -> Self {
        store
            .get_string(CONN_HISTORY_KEY)
            .and_then(|s| serde_json::from_str::<ConnectionHistory>(s.trim()).ok())
            .unwrap_or_default()
    }
    pub fn load_from_path(path: &Path) -> Self {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str::<ConnectionHistory>(s.trim()).ok())
            .unwrap_or_default()
    }
    pub fn save(&self, store: &Store) -> anyhow::Result<()> {
        store.set_string(CONN_HISTORY_KEY, &serde_json::to_string(self)?)
    }
    pub fn record_failure(&mut self, node_id: i64, now: i64) {
        if node_id <= 0 {
            return;
        }
        let r = self.records.entry(node_id).or_default();
        r.consecutive_failures = r.consecutive_failures.saturating_add(1);
        r.last_failure_at_unix = now;
    }
    pub fn record_success(&mut self, node_id: i64, now: i64) {
        if node_id <= 0 {
            return;
        }
        let r = self.records.entry(node_id).or_default();
        r.consecutive_failures = 0;
        r.last_success_at_unix = now;
        self.last_good = Some(node_id);
    }
    pub fn consecutive_failures(&self, node_id: i64) -> i32 {
        self.records
            .get(&node_id)
            .map(|r| r.consecutive_failures)
            .unwrap_or(0)
    }
    /// IL IsCoolingDown(serverId, now): failures>0 && now < lastFailure + CooldownSeconds(failures).
    pub fn is_cooling_down(&self, node_id: i64, now: i64) -> bool {
        let Some(r) = self.records.get(&node_id) else {
            return false;
        };
        if r.consecutive_failures <= 0 {
            return false;
        }
        let cd = cooldown_seconds(r.consecutive_failures);
        if cd <= 0 {
            return false;
        }
        now - r.last_failure_at_unix < cd
    }
    pub fn cooling_down_ids(&self, now: i64) -> Vec<i64> {
        self.records
            .keys()
            .copied()
            .filter(|id| self.is_cooling_down(*id, now))
            .collect()
    }
    pub fn last_good_id(&self) -> Option<i64> {
        self.last_good
    }
}

// ---------------------------------------------------------------------------
// Ping / health caches (spec §6.3; TTL 2700 s + network signature invalidation)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PingCache {
    #[serde(default, rename = "LocationLatencies", alias = "locationLatencies")]
    pub location_latencies: BTreeMap<String, i32>,
    #[serde(default, rename = "ServerLatencies", alias = "serverLatencies")]
    pub server_latencies: BTreeMap<i64, i32>,
    #[serde(default, rename = "DeadServerIds", alias = "deadServerIds")]
    pub dead_server_ids: BTreeSet<i64>,
    #[serde(default, rename = "IsTunnelActive", alias = "isTunnelActive")]
    pub is_tunnel_active: bool,
    #[serde(default, rename = "UpdatedAtUnix", alias = "updatedAtUnix", alias = "updated_at_unix")]
    pub updated_at_unix: i64,
    #[serde(default, rename = "NetworkSignature", alias = "networkSignature")]
    pub network_signature: String,
}

impl PingCache {
    pub fn load(store: &Store) -> Self {
        store
            .get_string(PING_CACHE_KEY)
            .and_then(|s| serde_json::from_str::<PingCache>(s.trim()).ok())
            .unwrap_or_default()
    }
    pub fn save(&self, store: &Store) -> anyhow::Result<()> {
        store.set_string(PING_CACHE_KEY, &serde_json::to_string(self)?)
    }
    pub fn is_valid(&self, now: i64, network_sig: &str) -> bool {
        if self.updated_at_unix == 0 {
            return false;
        }
        if !network_sig.is_empty() && self.network_signature != network_sig {
            return false;
        }
        now - self.updated_at_unix < PING_CACHE_TTL_SECS
    }
    pub fn record_latency(&mut self, node_id: i64, location: Option<&str>, rtt_ms: i32, now: i64, sig: &str) {
        if node_id > 0 {
            self.server_latencies.insert(node_id, rtt_ms);
            self.dead_server_ids.remove(&node_id);
        }
        if let Some(loc) = location {
            if !loc.trim().is_empty() {
                self.location_latencies.insert(loc.to_string(), rtt_ms);
            }
        }
        self.updated_at_unix = now;
        self.network_signature = sig.to_string();
    }
    pub fn mark_dead(&mut self, node_id: i64, now: i64, sig: &str) {
        if node_id > 0 {
            self.dead_server_ids.insert(node_id);
            self.server_latencies.remove(&node_id);
        }
        self.updated_at_unix = now;
        self.network_signature = sig.to_string();
    }
    pub fn is_dead(&self, node_id: i64, now: i64, sig: &str) -> bool {
        self.is_valid(now, sig) && self.dead_server_ids.contains(&node_id)
    }
    pub fn latency(&self, node_id: i64, now: i64, sig: &str) -> Option<i32> {
        if !self.is_valid(now, sig) {
            return None;
        }
        self.server_latencies.get(&node_id).copied()
    }
    pub fn clear(&mut self) {
        *self = PingCache::default();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServerHealthState {
    Unknown = 0,
    Healthy = 1,
    Suspect = 2,
    Dead = 3,
}

impl Default for ServerHealthState {
    fn default() -> Self {
        ServerHealthState::Unknown
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServerHealth {
    #[serde(default, rename = "State")]
    pub state: ServerHealthState,
    #[serde(default, rename = "RttMs")]
    pub rtt_ms: i32,
    #[serde(default, rename = "UpdatedAtUnix")]
    pub updated_at_unix: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HealthCache {
    #[serde(default, rename = "Servers")]
    pub servers: BTreeMap<i64, ServerHealth>,
    #[serde(default, rename = "UpdatedAtUnix")]
    pub updated_at_unix: i64,
    #[serde(default, rename = "NetworkSignature")]
    pub network_signature: String,
}

impl HealthCache {
    pub fn load(store: &Store) -> Self {
        store
            .get_string(HEALTH_CACHE_KEY)
            .and_then(|s| serde_json::from_str::<HealthCache>(s.trim()).ok())
            .unwrap_or_default()
    }
    pub fn save(&self, store: &Store) -> anyhow::Result<()> {
        store.set_string(HEALTH_CACHE_KEY, &serde_json::to_string(self)?)
    }
    pub fn is_valid(&self, now: i64, sig: &str) -> bool {
        if self.updated_at_unix == 0 {
            return false;
        }
        if !sig.is_empty() && self.network_signature != sig {
            return false;
        }
        now - self.updated_at_unix < PING_CACHE_TTL_SECS
    }
    pub fn record(&mut self, node_id: i64, state: ServerHealthState, rtt_ms: i32, now: i64, sig: &str) {
        if node_id <= 0 {
            return;
        }
        self.servers.insert(
            node_id,
            ServerHealth {
                state,
                rtt_ms,
                updated_at_unix: now,
            },
        );
        self.updated_at_unix = now;
        self.network_signature = sig.to_string();
    }
    pub fn get(&self, node_id: i64, now: i64, sig: &str) -> Option<&ServerHealth> {
        if !self.is_valid(now, sig) {
            return None;
        }
        self.servers.get(&node_id)
    }
    pub fn is_bad(&self, node_id: i64, now: i64, sig: &str) -> bool {
        match self.get(node_id, now, sig) {
            Some(h) => h.state == ServerHealthState::Dead || h.state == ServerHealthState::Suspect,
            None => false,
        }
    }
    pub fn clear(&mut self) {
        *self = HealthCache::default();
    }
}

/// Stored network signature for ping/health cache invalidation.
pub fn load_network_sig(store: &Store) -> String {
    store.get_string(NETWORK_SIG_KEY).unwrap_or_default()
}
pub fn save_network_sig(store: &Store, sig: &str) -> anyhow::Result<()> {
    store.set_string(NETWORK_SIG_KEY, sig)
}

/// Best-effort local network signature for cache invalidation (Linux): hash of active
/// non-virtual interface names + default route; stable while network unchanged. Pure fallback
/// when /sys unavailable: "linux".
pub fn local_network_signature() -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/sys/class/net") {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name == "lo"
                || name.starts_with("popvpn")
                || name.starts_with("tun")
                || name.starts_with("docker")
                || name.starts_with("veth")
                || name.starts_with("wg")
            {
                continue;
            }
            // include operational state if readable
            let state = std::fs::read_to_string(format!("/sys/class/net/{}/operstate", name))
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            parts.push(format!("{}:{}", name, state));
        }
    }
    parts.sort();
    if parts.is_empty() {
        return "linux".to_string();
    }
    let joined = parts.join(",");
    // short deterministic hash (fnv1a 64)
    let mut h: u64 = 0xcbf29ce484222325;
    for b in joined.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{:016x}", h)
}

// ---------------------------------------------------------------------------
// ServerScorer (spec §6.3; IL ServerScorer)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct Scorable {
    pub id: i64,
    pub location: String,
    pub country_code: String,
    pub server_count: i32,
    pub load_percent: i32,
    pub proven: bool,
    pub rtt_ms: Option<i32>,
    pub best_rtt_ms: Option<i32>,
    /// 0..1 reliability from health/history (1.0 = healthy/no failures).
    pub reliability: f64,
    pub last_good: bool,
    pub suspect: bool,
    pub selectable: bool,
}

/// DerivedPing(loadPercent) — synthetic ping used for display/sorting when no probe exists.
/// Official mapping monotonic in load; we use a linear 20 + 2*load (20 ms..220 ms) clamped.
pub fn derived_ping(load_percent: i32) -> i32 {
    20 + load_percent.clamp(0, 100) * 2
}

/// IL ServerScorer.LatencyRelative(rtt, best): missing/<=0 rtt -> 0.1; missing/<=0 best ->
/// 0.5; else clamp(best/rtt, 0, 1).
pub fn latency_relative(rtt_ms: Option<i32>, best_ms: Option<i32>) -> f64 {
    match rtt_ms {
        None => UNMEASURED_LATENCY_SCORE,
        Some(r) if r <= 0 => UNMEASURED_LATENCY_SCORE,
        Some(r) => match best_ms {
            None => 0.5,
            Some(b) if b <= 0 => 0.5,
            Some(b) => (b as f64 / r as f64).clamp(0.0, 1.0),
        },
    }
}

/// IL ServerScorer.PoolPrior(count, maxCount): count<=0 || max<=0 -> 0; else
/// clamp(1 - ln(1+count)/ln(1+max), 0, 1).
pub fn pool_prior(count: i32, max_count: i32) -> f64 {
    if count <= 0 || max_count <= 0 {
        return 0.0;
    }
    let v = 1.0 - ((1.0 + count as f64).ln() / (1.0 + max_count as f64).ln());
    v.clamp(0.0, 1.0)
}

/// IL ServerScorer.LoadScore(load, proven): non-proven low load (<5) is suspicious -> treated
/// as 50; else effective = load; score = 1 - clamp(effective,0,100)/100.
pub fn load_score(load: i32, proven: bool) -> f64 {
    let effective = if !proven && load < SUSPECT_LOW_LOAD {
        50
    } else {
        load
    };
    1.0 - (effective.clamp(0, 100) as f64) / 100.0
}

impl Scorable {
    /// Higher score is better (official Rank orders by descending score).
    pub fn score(&self) -> f64 {
        let lat = latency_relative(self.rtt_ms, self.best_rtt_ms);
        // count for pool prior: location pool size approximation = server_count (min 1)
        let pool = pool_prior(self.server_count.max(1), 10);
        let rel = self.reliability.clamp(0.0, 1.0);
        let load = load_score(self.load_percent, self.proven && !self.suspect);
        let mut s = W_LATENCY * lat + W_POOL * pool + W_RELIABILITY * rel + W_LOAD * load;
        if self.last_good {
            s += LAST_GOOD_BONUS;
        }
        s
    }
    /// Display ping: measured rtt if present else derived from load.
    pub fn display_ping(&self) -> i32 {
        match self.rtt_ms {
            Some(r) if r > 0 => r,
            _ => derived_ping(self.load_percent),
        }
    }
}

/// IL ServerScorer.Rank: filter selectable, compute best measured rtt, score all, sort
/// descending score with deterministic tiebreak (lower derived ping, then id ascending).
/// `last_good` candidate gets its bonus naturally. Servers with rtt worse than window
/// threshold `best*1.35 + 25` are sunk below in-window servers (WindowFactor/WindowSlackMs).
pub fn rank_servers(servers: &[Scorable]) -> Vec<usize> {
    let mut idxs: Vec<usize> = servers
        .iter()
        .enumerate()
        .filter(|(_, s)| s.selectable)
        .map(|(i, _)| i)
        .collect();
    if idxs.is_empty() {
        idxs = (0..servers.len()).collect();
    }
    let best_rtt = servers
        .iter()
        .filter_map(|s| s.rtt_ms)
        .filter(|r| *r > 0)
        .min();
    let window_limit = best_rtt.map(|b| ((b as f64) * WINDOW_FACTOR) as i32 + WINDOW_SLACK_MS);
    let mut scored: Vec<(usize, f64, i32)> = idxs
        .into_iter()
        .map(|i| {
            let s = &servers[i];
            let mut sc = s.score();
            // If we have a best rtt, evaluate latency relative to it too (for rank ordering).
            if let (Some(r), Some(b)) = (s.rtt_ms.filter(|r| *r > 0), best_rtt) {
                sc += W_LATENCY * (b as f64 / r as f64).clamp(0.0, 1.0);
            }
            let out_of_window = match (s.rtt_ms.filter(|r| *r > 0), window_limit) {
                (Some(r), Some(lim)) => r > lim,
                _ => false,
            };
            (i, sc, out_of_window as i32)
        })
        .collect();
    scored.sort_by(|a, b| {
        a.2.cmp(&b.2) // in-window first
            .then_with(|| {
                b.1.partial_cmp(&a.1)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| {
                servers[a.0]
                    .display_ping()
                    .cmp(&servers[b.0].display_ping())
            })
            .then_with(|| servers[a.0].id.cmp(&servers[b.0].id))
    });
    scored.into_iter().map(|(i, _, _)| i).collect()
}

pub fn best_server(servers: &[Scorable]) -> Option<&Scorable> {
    rank_servers(servers).first().map(|i| &servers[*i])
}

/// IL ServerScorer.ShouldSwitchOptimal(current, candidate, ctx) hysteresis:
/// - candidate None -> false; current None -> true;
/// - same id -> false; current not selectable -> true;
/// - current health Dead or connection history cooling down -> true;
/// - candidate has rtt and current doesn't -> true;
/// - if candidate rtt + HYSTERESIS_MIN_DELTA_MS < current rtt * HYSTERESIS_RATIO (or
///   improvement beyond min delta) -> true; otherwise stay.
pub fn should_switch_optimal(
    current: Option<&Scorable>,
    candidate: Option<&Scorable>,
    current_dead_or_cooling: bool,
) -> bool {
    let Some(c) = candidate else { return false };
    let Some(cur) = current else { return true };
    if cur.id == c.id {
        return false;
    }
    if !cur.selectable || current_dead_or_cooling {
        return true;
    }
    let cur_rtt = cur.rtt_ms.filter(|r| *r > 0);
    let cand_rtt = c.rtt_ms.filter(|r| *r > 0);
    match (cur_rtt, cand_rtt) {
        (None, Some(_)) => true,
        (Some(_), None) => false,
        (Some(cr), Some(nr)) => {
            let ratio_ok = (nr as f64) < (cr as f64) * HYSTERESIS_RATIO;
            let delta_ok = (cr - nr) >= HYSTERESIS_MIN_DELTA_MS;
            ratio_ok || delta_ok
        }
        (None, None) => c.score() > cur.score(),
    }
}

/// Server-health annotation helper: adjust reliability from ConnectionHistory + health cache
/// for auto-location / optimal-server exclusion.
pub fn annotate_scorable(
    s: &mut Scorable,
    history: &ConnectionHistory,
    health: &HealthCache,
    ping: &PingCache,
    now: i64,
    sig: &str,
) {
    let fails = history.consecutive_failures(s.id);
    if fails > 0 {
        // reliability degrades with consecutive failures
        s.reliability = (1.0 / (1.0 + fails as f64)).max(0.05);
    } else if s.rtt_ms.is_some() {
        s.reliability = s.reliability.max(0.8);
    }
    if let Some(h) = health.get(s.id, now, sig) {
        s.rtt_ms = if h.rtt_ms > 0 { Some(h.rtt_ms) } else { s.rtt_ms };
        if h.state == ServerHealthState::Dead {
            s.reliability = 0.0;
            s.suspect = true;
        } else if h.state == ServerHealthState::Suspect {
            s.suspect = true;
        } else if h.state == ServerHealthState::Healthy {
            s.reliability = s.reliability.max(0.9);
            s.proven = true;
        }
    }
    if let Some(lat) = ping.latency(s.id, now, sig) {
        if lat > 0 {
            s.rtt_ms = Some(lat);
            s.proven = true;
        }
    }
    if ping.is_dead(s.id, now, sig) {
        s.reliability = 0.0;
        s.suspect = true;
    }
    s.last_good = history.last_good_id() == Some(s.id);
}

/// Auto-location filter helper: returns true if the node/location should be skipped for
/// auto-selection (dead / cooling by history / bad health).
pub fn is_server_excluded_for_auto(
    node_id: i64,
    history: &ConnectionHistory,
    health: &HealthCache,
    ping: &PingCache,
    now: i64,
    sig: &str,
) -> bool {
    history.is_cooling_down(node_id, now)
        || ping.is_dead(node_id, now, sig)
        || health.is_bad(node_id, now, sig)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_store(tag: &str) -> (Store, std::path::PathBuf) {
        let d = std::env::temp_dir().join(format!(
            "popvpn-health-{}-{}-{}",
            tag,
            std::process::id(),
            rand::random::<u32>()
        ));
        let s = Store::open(d.clone()).unwrap();
        (s, d)
    }

    #[test]
    fn connection_history_cooldowns() {
        assert_eq!(cooldown_seconds(0), 0);
        assert_eq!(cooldown_seconds(1), 1800);
        assert_eq!(cooldown_seconds(2), 7200);
        assert_eq!(cooldown_seconds(3), 21600);
        assert_eq!(cooldown_seconds(9), 21600);

        let (store, dir) = tmp_store("hist");
        let mut h = ConnectionHistory::default();
        let t0 = 1_000_000;
        h.record_failure(2988, t0);
        assert_eq!(h.consecutive_failures(2988), 1);
        assert!(h.is_cooling_down(2988, t0 + 1799));
        assert!(!h.is_cooling_down(2988, t0 + 1800));
        // second failure -> 2h
        h.record_failure(2988, t0 + 2000);
        assert!(h.is_cooling_down(2988, t0 + 2000 + 7199));
        assert!(!h.is_cooling_down(2988, t0 + 2000 + 7200));
        // third failure -> 6h
        h.record_failure(2988, t0 + 10000);
        assert!(h.is_cooling_down(2988, t0 + 10000 + 21599));
        assert!(!h.is_cooling_down(2988, t0 + 10000 + 21600));
        // success clears failures + sets last good
        h.record_success(2988, t0 + 40000);
        assert_eq!(h.consecutive_failures(2988), 0);
        assert!(!h.is_cooling_down(2988, t0 + 40000));
        assert_eq!(h.last_good_id(), Some(2988));
        // persistence roundtrip
        h.save(&store).unwrap();
        let h2 = ConnectionHistory::load(&store);
        assert_eq!(h2.last_good_id(), Some(2988));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ping_and_health_cache_ttl_and_sig() {
        let (store, dir) = tmp_store("cache");
        let t0 = 2_000_000;
        let mut p = PingCache::default();
        p.record_latency(10, Some("NL"), 42, t0, "sigA");
        p.mark_dead(11, t0, "sigA");
        assert_eq!(p.latency(10, t0 + 10, "sigA"), Some(42));
        assert!(p.is_dead(11, t0 + 10, "sigA"));
        // TTL 2700 s
        assert!(p.is_valid(t0 + 2699, "sigA"));
        assert!(!p.is_valid(t0 + 2700, "sigA"));
        assert_eq!(p.latency(10, t0 + 2700, "sigA"), None);
        // network signature invalidation
        assert!(!p.is_valid(t0 + 10, "sigB"));
        assert_eq!(p.latency(10, t0 + 10, "sigB"), None);
        p.save(&store).unwrap();
        let p2 = PingCache::load(&store);
        assert_eq!(p2.location_latencies.get("NL"), Some(&42));
        assert!(p2.dead_server_ids.contains(&11));
        assert_eq!(PING_CACHE_TTL_SECS, 2700);

        let mut hc = HealthCache::default();
        hc.record(20, ServerHealthState::Dead, 0, t0, "sigA");
        hc.record(21, ServerHealthState::Healthy, 33, t0, "sigA");
        assert!(hc.is_bad(20, t0 + 1, "sigA"));
        assert!(!hc.is_bad(21, t0 + 1, "sigA"));
        assert!(!hc.is_bad(20, t0 + 2701, "sigA")); // expired
        assert!(!hc.is_bad(20, t0 + 1, "sigB")); // sig mismatch
        hc.save(&store).unwrap();
        assert_eq!(HealthCache::load(&store).servers.len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scorer_functions_match_il_constants() {
        // LatencyRelative branches
        assert!((latency_relative(None, Some(20)) - 0.1).abs() < 1e-9);
        assert!((latency_relative(Some(0), Some(20)) - 0.1).abs() < 1e-9);
        assert!((latency_relative(Some(30), None) - 0.5).abs() < 1e-9);
        assert!((latency_relative(Some(40), Some(20)) - 0.5).abs() < 1e-9);
        assert!((latency_relative(Some(20), Some(40)) - 1.0).abs() < 1e-9);
        // PoolPrior
        assert_eq!(pool_prior(0, 10), 0.0);
        assert_eq!(pool_prior(5, 0), 0.0);
        assert!((pool_prior(1, 1) - 0.0).abs() < 1e-9);
        assert!(pool_prior(1, 10) > 0.0);
        assert!(pool_prior(10, 10) < pool_prior(1, 10));
        // LoadScore: suspect low load (proven=false, load<5) treated as 50
        assert!((load_score(2, false) - 0.5).abs() < 1e-9);
        assert!((load_score(2, true) - 0.98).abs() < 1e-9);
        assert!((load_score(50, true) - 0.5).abs() < 1e-9);
        assert!((load_score(150, true) - 0.0).abs() < 1e-9);
        assert_eq!(derived_ping(0), 20);
        assert!(derived_ping(80) > derived_ping(20));
        // weights sum-ish sanity
        assert!((W_LATENCY - 0.62).abs() < 1e-9 && (W_POOL - 0.08).abs() < 1e-9);
        assert!((W_RELIABILITY - 0.18).abs() < 1e-9 && (W_LOAD - 0.12).abs() < 1e-9);
        assert!((LAST_GOOD_BONUS - 0.10).abs() < 1e-9);
    }

    #[test]
    fn rank_and_should_switch_with_history_health() {
        let servers = vec![
            Scorable { id: 1, location: "A".into(), country_code: "NL".into(), server_count: 5, load_percent: 20, proven: true, rtt_ms: Some(80), best_rtt_ms: None, reliability: 1.0, last_good: false, suspect: false, selectable: true },
            Scorable { id: 2, location: "B".into(), country_code: "DE".into(), server_count: 5, load_percent: 10, proven: true, rtt_ms: Some(20), best_rtt_ms: None, reliability: 1.0, last_good: false, suspect: false, selectable: true },
            Scorable { id: 3, location: "C".into(), country_code: "US".into(), server_count: 5, load_percent: 10, proven: true, rtt_ms: Some(21), best_rtt_ms: None, reliability: 1.0, last_good: false, suspect: false, selectable: true },
        ];
        let ranked = rank_servers(&servers);
        assert_eq!(servers[ranked[0]].id, 2, "lowest latency should rank first");
        assert_eq!(best_server(&servers).unwrap().id, 2);

        // last-good bonus helps a close candidate but doesn't beat far-worse latency
        let mut serv2 = servers.clone();
        serv2[2].last_good = true;
        let ranked2 = rank_servers(&serv2);
        let top_id = serv2[ranked2[0]].id;
        assert!(top_id == 2 || top_id == 3, "last-good bonus should keep close candidates on top");

        // should_switch hysteresis: small improvement (<20ms or ratio >=.85) stays
        let cur = &servers[0]; // 80ms
        let cand_minor = &servers[1]; // 20 -> ratio .25 < .85, delta 60 => switch
        assert!(should_switch_optimal(Some(cur), Some(cand_minor), false));
        let cur2 = Scorable { id: 10, rtt_ms: Some(100), ..servers[1].clone() };
        let cand2 = Scorable { id: 11, rtt_ms: Some(105), ..servers[1].clone() };
        assert!(!should_switch_optimal(Some(&cur2), Some(&cand2), false)); // worse rtt
        let cand3 = Scorable { id: 12, rtt_ms: Some(90), ..servers[1].clone() };
        // 90 < 100*.85=85 false; delta 10 < 20 false -> stay
        assert!(!should_switch_optimal(Some(&cur2), Some(&cand3), false));
        let cand4 = Scorable { id: 13, rtt_ms: Some(80), ..servers[1].clone() };
        // 80 < 85 true, delta 20 >= 20 -> switch
        assert!(should_switch_optimal(Some(&cur2), Some(&cand4), false));
        // current dead/cooling -> switch even to slightly worse
        assert!(should_switch_optimal(Some(&cur2), Some(&cand2), true));
        // same id stays
        assert!(!should_switch_optimal(Some(cur), Some(cur), true));

        // auto exclusion via history/health/ping
        let t0 = 5_000_000;
        let mut hist = ConnectionHistory::default();
        hist.record_failure(7, t0);
        let health = HealthCache::default();
        let mut ping = PingCache::default();
        ping.mark_dead(8, t0, "s");
        assert!(is_server_excluded_for_auto(7, &hist, &health, &ping, t0 + 10, "s"));
        assert!(is_server_excluded_for_auto(8, &hist, &health, &ping, t0 + 10, "s"));
        assert!(!is_server_excluded_for_auto(9, &hist, &health, &ping, t0 + 10, "s"));
        // annotate_scorable adjusts reliability
        let mut sc = servers[0].clone();
        sc.id = 7;
        annotate_scorable(&mut sc, &hist, &health, &ping, t0 + 10, "s");
        assert!(sc.reliability < 0.6);
    }
}
