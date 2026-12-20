//! Connect failover budget + rollback snapshot + crash-recovery constants (spec-config-full §8.6).
//!
//! Official semantics:
//! - `_v2ConnectDeadline = now + 60 s` (initial route budget).
//! - Retryable errors (not 401/403/423/426/429, not cancellation, not 403 premium_required):
//!   while budget allows and `_routeFailoverCount <= 7`, pick next auto location via
//!   `PickNextAutoLocation(servers, failed)` (mark failed location), 250 ms delay, retry.
//! - On Error with retries remaining the deadline is extended `+45 s`.
//! - On success failover counters reset and `_lastVerifiedSnapshot` is stored.
//! - Live-switch failure: `AttemptRollbackToPreviousTunnelAsync` restores the last verified
//!   snapshot ("Could not switch to <name> — kept your previous connection.").
//! - Service crash recovery: up to 3 restart attempts with `_crashRecoveryBackoffMs` array
//!   (exact IL RVA values not extractable from dump; we use conservative 500/1500/3000 ms).
//!
//! All functions here are pure/testable; host changes happen in main.rs.

use serde::{Deserialize, Serialize};
use std::path::Path;

pub const CONNECT_DEADLINE_SECS: i64 = 60;
pub const FAILOVER_EXTENSION_SECS: i64 = 45;
pub const MAX_ROUTE_FAILOVERS: u32 = 7;
pub const FAILOVER_RETRY_DELAY_MS: u64 = 250;
pub const MAX_CRASH_RECOVERIES: usize = 3;
pub const CRASH_BACKOFF_MS: [u64; 3] = [500, 1500, 3000];
pub const ROLLBACK_SNAPSHOT_FILE: &str = "rollback-snapshot.json";
pub const NON_RETRYABLE_STATUS: [u16; 5] = [401, 403, 423, 426, 429];

/// `IsTerminalNonRetryableError` (spec §8.6.9): status 401/403/423/426/429 are terminal;
/// 403 `premium_required` is handled by subscription check and does not failover.
pub fn is_terminal_non_retryable(status: Option<u16>, code: Option<&str>) -> bool {
    if let Some(s) = status {
        if NON_RETRYABLE_STATUS.contains(&s) {
            return true;
        }
    }
    matches!(code.map(|c| c.to_lowercase()).as_deref(), Some("premium_required"))
}

/// Terminal classification for a transport/network error string (xray spawn/probe failure).
pub fn is_retryable_message(msg: &str) -> bool {
    let m = msg.to_lowercase();
    !(m.contains("premium_required") || m.contains("unauthorized") && m.contains("401"))
}

#[derive(Debug, Clone)]
pub struct FailoverBudget {
    pub deadline_unix: i64,
    pub failover_count: u32,
    pub max_failovers: u32,
    pub manual_selection: bool,
    pub user_stopped: bool,
    pub connected: bool,
}

impl FailoverBudget {
    pub fn new(now: i64) -> Self {
        Self {
            deadline_unix: now + CONNECT_DEADLINE_SECS,
            failover_count: 0,
            max_failovers: MAX_ROUTE_FAILOVERS,
            manual_selection: false,
            user_stopped: false,
            connected: true,
        }
    }
    pub fn manual(mut self, manual: bool) -> Self {
        self.manual_selection = manual;
        self
    }
    pub fn before_deadline(&self, now: i64) -> bool {
        now < self.deadline_unix
    }
    pub fn retries_remaining(&self) -> bool {
        self.failover_count < self.max_failovers
    }
    /// Whether another location failover is permitted right now.
    pub fn can_failover(&self, now: i64) -> bool {
        !self.manual_selection
            && !self.user_stopped
            && self.connected
            && self.retries_remaining()
            && self.before_deadline(now)
    }
    /// Record a failed route attempt: increments failover count and extends the deadline by
    /// +45 s when retries remain (official Error handler). Returns true if failover may continue.
    pub fn on_error(&mut self, now: i64) -> bool {
        if self.manual_selection || self.user_stopped {
            return false;
        }
        self.failover_count += 1;
        if self.retries_remaining() {
            self.deadline_unix = self.deadline_unix.max(now) + FAILOVER_EXTENSION_SECS;
            true
        } else {
            false
        }
    }
    /// Success clears failover counters (official: "clear failover counters").
    pub fn on_success(&mut self, now: i64) {
        self.failover_count = 0;
        self.connected = true;
        self.deadline_unix = now + CONNECT_DEADLINE_SECS;
    }
    pub fn remaining_secs(&self, now: i64) -> i64 {
        (self.deadline_unix - now).max(0)
    }
}

/// `PickNextAutoLocation(servers, failed)` (spec §8.6.3): builds the reconnect order from
/// recommended locations first, then the rest of the selectable list, skipping failed ids
/// (case-insensitive exact match) and already-tried ids. Returns None when exhausted.
pub fn pick_next_auto_location(
    recommended: &[String],
    selectable: &[String],
    failed: &[String],
) -> Option<String> {
    let is_failed = |id: &str| failed.iter().any(|f| f.eq_ignore_ascii_case(id));
    let mut order: Vec<String> = Vec::new();
    for r in recommended {
        if !r.trim().is_empty() && !order.iter().any(|x| x.eq_ignore_ascii_case(r)) {
            order.push(r.clone());
        }
    }
    for s in selectable {
        if !s.trim().is_empty() && !order.iter().any(|x| x.eq_ignore_ascii_case(s)) {
            order.push(s.clone());
        }
    }
    order.into_iter().find(|id| !is_failed(id))
}

/// Official `AttemptRollbackToPreviousTunnelAsync` snapshot. Stored in state dir as JSON.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RollbackSnapshot {
    #[serde(default)]
    pub location_id: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub node_id: Option<i64>,
    #[serde(default)]
    pub transport_key: String,
    #[serde(default)]
    pub dispatch_token: Option<String>,
    #[serde(default)]
    pub origin_country: Option<String>,
    #[serde(default)]
    pub config_json: String,
    #[serde(default)]
    pub saved_at_unix: i64,
}

impl RollbackSnapshot {
    pub fn message(&self) -> String {
        let name = if self.display_name.trim().is_empty() {
            self.location_id.clone()
        } else {
            self.display_name.clone()
        };
        format!("Could not switch to {} — kept your previous connection.", name)
    }
}

pub fn snapshot_path(state_dir: &Path) -> std::path::PathBuf {
    state_dir.join(ROLLBACK_SNAPSHOT_FILE)
}

pub fn save_snapshot(state_dir: &Path, snap: &RollbackSnapshot) -> std::io::Result<()> {
    std::fs::create_dir_all(state_dir)?;
    std::fs::write(
        snapshot_path(state_dir),
        serde_json::to_string_pretty(snap).unwrap_or_default(),
    )
}

pub fn load_snapshot(state_dir: &Path) -> Option<RollbackSnapshot> {
    let raw = std::fs::read_to_string(snapshot_path(state_dir)).ok()?;
    serde_json::from_str::<RollbackSnapshot>(&raw)
        .ok()
        .filter(|s| !s.config_json.trim().is_empty())
}

pub fn clear_snapshot(state_dir: &Path) {
    let _ = std::fs::remove_file(snapshot_path(state_dir));
}

/// Crash-recovery backoff for attempt index (0-based); None when attempt >= max.
pub fn crash_backoff_ms(attempt: usize) -> Option<u64> {
    if attempt >= MAX_CRASH_RECOVERIES {
        None
    } else {
        Some(CRASH_BACKOFF_MS[attempt])
    }
}

/// Tracks xray crash-recovery attempts with backoff; success resets.
#[derive(Debug, Clone, Default)]
pub struct CrashRecovery {
    pub attempts: usize,
    pub last_restart_unix: Option<i64>,
}

impl CrashRecovery {
    /// Returns backoff ms to wait before the next restart attempt, or None if exhausted.
    pub fn next_backoff(&self) -> Option<u64> {
        crash_backoff_ms(self.attempts)
    }
    pub fn record_attempt(&mut self, now: i64) {
        self.last_restart_unix = Some(now);
        self.attempts += 1;
    }
    pub fn reset(&mut self) {
        self.attempts = 0;
        self.last_restart_unix = None;
    }
    pub fn exhausted(&self) -> bool {
        self.attempts >= MAX_CRASH_RECOVERIES
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_status_classes() {
        for s in [401u16, 403, 423, 426, 429] {
            assert!(is_terminal_non_retryable(Some(s), None), "status {s}");
        }
        for s in [0u16, 200, 400, 404, 408, 409, 500, 502, 503] {
            assert!(!is_terminal_non_retryable(Some(s), None), "status {s}");
        }
        assert!(is_terminal_non_retryable(None, Some("premium_required")));
        assert!(!is_terminal_non_retryable(None, Some("network_error")));
    }

    #[test]
    fn budget_deadline_extension_and_cap() {
        let t0 = 1_000_000i64;
        let mut b = FailoverBudget::new(t0);
        assert_eq!(b.deadline_unix, t0 + 60);
        assert!(b.can_failover(t0 + 59));
        assert!(!b.can_failover(t0 + 60));
        // error extends deadline by 45 s when retries remain
        let cont = b.on_error(t0 + 30);
        assert!(cont);
        assert_eq!(b.failover_count, 1);
        // deadline extended by +45 s from previous deadline (t0+60 -> t0+105)
        assert_eq!(b.deadline_unix, t0 + 60 + FAILOVER_EXTENSION_SECS);
        assert!(b.can_failover(t0 + 70));
        assert!(b.can_failover(t0 + 104));
        assert!(!b.can_failover(t0 + 105));
        // burn remaining failovers then cap at 7
        let mut now = t0 + 30;
        for i in 2..=6 {
            now += 1;
            let cont = b.on_error(now);
            assert!(cont, "attempt {i}");
            assert_eq!(b.failover_count, i as u32);
        }
        now += 1;
        let cont7 = b.on_error(now);
        assert!(!cont7, "7th failover exhausts budget");
        assert_eq!(b.failover_count, 7);
        now += 1;
        assert!(!b.can_failover(now)); // 7 reached
        assert!(!b.on_error(now));
        assert_eq!(b.failover_count, 8);
        // success resets counters + deadline
        b.on_success(now);
        assert_eq!(b.failover_count, 0);
        assert_eq!(b.deadline_unix, now + CONNECT_DEADLINE_SECS);
        // manual selection blocks failover
        let m = FailoverBudget::new(t0).manual(true);
        assert!(!m.can_failover(t0));
        assert!(is_retryable_message("xray route probe failed"));
        assert!(!is_retryable_message("premium_required"));
    }

    #[test]
    fn pick_next_auto_location_order_and_skip() {
        let rec = vec!["NL".to_string(), "SG".to_string()];
        let sel = vec!["NL".to_string(), "SG".to_string(), "US".to_string(), "JP".to_string()];
        assert_eq!(pick_next_auto_location(&rec, &sel, &[]).as_deref(), Some("NL"));
        assert_eq!(
            pick_next_auto_location(&rec, &sel, &["NL".to_string()]).as_deref(),
            Some("SG")
        );
        let failed = vec!["nl".to_string(), "SG".to_string()];
        assert_eq!(pick_next_auto_location(&rec, &sel, &failed).as_deref(), Some("US"));
        let all = vec!["NL".to_string(), "SG".to_string(), "US".to_string(), "JP".to_string()];
        assert_eq!(pick_next_auto_location(&rec, &sel, &all), None);
        // dedupe recommended/selectable
        let dup = vec!["NL".to_string(), "NL".to_string(), "US".to_string()];
        assert_eq!(
            pick_next_auto_location(&dup, &dup, &["NL".to_string()]).as_deref(),
            Some("US")
        );
    }

    #[test]
    fn snapshot_persistence_and_message() {
        let dir = std::env::temp_dir().join(format!("popvpn-fo-{}-{}", std::process::id(), rand::random::<u32>()));
        let snap = RollbackSnapshot {
            location_id: "nl-1".into(),
            display_name: "Netherlands".into(),
            node_id: Some(2988),
            transport_key: "vless_reality".into(),
            dispatch_token: Some("tok".into()),
            origin_country: Some("ID".into()),
            config_json: "{\"outbounds\":[]}".into(),
            saved_at_unix: 123,
        };
        save_snapshot(&dir, &snap).unwrap();
        let loaded = load_snapshot(&dir).unwrap();
        assert_eq!(loaded.node_id, Some(2988));
        assert!(loaded.message().contains("Netherlands"));
        assert!(loaded.message().contains("kept your previous connection"));
        clear_snapshot(&dir);
        assert!(load_snapshot(&dir).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn crash_recovery_backoff() {
        assert_eq!(crash_backoff_ms(0), Some(500));
        assert_eq!(crash_backoff_ms(1), Some(1500));
        assert_eq!(crash_backoff_ms(2), Some(3000));
        assert_eq!(crash_backoff_ms(3), None);
        let mut c = CrashRecovery::default();
        assert!(!c.exhausted());
        c.record_attempt(1);
        c.record_attempt(2);
        c.record_attempt(3);
        assert!(c.exhausted());
        assert_eq!(c.next_backoff(), None);
        c.reset();
        assert_eq!(c.next_backoff(), Some(500));
    }
}
