//! Lifecycle helpers: Sparkle appcast parse/verify, backend bootstrap rules, heartbeat schedule,
//! diagnostics report. Mirrors PopVPN.Core.Updates.PopUpdateManager / SparkleAppcastReader and
//! PopApiClient.ApplyBootstrap / UI StartTunnelSessionTelemetry (recon IL).

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;

use crate::config::Settings;
use crate::store::Store;

/// Official heartbeat cadence recovered from UI MainViewModel.StartTunnelSessionTelemetry:
/// initial delay 120s, then every 120s (Task.Delay(TimeSpan.FromSeconds(120))).
pub const HEARTBEAT_INITIAL_DELAY_SECS: u64 = 120;
pub const HEARTBEAT_INTERVAL_SECS: u64 = 120;
/// Mid-session V2 connect feedback: 60s after connect, once, stage="mid_session",
/// session_duration_sec=60, outcome="ok".
pub const MID_SESSION_FEEDBACK_DELAY_SECS: u64 = 60;
pub const MID_SESSION_FEEDBACK_DURATION_SECS: i64 = 60;

// ---------------------------------------------------------------------------
// Sparkle appcast
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct AppcastItem {
    pub title: String,
    #[serde(rename = "sparkle_version")]
    pub version: String,
    pub short_version: String,
    pub pub_date: String,
    pub minimum_system_version: String,
    pub is_critical_update: bool,
    pub download_url: String,
    pub ed25519_signature: String,
    pub file_length: i64,
    pub file_type: String,
    pub release_notes_html: String,
    pub release_notes_link: String,
    pub operating_system: String,
    pub architecture: String,
}

impl AppcastItem {
    pub fn display_version(&self) -> &str {
        if self.short_version.trim().is_empty() {
            &self.version
        } else {
            &self.short_version
        }
    }
}

fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn strip_cdata(s: &str) -> String {
    let t = s.trim();
    if let Some(rest) = t.strip_prefix("<![CDATA[") {
        if let Some(end) = rest.find("]]>") {
            return rest[..end].to_string();
        }
    }
    t.to_string()
}

fn find_item_blocks(xml: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut search = 0usize;
    while let Some(rel) = xml[search..].find("<item") {
        let start = search + rel;
        // ensure not <items
        let after = &xml[start + "<item".len()..];
        if !(after.starts_with('>') || after.starts_with(' ') || after.starts_with('\t') || after.starts_with('\n') || after.starts_with('\r')) {
            search = start + 5;
            continue;
        }
        let Some(end_rel) = xml[start..].find("</item>") else {
            break;
        };
        let end = start + end_rel + "</item>".len();
        out.push(&xml[start..end]);
        search = end;
    }
    out
}

/// Extract inner text of an element by exact tag name (e.g. "sparkle:version", "title").
fn tag_inner<'a>(block: &'a str, tag: &str) -> Option<&'a str> {
    let open_pat = format!("<{}", tag);
    let close_pat = format!("</{}>", tag);
    let start = block.find(&open_pat)?;
    let after_name = &block[start + open_pat.len()..];
    let gt = after_name.find('>')?;
    // self-closing?
    if after_name[..gt].ends_with('/') {
        return Some("");
    }
    let content_start = start + open_pat.len() + gt + 1;
    let content_end = block[content_start..].find(&close_pat)? + content_start;
    Some(&block[content_start..content_end])
}

fn tag_exists(block: &str, tag: &str) -> bool {
    block.contains(&format!("<{}", tag))
}

fn attr_value(tag_chunk: &str, attr: &str) -> Option<String> {
    let pat = format!("{}=", attr);
    let mut search = 0usize;
    while let Some(rel) = tag_chunk[search..].find(&pat) {
        let idx = search + rel;
        // require boundary before attr name (space/newline)
        let prev_ok = idx == 0
            || tag_chunk[..idx]
                .chars()
                .last()
                .map(|c| c.is_whitespace())
                .unwrap_or(false);
        if !prev_ok {
            search = idx + pat.len();
            continue;
        }
        let rest = &tag_chunk[idx + pat.len()..];
        let rest_trim = rest.trim_start();
        let quote = rest_trim.chars().next()?;
        if quote != '"' && quote != '\'' {
            search = idx + pat.len();
            continue;
        }
        let after_q = &rest_trim[1..];
        let end = after_q.find(quote)?;
        return Some(xml_unescape(&after_q[..end]));
    }
    None
}

/// Minimal appcast XML parser (enough for Sparkle RSS: <item> fields + <enclosure> attrs).
pub fn parse_appcast(xml: &str) -> Vec<AppcastItem> {
    let mut out = Vec::new();
    if xml.trim().is_empty() {
        return out;
    }
    for block in find_item_blocks(xml) {
        let enc_start = match block.find("<enclosure") {
            Some(i) => i,
            None => continue,
        };
        let enc_end = block[enc_start..]
            .find('>')
            .map(|i| enc_start + i + 1)
            .unwrap_or(block.len());
        let enc = &block[enc_start..enc_end];
        let url = attr_value(enc, "url").unwrap_or_default().trim().to_string();
        if url.is_empty() {
            continue;
        }
        let mut item = AppcastItem {
            title: tag_inner(block, "title")
                .map(|s| xml_unescape(&strip_cdata(s)).trim().to_string())
                .unwrap_or_default(),
            download_url: url,
            version: tag_inner(block, "sparkle:version")
                .map(|s| strip_cdata(s).trim().to_string())
                .unwrap_or_default(),
            short_version: tag_inner(block, "sparkle:shortVersionString")
                .map(|s| strip_cdata(s).trim().to_string())
                .unwrap_or_default(),
            minimum_system_version: tag_inner(block, "sparkle:minimumSystemVersion")
                .map(|s| strip_cdata(s).trim().to_string())
                .unwrap_or_default(),
            is_critical_update: tag_exists(block, "sparkle:criticalUpdate"),
            release_notes_html: tag_inner(block, "description")
                .map(|s| strip_cdata(s))
                .unwrap_or_default(),
            release_notes_link: tag_inner(block, "sparkle:releaseNotesLink")
                .map(|s| strip_cdata(s).trim().to_string())
                .unwrap_or_default(),
            ed25519_signature: attr_value(enc, "sparkle:edSignature")
                .unwrap_or_default()
                .trim()
                .to_string(),
            file_type: attr_value(enc, "type").unwrap_or_default().trim().to_string(),
            pub_date: tag_inner(block, "pubDate")
                .map(|s| strip_cdata(s).trim().to_string())
                .unwrap_or_default(),
            operating_system: "windows".to_string(),
            architecture: String::new(),
            file_length: 0,
        };
        if let Some(len) = attr_value(enc, "length").and_then(|s| s.trim().parse::<i64>().ok()) {
            item.file_length = len;
        }
        if item.version.is_empty() {
            if let Some(v) = attr_value(enc, "sparkle:version") {
                item.version = v.trim().to_string();
            }
        }
        if item.short_version.is_empty() {
            if let Some(v) = attr_value(enc, "sparkle:shortVersionString") {
                item.short_version = v.trim().to_string();
            }
        }
        // os: element <sparkle:os> or attribute sparkle:os
        let os_val = tag_inner(block, "sparkle:os")
            .map(|s| strip_cdata(s).trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| attr_value(enc, "sparkle:os").map(|s| s.trim().to_string()));
        if let Some(os) = os_val {
            if !os.is_empty() {
                item.operating_system = os.to_lowercase();
            }
        }
        let arch_val = tag_inner(block, "sparkle:arch")
            .map(|s| strip_cdata(s).trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| attr_value(enc, "sparkle:arch").map(|s| s.trim().to_string()));
        if let Some(arch) = arch_val {
            if !arch.is_empty() {
                item.architecture = arch.to_lowercase();
            }
        }
        out.push(item);
    }
    out
}

/// IsCompatibleForArchitecture exact from SparkleAppcastReader IL.
pub fn is_compatible_for_architecture(item: &AppcastItem, target_arch: &str) -> bool {
    let os = item.operating_system.trim().to_lowercase();
    let arch = item.architecture.trim().to_lowercase();
    if target_arch == "arm64" {
        if os == "windows-arm64" {
            if arch.is_empty() {
                return true;
            }
            return arch == "arm64";
        }
        if os == "windows" || os.is_empty() {
            return arch == "arm64";
        }
        if os == "windows-x64" {
            return false;
        }
        return false;
    }
    // x64
    if os == "windows-x64" {
        if arch.is_empty() {
            return true;
        }
        return arch == "x64";
    }
    if os == "windows" || os.is_empty() {
        if arch.is_empty() {
            return true;
        }
        return arch == "x64";
    }
    false
}

/// CompareVersions exact: trim leading v/V; split on ['.', '-', '+']; per-part numeric compare,
/// else OrdinalIgnoreCase compare; missing parts are "0".
pub fn compare_versions(v1: &str, v2: &str) -> i32 {
    if v1.trim().is_empty() && v2.trim().is_empty() {
        return 0;
    }
    if v1.trim().is_empty() {
        return -1;
    }
    if v2.trim().is_empty() {
        return 1;
    }
    let a = v1.trim().trim_start_matches(['v', 'V']);
    let b = v2.trim().trim_start_matches(['v', 'V']);
    let pa: Vec<&str> = a.split(['.', '-', '+']).collect();
    let pb: Vec<&str> = b.split(['.', '-', '+']).collect();
    let n = pa.len().max(pb.len());
    for i in 0..n {
        let x = pa.get(i).copied().unwrap_or("0");
        let y = pb.get(i).copied().unwrap_or("0");
        if let (Ok(ix), Ok(iy)) = (x.parse::<i32>(), y.parse::<i32>()) {
            if ix != iy {
                return if ix < iy { -1 } else { 1 };
            }
        } else {
            let c = x.to_lowercase().cmp(&y.to_lowercase());
            if c != std::cmp::Ordering::Equal {
                return if c == std::cmp::Ordering::Less { -1 } else { 1 };
            }
        }
    }
    0
}

/// IsNewer exact from SparkleAppcastReader IL.
pub fn is_newer(candidate: &AppcastItem, current_version: &str, current_build: i64) -> bool {
    if let Ok(cand_build) = candidate.version.trim().parse::<i64>() {
        if current_build > 0 {
            if cand_build > current_build {
                return true;
            }
            if cand_build < current_build {
                return false;
            }
        }
    }
    let cand_v = if candidate.short_version.is_empty() {
        candidate.version.as_str()
    } else {
        candidate.short_version.as_str()
    };
    compare_versions(cand_v, current_version) > 0
}

/// IsItemNewerThan exact.
pub fn is_item_newer_than(a: &AppcastItem, b: &AppcastItem) -> bool {
    if let (Ok(ab), Ok(bb)) = (a.version.trim().parse::<i64>(), b.version.trim().parse::<i64>()) {
        if ab != bb {
            return ab > bb;
        }
    }
    let av = if a.short_version.is_empty() { &a.version } else { &a.short_version };
    let bv = if b.short_version.is_empty() { &b.version } else { &b.short_version };
    compare_versions(av, bv) > 0
}

/// FindNewestUpdate exact: filter compatible arch, filter newer than current, pick newest.
pub fn find_newest_update<'a>(
    items: &'a [AppcastItem],
    current_version: &str,
    current_build: i64,
    target_arch: &str,
) -> Option<&'a AppcastItem> {
    let arch = if target_arch.trim().is_empty() {
        current_arch()
    } else {
        target_arch
    };
    let mut best: Option<&AppcastItem> = None;
    for it in items {
        if !is_compatible_for_architecture(it, arch) {
            continue;
        }
        if !is_newer(it, current_version, current_build) {
            continue;
        }
        match best {
            None => best = Some(it),
            Some(b) => {
                if is_item_newer_than(it, b) {
                    best = Some(it);
                }
            }
        }
    }
    best
}

pub fn current_arch() -> &'static str {
    if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "x64"
    }
}

/// Split app version string "1.1.6.9" -> ("1.1.6", 9) mirroring FormatAssemblyVersion /
/// ExtractAssemblyBuildNumber (Major.Minor.Max(0,Build), Revision).
pub fn split_app_version(ver: &str) -> (String, i64) {
    let parts: Vec<&str> = ver.trim().split('.').collect();
    let num = |i: usize| -> i64 { parts.get(i).and_then(|s| s.parse::<i64>().ok()).unwrap_or(0) };
    let major = num(0);
    let minor = num(1);
    let build = num(2).max(0);
    let revision = if parts.len() >= 4 { num(3) } else { 0 };
    (format!("{}.{}.{}", major, minor, build), revision)
}

/// Verify Ed25519 signature over arbitrary bytes with the Sparkle public key (Windows platform).
pub fn verify_file_signature(pubkey: &[u8; 32], data: &[u8], sig_b64: &str) -> Result<()> {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(sig_b64.trim())
        .map_err(|e| anyhow!("invalid signature base64: {e}"))?;
    if sig_bytes.len() != 64 {
        bail!("invalid Ed25519 signature length: {}", sig_bytes.len());
    }
    let mut arr = [0u8; 64];
    arr.copy_from_slice(&sig_bytes);
    let sig = Signature::from_bytes(&arr);
    let vk = VerifyingKey::from_bytes(pubkey).map_err(|e| anyhow!("invalid Sparkle pubkey: {e}"))?;
    vk.verify(data, &sig)
        .map_err(|_| anyhow!("Ed25519 signature verification FAILED! The update binary cannot be trusted."))
}

/// Fetch the Sparkle appcast XML (plain HTTPS, generic client, official UA "(Sparkle)").
pub fn fetch_appcast_text(url: &str, app_version: &str) -> Result<String> {
    let client = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(25))
        .build()
        .context("build appcast http client")?;
    let ua = format!("PopVPN-Windows/{} (Sparkle)", app_version);
    let resp = client
        .get(url)
        .header("User-Agent", ua)
        .header("Accept", "*/*")
        .send()
        .with_context(|| format!("GET {}", url))?;
    let status = resp.status();
    if !status.is_success() {
        bail!("Appcast feed returned HTTP {}", status);
    }
    resp.text().context("read appcast body")
}

// ---------------------------------------------------------------------------
// Bootstrap (v1/app/version + ApplyBootstrap)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct BootstrapRules {
    pub client_country: String,
    pub censorship_tier: String,
    pub recommended_mode: String,
    pub prefer_fresh_http1: bool,
    pub prefer_chunked_envelope: bool,
}

/// ApplyBootstrap rule: prefer fresh HTTP/1.1 + chunked envelope when network flag set OR
/// censorship_tier in {high, ultra} OR client_country == "RU". (IL_0080..IL_00ef)
pub fn compute_bootstrap_rules(network: Option<&Value>) -> BootstrapRules {
    let mut r = BootstrapRules::default();
    let Some(net) = network else { return r };
    if let Some(v) = net.get("client_country").and_then(|x| x.as_str()) {
        r.client_country = v.trim().to_uppercase();
    }
    if let Some(v) = net.get("censorship_tier").and_then(|x| x.as_str()) {
        r.censorship_tier = v.trim().to_lowercase();
    }
    if let Some(v) = net.get("recommended_mode").and_then(|x| x.as_str()) {
        r.recommended_mode = crate::config::normalize_mode(v).to_string();
    }
    let flag = net.get("prefer_fresh_http1").and_then(|x| x.as_bool()).unwrap_or(false)
        || net.get("prefer_chunked_envelope").and_then(|x| x.as_bool()).unwrap_or(false);
    let hard = r.censorship_tier == "high"
        || r.censorship_tier == "ultra"
        || r.client_country == "RU";
    if flag || hard {
        r.prefer_fresh_http1 = true;
        r.prefer_chunked_envelope = true;
    }
    r
}

// ---------------------------------------------------------------------------
// Heartbeat schedule
// ---------------------------------------------------------------------------

/// Heartbeat tick timestamps (seconds since connect) for a session of `total_secs`:
/// 120, 240, 360, ... (initial delay 120s, interval 120s).
pub fn heartbeat_times(total_secs: u64) -> Vec<u64> {
    let mut out = Vec::new();
    let mut t = HEARTBEAT_INITIAL_DELAY_SECS;
    while t <= total_secs {
        out.push(t);
        t += HEARTBEAT_INTERVAL_SECS;
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MidSessionFeedback {
    pub node_id: i64,
    pub transport_key: String,
    pub dispatch_token: String,
    pub outcome: String,
    pub stage: String,
    pub session_duration_sec: i64,
}

/// Mid-session feedback condition from UI `b__1`: fires once at >=60s when connected and
/// node_id>0, transport_key and dispatch_token non-empty.
pub fn mid_session_feedback_due(
    elapsed_secs: u64,
    already_sent: bool,
    connected: bool,
    node_id: i64,
    transport_key: &str,
    dispatch_token: &str,
) -> Option<MidSessionFeedback> {
    if already_sent
        || elapsed_secs < MID_SESSION_FEEDBACK_DELAY_SECS
        || !connected
        || node_id <= 0
        || transport_key.trim().is_empty()
        || dispatch_token.trim().is_empty()
    {
        return None;
    }
    Some(MidSessionFeedback {
        node_id,
        transport_key: transport_key.to_string(),
        dispatch_token: dispatch_token.to_string(),
        outcome: "ok".to_string(),
        stage: "mid_session".to_string(),
        session_duration_sec: MID_SESSION_FEEDBACK_DURATION_SECS,
    })
}

// ---------------------------------------------------------------------------
// Diagnostics
// ---------------------------------------------------------------------------

pub fn diagnostics_log_path(state_dir: &Path) -> std::path::PathBuf {
    state_dir.join("diagnostics.log")
}

pub fn append_diag_log(state_dir: &Path, line: &str) {
    use std::io::Write;
    let p = diagnostics_log_path(state_dir);
    if let Some(parent) = p.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&p) {
        let ts = crate::api::unix_now();
        let _ = writeln!(f, "{} {}", ts, line);
    }
    // Cap diagnostics.log to the last 150 entries (spec diagnostics cap).
    if let Ok(content) = std::fs::read_to_string(&p) {
        let lines: Vec<&str> = content.lines().collect();
        if lines.len() > 150 {
            let keep = lines[lines.len() - 150..].join("\n") + "\n";
            let _ = std::fs::write(&p, keep);
        }
    }
}

fn last6(s: &str) -> String {
    let n = s.chars().count();
    if n <= 6 {
        s.to_string()
    } else {
        s.chars().skip(n - 6).collect()
    }
}

fn is_ipv4_token(w: &str) -> bool {
    let parts: Vec<&str> = w.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    parts
        .iter()
        .all(|p| !p.is_empty() && p.len() <= 3 && p.chars().all(|c| c.is_ascii_digit()) && p.parse::<u16>().map(|n| n <= 255).unwrap_or(false))
}

/// Sanitize diagnostics lines per official `Sanitize`: Bearer tokens, JWT (eyJ...), Sanctum
/// (digits|long), IPv4 addresses. Kept dependency-free.
fn redact_token_core(t: &str) -> String {
    let trailing: String = t
        .chars()
        .rev()
        .take_while(|c| *c == ',' || *c == '.' || *c == ';' || *c == ')' || *c == '"' || *c == '\'')
        .collect::<String>();
    let trailing: String = trailing.chars().rev().collect();
    let core = &t[..t.len().saturating_sub(trailing.len())];
    if core.len() >= 8 {
        format!("<redacted>{}", trailing)
    } else {
        t.to_string()
    }
}

/// Sanitize diagnostics lines per official `Sanitize`: Bearer tokens (including `Bearer:`),
/// JWT (`eyJ...`), Sanctum (`digits|long`), IPv4 addresses (bare or `key=1.2.3.4`).
pub fn sanitize_diag_line(line: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut redact_next = false;
    for w in line.split_whitespace() {
        let mut t = w.to_string();
        if redact_next {
            t = redact_token_core(&t);
            redact_next = false;
        }
        let lower = t.to_lowercase();
        if lower == "bearer" || lower.starts_with("bearer:") || lower.starts_with("bearer,") {
            // `Bearer:` / `Bearer:` glued with token
            if let Some((_, rest)) = t.split_once(':') {
                if !rest.is_empty() {
                    t = format!("Bearer:{}", redact_token_core(rest));
                } else {
                    t = "Bearer:".to_string();
                    redact_next = true;
                }
            } else {
                redact_next = true;
            }
        } else if t.starts_with("eyJ") && t.matches('.').count() >= 2 {
            t = "<jwt-redacted>".to_string();
        } else if let Some((head, tail)) = t.split_once('|') {
            if !head.is_empty()
                && head.chars().all(|c| c.is_ascii_digit())
                && tail.chars().filter(|c| c.is_ascii_alphanumeric()).count() >= 20
            {
                t = "<token-redacted>".to_string();
            }
        } else if let Some((k, v)) = t.split_once('=') {
            if is_ipv4_token(v) {
                t = format!("{}=…", k);
            }
        } else if is_ipv4_token(&t) {
            t = "…".to_string();
        }
        out.push(t);
    }
    out.join(" ")
}

/// Build a redacted diagnostics report (official §13 shape; secrets truncated / sanitized).
pub fn build_diagnostics_report(
    state_dir: &Path,
    settings: &Settings,
    app_version: &str,
) -> Result<String> {
    let store = Store::open(state_dir.to_path_buf())?;
    let token = store.get_string("pop.auth.token").unwrap_or_default();
    let refresh = store.get_string("pop.auth.refresh_token").unwrap_or_default();
    let acct = store.get_string("pop.auth.account_number").unwrap_or_default();
    let device = store.get_string("pop.device.id").unwrap_or_default();
    let offset = store.get_string("pop.clock_offset").unwrap_or_else(|| "0".into());
    let pid = store.get_string("pop.connect.pid").unwrap_or_default();
    let source = store.get_string("pop.connect.source").unwrap_or_default();
    let ks_active = crate::killswitch::active_plan(state_dir).is_some();
    let sub = store.get_string("pop.auth.has_subscription").unwrap_or_default();

    let mut out = String::new();
    out.push_str("=== PopVPN Windows Diagnostics Report ===\n");
    out.push_str(&format!("Generated: {}\n\n", crate::api::unix_now()));
    out.push_str("--- Runtime Summary ---\n");
    out.push_str(&format!("App Version: {}\n", app_version));
    out.push_str(&format!("Service Pipe: {}\n", if pid.is_empty() { "Offline" } else if std::path::Path::new(&format!("/proc/{}", pid)).exists() { "Connected" } else { "Offline" }));
    out.push_str(&format!("Tunnel Status: {}\n", if source.is_empty() { "Disconnected" } else { source.as_str() }));
    out.push_str(&format!("Active Protocol: {}\n", store.get_string("pop.connect.transport_key").unwrap_or_default()));
    out.push_str(&format!("Connection Mode: {}\n", crate::config::normalize_mode(&settings.connection_mode)));
    out.push_str(&format!("Censorship Tier: {}\n", store.get_string("pop.bootstrap.censorship_tier").unwrap_or_default()));
    out.push_str(&format!("Kill Switch: {}\n", if settings.kill_switch_enabled { "On" } else { "Off" }));
    out.push_str(&format!("Allow LAN: {}\n", if settings.allow_lan { "On" } else { "Off" }));
    out.push_str("IPv6 Leak Block: Always Active\n");
    out.push_str(&format!("Origin Country: {}\n", settings.origin_country.as_deref().unwrap_or("null")));
    out.push_str(&format!("Platform: {}/{}\n", std::env::consts::OS, std::env::consts::ARCH));
    out.push_str(&format!("State Dir: {}\n", state_dir.display()));
    out.push_str(&format!("Logged In: {}\n", !token.is_empty()));
    out.push_str(&format!("Subscription: {}\n", if sub.is_empty() { "<unknown>".into() } else { sub.clone() }));
    out.push_str(&format!("Account Number (last6): {}\n", if acct.is_empty() { "<none>".into() } else { last6(&acct) }));
    out.push_str(&format!("Token (last6): {}\n", if token.is_empty() { "<none>".into() } else { last6(&token) }));
    out.push_str(&format!("Refresh Token (last6): {}\n", if refresh.is_empty() { "<none>".into() } else { last6(&refresh) }));
    out.push_str(&format!("Device ID (last6): {}\n", if device.is_empty() { "<none>".into() } else { last6(&device) }));
    out.push_str(&format!("Clock Offset Seconds: {}\n", offset));
    out.push_str(&format!("Kill Switch Active: {}\n", ks_active));
    if let Some(plan) = crate::killswitch::active_plan(state_dir) {
        out.push_str(&format!("Kill Switch Plan: {}\n", serde_json::to_string(&plan).unwrap_or_default()));
    }
    out.push_str(&format!("Force Update: {}\n", store.get_string("pop.force_update").unwrap_or_default()));
    out.push_str(&format!("Prefer Chunked Envelope: {}\n", store.get_string("pop.prefer_chunked_envelope").unwrap_or_default()));
    out.push_str("\n--- Settings (official UserSettings keys) ---\n");
    out.push_str(&serde_json::to_string_pretty(&settings.to_official_json()).unwrap_or_default());
    out.push_str("\n--- Settings (CLI extensions) ---\n");
    out.push_str(&serde_json::to_string_pretty(&settings.to_value()).unwrap_or_default());
    out.push_str("\n--- Client Events (oldest -> newest) ---\n");
    if let Ok(raw) = std::fs::read_to_string(diagnostics_log_path(state_dir)) {
        let lines: Vec<&str> = raw.lines().collect();
        let start = lines.len().saturating_sub(150);
        if lines.is_empty() {
            out.push_str("(no client events recorded)\n");
        } else {
            for l in &lines[start..] {
                out.push_str(&sanitize_diag_line(l));
                out.push('\n');
            }
        }
    } else {
        out.push_str("(no client events recorded)\n");
    }
    out.push_str("--- Service Events ---\n");
    out.push_str("(no service events recorded)\n");
    Ok(out)
}
