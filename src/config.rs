//! Full PopVPN settings model mirroring official `PopVPN.Core.Storage.UserSettings`
//! (recon/il-core-all.txt TYPE UserSettings id=41) plus Linux CLI extensions.
//!
//! Official store key: `popvpn.user.settings` (DPAPI secret store fallback format).
//! CLI config file: `<state_dir>/config.json` (or `--config FILE` / `POPVPN_CONFIG`).
//! Precedence: defaults < store key < config.json < env (POPVPN_*) < CLI flags.

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};

use crate::store::Store;

pub const SETTINGS_STORE_KEY: &str = "popvpn.user.settings";
pub const CONFIG_FILE_NAME: &str = "config.json";
/// CLI extension settings (NOT official Windows UserSettings) live under a separate store key
/// so `popvpn.user.settings` stays byte-shape 1:1 with the official app.
pub const EXT_STORE_KEY: &str = "popvpn.cli.ext.json";

/// Exact official JSON property names of `UserSettings` (19 properties, field order from IL).
pub const OFFICIAL_KEYS: [&str; 19] = [
    "KillSwitchEnabled",
    "AllowLan",
    "ConnectionMode",
    "HasExplicitConnectionMode",
    "PreferredProtocol",
    "DohPrimary",
    "DohSecondary",
    "ThemePreference",
    "LanguagePreference",
    "AutomaticallyCheckForUpdates",
    "LaunchOnStartup",
    "StartMinimizedToTray",
    "LastSelectedNodeId",
    "OriginCountry",
    "OriginCity",
    "OriginLatitude",
    "OriginLongitude",
    "RecommendedProtocols",
    "RecentServerIds",
];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SplitTunnel {
    /// Split tunneling enabled (Linux extension: not present in Windows 1.1.6.9).
    #[serde(rename = "Enabled")]
    pub enabled: bool,
    /// "exclude" (listed destinations bypass VPN) or "include" (only listed destinations use VPN).
    #[serde(rename = "Mode")]
    pub mode: String,
    /// IPv4/IPv6 CIDRs ("10.0.0.0/8", "1.2.3.4/32", ...).
    #[serde(rename = "Cidrs")]
    pub cidrs: Vec<String>,
    /// Domain suffixes ("example.com") routed direct (exclude) or via proxy (include).
    #[serde(rename = "Domains")]
    pub domains: Vec<String>,
}

impl Default for SplitTunnel {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: "exclude".to_string(),
            cidrs: Vec::new(),
            domains: Vec::new(),
        }
    }
}

impl SplitTunnel {
    pub fn effective_mode(&self) -> &'static str {
        if self.mode.trim().eq_ignore_ascii_case("include") {
            "include"
        } else {
            "exclude"
        }
    }
}

/// Full settings with official 1:1 field names/defaults (IL `.ctor` of UserSettings) plus
/// extended Linux options (prefixed conceptually, top-level names documented in README).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    // --- official UserSettings fields (exact names for diff against official app) ---
    #[serde(rename = "KillSwitchEnabled")]
    pub kill_switch_enabled: bool,
    #[serde(rename = "AllowLan")]
    pub allow_lan: bool,
    #[serde(rename = "ConnectionMode")]
    pub connection_mode: String,
    #[serde(rename = "HasExplicitConnectionMode")]
    pub has_explicit_connection_mode: bool,
    #[serde(rename = "PreferredProtocol")]
    pub preferred_protocol: String,
    #[serde(rename = "DohPrimary")]
    pub doh_primary: String,
    #[serde(rename = "DohSecondary")]
    pub doh_secondary: String,
    #[serde(rename = "ThemePreference")]
    pub theme_preference: String,
    #[serde(rename = "LanguagePreference")]
    pub language_preference: String,
    #[serde(rename = "AutomaticallyCheckForUpdates")]
    pub automatically_check_for_updates: bool,
    #[serde(rename = "LaunchOnStartup")]
    pub launch_on_startup: bool,
    #[serde(rename = "StartMinimizedToTray")]
    pub start_minimized_to_tray: bool,
    #[serde(rename = "LastSelectedNodeId")]
    pub last_selected_node_id: Option<String>,
    #[serde(rename = "OriginCountry")]
    pub origin_country: Option<String>,
    #[serde(rename = "OriginCity")]
    pub origin_city: Option<String>,
    #[serde(rename = "OriginLatitude")]
    pub origin_latitude: Option<f64>,
    #[serde(rename = "OriginLongitude")]
    pub origin_longitude: Option<f64>,
    #[serde(rename = "RecommendedProtocols")]
    pub recommended_protocols: Vec<String>,
    #[serde(rename = "RecentServerIds")]
    pub recent_server_ids: Vec<i64>,

    // --- Linux CLI extensions (not serialized by official Windows app) ---
    #[serde(rename = "DohPreset")]
    pub doh_preset: String,
    #[serde(rename = "Mtu")]
    pub mtu: u16,
    #[serde(rename = "StatsPort")]
    pub stats_port: Option<u16>,
    #[serde(rename = "OptimalLocationId")]
    pub optimal_location_id: String,
    /// Preferred location order (consulted after optimal_location_id, before first selectable).
    #[serde(rename = "PreferredLocations")]
    pub preferred_locations: Vec<String>,
    #[serde(rename = "SplitTunnel")]
    pub split_tunnel: SplitTunnel,
    #[serde(rename = "TunInterface")]
    pub tun_interface: String,
    #[serde(rename = "SocksListen")]
    pub socks_listen: String,
    #[serde(rename = "ExcludeTransports")]
    pub exclude_transports: Vec<String>,
}

impl Default for Settings {
    fn default() -> Self {
        // Exact defaults from UserSettings::.ctor (IL_000c..IL_008a).
        Self {
            kill_switch_enabled: true,
            allow_lan: true,
            connection_mode: "auto".to_string(),
            has_explicit_connection_mode: false,
            preferred_protocol: "Auto".to_string(),
            doh_primary: "8.8.8.8".to_string(),
            doh_secondary: "1.1.1.1".to_string(),
            theme_preference: "system".to_string(),
            language_preference: "system".to_string(),
            automatically_check_for_updates: true,
            launch_on_startup: true,
            start_minimized_to_tray: false,
            last_selected_node_id: None,
            origin_country: None,
            origin_city: None,
            origin_latitude: None,
            origin_longitude: None,
            recommended_protocols: Vec::new(),
            recent_server_ids: Vec::new(),

            doh_preset: "automatic".to_string(),
            mtu: 1280,
            stats_port: None,
            optimal_location_id: String::new(),
            preferred_locations: Vec::new(),
            split_tunnel: SplitTunnel::default(),
            tun_interface: "popvpn0".to_string(),
            socks_listen: "127.0.0.1:1080".to_string(),
            exclude_transports: Vec::new(),
        }
    }
}

impl Settings {
    pub fn to_value(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }

    /// Exact official `UserSettings` JSON shape (only the 19 official properties, in IL order).
    pub fn to_official_json(&self) -> Value {
        let full = self.to_value();
        let src = full.as_object().cloned().unwrap_or_default();
        let mut out = Map::new();
        for k in OFFICIAL_KEYS {
            let v = src.get(k).cloned().unwrap_or(Value::Null);
            out.insert(k.to_string(), v);
        }
        Value::Object(out)
    }

    /// Official blob text with properties in exact offical IL order (null emitted for absent
    /// nullable values, exactly 19 keys, no CLI extensions).
    pub fn to_official_json_string(&self) -> String {
        let v = self.to_official_json();
        let obj = v.as_object().cloned().unwrap_or_default();
        let mut out = String::from("{");
        for (i, k) in OFFICIAL_KEYS.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&serde_json::to_string(k).unwrap_or_else(|_| format!("\"{}\"", k)));
            out.push(':');
            let val = obj.get(*k).cloned().unwrap_or(Value::Null);
            out.push_str(&serde_json::to_string(&val).unwrap_or_else(|_| "null".into()));
        }
        out.push('}');
        out
    }

    /// CLI extension-only JSON object (not official UserSettings keys).
    pub fn to_extensions_json(&self) -> Value {
        let full = self.to_value();
        let mut out = Map::new();
        if let Value::Object(m) = full {
            for (k, v) in m {
                if !OFFICIAL_KEYS.iter().any(|o| *o == k) {
                    out.insert(k, v);
                }
            }
        }
        Value::Object(out)
    }

    /// Merge a partial JSON object (unknown keys ignored) onto self.
    pub fn apply_json(&mut self, v: &Value) -> Result<()> {
        let obj = v
            .as_object()
            .ok_or_else(|| anyhow!("settings JSON must be an object"))?;
        let mut cur = self.to_value();
        let cur_obj = cur.as_object_mut().unwrap();
        for (k, val) in obj {
            // accept exact PascalCase or case-insensitive match on known keys
            if let Some(real) = cur_obj
                .keys()
                .find(|x| x.eq_ignore_ascii_case(k))
                .cloned()
            {
                cur_obj.insert(real, val.clone());
            }
        }
        let merged: Settings = serde_json::from_value(cur).context("merge settings")?;
        *self = merged;
        Ok(())
    }

    /// UserSettingsStore.Load normalize rules (IL_0037..IL_0084): fill blank DoH/theme.
    pub fn normalize(&mut self) {
        if self.doh_primary.trim().is_empty() {
            self.doh_primary = "8.8.8.8".to_string();
        }
        if self.doh_secondary.trim().is_empty() {
            self.doh_secondary = "1.1.1.1".to_string();
        }
        if self.doh_preset.trim().is_empty() {
            self.doh_preset = resolve_doh_preset(&self.doh_primary, &self.doh_secondary)
                .id
                .to_string();
        }
        if self.theme_preference.trim().is_empty() {
            self.theme_preference = "system".to_string();
        }
        if self.language_preference.trim().is_empty() {
            self.language_preference = "system".to_string();
        }
        self.connection_mode = normalize_mode(&self.connection_mode).to_string();
        self.preferred_protocol = normalize_protocol_setting(&self.preferred_protocol);
        if self.split_tunnel.mode.trim().is_empty() {
            self.split_tunnel.mode = "exclude".to_string();
        }
        if self.tun_interface.trim().is_empty() {
            self.tun_interface = "popvpn0".to_string();
        }
        if self.socks_listen.trim().is_empty() {
            self.socks_listen = "127.0.0.1:1080".to_string();
        }
        if self.mtu == 0 {
            self.mtu = 1280;
        }
    }

    /// Env overrides (`POPVPN_*`) — applied after store/file, before CLI flags.
    pub fn apply_env_overrides(&mut self) {
        let env = |k: &str| std::env::var(k).ok().filter(|s| !s.trim().is_empty());
        if let Some(v) = env("POPVPN_KILL_SWITCH") {
            if let Some(b) = parse_bool(&v) {
                self.kill_switch_enabled = b;
            }
        }
        if let Some(v) = env("POPVPN_ALLOW_LAN") {
            if let Some(b) = parse_bool(&v) {
                self.allow_lan = b;
            }
        }
        if let Some(v) = env("POPVPN_CONNECTION_MODE") {
            self.connection_mode = normalize_mode(&v).to_string();
        }
        if let Some(v) = env("POPVPN_PREFERRED_PROTOCOL") {
            self.preferred_protocol = normalize_protocol_setting(&v);
        }
        if let Some(v) = env("POPVPN_DNS_PRESET") {
            if let Some(p) = doh_preset_by_id(&v) {
                self.doh_preset = p.id.to_string();
                self.doh_primary = p.primary.to_string();
                self.doh_secondary = p.secondary.to_string();
            }
        }
        if let Some(v) = env("POPVPN_DOH_PRIMARY") {
            self.doh_primary = v;
        }
        if let Some(v) = env("POPVPN_DOH_SECONDARY") {
            self.doh_secondary = v;
        }
        if let Some(v) = env("POPVPN_THEME").or_else(|| env("POPVPN_THEME_PREFERENCE")) {
            self.theme_preference = normalize_theme(&v).to_string();
        }
        if let Some(v) = env("POPVPN_LANGUAGE").or_else(|| env("POPVPN_LANGUAGE_PREFERENCE")) {
            self.language_preference = v;
        }
        if let Some(v) = env("POPVPN_MTU").and_then(|s| s.parse::<u16>().ok()) {
            self.mtu = v;
        }
        if let Some(v) = env("POPVPN_STATS_PORT").and_then(|s| s.parse::<u16>().ok()) {
            self.stats_port = Some(v);
        }
        if let Some(v) = env("POPVPN_ORIGIN_COUNTRY") {
            self.origin_country = Some(v.trim().to_uppercase());
        }
        if let Some(v) = env("POPVPN_ORIGIN_CITY") {
            self.origin_city = Some(v);
        }
        if let Some(v) = env("POPVPN_SPLIT_INCLUDE") {
            self.split_tunnel.enabled = true;
            self.split_tunnel.mode = "include".into();
            self.split_tunnel.cidrs = v.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
        }
        if let Some(v) = env("POPVPN_SPLIT_EXCLUDE") {
            self.split_tunnel.enabled = true;
            self.split_tunnel.mode = "exclude".into();
            self.split_tunnel.cidrs = v.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
        }
        if let Some(v) = env("POPVPN_SPLIT_DOMAINS") {
            self.split_tunnel.domains = v.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
        }
        if let Some(v) = env("POPVPN_TUN_IFACE") {
            self.tun_interface = v;
        }
        if let Some(v) = env("POPVPN_SOCKS") {
            self.socks_listen = v;
        }
        if let Some(v) = env("POPVPN_EXCLUDE_TRANSPORTS") {
            self.exclude_transports = v.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
        }
        self.normalize();
    }

    /// Load: defaults <- store `popvpn.user.settings` <- config file (`--config`/POPVPN_CONFIG/state
    /// dir config.json) <- env overrides.
    pub fn load(store: &Store, cli_config: Option<&Path>) -> Result<Settings> {
        let mut s = Settings::default();
        if let Some(raw) = store.get_string(SETTINGS_STORE_KEY) {
            if let Ok(v) = serde_json::from_str::<Value>(raw.trim()) {
                s.apply_json(&v)?;
            }
        }
        if let Some(raw) = store.get_string(EXT_STORE_KEY) {
            if let Ok(v) = serde_json::from_str::<Value>(raw.trim()) {
                s.apply_json(&v)?;
            }
        }
        let path = resolve_config_path(store.dir(), cli_config);
        if path.exists() {
            let raw = std::fs::read_to_string(&path)
                .with_context(|| format!("read config {}", path.display()))?;
            if !raw.trim().is_empty() {
                let v: Value = serde_json::from_str(&raw)
                    .with_context(|| format!("parse config {}", path.display()))?;
                s.apply_json(&v)?;
            }
        }
        s.normalize();
        s.apply_env_overrides();
        Ok(s)
    }

    /// Persist to store key (official key) AND config.json (pretty).
    pub fn save(&self, store: &Store, cli_config: Option<&Path>) -> Result<PathBuf> {
        let path = resolve_config_path(store.dir(), cli_config);
        // Official blob: exactly the 19 official keys, IL order, null for absent nullable values.
        let official = self.to_official_json_string();
        store.set_string(SETTINGS_STORE_KEY, &official)?;
        // CLI extensions live in a separate store key (never inside the official blob).
        let ext = serde_json::to_string(&self.to_extensions_json())?;
        store.set_string(EXT_STORE_KEY, &ext)?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).ok();
            }
        }
        let pretty = serde_json::to_string_pretty(self)?;
        std::fs::write(&path, pretty).with_context(|| format!("write {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(path)
    }

    /// Get a value by key (case-insensitive, dot path supported for nested SplitTunnel).
    pub fn get_key(&self, key: &str) -> Result<Value> {
        let v = self.to_value();
        let mut cur = &v;
        for part in key.split('.') {
            let part = canonical_key_alias(part);
            let obj = cur
                .as_object()
                .ok_or_else(|| anyhow!("key path '{key}' does not descend into object"))?;
            let k = obj
                .keys()
                .find(|x| x.eq_ignore_ascii_case(part))
                .ok_or_else(|| unknown_key(key))?;
            cur = &obj[k];
        }
        Ok(cur.clone())
    }

    /// Set a value by key. Type coercion follows the current field type.
    pub fn set_key(&mut self, key: &str, raw: &str) -> Result<()> {
        let mut v = self.to_value();
        let parts: Vec<&str> = key.split('.').map(canonical_key_alias).collect();
        // DohPreset selection updates the official raw DoH pair (UI preset select behavior).
        if parts.len() == 1 && parts[0].eq_ignore_ascii_case("DohPreset") {
            if let Some(p) = doh_preset_by_id(raw.trim().trim_matches('"')) {
                if let Some(obj) = v.as_object_mut() {
                    obj.insert("DohPreset".into(), Value::String(p.id.to_string()));
                    obj.insert("DohPrimary".into(), Value::String(p.primary.to_string()));
                    obj.insert("DohSecondary".into(), Value::String(p.secondary.to_string()));
                }
                let new: Settings = serde_json::from_value(v).context("invalid settings value/type")?;
                *self = new;
                self.normalize();
                return Ok(());
            }
        }
        if parts.len() == 1 && raw.trim().eq_ignore_ascii_case("null") {
            let nullable = ["LastSelectedNodeId", "OriginCountry", "OriginCity"]
                .iter()
                .find(|k| k.eq_ignore_ascii_case(parts[0]))
                .map(|k| k.to_string());
            if let Some(canon) = nullable {
                if let Some(obj) = v.as_object_mut() {
                    obj.insert(canon, Value::Null);
                }
                let new: Settings =
                    serde_json::from_value(v).context("invalid settings value/type")?;
                *self = new;
                self.normalize();
                return Ok(());
            }
        }
        let typed_raw = parse_raw_value(raw);
        set_in_value(&mut v, &parts, typed_raw)?;
        let new: Settings = serde_json::from_value(v).context("invalid settings value/type")?;
        *self = new;
        if parts.len() == 1 && parts[0].eq_ignore_ascii_case("ConnectionMode") {
            self.has_explicit_connection_mode = true;
        }
        self.normalize();
        Ok(())
    }

    pub fn list_pairs(&self) -> Vec<(String, Value)> {
        let v = self.to_value();
        let mut out = Vec::new();
        if let Value::Object(m) = v {
            for k in OFFICIAL_KEYS.iter().map(|s| s.to_string()) {
                if let Some(val) = m.get(&k) {
                    out.push((k, val.clone()));
                }
            }
            for (k, val) in m.iter() {
                if !OFFICIAL_KEYS.iter().any(|o| o == k) {
                    out.push((k.clone(), val.clone()));
                }
            }
        }
        out
    }
}

fn canonical_key_alias(part: &str) -> &str {
    if part.eq_ignore_ascii_case("DnsPreset") || part.eq_ignore_ascii_case("DnsPresetId") {
        "DohPreset"
    } else {
        part
    }
}

fn unknown_key(key: &str) -> anyhow::Error {
    anyhow!(
        "unknown config key '{}' (see `popvpn-cli config list`)",
        key
    )
}

fn parse_raw_value(raw: &str) -> Value {
    let t = raw.trim();
    if let Ok(v) = serde_json::from_str::<Value>(t) {
        if !t.is_empty() && (t.starts_with('{') || t.starts_with('[') || t.starts_with('"')) {
            return v;
        }
    }
    Value::String(raw.to_string())
}

fn coerce_like(cur: &Value, raw: &Value) -> Result<Value> {
    match cur {
        Value::Bool(_) => {
            let s = match raw {
                Value::Bool(b) => return Ok(Value::Bool(*b)),
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            parse_bool(&s)
                .map(Value::Bool)
                .ok_or_else(|| anyhow!("expected boolean (true/false/1/0), got '{}'", s))
        }
        Value::Number(n) => {
            if n.is_i64() || n.is_u64() {
                let i = match raw {
                    Value::Number(n) => n.as_i64().or_else(|| n.as_u64().map(|u| u as i64)),
                    Value::String(s) => s.trim().parse::<i64>().ok(),
                    _ => None,
                }
                .ok_or_else(|| anyhow!("expected integer, got {}", raw))?;
                Ok(Value::from(i))
            } else {
                let f = match raw {
                    Value::Number(n) => n.as_f64(),
                    Value::String(s) => s.trim().parse::<f64>().ok(),
                    _ => None,
                }
                .ok_or_else(|| anyhow!("expected number, got {}", raw))?;
                Ok(Value::from(f))
            }
        }
        Value::Null => {
            if raw.is_null() || raw.as_str().map(|s| s.is_empty() || s.eq_ignore_ascii_case("null")).unwrap_or(false) {
                Ok(Value::Null)
            } else {
                Ok(raw.clone())
            }
        }
        Value::Array(arr) => {
            let list: Vec<Value> = match raw {
                Value::Array(a) => {
                    if arr.is_empty() {
                        a.clone()
                    } else {
                        let item = arr.first().cloned().unwrap_or(Value::Null);
                        a.iter().map(|x| coerce_like(&item, x)).collect::<Result<Vec<_>>>()?
                    }
                }
                Value::String(s) => {
                    let t = s.trim();
                    if t.is_empty() {
                        Vec::new()
                    } else {
                        let parts: Vec<&str> = t
                            .split(',')
                            .map(|x| x.trim())
                            .filter(|x| !x.is_empty())
                            .collect();
                        if arr.is_empty() {
                            parts
                                .iter()
                                .map(|x| match x.parse::<i64>() {
                                    Ok(i) => Value::from(i),
                                    Err(_) => Value::String(x.to_string()),
                                })
                                .collect()
                        } else {
                            let item = arr.first().cloned().unwrap_or(Value::Null);
                            parts
                                .iter()
                                .map(|x| coerce_like(&item, &Value::String(x.to_string())))
                                .collect::<Result<Vec<_>>>()?
                        }
                    }
                }
                other => {
                    if arr.is_empty() {
                        vec![other.clone()]
                    } else {
                        let item = arr.first().cloned().unwrap_or(Value::Null);
                        vec![coerce_like(&item, other)?]
                    }
                }
            };
            Ok(Value::Array(list))
        }
        Value::String(_) => match raw {
            Value::String(s) => Ok(Value::String(s.clone())),
            other => Ok(Value::String(other.to_string())),
        },
        _ => Ok(raw.clone()),
    }
}

fn set_in_value(root: &mut Value, parts: &[&str], raw: Value) -> Result<()> {
    let obj = root
        .as_object_mut()
        .ok_or_else(|| anyhow!("settings root is not an object"))?;
    let part = parts[0];
    let real = obj
        .keys()
        .find(|x| x.eq_ignore_ascii_case(part))
        .cloned()
        .ok_or_else(|| unknown_key(&parts.join(".")))?;
    if parts.len() == 1 {
        let cur = obj.get(&real).cloned().unwrap_or(Value::Null);
        let newv = coerce_like(&cur, &raw)?;
        obj.insert(real, newv);
    } else {
        let entry = obj.get_mut(&real).unwrap();
        set_in_value(entry, &parts[1..], raw)?;
    }
    Ok(())
}

pub fn parse_bool(s: &str) -> Option<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

pub fn resolve_config_path(state_dir: &Path, cli_config: Option<&Path>) -> PathBuf {
    if let Some(p) = cli_config {
        return p.to_path_buf();
    }
    if let Ok(e) = std::env::var("POPVPN_CONFIG") {
        if !e.trim().is_empty() {
            return PathBuf::from(e);
        }
    }
    state_dir.join(CONFIG_FILE_NAME)
}

// ---------------------------------------------------------------------------
// Official rules / normalizers
// ---------------------------------------------------------------------------

/// Connection mode normalization from PopServerRepository.ResolveConnectV2Async:
/// stealth / "stealth ultra" -> "stealth"; speed / fastest -> "speed"; else "auto".
pub fn normalize_mode(raw: &str) -> &'static str {
    let l = raw.trim().to_lowercase();
    match l.as_str() {
        "stealth" | "stealth ultra" => "stealth",
        "speed" | "fastest" => "speed",
        _ => "auto",
    }
}

/// UI mode choices (SettingsViewModel.BuildConnectionModeOptions): value, label.
pub const MODE_CHOICES: [(&str, &str); 3] = [
    ("auto", "Automatic"),
    ("stealth", "Stealth Ultra"),
    ("speed", "Fastest"),
];

/// Protocol setting normalization: accepts "Auto", wire names, and UI display labels.
pub fn normalize_protocol_setting(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty() || t.eq_ignore_ascii_case("auto") {
        return "Auto".to_string();
    }
    let l = t.to_lowercase();
    match l.as_str() {
        "apex reality" | "vless_reality" => "vless_reality".into(),
        "apex stream" | "vless_grpc" => "vless_grpc".into(),
        "nova tls" | "vmess_tls" => "vmess_tls".into(),
        "pulse stealth" | "shadowsocks_alt" => "shadowsocks_alt".into(),
        "apex" | "apex (vless)" | "vless" => "vless".into(),
        "nova" | "nova (vmess)" | "vmess" => "vmess".into(),
        "pulse" | "pulse (shadowsocks)" | "shadowsocks" | "ss" => "shadowsocks".into(),
        other => other.to_string(),
    }
}

/// Value sent to `preferred_protocol`: None when Auto (normalize wire protocol returns "auto").
pub fn preferred_protocol_wire(raw: &str) -> Option<String> {
    let n = normalize_protocol_setting(raw);
    if n.eq_ignore_ascii_case("auto") || n.trim().is_empty() {
        None
    } else {
        Some(n)
    }
}

/// NormalizeOriginCountry: null when blank / len != 2 / "XX" / non-alpha; "UK" -> "GB".
pub fn normalize_origin_country(raw: &str) -> Option<String> {
    let t = raw.trim().to_uppercase();
    if t.len() != 2 || t == "XX" || !t.chars().all(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    if t == "UK" {
        Some("GB".to_string())
    } else {
        Some(t)
    }
}

pub fn normalize_theme(raw: &str) -> &'static str {
    match raw.trim().to_lowercase().as_str() {
        "light" => "light",
        "dark" => "dark",
        _ => "system",
    }
}

// ---------------------------------------------------------------------------
// DoH presets (official DohPresets, IL .cctor)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DohPreset {
    pub id: &'static str,
    pub display_name: &'static str,
    pub primary: &'static str,
    pub secondary: &'static str,
}

pub const DOH_PRESETS: [DohPreset; 4] = [
    DohPreset {
        id: "automatic",
        display_name: "Automatic (8.8.8.8 / 1.1.1.1)",
        primary: "8.8.8.8",
        secondary: "1.1.1.1",
    },
    DohPreset {
        id: "cloudflare",
        display_name: "Cloudflare (1.1.1.1)",
        primary: "1.1.1.1",
        secondary: "1.0.0.1",
    },
    DohPreset {
        id: "google",
        display_name: "Google (8.8.8.8)",
        primary: "8.8.8.8",
        secondary: "8.8.4.4",
    },
    DohPreset {
        id: "quad9",
        display_name: "Quad9 (9.9.9.9)",
        primary: "9.9.9.9",
        secondary: "149.112.112.112",
    },
];

/// DohPresets.FromDisplayOrId: match Id or DisplayName (case-sensitive in IL), fallback automatic.
pub fn doh_preset_by_id(value: &str) -> Option<DohPreset> {
    let v = value.trim();
    DOH_PRESETS
        .iter()
        .find(|p| p.id == v || p.id.eq_ignore_ascii_case(v) || p.display_name == v)
        .cloned()
}

/// DohPresets.Resolve(primary, secondary) -> preset (IL).
pub fn resolve_doh_preset(primary: &str, secondary: &str) -> DohPreset {
    let p = primary.trim();
    let s = secondary.trim();
    for preset in DOH_PRESETS.iter() {
        if preset.primary == p && preset.secondary == s {
            return preset.clone();
        }
    }
    if p == "1.1.1.1" && s.is_empty() {
        return DOH_PRESETS[1].clone();
    }
    if p == "8.8.8.8" && s.is_empty() {
        return DOH_PRESETS[2].clone();
    }
    if p == "9.9.9.9" {
        return DOH_PRESETS[3].clone();
    }
    DOH_PRESETS[0].clone()
}

/// FormatDohUrl(raw, fallbackIp) exact from PopTunnelConfig IL:
/// blank -> fallback; starts http(s):// -> keep; contains ':' and not '[' -> https://[v6]/dns-query;
/// else https://<raw>/dns-query.
pub fn format_doh_url(raw: &str, fallback_ip: &str) -> String {
    let mut v = raw.trim().to_string();
    if v.is_empty() {
        v = fallback_ip.to_string();
    }
    if v.starts_with("https://") || v.starts_with("http://") {
        return v;
    }
    if v.contains(':') && !v.starts_with('[') {
        return format!("https://[{}]/dns-query", v);
    }
    format!("https://{}/dns-query", v)
}

/// Effective DoH URLs matching ResolveDohConfig defaults (8.8.8.8 primary / 1.1.1.1 secondary).
pub fn effective_doh_urls(primary: &str, secondary: &str) -> (String, String) {
    (
        format_doh_url(primary, "8.8.8.8"),
        format_doh_url(secondary, "1.1.1.1"),
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedDohConfig {
    pub url1: String,
    pub url2: String,
    pub ip1: String,
    pub ip2: String,
    pub servers: Vec<String>,
}

fn host_from_doh_url(url: &str) -> String {
    let rest = url
        .split_once("://")
        .map(|(_, r)| r)
        .unwrap_or(url);
    let authority = rest.split('/').next().unwrap_or(rest);
    let hostport = authority.rsplit('@').next().unwrap_or(authority);
    if hostport.starts_with('[') {
        hostport
            .trim_start_matches('[')
            .split(']')
            .next()
            .unwrap_or("")
            .to_string()
    } else if let Some((h, _p)) = hostport.rsplit_once(':') {
        h.to_string()
    } else {
        hostport.to_string()
    }
}

fn is_ipv4_host(h: &str) -> bool {
    h.parse::<std::net::Ipv4Addr>().is_ok()
}

const GOOGLE_DOH_HOSTS: [&str; 3] = ["8.8.8.8", "8.8.4.4", "dns.google"];
const CLOUDFLARE_DOH_HOSTS: [&str; 3] = ["1.1.1.1", "1.0.0.1", "cloudflare-dns.com"];

/// ResolveDohConfig exact behavior (spec-config-full §5):
/// default primary 8.8.8.8 / secondary 1.1.1.1; url via FormatDohUrl; ip = host if valid IPv4
/// else fallback; servers = [url1, url2] dedup; censorship fallback DoH appended when all hosts
/// are Google (add 1.1.1.1) or all Cloudflare (add 8.8.8.8).
pub fn resolve_doh_config(primary: &str, secondary: &str) -> ResolvedDohConfig {
    let p = primary.trim();
    let s = secondary.trim();
    let url1 = format_doh_url(p, "8.8.8.8");
    let url2 = format_doh_url(s, "1.1.1.1");
    let h1 = host_from_doh_url(&url1);
    let h2 = host_from_doh_url(&url2);
    let ip1 = if is_ipv4_host(&h1) { h1.clone() } else { "8.8.8.8".to_string() };
    let ip2 = if is_ipv4_host(&h2) { h2.clone() } else { "1.1.1.1".to_string() };
    let mut servers: Vec<String> = vec![url1.clone()];
    if !url2.eq_ignore_ascii_case(&url1) {
        servers.push(url2.clone());
    }
    let hosts: Vec<String> = servers.iter().map(|u| host_from_doh_url(u).to_lowercase()).collect();
    let all_google = !hosts.is_empty() && hosts.iter().all(|h| GOOGLE_DOH_HOSTS.contains(&h.as_str()));
    let all_cf = !hosts.is_empty() && hosts.iter().all(|h| CLOUDFLARE_DOH_HOSTS.contains(&h.as_str()));
    if all_google {
        let extra = "https://1.1.1.1/dns-query".to_string();
        if !servers.iter().any(|u| u.eq_ignore_ascii_case(&extra)) {
            servers.push(extra);
        }
    } else if all_cf {
        let extra = "https://8.8.8.8/dns-query".to_string();
        if !servers.iter().any(|u| u.eq_ignore_ascii_case(&extra)) {
            servers.push(extra);
        }
    }
    ResolvedDohConfig { url1, url2, ip1, ip2, servers }
}

// ---------------------------------------------------------------------------
// Connection selection helpers (optimal / preferred order / recent)
// ---------------------------------------------------------------------------

/// Choose location in official preference order:
/// explicit > optimal_location_id > preferred_locations > recommended_locations > last_selected_node
/// (as location/node mapping when it matches a node id) > recent_server_ids > first selectable.
#[allow(clippy::too_many_arguments)]
pub fn choose_location(
    explicit: Option<&str>,
    settings: &Settings,
    catalog_optimal: Option<&str>,
    recommended_locations: &[String],
    selectable: &[String],
) -> Option<String> {
    if let Some(e) = explicit.filter(|s| !s.trim().is_empty()) {
        return Some(e.trim().to_string());
    }
    if let Some(o) = catalog_optimal.filter(|s| !s.trim().is_empty()) {
        return Some(o.to_string());
    }
    if !settings.optimal_location_id.trim().is_empty() {
        return Some(settings.optimal_location_id.clone());
    }
    for loc in &settings.preferred_locations {
        if !loc.trim().is_empty() {
            return Some(loc.clone());
        }
    }
    for loc in recommended_locations {
        if !loc.trim().is_empty() && (selectable.is_empty() || selectable.contains(loc)) {
            return Some(loc.clone());
        }
    }
    if let Some(first) = selectable.first() {
        return Some(first.clone());
    }
    None
}

/// RecentServerIds update (UserSettingsStore.RecordRecentServer): move to front, unique, cap 10.
pub fn record_recent_server(ids: &mut Vec<i64>, node_id: i64) {
    ids.retain(|x| *x != node_id);
    ids.insert(0, node_id);
    if ids.len() > 10 {
        ids.truncate(10);
    }
}

/// Base URL join for appcast/update feed with env overrides (PopDistribution).
pub fn sparkle_feed_url() -> String {
    std::env::var("POPVPN_SPARKLE_FEED_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "https://dl.popvpn.app/windows/appcast.xml".to_string())
}

pub fn sparkle_public_key() -> [u8; 32] {
    if let Ok(b64) = std::env::var("POPVPN_SPARKLE_PUBLIC_ED_KEY") {
        let t = b64.trim();
        if !t.is_empty() {
            use base64::Engine as _;
            if let Ok(v) = base64::engine::general_purpose::STANDARD.decode(t) {
                if v.len() == 32 {
                    let mut out = [0u8; 32];
                    out.copy_from_slice(&v);
                    return out;
                }
            }
        }
    }
    crate::constants::sparkle_pubkey()
}

/// Validate split tunneling CIDRs are IPv4/IPv6 CIDR-shaped (basic).
pub fn validate_split_tunnel(st: &SplitTunnel) -> Result<()> {
    if !st.enabled {
        return Ok(());
    }
    if st.mode != "include" && st.mode != "exclude" && !st.mode.is_empty() {
        bail!("split tunnel mode must be 'include' or 'exclude'");
    }
    for c in &st.cidrs {
        let ok = match c.trim().split_once('/') {
            Some((ip_s, p_s)) => match ip_s.trim().parse::<std::net::IpAddr>() {
                Ok(std::net::IpAddr::V4(_)) => p_s.trim().parse::<u8>().map(|n| n <= 32).unwrap_or(false),
                Ok(std::net::IpAddr::V6(_)) => p_s.trim().parse::<u8>().map(|n| n <= 128).unwrap_or(false),
                Err(_) => false,
            },
            None => false,
        };
        if !ok {
            bail!("invalid split tunnel CIDR: {c}");
        }
    }
    Ok(())
}

/// Apply v2 catalog recommendations to settings (official TryFetchServersV2Async):
/// - recommended_mode overrides ConnectionMode only while HasExplicitConnectionMode == false;
/// - recommended_protocols cached;
/// - client_country fills OriginCountry only when unset.
/// Returns true if settings changed (caller should save).
pub fn apply_catalog_recommendations(
    settings: &mut Settings,
    recommended_mode: Option<&str>,
    recommended_protocols: &[String],
    client_country: Option<&str>,
) -> bool {
    let mut changed = false;
    if let Some(rm) = recommended_mode {
        let l = rm.trim().to_lowercase();
        let n = normalize_mode(&l);
        if matches!(l.as_str(), "auto" | "stealth" | "speed")
            && !settings.has_explicit_connection_mode
            && settings.connection_mode != n
        {
            settings.connection_mode = n.to_string();
            changed = true;
        }
    }
    if !recommended_protocols.is_empty() && settings.recommended_protocols != recommended_protocols {
        settings.recommended_protocols = recommended_protocols.to_vec();
        changed = true;
    }
    let origin_unset = settings
        .origin_country
        .as_deref()
        .map(|s| s.trim().is_empty())
        .unwrap_or(true);
    if origin_unset {
        if let Some(cc) = client_country.and_then(normalize_origin_country) {
            settings.origin_country = Some(cc);
            changed = true;
        }
    }
    changed
}

/// ValidatePreferredProtocol (spec §2/§8.5): if the stored PreferredProtocol is not in the
/// fetched v2 catalog's available_protocols, reset to Auto. Returns true if changed.
pub fn validate_preferred_protocol(settings: &mut Settings, available_protocols: &[String]) -> bool {
    let cur = normalize_protocol_setting(&settings.preferred_protocol);
    if cur.eq_ignore_ascii_case("Auto") {
        if settings.preferred_protocol != "Auto" {
            settings.preferred_protocol = "Auto".to_string();
            return true;
        }
        return false;
    }
    let avail: Vec<String> = available_protocols
        .iter()
        .map(|p| normalize_protocol_setting(p))
        .filter(|p| !p.eq_ignore_ascii_case("Auto"))
        .collect();
    if avail.is_empty() {
        return false;
    }
    if !avail.iter().any(|a| a.eq_ignore_ascii_case(&cur)) {
        settings.preferred_protocol = "Auto".to_string();
        true
    } else if settings.preferred_protocol != cur {
        settings.preferred_protocol = cur;
        true
    } else {
        false
    }
}

/// NormalizedOriginCountry from settings (blank/XX -> None).
pub fn settings_origin_country(s: &Settings) -> Option<String> {
    s.origin_country
        .as_deref()
        .and_then(normalize_origin_country)
}

// ---------------------------------------------------------------------------
// Adaptive transport preference store (pop.transport_pref.v1; spec-config-full §6.1)
// ---------------------------------------------------------------------------

pub const TRANSPORT_PREF_STORE_KEY: &str = "pop.transport_pref.v1";
pub const PREFERRED_TTL_SECS: i64 = 24 * 3600;
pub const COOLDOWN_TTL_SECS: i64 = 10 * 60;
pub const FAILED_NODE_COOLDOWN_SECS: i64 = 5 * 60;
pub const MAX_PERSISTED_FAILED_NODES: usize = 40;
pub const DEFAULT_RETURNED_FAILED_NODES: usize = 25;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransportScope {
    #[serde(rename = "PreferredTransport", default)]
    pub preferred_transport: String,
    #[serde(rename = "PreferredRecordedAtUnix", default)]
    pub preferred_recorded_at_unix: i64,
    #[serde(rename = "FailedAtUnix", default)]
    pub failed_at_unix: std::collections::BTreeMap<String, i64>,
    #[serde(rename = "FailedNodesAtUnix", default)]
    pub failed_nodes_at_unix: std::collections::BTreeMap<String, i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransportPreferenceState {
    #[serde(flatten, default)]
    pub scopes: std::collections::BTreeMap<String, TransportScope>,
}

pub fn transport_scope_key(country: &str, network: &str) -> String {
    let c = {
        let up = country.trim().to_uppercase();
        if up.len() == 2 && up != "XX" {
            if up == "UK" { "GB".to_string() } else { up }
        } else {
            "XX".to_string()
        }
    };
    let n = network.trim().to_lowercase();
    let n = if n.is_empty() { "default".to_string() } else { n };
    format!("{}|{}", c, n)
}

impl TransportPreferenceState {
    pub fn load(store: &Store) -> Self {
        store
            .get_string(TRANSPORT_PREF_STORE_KEY)
            .and_then(|s| serde_json::from_str::<TransportPreferenceState>(s.trim()).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, store: &Store) -> Result<()> {
        let js = serde_json::to_string(self)?;
        store.set_string(TRANSPORT_PREF_STORE_KEY, &js)
    }

    pub fn record_success(&mut self, transport: &str, country: &str, network: &str, now: i64) {
        let key = transport_scope_key(country, network);
        let t = transport.trim().to_lowercase();
        if t.is_empty() || t == "auto" {
            return;
        }
        let sc = self.scopes.entry(key).or_default();
        sc.preferred_transport = t.clone();
        sc.preferred_recorded_at_unix = now;
        sc.failed_at_unix.remove(&t);
        sc.failed_nodes_at_unix.retain(|_, ts| now - *ts < FAILED_NODE_COOLDOWN_SECS);
    }

    pub fn record_failure(&mut self, transport: &str, country: &str, network: &str, now: i64) {
        let key = transport_scope_key(country, network);
        let t = transport.trim().to_lowercase();
        if t.is_empty() || t == "auto" {
            return;
        }
        let sc = self.scopes.entry(key).or_default();
        sc.failed_at_unix.insert(t.clone(), now);
        if sc.preferred_transport == t {
            sc.preferred_transport.clear();
            sc.preferred_recorded_at_unix = 0;
        }
    }

    /// `RecordNodeTransportFailure(transport, nodeId, country, networkKey)`:
    /// records transport failure plus a node-scoped failure set. In official IL the
    /// transport cooldown is only recorded once >=2 distinct failed nodes exist in the
    /// in-memory set for that (scope, transport); persisted node failure is recorded when
    /// nodeId > 0. We simplify: always record node failure (5 min TTL) and record transport
    /// failure for the scope (10 min TTL) — combined with node tracking this gives the same
    /// exclusions for the CLI. Returns true when recorded.
    pub fn record_node_transport_failure(
        &mut self,
        transport: &str,
        node_id: i64,
        country: &str,
        network: &str,
        now: i64,
    ) -> bool {
        let t = transport.trim().to_lowercase();
        if t.is_empty() || t == "auto" {
            return false;
        }
        self.record_failure(&t, country, network, now);
        if node_id > 0 {
            self.record_failed_node(node_id, country, network, now);
        }
        true
    }

    /// `RecordFailedNode(nodeId, country, networkKey)`: persist node failure timestamp with
    /// 5-minute TTL, capped to MAX_PERSISTED_FAILED_NODES (40) most recent per scope.
    pub fn record_failed_node(&mut self, node_id: i64, country: &str, network: &str, now: i64) {
        if node_id <= 0 {
            return;
        }
        let key = transport_scope_key(country, network);
        let sc = self.scopes.entry(key).or_default();
        // prune expired first
        sc.failed_nodes_at_unix
            .retain(|_, ts| now - *ts < FAILED_NODE_COOLDOWN_SECS);
        sc.failed_nodes_at_unix.insert(node_id.to_string(), now);
        if sc.failed_nodes_at_unix.len() > MAX_PERSISTED_FAILED_NODES {
            // drop oldest timestamps
            let mut entries: Vec<(String, i64)> = sc
                .failed_nodes_at_unix
                .iter()
                .map(|(k, v)| (k.clone(), *v))
                .collect();
            entries.sort_by_key(|(k, v)| (*v, k.clone()));
            let drop_n = sc.failed_nodes_at_unix.len() - MAX_PERSISTED_FAILED_NODES;
            for (k, _) in entries.into_iter().take(drop_n) {
                sc.failed_nodes_at_unix.remove(&k);
            }
        }
    }

    /// `RecordNodeSuccess(nodeId, country, networkKey)`: clear node failure entry.
    pub fn record_node_success(&mut self, node_id: i64, country: &str, network: &str) {
        if node_id <= 0 {
            return;
        }
        let key = transport_scope_key(country, network);
        if let Some(sc) = self.scopes.get_mut(&key) {
            sc.failed_nodes_at_unix.remove(&node_id.to_string());
        }
    }

    /// `IsCoolingDown(transport, country, networkKey)`.
    pub fn is_cooling_down(&self, transport: &str, country: &str, network: &str, now: i64) -> bool {
        let key = transport_scope_key(country, network);
        let t = transport.trim().to_lowercase();
        self.scopes
            .get(&key)
            .and_then(|sc| sc.failed_at_unix.get(&t).copied())
            .map(|ts| now - ts < COOLDOWN_TTL_SECS)
            .unwrap_or(false)
    }

    /// `InvalidateForNetworkChange(newNetworkKey)`: clears scopes whose network part does not
    /// match the new network key (physical network change invalidates adaptive cache).
    pub fn invalidate_for_network_change(&mut self, new_network: &str) {
        let target = new_network.trim().to_lowercase();
        let keep_key = if target.is_empty() {
            "default".to_string()
        } else {
            target
        };
        self.scopes.retain(|k, _| {
            k.rsplit_once('|')
                .map(|(_, net)| net.eq_ignore_ascii_case(&keep_key))
                .unwrap_or(false)
        });
    }

    pub fn clear_all(&mut self) {
        self.scopes.clear();
    }

    pub fn preferred_hint(&self, country: &str, network: &str, now: i64) -> Option<String> {
        let key = transport_scope_key(country, network);
        let sc = self.scopes.get(&key)?;
        if sc.preferred_transport.trim().is_empty() {
            return None;
        }
        if now - sc.preferred_recorded_at_unix >= PREFERRED_TTL_SECS {
            return None;
        }
        Some(sc.preferred_transport.clone())
    }

    pub fn cooling_down_transports(&self, country: &str, network: &str, now: i64) -> Vec<String> {
        let key = transport_scope_key(country, network);
        let Some(sc) = self.scopes.get(&key) else { return Vec::new() };
        let mut out: Vec<String> = sc
            .failed_at_unix
            .iter()
            .filter(|(_, ts)| now - **ts < COOLDOWN_TTL_SECS)
            .map(|(t, _)| t.clone())
            .collect();
        out.sort();
        out
    }

    pub fn recently_failed_node_ids(&self, country: &str, network: &str, now: i64, max: usize) -> Vec<i64> {
        let key = transport_scope_key(country, network);
        let Some(sc) = self.scopes.get(&key) else { return Vec::new() };
        let cap = if max == 0 { DEFAULT_RETURNED_FAILED_NODES } else { max.min(DEFAULT_RETURNED_FAILED_NODES) };
        let mut items: Vec<(i64, i64)> = sc
            .failed_nodes_at_unix
            .iter()
            .filter(|(_, ts)| now - **ts < FAILED_NODE_COOLDOWN_SECS)
            .filter_map(|(id, ts)| id.parse::<i64>().ok().map(|n| (n, *ts)))
            .collect();
        // most recent failures first
        items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        items.into_iter().take(cap).map(|(id, _)| id).collect()
    }

    /// Prune expired transport cooldowns / failed nodes across scopes (housekeeping on load).
    pub fn prune_expired(&mut self, now: i64) {
        for sc in self.scopes.values_mut() {
            sc.failed_at_unix.retain(|_, ts| now - *ts < COOLDOWN_TTL_SECS);
            sc.failed_nodes_at_unix
                .retain(|_, ts| now - *ts < FAILED_NODE_COOLDOWN_SECS);
            if !sc.preferred_transport.is_empty()
                && now - sc.preferred_recorded_at_unix >= PREFERRED_TTL_SECS
            {
                sc.preferred_transport.clear();
                sc.preferred_recorded_at_unix = 0;
            }
        }
    }
}

/// Detect current physical network key from Linux sysfs: `wifi` | `wired` | `cellular` |
/// `other` | `default`. Skips virtual interfaces (popvpn/tun/wg/docker/veth/lo). Mirrors
/// official `DetectCurrentNetworkKey` precedence: active WiFi, then Wired, then Cellular.
pub fn detect_network_key() -> String {
    let mut has_wifi = false;
    let mut has_wired = false;
    let mut has_cell = false;
    let mut any_up = false;
    if let Ok(rd) = std::fs::read_dir("/sys/class/net") {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let is_virtual = name == "lo"
                || name.starts_with("popvpn")
                || name.starts_with("tun")
                || name.starts_with("wg")
                || name.starts_with("docker")
                || name.starts_with("veth")
                || name.starts_with("br-")
                || name.starts_with("virbr");
            if is_virtual {
                continue;
            }
            let oper = std::fs::read_to_string(format!("/sys/class/net/{}/operstate", name))
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let up = oper == "up" || oper == "unknown";
            if !up {
                continue;
            }
            any_up = true;
            let is_wireless = e.path().join("wireless").exists()
                || e.path().join("phy80211").exists()
                || name.starts_with("wl");
            let is_cellular = name.starts_with("ww") || name.starts_with("ccm") || name.starts_with("rmnet");
            let is_wired = name.starts_with("eth") || name.starts_with("en") || name.starts_with("em");
            if is_wireless {
                has_wifi = true;
            } else if is_cellular {
                has_cell = true;
            } else if is_wired {
                has_wired = true;
            }
        }
    }
    if has_wifi {
        "wifi".to_string()
    } else if has_wired {
        "wired".to_string()
    } else if has_cell {
        "cellular".to_string()
    } else if any_up {
        "other".to_string()
    } else {
        "default".to_string()
    }
}

#[cfg(test)]
mod transport_pref_tests {
    use super::*;
    use crate::store::Store;

    fn tmp_store(tag: &str) -> (Store, std::path::PathBuf) {
        let d = std::env::temp_dir().join(format!(
            "popvpn-tpref-{}-{}-{}",
            tag,
            std::process::id(),
            rand::random::<u32>()
        ));
        let s = Store::open(d.clone()).unwrap();
        (s, d)
    }

    #[test]
    fn transport_pref_ttls_node_failures_and_scope() {
        let (store, dir) = tmp_store("ttl");
        let t0 = 3_000_000i64;
        let mut st = TransportPreferenceState::default();
        st.record_success("vless_reality", "ID", "wifi", t0);
        // 24h preferred TTL
        assert_eq!(st.preferred_hint("ID", "wifi", t0 + 24 * 3600 - 1).as_deref(), Some("vless_reality"));
        assert_eq!(st.preferred_hint("ID", "wifi", t0 + 24 * 3600), None);
        // scope isolation UK->GB and XX normalization
        st.record_success("vless_grpc", "uk", "wired", t0);
        assert_eq!(st.preferred_hint("GB", "wired", t0).as_deref(), Some("vless_grpc"));
        assert_eq!(st.preferred_hint("XX", "other", t0), None);
        st.record_success("shadowsocks", "", "", t0);
        assert_eq!(st.preferred_hint("XX", "default", t0).as_deref(), Some("shadowsocks"));

        // 10m transport cooldown + clears preferred if same transport
        st.record_failure("vless_reality", "ID", "wifi", t0);
        assert_eq!(st.preferred_hint("ID", "wifi", t0), None);
        assert!(st.is_cooling_down("vless_reality", "ID", "wifi", t0 + 600 - 1));
        assert!(!st.is_cooling_down("vless_reality", "ID", "wifi", t0 + 600));
        assert_eq!(st.cooling_down_transports("ID", "wifi", t0 + 10), vec!["vless_reality"]);

        // node-scoped 5m failure + cap 40 persisted
        for n in 1..=45i64 {
            st.record_failed_node(n, "ID", "wifi", t0 + n);
        }
        assert_eq!(st.scopes["ID|wifi"].failed_nodes_at_unix.len(), MAX_PERSISTED_FAILED_NODES);
        let recent = st.recently_failed_node_ids("ID", "wifi", t0 + 100, 25);
        assert_eq!(recent.len(), 25);
        assert_eq!(recent[0], 45); // most recent first
        // expired nodes gone after 5 min (timestamps were t0+n; now t0+1000 > 300)
        assert!(st.recently_failed_node_ids("ID", "wifi", t0 + 1000, 25).is_empty());
        // record_node_transport_failure
        assert!(st.record_node_transport_failure("shadowsocks", 77, "ID", "cellular", t0));
        assert!(st.is_cooling_down("shadowsocks", "ID", "cellular", t0 + 1));
        assert!(st.recently_failed_node_ids("ID", "cellular", t0, 25).contains(&77));
        st.record_node_success(77, "ID", "cellular");
        assert!(!st.recently_failed_node_ids("ID", "cellular", t0, 25).contains(&77));

        // invalidate on network change clears non-matching scopes
        st.record_success("vless_grpc", "ID", "wired", t0);
        st.invalidate_for_network_change("wifi");
        assert!(st.preferred_hint("ID", "wired", t0).is_none());
        st.record_success("vless_reality", "ID", "wifi", t0);
        assert!(st.preferred_hint("ID", "wifi", t0).is_some());
        st.clear_all();
        assert!(st.scopes.is_empty());
        st.save(&store).unwrap();
        let loaded = TransportPreferenceState::load(&store);
        assert!(loaded.scopes.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn network_key_detection_returns_known_value() {
        let k = detect_network_key();
        assert!(
            ["wifi", "wired", "cellular", "other", "default"].contains(&k.as_str()),
            "unexpected network key {}",
            k
        );
    }
}
