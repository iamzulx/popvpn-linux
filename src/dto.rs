//! API DTOs matching PopVPN.Core (spec §1.5) + server catalog models.

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LoginRequest {
    pub account_number: String,
    pub password: String,
    pub account_secret: Option<String>,
    pub device_id: String,
    pub device_name: String,
    pub platform: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuthResponse {
    #[serde(default)]
    pub account_number: String,
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default)]
    pub expires_at: Option<Value>,
    #[serde(default)]
    pub has_active_subscription: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RefreshTokenResponse {
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default)]
    pub expires_at: Option<Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServerConfigResponse {
    #[serde(default)]
    pub node_id: i64,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub display_label: Option<String>,
    #[serde(default)]
    pub config: Option<String>,
    #[serde(default)]
    pub static_config: Option<String>,
}

impl ServerConfigResponse {
    pub fn effective_config(&self) -> Option<&str> {
        match &self.config {
            Some(c) if !c.trim().is_empty() => Some(c),
            _ => self
                .static_config
                .as_deref()
                .filter(|s| !s.trim().is_empty()),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EnvelopeChunkDto {
    #[serde(default)]
    pub snapshot: String,
    #[serde(default)]
    pub chunk_index: i64,
    #[serde(default)]
    pub total_chunks: i64,
    #[serde(default)]
    pub encoding: String,
    #[serde(default)]
    pub envelope_sha256: String,
    #[serde(default)]
    pub chunk_data: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct V2ProbeTarget {
    #[serde(default)]
    pub ip: String,
    #[serde(default)]
    pub port: u16,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct V2LocationItem {
    #[serde(default)]
    pub location_id: String,
    #[serde(default)]
    pub representative_node_id: Option<i64>,
    #[serde(default)]
    pub country_code: String,
    #[serde(default)]
    pub country_name: Option<String>,
    #[serde(default)]
    pub city_name: Option<String>,
    #[serde(default)]
    pub tier: Option<String>,
    #[serde(default)]
    pub requires_premium: Option<bool>,
    #[serde(default)]
    pub is_selectable: Option<bool>,
    #[serde(default)]
    pub temporary_unlocked: Option<bool>,
    #[serde(default)]
    pub lock_reason: Option<String>,
    #[serde(default)]
    pub server_count: Option<i64>,
    #[serde(default)]
    pub best_load: Option<i64>,
    #[serde(default)]
    pub health_score: Option<i64>,
    #[serde(default)]
    pub stealth_supported: Option<bool>,
    #[serde(default)]
    pub available_protocols: Vec<String>,
    #[serde(default)]
    pub protocol_display: Vec<String>,
    #[serde(default)]
    pub probe_targets: Vec<V2ProbeTarget>,
    #[serde(default)]
    pub latitude: Option<f64>,
    #[serde(default)]
    pub longitude: Option<f64>,
    #[serde(flatten)]
    pub extra: serde_json::Map<String, Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct V2ServerCatalogPayload {
    #[serde(default)]
    pub schema_version: Option<i64>,
    #[serde(default)]
    pub locations: Vec<V2LocationItem>,
    #[serde(default)]
    pub client_country: Option<String>,
    #[serde(default)]
    pub censorship_tier: Option<String>,
    #[serde(default)]
    pub censorship_score: Option<f64>,
    #[serde(default)]
    pub recommended_mode: Option<String>,
    #[serde(default)]
    pub recommended_protocol: Option<String>,
    #[serde(default)]
    pub recommended_protocols: Vec<String>,
    #[serde(default)]
    pub recommended_locations: Vec<String>,
    #[serde(default)]
    pub optimal_location_id: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServerNodeRaw {
    #[serde(default)]
    pub id: i64,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub ip_address: Option<String>,
    #[serde(default)]
    pub country_code: Option<String>,
    #[serde(default)]
    pub country_name: Option<String>,
    #[serde(default)]
    pub city: Option<String>,
    #[serde(default)]
    pub city_name: Option<String>,
    #[serde(default)]
    pub location_name: Option<String>,
    #[serde(default)]
    pub load: Option<i64>,
    #[serde(default)]
    pub load_percent: Option<i64>,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub supported_protocols: Vec<String>,
    #[serde(default)]
    pub requires_premium: Option<bool>,
    #[serde(default)]
    pub is_selectable: Option<bool>,
    #[serde(default)]
    pub lock_reason: Option<String>,
    #[serde(flatten)]
    pub extra: serde_json::Map<String, Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServerNodeResponse {
    #[serde(default)]
    pub optimal_node_id: Option<i64>,
    #[serde(default)]
    pub recommended_locations: Vec<String>,
    #[serde(default)]
    pub client_country: Option<String>,
    #[serde(default)]
    pub nodes: Vec<ServerNodeRaw>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FallbackConfig {
    #[serde(default)]
    pub transport_key: Option<String>,
    #[serde(default)]
    pub display_label: Option<String>,
    #[serde(default)]
    pub sni: Option<String>,
    /// Raw config (JSON string in official response; object tolerated).
    #[serde(default)]
    pub config: Value,
    #[serde(flatten)]
    pub extra: serde_json::Map<String, Value>,
}

impl FallbackConfig {
    pub fn config_string(&self) -> Option<String> {
        match &self.config {
            Value::String(s) if !s.trim().is_empty() => Some(s.clone()),
            Value::Object(_) | Value::Array(_) => Some(self.config.to_string()),
            _ => self
                .extra
                .get("config_json")
                .or_else(|| self.extra.get("static_config"))
                .and_then(|v| match v {
                    Value::String(s) if !s.trim().is_empty() => Some(s.clone()),
                    Value::Object(_) | Value::Array(_) => Some(v.to_string()),
                    _ => None,
                }),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct V2ConnectResolveResponse {
    #[serde(default)]
    pub dispatch_token: Option<String>,
    #[serde(default)]
    pub node_id: Option<i64>,
    #[serde(default)]
    pub location_id: Option<String>,
    #[serde(default)]
    pub country_code: Option<String>,
    #[serde(default)]
    pub city_name: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub censorship_tier: Option<String>,
    #[serde(default)]
    pub protocol_fallback: Option<bool>,
    #[serde(default)]
    pub transport_key: Option<String>,
    #[serde(default)]
    pub display_label: Option<String>,
    #[serde(default)]
    pub primary_config: Option<String>,
    #[serde(default)]
    pub fallback_configs: Vec<FallbackConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AppVersionCheckResponse {
    #[serde(default)]
    pub update_available: Option<bool>,
    #[serde(default)]
    pub force_update: Option<bool>,
    #[serde(default)]
    pub update_type: Option<String>,
    #[serde(default)]
    pub should_prompt: Option<bool>,
    #[serde(default)]
    pub latest_version: Option<String>,
    #[serde(default)]
    pub min_version: Option<String>,
    #[serde(default)]
    pub download_url: Option<String>,
    #[serde(default)]
    pub changelog: Option<String>,
    #[serde(default)]
    pub is_blocked: Option<bool>,
    #[serde(default)]
    pub block_reason: Option<String>,
    #[serde(default)]
    pub network: Option<Value>,
    #[serde(default)]
    pub server_time: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DeviceLimitResponse {
    #[serde(default)]
    pub active_devices_count: Option<i64>,
    #[serde(default)]
    pub device_limit: Option<i64>,
    #[serde(default)]
    pub kickout_token: Option<String>,
    #[serde(default)]
    pub sessions: Vec<Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EffectiveEntitlement {
    #[serde(default)]
    pub is_active: Option<bool>,
    #[serde(default)]
    pub is_premium: Option<bool>,
    #[serde(default)]
    pub may_connect: Option<bool>,
    #[serde(default)]
    pub plan_name: Option<String>,
    #[serde(default)]
    pub tier: Option<String>,
    #[serde(default)]
    pub allowed_platforms: Vec<String>,
    #[serde(default)]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub max_devices: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DeviceSession {
    #[serde(default)]
    pub id: i64,
    #[serde(default)]
    pub device_name: Option<String>,
    #[serde(default)]
    pub platform: Option<String>,
    #[serde(default)]
    pub last_used_at: Option<String>,
    #[serde(default)]
    pub is_current: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct V2ConnectFeedbackRequest {
    #[serde(default)]
    pub node_id: i64,
    #[serde(default)]
    pub transport_key: String,
    #[serde(default)]
    pub outcome: String,
    #[serde(default)]
    pub duration_ms: Option<i64>,
    #[serde(default)]
    pub stage: String,
    #[serde(default)]
    pub origin_country: Option<String>,
    #[serde(default)]
    pub dispatch_token: String,
    #[serde(default)]
    pub session_duration_sec: Option<i64>,
    #[serde(default)]
    pub failover_depth: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TunnelConnectRequest {
    #[serde(default)]
    pub node_id: Option<i64>,
    #[serde(default)]
    pub protocol_name: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TunnelDisconnectRequest {
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub duration_seconds: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ActiveSubResponse {
    #[serde(default)]
    pub plan_name: Option<String>,
    #[serde(default)]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AccountResponse {
    #[serde(default)]
    pub account_number: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub has_email: Option<bool>,
    #[serde(default)]
    pub pending_email: Option<String>,
    #[serde(default)]
    pub has_pending_email: Option<bool>,
    #[serde(default)]
    pub is_email_verified: Option<bool>,
    #[serde(default)]
    pub has_password: Option<bool>,
    #[serde(default)]
    pub referral_code: Option<String>,
    #[serde(default)]
    pub has_active_subscription: Option<bool>,
    #[serde(default)]
    pub subscription_expires_at: Option<String>,
    #[serde(default)]
    pub active_subscription: Option<ActiveSubResponse>,
    #[serde(default)]
    pub raw: Option<Value>,
}

// ---------------------------------------------------------------------------
// Auth / OTP / eviction / account mutations (spec-protocol §1.4)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OtpSendRequest {
    #[serde(default)]
    pub login: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OtpSendResponse {
    #[serde(default)]
    pub masked_email: Option<String>,
    /// Live backend returns `email_masked` (alias of masked_email).
    #[serde(default)]
    pub email_masked: Option<String>,
    #[serde(default)]
    pub masked_login: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub expires_in: Option<i64>,
    #[serde(default)]
    pub cooldown: Option<i64>,
    #[serde(flatten)]
    pub extra: serde_json::Map<String, Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OtpLoginRequest {
    #[serde(default)]
    pub login: String,
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub device_id: String,
    #[serde(default)]
    pub device_name: String,
    #[serde(default)]
    pub platform: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EvictAndLoginRequest {
    #[serde(default)]
    pub kickout_token: String,
    #[serde(default)]
    pub evict_session_id: i64,
    #[serde(default)]
    pub device_id: String,
    #[serde(default)]
    pub device_name: String,
    #[serde(default)]
    pub platform: String,
}
