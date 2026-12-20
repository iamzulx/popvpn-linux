//! Server-list envelope parsing: signed envelope verify + v1/v2 payload models (spec §1.6).

use anyhow::{anyhow, bail, Result};
use serde_json::Value;

use crate::crypto::{verify_signed_envelope, verify_signed_envelope_managed};
use crate::dto::{ServerNodeResponse, V2ServerCatalogPayload};

#[derive(Debug)]
pub struct VerifiedEnvelope {
    pub version: i64,
    pub schema: i64,
    pub payload_bytes: Vec<u8>,
    pub payload: Value,
}

/// Verify a raw envelope string (as returned in `data.envelope`) and parse its payload.
/// Native popcore_h3 canonical semantics are used first; if the payload is an inline JSON
/// object/array (managed fallback shape), the managed verifier is attempted.
pub fn verify_and_parse_envelope(
    raw_envelope: &str,
    last_version: i64,
) -> Result<VerifiedEnvelope> {
    let pubkey = crate::constants::publisher_pubkey();
    let raw = raw_envelope.as_bytes();
    let (version, payload_bytes) = match verify_signed_envelope(raw, &pubkey, last_version) {
        Ok(v) => v,
        Err(native_err) => match verify_signed_envelope_managed(raw, &pubkey, last_version) {
            Ok(v) => v,
            Err(_) => return Err(native_err),
        },
    };
    let schema = serde_json::from_slice::<Value>(raw)
        .ok()
        .and_then(|v| v.get("schema_version").and_then(|x| x.as_i64()))
        .unwrap_or(1);
    let payload: Value = serde_json::from_slice(&payload_bytes)
        .map_err(|e| anyhow!("envelope payload is not valid JSON: {e}"))?;
    Ok(VerifiedEnvelope {
        version,
        schema,
        payload_bytes,
        payload,
    })
}

/// Parse v2 catalog payload (schema 2).
pub fn parse_v2_catalog(payload: &Value) -> Result<V2ServerCatalogPayload> {
    let cat: V2ServerCatalogPayload = serde_json::from_value(payload.clone())
        .map_err(|e| anyhow!("parse V2ServerCatalogPayload: {e}"))?;
    if cat.locations.is_empty() {
        bail!("v2 catalog has empty locations");
    }
    Ok(cat)
}

/// Parse v1 node payload.
pub fn parse_v1_nodes(payload: &Value) -> Result<ServerNodeResponse> {
    let nodes: ServerNodeResponse = serde_json::from_value(payload.clone())
        .map_err(|e| anyhow!("parse ServerNodeResponse: {e}"))?;
    Ok(nodes)
}

/// Best-effort extraction of xray-relevant server specs embedded in a v2 catalog value.
/// Real v2 API resolves host/port/uuid via v2/connect/resolve; but some payloads may
/// carry node detail inline (objects with host/address + port + protocol). We scan
/// recursively for such objects and map them to ServerSpec (used for list/--dry-run).
pub fn extract_inline_server_specs(payload: &Value) -> Vec<crate::xray::ServerSpec> {
    let mut out = Vec::new();
    scan_for_specs(payload, None, None, &mut out);
    out
}

fn scan_for_specs(
    v: &Value,
    loc_id: Option<&str>,
    cc: Option<&str>,
    out: &mut Vec<crate::xray::ServerSpec>,
) {
    match v {
        Value::Object(m) => {
            let this_loc = m
                .get("location_id")
                .and_then(|x| x.as_str())
                .or(loc_id);
            let this_cc = m.get("country_code").and_then(|x| x.as_str()).or(cc);
            let has_host = m
                .get("host")
                .or_else(|| m.get("address"))
                .or_else(|| m.get("hostname"))
                .or_else(|| m.get("ip_address"))
                .and_then(|x| x.as_str())
                .map(|s| !s.is_empty())
                .unwrap_or(false);
            let has_port = m
                .get("port")
                .or_else(|| m.get("server_port"))
                .and_then(|x| x.as_u64())
                .map(|p| p > 0)
                .unwrap_or(false);
            let has_proto = m
                .get("protocol")
                .and_then(|x| x.as_str())
                .map(|s| !s.is_empty())
                .unwrap_or(false);
            let looks_like_location = m.contains_key("locations");
            if has_host && has_port && has_proto {
                if let Ok(mut spec) = serde_json::from_value::<crate::xray::ServerSpec>(v.clone()) {
                    if spec.location_id.is_none() {
                        spec.location_id = this_loc.map(|s| s.to_string());
                    }
                    if spec.country_code.is_none() {
                        spec.country_code = this_cc.map(|s| s.to_string());
                    }
                    out.push(spec);
                }
            }
            if looks_like_location {
                if let Some(locs) = m.get("locations").and_then(|x| x.as_array()) {
                    for l in locs {
                        scan_for_specs(l, None, None, out);
                    }
                }
            }
            for (k, val) in m {
                if looks_like_location && k == "locations" {
                    continue;
                }
                if val.is_object() || val.is_array() {
                    scan_for_specs(val, this_loc, this_cc, out);
                }
            }
        }
        Value::Array(arr) => {
            for x in arr {
                scan_for_specs(x, loc_id, cc, out);
            }
        }
        _ => {}
    }
}
