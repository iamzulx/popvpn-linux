//! Crypto primitives matching popcore.dll / PopApiClient (spec §1-§2) + test vectors.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256(data))
}

/// HMAC-SHA256 with explicit key (raw 32 bytes).
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("hmac key");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// popcore_h1: HMAC-SHA256(key = HMAC_KEY, data) lowercase hex.
pub fn popcore_h1_hex(data: &[u8]) -> String {
    hex::encode(hmac_sha256(&crate::constants::hmac_key(), data))
}

/// Managed HmacSigner.ComputeHmacHex(key32, utf8data).
pub fn compute_hmac_hex(key32: &[u8; 32], data: &[u8]) -> String {
    hex::encode(hmac_sha256(key32, data))
}

// ---------------------------------------------------------------------------
// Canonical query + canonical request (spec §1 step 4)
// ---------------------------------------------------------------------------

fn hexval(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// .NET Uri.UnescapeDataString equivalent: percent-decode (%XX), '+' stays '+'.
pub fn unescape_data_string(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hexval(b[i + 1]), hexval(b[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// .NET Uri.EscapeDataString equivalent: RFC3986 unreserved kept, everything else %XX uppercase.
pub fn escape_data_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

/// CanonicalQuery: split on '&', split first '=', unescape k/v, stable sort by key ordinal,
/// re-escape k/v, join "&".
pub fn canonical_query(query: &str) -> String {
    let q = query.trim_start_matches('?');
    if q.is_empty() {
        return String::new();
    }
    let mut pairs: Vec<(String, String)> = q
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| match p.split_once('=') {
            Some((k, v)) => (unescape_data_string(k), unescape_data_string(v)),
            None => (unescape_data_string(p), String::new()),
        })
        .collect();
    pairs.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", escape_data_string(k), escape_data_string(v)))
        .collect::<Vec<_>>()
        .join("&")
}

/// Canonical request string (7 newline-joined parts; spec §1 step 4).
pub fn canonical_request(
    method: &str,
    canon_path: &str,
    query: &str,
    timestamp: i64,
    nonce: i64,
    device_id: &str,
    body: Option<&[u8]>,
) -> String {
    let body_hash = match body {
        Some(b) if !b.is_empty() => sha256_hex(b),
        _ => String::new(),
    };
    format!(
        "{}\n{}\n{}\n{}\n{}\n{}\n{}",
        method.to_uppercase(),
        canon_path,
        canonical_query(query),
        timestamp,
        nonce,
        device_id,
        body_hash
    )
}

// ---------------------------------------------------------------------------
// Envelope AADs (spec §2.2)
// ---------------------------------------------------------------------------

pub fn request_aad(method: &str, path: &str, req_id: &str) -> String {
    format!("v1|req|{}|{}|{}", method.to_uppercase(), path, req_id)
}

pub fn response_aad(method: &str, path: &str, req_id: &str, compression: Option<&str>) -> String {
    let comp = compression.map(|c| c.trim().to_lowercase()).unwrap_or_default();
    if comp.is_empty() {
        format!("v1|resp|{}|{}|{}", method.to_uppercase(), path, req_id)
    } else {
        format!("v1|resp|{}|{}|{}|{}", method.to_uppercase(), path, req_id, comp)
    }
}

// ---------------------------------------------------------------------------
// AES-256-GCM payload envelope (popcore_h5 / h6 == AesGcmEnvelope)
// ---------------------------------------------------------------------------

pub fn new_request_id() -> String {
    use rand::RngCore;
    let mut b = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut b);
    URL_SAFE_NO_PAD.encode(b)
}

pub fn random_nonce12() -> [u8; 12] {
    use rand::RngCore;
    let mut b = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut b);
    b
}

/// Encrypt with a fixed nonce; returns envelope JSON bytes `{"ct","nonce","v"}` (sorted keys).
pub fn encrypt_envelope_with_nonce(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    if plaintext.len() > crate::constants::MAX_PAYLOAD_BYTES {
        bail!("payload exceeds size limit");
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| anyhow!("payload key invalid"))?;
    let ct = cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| anyhow!("encrypt failed"))?;
    let env = serde_json::json!({
        "ct": STANDARD.encode(ct),
        "nonce": STANDARD.encode(nonce),
        "v": 1,
    });
    Ok(serde_json::to_vec(&env)?)
}

/// Encrypt with random nonce (production h5).
pub fn encrypt_envelope(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let nonce = random_nonce12();
    encrypt_envelope_with_nonce(key, &nonce, aad, plaintext)
}

fn decode_b64_any(s: &str) -> Result<Vec<u8>> {
    STANDARD
        .decode(s)
        .or_else(|_| STANDARD_NO_PAD.decode(s))
        .or_else(|_| URL_SAFE_NO_PAD.decode(s))
        .map_err(|e| anyhow!("base64 decode: {e}"))
}

/// Decrypt envelope JSON (inverse of h5 / popcore_h6).
pub fn decrypt_envelope(key: &[u8; 32], aad: &[u8], env_json: &[u8]) -> Result<Vec<u8>> {
    let v: serde_json::Value = serde_json::from_slice(env_json)
        .map_err(|e| anyhow!("payload envelope malformed: {e}"))?;
    if v.get("v").and_then(|x| x.as_i64()) != Some(1) {
        bail!("payload envelope malformed: v");
    }
    let nonce_b64 = v
        .get("nonce")
        .and_then(|x| x.as_str())
        .ok_or_else(|| anyhow!("payload envelope malformed: nonce"))?;
    let nonce = decode_b64_any(nonce_b64)?;
    if nonce.len() != 12 {
        bail!("payload envelope malformed: nonce len {}", nonce.len());
    }
    let ct_b64 = v
        .get("ct")
        .and_then(|x| x.as_str())
        .ok_or_else(|| anyhow!("payload envelope malformed: ct"))?;
    let ct = decode_b64_any(ct_b64)?;
    if ct.len() < 16 {
        bail!("payload envelope malformed: ct len {}", ct.len());
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| anyhow!("payload key invalid"))?;
    cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &ct,
                aad,
            },
        )
        .map_err(|_| anyhow!("payload authentication failed"))
}

/// Serialize envelope JSON is normalized by serde_json; decrypt accepts any order.

// ---------------------------------------------------------------------------
// gzip bounded decompress (≤ 4 MiB)
// ---------------------------------------------------------------------------

pub fn gunzip_bounded(data: &[u8], max: usize) -> Result<Vec<u8>> {
    use flate2::read::GzDecoder;
    use std::io::Read;
    let mut dec = GzDecoder::new(data);
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = dec.read(&mut buf).context("gzip decompress failed")?;
        if n == 0 {
            break;
        }
        if out.len() + n > max {
            bail!("Decompressed payload exceeds {} bytes", max);
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

pub fn gzip_compress(data: &[u8]) -> Result<Vec<u8>> {
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data)?;
    Ok(enc.finish()?)
}

// ---------------------------------------------------------------------------
// Store fallback blob encryption (spec §2.4): nonce(12) || tag(16) || ciphertext
// key = SHA256("PopVPN_CrossPlatform_Test_Seed_2026"), AAD empty.
// ---------------------------------------------------------------------------

pub const STORE_FALLBACK_SEED: &str = "PopVPN_CrossPlatform_Test_Seed_2026";

pub fn store_fallback_key() -> [u8; 32] {
    sha256(STORE_FALLBACK_SEED.as_bytes())
}

pub fn store_encrypt(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>> {
    let nonce = random_nonce12();
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| anyhow!("store key invalid"))?;
    let ct_tag = cipher
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: plaintext, aad: &[] })
        .map_err(|_| anyhow!("store encrypt failed"))?;
    let split = ct_tag.len() - 16;
    let mut blob = Vec::with_capacity(12 + 16 + split);
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ct_tag[split..]); // tag
    blob.extend_from_slice(&ct_tag[..split]); // ciphertext
    Ok(blob)
}

pub fn store_decrypt(key: &[u8; 32], blob: &[u8]) -> Result<Vec<u8>> {
    if blob.len() < 28 {
        bail!("store blob too short");
    }
    let nonce = &blob[..12];
    let tag = &blob[12..28];
    let ct = &blob[28..];
    let mut ct_tag = Vec::with_capacity(ct.len() + 16);
    ct_tag.extend_from_slice(ct);
    ct_tag.extend_from_slice(tag);
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| anyhow!("store key invalid"))?;
    cipher
        .decrypt(Nonce::from_slice(nonce), Payload { msg: &ct_tag, aad: &[] })
        .map_err(|_| anyhow!("store decrypt failed"))
}

// ---------------------------------------------------------------------------
// Signed server envelope verification (popcore_h3 native semantics, spec §1.6)
// ---------------------------------------------------------------------------

/// Validate V2 catalog structural rules required by popcore_h3 schema==2.
pub fn validate_schema2_payload(payload: &[u8]) -> Result<serde_json::Value> {
    let v: serde_json::Value = serde_json::from_slice(payload)
        .map_err(|e| anyhow!("envelope payload failed structural validation: {e}"))?;
    let obj = v
        .as_object()
        .ok_or_else(|| anyhow!("envelope payload failed structural validation: root not object"))?;
    let locs = obj
        .get("locations")
        .and_then(|x| x.as_array())
        .ok_or_else(|| anyhow!("envelope payload failed structural validation: locations missing"))?;
    for (i, item) in locs.iter().enumerate() {
        let io = item
            .as_object()
            .ok_or_else(|| anyhow!("envelope payload failed structural validation: locations[{i}] not object"))?;
        let lid = io.get("location_id").and_then(|x| x.as_str()).unwrap_or("");
        let cc = io.get("country_code").and_then(|x| x.as_str()).unwrap_or("");
        if lid.is_empty() || cc.is_empty() {
            bail!("envelope payload failed structural validation: locations[{i}] missing location_id/country_code");
        }
    }
    Ok(v)
}

/// Native popcore_h3 verification:
/// schema_version optional (default 1, accepted 1|2), version > last_version,
/// canonical = "v{schema}|{version}|{issued_at}|" + sha256hex(UTF8(payload_b64_string)).
/// payload must be a JSON string (base64). schema 2 adds structural validation.
/// Returns (version, decoded payload bytes).
pub fn verify_signed_envelope(
    raw: &[u8],
    pubkey: &[u8; 32],
    last_version: i64,
) -> Result<(i64, Vec<u8>)> {
    let v: serde_json::Value =
        serde_json::from_slice(raw).map_err(|e| anyhow!("envelope malformed: {e}"))?;
    let obj = v.as_object().ok_or_else(|| anyhow!("envelope malformed: not object"))?;
    let schema = match obj.get("schema_version") {
        None | Some(serde_json::Value::Null) => 1i64,
        Some(x) => x
            .as_i64()
            .ok_or_else(|| anyhow!("envelope malformed: schema_version not number"))?,
    };
    if schema != 1 && schema != 2 {
        bail!("envelope malformed: unsupported schema_version {schema}");
    }
    let version = obj
        .get("version")
        .and_then(|x| x.as_i64())
        .ok_or_else(|| anyhow!("envelope malformed: version"))?;
    if version <= last_version {
        bail!("envelope version is stale or replayed (version {version} <= {last_version})");
    }
    let issued_at = match obj.get("issued_at") {
        Some(serde_json::Value::Number(n)) => n
            .as_i64()
            .ok_or_else(|| anyhow!("envelope malformed: issued_at not i64"))?,
        _ => bail!("envelope malformed: issued_at must be JSON number"),
    };
    let sig_b64 = obj
        .get("signature")
        .and_then(|x| x.as_str())
        .ok_or_else(|| anyhow!("envelope malformed: signature"))?;
    let sig_bytes = decode_b64_any(sig_b64)?;
    if sig_bytes.len() != 64 {
        bail!("envelope malformed: signature len {}", sig_bytes.len());
    }
    let payload_b64 = obj
        .get("payload")
        .and_then(|x| x.as_str())
        .ok_or_else(|| anyhow!("envelope malformed: payload must be string"))?;

    let canon = format!(
        "v{}|{}|{}|{}",
        schema,
        version,
        issued_at,
        sha256_hex(payload_b64.as_bytes())
    );
    let vk = VerifyingKey::from_bytes(pubkey).map_err(|e| anyhow!("publisher pubkey invalid: {e}"))?;
    let sig_arr: [u8; 64] = sig_bytes.as_slice().try_into().unwrap();
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify_strict(canon.as_bytes(), &sig)
        .map_err(|_| anyhow!("envelope signature invalid"))?;

    let payload = decode_b64_any(payload_b64)?;
    if schema == 2 {
        validate_schema2_payload(&payload)?;
    }
    Ok((version, payload))
}

/// Managed ServerEnvelopeVerifier fallback (spec §1.6): when payload is a JSON object/array
/// the canonical message is the RAW JSON TEXT of the payload (JsonElement.GetRawText()),
/// not a re-serialized Value. Schema-2 structural validation runs for object payloads too.
pub fn verify_signed_envelope_managed(
    raw: &[u8],
    pubkey: &[u8; 32],
    last_version: i64,
) -> Result<(i64, Vec<u8>)> {
    use serde::Deserialize;
    use serde_json::value::RawValue;

    #[derive(Deserialize)]
    struct PayloadPeek<'a> {
        #[serde(borrow)]
        payload: &'a RawValue,
    }
    let peek: PayloadPeek =
        serde_json::from_slice(raw).map_err(|e| anyhow!("envelope malformed: {e}"))?;
    let payload_raw_text = peek.payload.get();
    if payload_raw_text.trim_start().starts_with('"') {
        return verify_signed_envelope(raw, pubkey, last_version);
    }

    #[derive(Deserialize)]
    struct ManagedEnvelope<'a> {
        #[serde(default)]
        schema_version: Option<i64>,
        version: i64,
        issued_at: i64,
        #[serde(borrow)]
        payload: &'a RawValue,
        signature: &'a str,
    }
    let env: ManagedEnvelope =
        serde_json::from_slice(raw).map_err(|e| anyhow!("envelope malformed: {e}"))?;
    let schema = env.schema_version.unwrap_or(1);
    if schema != 1 && schema != 2 {
        bail!("envelope malformed: unsupported schema_version {schema}");
    }
    if env.version <= last_version {
        bail!("envelope version is stale or replayed");
    }
    let sig_bytes = decode_b64_any(env.signature)?;
    if sig_bytes.len() != 64 {
        bail!("envelope malformed: signature len");
    }
    // Raw JSON text of the inline payload (whitespace/order preserved verbatim).
    let payload_bytes = env.payload.get().as_bytes();
    let canon = format!(
        "v{}|{}|{}|{}",
        schema,
        env.version,
        env.issued_at,
        sha256_hex(payload_bytes)
    );
    let vk = VerifyingKey::from_bytes(pubkey).map_err(|e| anyhow!("publisher pubkey invalid: {e}"))?;
    let sig_arr: [u8; 64] = sig_bytes.as_slice().try_into().unwrap();
    vk.verify_strict(canon.as_bytes(), &Signature::from_bytes(&sig_arr))
        .map_err(|_| anyhow!("envelope signature invalid"))?;
    if schema == 2 {
        validate_schema2_payload(payload_bytes)?;
    }
    Ok((env.version, payload_bytes.to_vec()))
}

/// Build a signed envelope for tests (or future signing helpers).
pub fn sign_envelope(
    signing_key: &ed25519_dalek::SigningKey,
    schema: i64,
    version: i64,
    issued_at: i64,
    payload_b64: &str,
    include_schema_field: bool,
) -> serde_json::Value {
    use ed25519_dalek::Signer;
    let canon = format!(
        "v{}|{}|{}|{}",
        schema,
        version,
        issued_at,
        sha256_hex(payload_b64.as_bytes())
    );
    let sig = signing_key.sign(canon.as_bytes());
    let sig_b64 = STANDARD.encode(sig.to_bytes());
    let mut m = serde_json::Map::new();
    if include_schema_field {
        m.insert("schema_version".into(), serde_json::json!(schema));
    }
    m.insert("version".into(), serde_json::json!(version));
    m.insert("issued_at".into(), serde_json::json!(issued_at));
    m.insert("payload".into(), serde_json::json!(payload_b64));
    m.insert("signature".into(), serde_json::json!(sig_b64));
    serde_json::Value::Object(m)
}

/// Verify SPKI pin helper (popcore_h2_pin): sha256(spki_der) in 8-pin set.
pub fn pin_check_spki_der(spki_der: &[u8]) -> Option<usize> {
    if spki_der.is_empty() {
        return None;
    }
    let h = sha256(spki_der);
    crate::constants::pins().iter().position(|p| *p == h)
}
