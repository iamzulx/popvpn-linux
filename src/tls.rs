//! TLS SPKI pin verification for rustls (spec §2.3) + reqwest client construction.

use anyhow::{anyhow, Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};
use std::sync::Arc;
use std::time::Duration;

use crate::crypto::sha256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinMode {
    /// Default: verify chain SPKI against the 8 pins; warn and continue on mismatch.
    Warn,
    /// Strict: fail handshake when no pin matches.
    Strict,
    /// Disable pinning (use normal webpki roots verification).
    NoPin,
}

/// Minimal DER TLV reader: returns (tag, content_slice, total_tlv_len).
fn tlv(data: &[u8]) -> Option<(u8, &[u8], usize)> {
    if data.len() < 2 {
        return None;
    }
    let tag = data[0];
    let l0 = data[1];
    let (len, hdr) = if l0 & 0x80 == 0 {
        (l0 as usize, 2usize)
    } else {
        let n = (l0 & 0x7f) as usize;
        if n == 0 || n > 4 || data.len() < 2 + n {
            return None;
        }
        let mut l = 0usize;
        for i in 0..n {
            l = (l << 8) | data[2 + i] as usize;
        }
        (l, 2 + n)
    };
    let total = hdr.checked_add(len)?;
    if data.len() < total {
        return None;
    }
    Some((tag, &data[hdr..total], total))
}

/// Extract the SubjectPublicKeyInfo DER bytes from an X.509 certificate DER.
/// Certificate ::= SEQ { tbsCertificate, sigAlg, sig }
/// TBSCertificate ::= SEQ { [0] version?, serial, sig, issuer, validity, subject, subjectPublicKeyInfo, ... }
pub fn extract_spki_der(cert_der: &[u8]) -> Option<Vec<u8>> {
    let (tag, cert_body, _) = tlv(cert_der)?;
    if tag != 0x30 {
        return None;
    }
    let (tag, tbs, _) = tlv(cert_body)?;
    if tag != 0x30 {
        return None;
    }
    let (t0, _v0, _tot0) = tlv(tbs)?;
    let has_version = t0 == 0xA0;
    extract_spki_from_tbs(tbs, has_version)
}

fn extract_spki_from_tbs(tbs: &[u8], has_version: bool) -> Option<Vec<u8>> {
    let mut pos = 0usize;
    let mut child = 0usize;
    // number of fields before SPKI: [version], serial, signature, issuer, validity, subject
    let spki_index = if has_version { 6 } else { 5 };
    while pos < tbs.len() {
        let (_ctag, _cval, total) = tlv(&tbs[pos..])?;
        let tlv_bytes = &tbs[pos..pos + total];
        if child == spki_index {
            return Some(tlv_bytes.to_vec());
        }
        pos += total;
        child += 1;
    }
    None
}

/// SHA-256 of the certificate SPKI DER, or None if malformed.
pub fn spki_pin_hash(cert_der: &[u8]) -> Option<[u8; 32]> {
    let spki = extract_spki_der(cert_der)?;
    Some(sha256(&spki))
}

/// Check a certificate chain (end entity + server-provided intermediates, incl. root) against pins.
/// Returns index of matching pin.
pub fn chain_pin_match<'a, I>(certs: I) -> Option<usize>
where
    I: IntoIterator<Item = &'a [u8]>,
{
    let pins = crate::constants::pins();
    for c in certs {
        if let Some(h) = spki_pin_hash(c) {
            if let Some(i) = pins.iter().position(|p| *p == h) {
                return Some(i);
            }
        }
    }
    None
}

#[derive(Debug)]
pub struct PinVerifier {
    pub pins: [[u8; 32]; 8],
    pub strict: bool,
    pub verbose: bool,
    pub algs: rustls::crypto::WebPkiSupportedAlgorithms,
}

/// Real X.509 path validation (rustls-webpki) with the pin set as the trust anchor:
/// the pinned certificate MUST be a presented chain certificate that terminates the
/// validated leaf->intermediate->anchor path (signature + validity + server_name/CA).
/// An attacker leaf self-signed plus a pinned root appended as an extra "intermediate"
/// no longer validates: the pinned root is not the issuer of the attacker leaf.
pub fn verify_pinned_chain(
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    server_name: &ServerName<'_>,
    now: UnixTime,
    pins: &[[u8; 32]; 8],
    algs: &rustls::crypto::WebPkiSupportedAlgorithms,
) -> std::result::Result<usize, String> {
    let leaf_owned = CertificateDer::from(end_entity.as_ref().to_vec());
    let inter_owned: Vec<CertificateDer<'static>> = intermediates
        .iter()
        .map(|c| CertificateDer::from(c.as_ref().to_vec()))
        .collect();
    let ee = webpki::EndEntityCert::try_from(&leaf_owned)
        .map_err(|e| format!("leaf certificate parse: {e:?}"))?;
    let mut candidates: Vec<(&CertificateDer<'static>, usize)> = Vec::new();
    for c in &inter_owned {
        if let Some(h) = spki_pin_hash(c.as_ref()) {
            if let Some(i) = pins.iter().position(|p| *p == h) {
                candidates.push((c, i));
            }
        }
    }
    if let Some(h) = spki_pin_hash(leaf_owned.as_ref()) {
        if let Some(i) = pins.iter().position(|p| *p == h) {
            candidates.push((&leaf_owned, i));
        }
    }
    if candidates.is_empty() {
        return Err("no presented certificate SPKI matches one of the 8 pins".to_string());
    }
    let mut errors: Vec<String> = Vec::new();
    for (cand, idx) in candidates {
        let anchor = match webpki::anchor_from_trusted_cert(cand) {
            Ok(a) => a,
            Err(e) => {
                errors.push(format!("pin[{}] anchor parse: {e:?}", idx + 1));
                continue;
            }
        };
        let others: Vec<CertificateDer<'static>> = inter_owned
            .iter()
            .filter(|c| c.as_ref() != cand.as_ref())
            .cloned()
            .collect();
        match ee.verify_for_usage(
            algs.all,
            &[anchor],
            &others,
            now,
            webpki::KeyUsage::server_auth(),
            None,
            None,
        ) {
            Ok(_) => match ee.verify_is_valid_for_subject_name(server_name) {
                Ok(()) => return Ok(idx),
                Err(e) => errors.push(format!("pin[{}] server_name mismatch: {e:?}", idx + 1)),
            },
            Err(e) => errors.push(format!("pin[{}] chain invalid: {e:?}", idx + 1)),
        }
    }
    Err(errors.join("; "))
}

impl PinVerifier {
    pub fn new(strict: bool) -> Self {
        let algs = rustls::crypto::ring::default_provider().signature_verification_algorithms;
        Self {
            pins: crate::constants::pins(),
            strict,
            verbose: false,
            algs,
        }
    }

    pub fn with_verbose(mut self, verbose: bool) -> Self {
        self.verbose = verbose;
        self
    }

    pub fn check_chain(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
    ) -> Option<usize> {
        let mut all: Vec<&[u8]> = vec![end_entity.as_ref()];
        for c in intermediates {
            all.push(c.as_ref());
        }
        for c in all {
            if let Some(h) = spki_pin_hash(c) {
                if let Some(i) = self.pins.iter().position(|p| *p == h) {
                    return Some(i);
                }
            }
        }
        None
    }

    /// Chain-validated pin check: returns the matched pin index only when the leaf
    /// validates (signatures, validity window, server_name, CA path) to a pinned root.
    pub fn check_validated_chain(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        now: UnixTime,
    ) -> std::result::Result<usize, String> {
        verify_pinned_chain(
            end_entity,
            intermediates,
            server_name,
            now,
            &self.pins,
            &self.algs,
        )
    }
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        match self.check_validated_chain(end_entity, intermediates, server_name, now) {
            Ok(i) => {
                if self.verbose {
                    eprintln!("[tls] SPKI pin matched + chain validated: pin[{}]", i + 1);
                }
                Ok(ServerCertVerified::assertion())
            }
            Err(reason) => {
                if self.strict {
                    Err(TlsError::General(format!(
                        "SPKI pin chain validation failed: {reason}"
                    )))
                } else {
                    eprintln!(
                        "[tls] WARNING: pin chain validation failed ({reason}) (strict-pin off; continuing)"
                    );
                    Ok(ServerCertVerified::assertion())
                }
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// Build a reqwest blocking client with the requested pin mode.
pub fn build_http_client(pin_mode: PinMode, verbose: bool) -> Result<reqwest::blocking::Client> {
    // Install ring provider globally so reqwest's default rustls path also works.
    let _ = rustls::crypto::ring::default_provider().install_default();

    let mut builder = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(25))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(crate::constants::USER_AGENT);

    match pin_mode {
        PinMode::NoPin => {}
        PinMode::Warn | PinMode::Strict => {
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let verifier = Arc::new(
                PinVerifier::new(pin_mode == PinMode::Strict).with_verbose(verbose),
            );
            let cfg = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .context("rustls protocol versions")?
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth();
            builder = builder.use_preconfigured_tls(cfg);
        }
    }
    builder.build().map_err(|e| anyhow!("build http client: {e}"))
}

/// Decode a PEM certificate into DER bytes (for tests / pin-check command).
pub fn pem_to_der(pem: &str) -> Result<Vec<u8>> {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    let mut b64 = String::new();
    let mut inside = false;
    for line in pem.lines() {
        let l = line.trim();
        if l.starts_with("-----BEGIN CERTIFICATE-----") {
            inside = true;
            continue;
        }
        if l.starts_with("-----END CERTIFICATE-----") {
            break;
        }
        if inside {
            b64.push_str(l);
        }
    }
    STANDARD
        .decode(b64)
        .map_err(|e| anyhow!("pem base64 decode: {e}"))
}
