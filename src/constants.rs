//! Global constants recovered from popcore.dll / PopVPN.Core (vuln/popcore-derived-constants.txt, spec-protocol.md §0/§2).

use sha2::{Digest, Sha256};

pub const DEFAULT_BASE_URL: &str = "https://api.popvpn.app/api/";
pub const DEFAULT_APP_VERSION: &str = "1.1.6.9";
pub const USER_AGENT: &str = "PopVPN-Windows/1.0";
pub const ENC_MEDIA_TYPE: &str = "application/vnd.popvpn.enc+json";
pub const DEFAULT_DOH_PRIMARY: &str = "https://1.1.1.1/dns-query";
pub const DEFAULT_DOH_SECONDARY: &str = "https://8.8.8.8/dns-query";

/// HMAC-SHA256 key used by popcore_h1 / request signing (spec §2).
pub const HMAC_KEY_HEX: &str =
    "2b4fcbe45f184a09398ce7a4463e62bbc0bbb02755d811ae8be75bdf36f1f18a";
/// AES-256-GCM key used by popcore_h5/h6 and the encrypted envelope (spec §2).
pub const PAYLOAD_KEY_HEX: &str =
    "56cdebd668bac88949ec4c4dacbdaaf8a3568aaad5459d37c234302389e94b54";
/// Ed25519 publisher public key used by popcore_h3 / ServerEnvelopeVerifier (spec §1.6/§2).
pub const PUBLISHER_ED25519_PUB_HEX: &str =
    "e84307124c8f87e7df278f2885beca0c5d420ceeafb76ce6b40e41179ec10833";
/// Unused by live path (h8): APK cert anchor.
pub const APK_CERT_ANCHOR_HEX: &str =
    "8eea67eb77c09036ad66ba23bafd6bd18854749da62856e6b75052babb76b473";
/// Sparkle update Ed25519 public key (Windows appcast) raw bytes (spec §4).
pub const SPARKLE_ED25519_PUB_HEX: &str =
    "1e9c1fbe24dda2ccdc1f07a06d341ab7336d9a0be8ddc71d77ef079f416b9f99";

/// 8 TLS SPKI pins (raw SHA-256 of SubjectPublicKeyInfo DER), same order as CloudflareRootPins.
/// pin[1] (index 1) is the anchor checked by popcore_anchor_check.
pub const PINS_HEX: [&str; 8] = [
    "0b9fa5a59eed715c26c1020c711b4f6ec42d58b0015e14337a39dad301c5afc3",
    "762195c225586ee6c0237456e2107dc54f1efc21f61a792ebd515913cce68332",
    "871a9194f4eed5b312ff40c84c1d524aed2f778bbff25f138cf81f680a7adc67",
    "9847e5653e5e9e847516e5cb818606aa7544a19be67fd7366d506988e8d84347",
    "2bcf553a66f570900ddd32ba6dfe1ecc06c9182d662dc1b60e1f7b767c2bdd54",
    "1bf00d5c8f13c094dd17e00504cf0888850f12fd067fa1f92c0fdbf60b86e321",
    "0e8bb18bbeefb381be21bfc1a206d317298462ad104855f04a0542699708d3d4",
    "b0b56335468561f5bb9fa12d801784a633a572705d34f32b643445dfa8b005d1",
];

pub const PINS_B64: [&str; 8] = [
    "C5+lpZ7tcVwmwQIMcRtPbsQtWLABXhQzejna0wHFr8M=",
    "diGVwiVYbubAI3RW4hB9xU8e/CH2GnkuvVFZE8zmgzI=",
    "hxqRlPTu1bMS/0DITB1SSu0vd4u/8l8TjPgfaAp63Gc=",
    "mEflZT5enoR1FuXLgYYGqnVEoZvmf9c2bVBpiOjYQ0c=",
    "K89VOmb1cJAN3TK6bf4ezAbJGC1mLcG2Dh97dnwr3VQ=",
    "G/ANXI8TwJTdF+AFBM8IiIUPEv0Gf6H5LA/b9guG4yE=",
    "Douxi77vs4G+Ib/BogbTFymEYq0QSFXwSgVCaZcI09Q=",
    "sLVjNUaFYfW7n6EtgBeEpjOlcnBdNPMrZDRF36iwBdE=",
];

pub const PIN_COUNT: usize = 8;
pub const ANCHOR_PIN_INDEX: usize = 1;
pub const FLAVOR: &str = "release";
/// Max plaintext / decompressed payload size (4 MiB).
pub const MAX_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;

pub fn hmac_key() -> [u8; 32] {
    hex32(HMAC_KEY_HEX)
}

pub fn payload_key() -> [u8; 32] {
    hex32(PAYLOAD_KEY_HEX)
}

pub fn publisher_pubkey() -> [u8; 32] {
    hex32(PUBLISHER_ED25519_PUB_HEX)
}

pub fn sparkle_pubkey() -> [u8; 32] {
    hex32(SPARKLE_ED25519_PUB_HEX)
}

pub fn apk_cert_anchor() -> [u8; 32] {
    hex32(APK_CERT_ANCHOR_HEX)
}

pub fn pins() -> [[u8; 32]; 8] {
    let mut out = [[0u8; 32]; 8];
    for (i, h) in PINS_HEX.iter().enumerate() {
        out[i] = hex32(h);
    }
    out
}

pub fn hex32(h: &str) -> [u8; 32] {
    let v = hex::decode(h).expect("valid constant hex");
    let mut out = [0u8; 32];
    out.copy_from_slice(&v);
    out
}

/// DeriveSecret helper (managed HmacSigner.DeriveSecret, spec §2.5):
/// SHA256(raw[0:16] || domain || raw[16:32]).
pub fn derive_secret(raw32: &[u8; 32], domain: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(&raw32[..16]);
    h.update(domain.as_bytes());
    h.update(&raw32[16..]);
    h.finalize().into()
}

/// APK cert anchor check (popcore_h8 parity, unused live path): len==0 -> true, else exact compare.
pub fn h8_check(cert_sha256: &[u8]) -> u8 {
    if cert_sha256.is_empty() {
        return 1;
    }
    if cert_sha256 == apk_cert_anchor() {
        1
    } else {
        0
    }
}

/// popcore_anchor_check: anchor (pin[1]) is in pin table -> true.
pub fn anchor_check() -> bool {
    let p = pins();
    p.iter().any(|x| *x == p[ANCHOR_PIN_INDEX])
}
