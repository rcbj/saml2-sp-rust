// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

use base64::Engine as _;
use serde_json::{Map, Value};

use crate::error::{err, SamlError};
use crate::events::string_of;
use crate::joseprovider;
use crate::sigalg;

/// Every JWS `alg` a Security Event Token may carry: RSA (PKCS#1 v1.5 and PSS),
/// ECDSA on P-256, P-384, P-521 and secp256k1, EdDSA on Ed25519 and Ed448 (the
/// key's `crv` decides), ML-DSA, SLH-DSA and the composite ML-DSA algorithms.
pub const JWS_ALGORITHMS: &[&str] = sigalg::JWS_ASYMMETRIC;

fn b64url_decode(value: &str, what: &str) -> Result<Vec<u8>, SamlError> {
    if !value.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_') {
        return Err(err("signature", format!("the SET's {what} is not base64url")));
    }
    base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(value)
        .or_else(|_| {
            let mut padded = value.to_string();
            while padded.len() % 4 != 0 { padded.push('='); }
            base64::engine::general_purpose::URL_SAFE.decode(padded)
        })
        .map_err(|_| err("signature", format!("the SET's {what} is not base64url")))
}

/// Checks a Security Event Token against the transmitter's keys.
pub fn verify_compact_jws(token: &str, keys: &[Map<String, Value>]) -> Result<(Map<String, Value>, Map<String, Value>), SamlError> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(err("signature", "the SET is not a compact JWS"));
    }
    let header_raw = b64url_decode(parts[0], "header")?;
    let payload_raw = b64url_decode(parts[1], "payload")?;
    let header: Value = serde_json::from_slice(&header_raw).map_err(|_| err("signature", "the SET's header or payload is not JSON"))?;
    let payload: Value = serde_json::from_slice(&payload_raw).map_err(|_| err("signature", "the SET's header or payload is not JSON"))?;
    let (Some(header), Some(payload)) = (header.as_object().cloned(), payload.as_object().cloned()) else {
        return Err(err("signature", "the SET's header or payload is not a JSON object"));
    };
    let alg = string_of(header.get("alg").unwrap_or(&Value::Null));
    let kty = if JWS_ALGORITHMS.contains(&alg.as_str()) { sigalg::key_type(&alg) } else { None };
    let Some(kty) = kty else {
        let shown = if alg.is_empty() { "(no alg)".to_string() } else { alg };
        return Err(err("signature", format!("the SET is signed with {shown}, which this receiver does not verify ({})", sigalg::listed(JWS_ALGORITHMS))));
    };
    if header.contains_key("crit") {
        return Err(err("signature", "the SET's header has a crit member this receiver does not understand"));
    }
    let kid = header.get("kid").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let mut candidates = Vec::new();
    for key in keys {
        if !kid.is_empty() && string_of(key.get("kid").unwrap_or(&Value::Null)) != kid {
            continue;
        }
        if string_of(key.get("kty").unwrap_or(&Value::Null)) != kty {
            continue;
        }
        let use_name = string_of(key.get("use").unwrap_or(&Value::Null));
        if !use_name.is_empty() && use_name != "sig" {
            continue;
        }
        let key_alg = string_of(key.get("alg").unwrap_or(&Value::Null));
        if !key_alg.is_empty() && key_alg != alg {
            continue;
        }
        candidates.push(key);
    }
    if candidates.is_empty() {
        let which = if kid.is_empty() { String::new() } else { format!(" with kid {kid}") };
        return Err(err("signature", format!("the transmitter publishes no {} signing key{which}", kty)));
    }
    b64url_decode(parts[2], "signature")?;
    // The provider (josekit, or this crate's own code for the algorithms
    // josekit lacks) is the algorithm table's choice: joseprovider.rs.
    for jwk in candidates {
        if kty == "RSA" && rsa_bits(jwk) < sigalg::RSA_MIN_BITS {
            continue;
        }
        if joseprovider::verify_compact(token, jwk, &alg) {
            return Ok((header, payload));
        }
    }
    Err(err("signature", "the SET's signature does not verify against the transmitter's keys"))
}

/// The size of an RSA JWK's modulus `n` in bits (whole octets), 0 without one.
fn rsa_bits(jwk: &Map<String, Value>) -> usize {
    let n = jwk.get("n").and_then(|v| v.as_str()).and_then(|v| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(v).ok()).unwrap_or_default();
    let n: &[u8] = &n[n.iter().take_while(|b| **b == 0).count()..];
    // As rsa::RsaPublicKey::size(): whole octets of the modulus.
    n.len() * 8
}
