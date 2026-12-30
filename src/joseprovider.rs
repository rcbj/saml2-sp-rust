// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! The JOSE provider: a compact JWS checked by josekit with one public JWK.
//!
//! josekit parses the token (the three parts, the header, the `alg` it must
//! carry, the signing input) whichever provider holds the algorithm. A
//! `Standard` row (`cryptotable.rs`) is verified by josekit's own RustCrypto
//! verifiers; an `Iya` row by [`IyaVerifier`], josekit's public `JwsVerifier`
//! trait over this crate's `sigalg::verify_jwk` (ML-DSA, SLH-DSA, the
//! composites and the `Ed25519` name). Moving a row needs no change here.
//!
//! The policy (which `alg` is allowed, which key may be tried, RSA of 2048
//! bits or more, `crit` refused) is `jws.rs`'s and is applied before this
//! module is asked.

use josekit::jwk::Jwk;
use josekit::jws::{JwsAlgorithm, JwsVerifier};
use josekit::JoseError;
use serde_json::{Map, Value};

use crate::cryptotable::{self, Kind, Provider};
use crate::sigalg;

/// The key members josekit is given: the key material only. The verifier
/// was chosen by `jws.rs` (`kid`, `use`, `alg`), so those are not handed on
/// to be checked a second time with other rules.
const KEY_MEMBERS: &[&str] = &["kty", "crv", "n", "e", "x", "y"];

/// Whether `token` (a compact JWS) verifies with `jwk` under `alg`.
pub(crate) fn verify_compact(token: &str, jwk: &Map<String, Value>, alg: &str) -> bool {
    let Some(row) = cryptotable::row(Kind::Jws, alg) else { return false };
    match row.provider {
        Provider::Standard => match standard_verifier(jwk, row.id) {
            Some(verifier) => josekit::jws::deserialize_compact(token, &*verifier).is_ok(),
            None => false,
        },
        Provider::Iya => {
            let verifier = IyaVerifier { alg: IyaAlgorithm(row.id), jwk: jwk.clone() };
            josekit::jws::deserialize_compact(token, &verifier).is_ok()
        }
    }
}

/// Whether `sig` over `data` (a JWS signing input) verifies with `jwk`
/// under `alg`, through the provider `cryptotable.rs` names: the tests' way
/// to check a signature of any algorithm.
#[cfg(test)]
pub(crate) fn verify_raw(jwk: &Map<String, Value>, alg: &str, data: &[u8], sig: &[u8]) -> bool {
    let Some(row) = cryptotable::row(Kind::Jws, alg) else { return false };
    match row.provider {
        Provider::Standard => standard_verifier(jwk, row.id).is_some_and(|verifier| verifier.verify(data, sig).is_ok()),
        Provider::Iya => sigalg::verify_jwk(jwk, row.id, data, sig),
    }
}

fn standard_verifier(jwk: &Map<String, Value>, alg: &str) -> Option<Box<dyn JwsVerifier>> {
    let mut material = Map::new();
    for name in KEY_MEMBERS {
        if let Some(value) = jwk.get(*name) {
            material.insert((*name).to_string(), value.clone());
        }
    }
    let key = Jwk::from_map(material).ok()?;
    use josekit::jws::{EdDSA, ES256, ES256K, ES384, ES512, PS256, PS384, PS512, RS256, RS384, RS512};
    let verifier: Box<dyn JwsVerifier> = match alg {
        "RS256" => Box::new(RS256.verifier_from_jwk(&key).ok()?),
        "RS384" => Box::new(RS384.verifier_from_jwk(&key).ok()?),
        "RS512" => Box::new(RS512.verifier_from_jwk(&key).ok()?),
        "PS256" => Box::new(PS256.verifier_from_jwk(&key).ok()?),
        "PS384" => Box::new(PS384.verifier_from_jwk(&key).ok()?),
        "PS512" => Box::new(PS512.verifier_from_jwk(&key).ok()?),
        "ES256" => Box::new(ES256.verifier_from_jwk(&key).ok()?),
        "ES384" => Box::new(ES384.verifier_from_jwk(&key).ok()?),
        "ES512" => Box::new(ES512.verifier_from_jwk(&key).ok()?),
        "ES256K" => Box::new(ES256K.verifier_from_jwk(&key).ok()?),
        "EdDSA" => Box::new(EdDSA.verifier_from_jwk(&key).ok()?),
        _ => return None,
    };
    Some(verifier)
}

/// An `Iya` row's name, as josekit's `JwsAlgorithm`.
#[derive(Clone, Debug)]
struct IyaAlgorithm(&'static str);

impl JwsAlgorithm for IyaAlgorithm {
    fn name(&self) -> &str {
        self.0
    }

    fn box_clone(&self) -> Box<dyn JwsAlgorithm> {
        Box::new(self.clone())
    }
}

/// josekit's `JwsVerifier` over this crate's own verification of the
/// algorithms josekit does not have.
#[derive(Clone, Debug)]
struct IyaVerifier {
    alg: IyaAlgorithm,
    jwk: Map<String, Value>,
}

impl JwsVerifier for IyaVerifier {
    fn algorithm(&self) -> &dyn JwsAlgorithm {
        &self.alg
    }

    fn key_id(&self) -> Option<&str> {
        None
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), JoseError> {
        if sigalg::verify_jwk(&self.jwk, self.alg.0, message, signature) {
            Ok(())
        } else {
            Err(JoseError::InvalidSignature(anyhow::anyhow!("the signature does not verify")))
        }
    }

    fn box_clone(&self) -> Box<dyn JwsVerifier> {
        Box::new(self.clone())
    }
}
