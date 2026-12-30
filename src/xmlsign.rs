// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! What the service provider signs with: the XML Signature method of its key
//! (sig-interop-vectors OUTBOUND_SPEC.md section 7). RSA and ECDSA URIs are
//! RFC 9231's; ML-DSA and SLH-DSA come from draft-eastlake-rfc9231bis-xmlsec-uris
//! (pure, empty context, the raw signature). ECDSA is the raw `r || s` of
//! XML Signature 1.1. There is no composite XML URI, so composite keys, and
//! Ed25519/Ed448 and secp256k1 keys, are refused for signing.
//!
//! The same method signs the HTTP-POST enveloped signature, the
//! HTTP-Redirect `SigAlg`, and the SOAP ArtifactResolve.

use crate::sigalg::{self, Curve, Hash, MlDsa, SlhDsa};
use crate::sigsign::SigningKey;
use crate::xml::{DIGEST_256, DIGEST_384, DIGEST_512};
use crate::xmlsigalg::XmlKey;

pub const RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
pub const RSA_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384";
pub const RSA_SHA512: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";
pub const ECDSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
pub const ECDSA_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384";
pub const ECDSA_SHA512: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512";
pub const ML_DSA_44: &str = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44";
pub const ML_DSA_65: &str = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65";
pub const ML_DSA_87: &str = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87";
pub const SLH_DSA_SHA2_128S: &str = "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s";
pub const SLH_DSA_SHAKE_128S: &str = "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-128s";

/// Every SignatureMethod the service provider signs with, by short name.
pub const SIGNING_METHODS: &[(&str, &str)] = &[
    ("rsa-sha256", RSA_SHA256),
    ("rsa-sha384", RSA_SHA384),
    ("rsa-sha512", RSA_SHA512),
    ("ecdsa-sha256", ECDSA_SHA256),
    ("ecdsa-sha384", ECDSA_SHA384),
    ("ecdsa-sha512", ECDSA_SHA512),
    ("ml-dsa-44", ML_DSA_44),
    ("ml-dsa-65", ML_DSA_65),
    ("ml-dsa-87", ML_DSA_87),
    ("slh-dsa-sha2-128s", SLH_DSA_SHA2_128S),
    ("slh-dsa-shake-128s", SLH_DSA_SHAKE_128S),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Method {
    Rsa(Hash),
    Ecdsa(Hash),
    MlDsa(MlDsa),
    SlhDsa(SlhDsa),
}

fn method(uri: &str) -> Option<Method> {
    Some(match uri {
        RSA_SHA256 => Method::Rsa(Hash::Sha256),
        RSA_SHA384 => Method::Rsa(Hash::Sha384),
        RSA_SHA512 => Method::Rsa(Hash::Sha512),
        ECDSA_SHA256 => Method::Ecdsa(Hash::Sha256),
        ECDSA_SHA384 => Method::Ecdsa(Hash::Sha384),
        ECDSA_SHA512 => Method::Ecdsa(Hash::Sha512),
        ML_DSA_44 => Method::MlDsa(MlDsa::L44),
        ML_DSA_65 => Method::MlDsa(MlDsa::L65),
        ML_DSA_87 => Method::MlDsa(MlDsa::L87),
        SLH_DSA_SHA2_128S => Method::SlhDsa(SlhDsa::Sha2_128s),
        SLH_DSA_SHAKE_128S => Method::SlhDsa(SlhDsa::Shake128s),
        _ => return None,
    })
}

/// The SignatureMethod URI for a short name (`rsa-sha384`) or a URI.
pub fn method_uri(name: &str) -> Option<&'static str> {
    let name = name.trim();
    SIGNING_METHODS.iter().find(|(short, uri)| *short == name || *uri == name).map(|(_, uri)| *uri)
}

/// The short name of a SignatureMethod URI.
pub fn method_name(uri: &str) -> &str {
    SIGNING_METHODS.iter().find(|(_, u)| *u == uri).map(|(short, _)| *short).unwrap_or(uri)
}

/// The method the key signs with by default: `rsa-sha256` for RSA,
/// `ecdsa-sha256/384/512` by the curve, the ML-DSA or SLH-DSA parameter set.
pub fn default_method(key: &SigningKey) -> Result<&'static str, String> {
    Ok(match key {
        SigningKey::Rsa(_) => RSA_SHA256,
        SigningKey::Ec(ec) => match ec.curve() {
            Curve::P256 => ECDSA_SHA256,
            Curve::P384 => ECDSA_SHA384,
            Curve::P521 => ECDSA_SHA512,
            _ => return Err(format!("a {} key cannot sign SAML: iya-sts takes ECDSA on P-256, P-384 or P-521", key.describe())),
        },
        SigningKey::MlDsa(ml) => match ml.level {
            MlDsa::L44 => ML_DSA_44,
            MlDsa::L65 => ML_DSA_65,
            MlDsa::L87 => ML_DSA_87,
        },
        SigningKey::SlhDsa(slh) => match slh.set {
            SlhDsa::Sha2_128s => SLH_DSA_SHA2_128S,
            SlhDsa::Shake128s => SLH_DSA_SHAKE_128S,
        },
        other => return Err(format!("a {} key cannot sign SAML: no XML Signature method this library offers takes it (RSA, EC P-256/P-384/P-521, ML-DSA or SLH-DSA)", other.describe())),
    })
}

/// Whether `uri` can be signed with `key`: RSA with any rsa-sha*, an EC key
/// (P-256/384/521) with any ecdsa-sha*, ML-DSA and SLH-DSA with their own set.
pub fn check_method(key: &SigningKey, uri: &str) -> Result<(), String> {
    default_method(key)?;
    let fits = match (method(uri), key) {
        (Some(Method::Rsa(_)), SigningKey::Rsa(_)) => true,
        (Some(Method::Ecdsa(_)), SigningKey::Ec(_)) => true,
        (Some(Method::MlDsa(level)), SigningKey::MlDsa(ml)) => level == ml.level,
        (Some(Method::SlhDsa(set)), SigningKey::SlhDsa(slh)) => set == slh.set,
        (None, _) => return Err(format!("{uri} is not a signature method this library signs with ({})", names())),
        _ => false,
    };
    if fits {
        Ok(())
    } else {
        Err(format!("{} does not fit the service provider's {} key", method_name(uri), key.describe()))
    }
}

/// The short names, for messages.
pub fn names() -> String {
    SIGNING_METHODS.iter().map(|(short, _)| *short).collect::<Vec<_>>().join(", ")
}

/// The DigestMethod that goes with a SignatureMethod: SHA-256, SHA-384 for
/// the 384-bit methods and ML-DSA-65, SHA-512 for the 512-bit ones and ML-DSA-87.
pub fn digest_for(uri: &str) -> (&'static str, Hash) {
    match uri {
        RSA_SHA384 | ECDSA_SHA384 | ML_DSA_65 => (DIGEST_384, Hash::Sha384),
        RSA_SHA512 | ECDSA_SHA512 | ML_DSA_87 => (DIGEST_512, Hash::Sha512),
        _ => (DIGEST_256, Hash::Sha256),
    }
}

/// The signature value over `data` (the canonical SignedInfo, or the
/// Redirect binding's query octets), for a method `cryptotable.rs` gives to
/// this crate; bergshamra signs every other one (`xmlprovider.rs`).
pub fn sign(key: &SigningKey, uri: &str, data: &[u8]) -> Result<Vec<u8>, String> {
    check_method(key, uri)?;
    if !ours(uri) {
        return Err(format!("{} is signed by the XML library, not here", method_name(uri)));
    }
    match method(uri) {
        Some(Method::SlhDsa(SlhDsa::Shake128s)) => key.sign("SLH-DSA-SHAKE-128s", data),
        _ => Err(format!("{uri} cannot be signed with this key")),
    }
}

/// Verify a signature over `data` with the certificate's key, for a method
/// `cryptotable.rs` gives to this crate (`slh-dsa-shake-128s`, which iya-sts
/// accepts and no IdP vector covers). Every other method is refused:
/// bergshamra verifies those.
pub fn verify(key: &XmlKey, uri: &str, data: &[u8], sig: &[u8]) -> bool {
    if !ours(uri) {
        return false;
    }
    match (method(uri), key) {
        (Some(Method::SlhDsa(SlhDsa::Shake128s)), XmlKey::SlhDsa(SlhDsa::Shake128s, public)) => sigalg::slhdsa_verify(SlhDsa::Shake128s, public, data, sig),
        _ => false,
    }
}

fn ours(uri: &str) -> bool {
    use crate::cryptotable::{provider, Kind, Provider};
    provider(Kind::XmlSignature, uri) == Some(Provider::Iya)
}
