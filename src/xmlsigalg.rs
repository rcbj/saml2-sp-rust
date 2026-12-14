// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! XML Signature methods: which SignatureMethod URIs are accepted, the
//! public key a configured certificate carries, and the check of a
//! SignatureValue over the canonical SignedInfo octets.
//!
//! RSA and ECDSA URIs are RFC 9231's; the ML-DSA and SLH-DSA URIs come from
//! draft-eastlake-rfc9231bis-xmlsec-uris-11 (pure, empty context). An ECDSA
//! SignatureValue is the raw `r || s` of XML Signature 1.1; DER is accepted too.

#![allow(dead_code)]

use crate::sigalg::{self, Curve, Hash, MlDsa, SlhDsa};
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::traits::PublicKeyParts;
use rsa::RsaPublicKey;
use x509_parser::prelude::FromDer;

pub const RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
pub const RSA_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384";
pub const RSA_SHA512: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";
pub const ECDSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
pub const ECDSA_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384";
pub const ML_DSA_44: &str = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44";
pub const ML_DSA_65: &str = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65";
pub const ML_DSA_87: &str = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87";
pub const SLH_DSA_SHA2_128S: &str = "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s";

/// Every SignatureMethod accepted, in the order a library lists them.
pub const XML_METHODS: &[&str] =
    &[RSA_SHA256, RSA_SHA384, RSA_SHA512, ECDSA_SHA256, ECDSA_SHA384, ML_DSA_44, ML_DSA_65, ML_DSA_87, SLH_DSA_SHA2_128S];

/// The short names for error messages.
pub const XML_METHOD_NAMES: &str = "rsa-sha256, rsa-sha384, rsa-sha512, ecdsa-sha256, ecdsa-sha384, ml-dsa-44, ml-dsa-65, ml-dsa-87, slh-dsa-sha2-128s";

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
        ML_DSA_44 => Method::MlDsa(MlDsa::L44),
        ML_DSA_65 => Method::MlDsa(MlDsa::L65),
        ML_DSA_87 => Method::MlDsa(MlDsa::L87),
        SLH_DSA_SHA2_128S => Method::SlhDsa(SlhDsa::Sha2_128s),
        _ => return None,
    })
}

/// Whether a SignatureMethod URI is one this module verifies.
pub fn is_method(uri: &str) -> bool {
    method(uri).is_some()
}

/// The public key of a configured signing certificate.
#[derive(Clone, Debug)]
pub enum XmlKey {
    Rsa(RsaPublicKey),
    Ec(Curve, Vec<u8>),
    MlDsa(MlDsa, Vec<u8>),
    SlhDsa(SlhDsa, Vec<u8>),
}

impl XmlKey {
    /// The key of a DER certificate's subjectPublicKeyInfo: RSA, EC P-256 /
    /// P-384 / P-521, ML-DSA-44/65/87 (RFC 9881) or SLH-DSA-SHA2-128s /
    /// SLH-DSA-SHAKE-128s (RFC 9909). `None` for anything else.
    pub fn from_certificate(der: &[u8]) -> Option<XmlKey> {
        let (_, cert) = x509_parser::certificate::X509Certificate::from_der(der).ok()?;
        let spki = cert.public_key();
        let bits: &[u8] = &spki.subject_public_key.data;
        let oid = spki.algorithm.algorithm.to_id_string();
        Some(match oid.as_str() {
            "1.2.840.113549.1.1.1" => XmlKey::Rsa(RsaPublicKey::from_pkcs1_der(bits).ok()?),
            "1.2.840.10045.2.1" => {
                let curve_oid = spki.algorithm.parameters.as_ref()?.as_oid().ok()?.to_id_string();
                let curve = match curve_oid.as_str() {
                    "1.2.840.10045.3.1.7" => Curve::P256,
                    "1.3.132.0.34" => Curve::P384,
                    "1.3.132.0.35" => Curve::P521,
                    _ => return None,
                };
                XmlKey::Ec(curve, bits.to_vec())
            }
            "2.16.840.1.101.3.4.3.17" => XmlKey::MlDsa(MlDsa::L44, bits.to_vec()),
            "2.16.840.1.101.3.4.3.18" => XmlKey::MlDsa(MlDsa::L65, bits.to_vec()),
            "2.16.840.1.101.3.4.3.19" => XmlKey::MlDsa(MlDsa::L87, bits.to_vec()),
            "2.16.840.1.101.3.4.3.20" => XmlKey::SlhDsa(SlhDsa::Sha2_128s, bits.to_vec()),
            "2.16.840.1.101.3.4.3.26" => XmlKey::SlhDsa(SlhDsa::Shake128s, bits.to_vec()),
            _ => return None,
        })
    }

    /// The RSA key, when it is one.
    pub fn rsa(&self) -> Option<&RsaPublicKey> {
        match self {
            XmlKey::Rsa(key) => Some(key),
            _ => None,
        }
    }

    /// A short description of the key's type.
    pub fn describe(&self) -> String {
        match self {
            XmlKey::Rsa(key) => format!("RSA-{}", key.size() * 8),
            XmlKey::Ec(curve, _) => format!("EC {curve:?}"),
            XmlKey::MlDsa(level, _) => format!("ML-DSA {level:?}"),
            XmlKey::SlhDsa(set, _) => format!("SLH-DSA {set:?}"),
        }
    }
}

/// Verify `sig` over the canonical SignedInfo octets with the method the URI
/// names. The key must be of the method's type (and, for ML-DSA and SLH-DSA,
/// its parameter set).
pub fn verify(key: &XmlKey, method_uri: &str, signed_info: &[u8], sig: &[u8]) -> bool {
    match (method(method_uri), key) {
        (Some(Method::Rsa(hash)), XmlKey::Rsa(key)) => sigalg::rsa_verify(key, hash, false, signed_info, sig),
        (Some(Method::Ecdsa(hash)), XmlKey::Ec(curve, point)) => sigalg::ecdsa_verify(*curve, point, hash, signed_info, sig, true),
        (Some(Method::MlDsa(level)), XmlKey::MlDsa(key_level, public)) if level == *key_level => {
            sigalg::mldsa_verify(level, public, signed_info, &[], sig)
        }
        (Some(Method::SlhDsa(set)), XmlKey::SlhDsa(key_set, public)) if set == *key_set => sigalg::slhdsa_verify(set, public, signed_info, sig),
        _ => false,
    }
}
