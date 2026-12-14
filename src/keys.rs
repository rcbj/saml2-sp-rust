// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

use base64::Engine as _;
use rcgen::{CertificateParams, DnType, IsCa, KeyPair as RcKeyPair, KeyUsagePurpose, ExtendedKeyUsagePurpose};
use rsa::pkcs8::EncodePrivateKey;
use rsa::traits::PublicKeyParts;
use rsa::RsaPrivateKey;
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer;
use x509_parser::public_key::PublicKey;

use crate::clock::format_valid_to;
use crate::error::{err, SamlError};

/// A self-signed certificate and the RSA key it names.
pub struct KeyMaterial {
    pub private_key_pem: String,
    pub certificate_pem: String,
    pub private_key: RsaPrivateKey,
    pub certificate_der: Vec<u8>,
}

impl KeyMaterial {
    pub fn fingerprint256(&self) -> String {
        let sum = Sha256::digest(&self.certificate_der);
        sum.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
    }

    pub fn valid_to(&self) -> String {
        let Ok((_, cert)) = X509Certificate::from_der(&self.certificate_der) else {
            return String::new();
        };
        format_valid_to(cert.validity().not_after.to_datetime())
    }

    pub fn public_key(&self) -> rsa::RsaPublicKey {
        rsa::RsaPublicKey::from(&self.private_key)
    }
}

/// What a generated certificate names: its common name, an organization
/// (empty: none) and URIs for its subjectAltName (a service provider's
/// entityID), so the certificate says whose it is wherever it is listed.
#[derive(Clone, Debug, Default)]
pub struct CertificateSubject {
    pub common_name: String,
    pub organization: String,
    pub uris: Vec<String>,
}

/// The subject `saml2-sp generate-keys` gives a service provider's key pair
/// when it is not told otherwise: `CN=<common_name>`, `O=saml2-sp`, and the
/// entityID as a subjectAltName URI when it is a URI. Never a bare host name.
pub fn service_provider_subject(common_name: &str, entity_id: &str) -> CertificateSubject {
    let common_name = if common_name.trim().is_empty() { "saml2-sp service provider" } else { common_name.trim() };
    let uris = if entity_id.contains(':') && !entity_id.chars().any(char::is_whitespace) { vec![entity_id.to_string()] } else { Vec::new() };
    CertificateSubject { common_name: common_name.to_string(), organization: "saml2-sp".into(), uris }
}

/// An RSA key and a self-signed certificate. `bits` is 2048, 3072, or 4096.
pub fn create_self_signed_key_pair(common_name: &str, days: i64, bits: usize) -> Result<KeyMaterial, SamlError> {
    create_self_signed_key_pair_for(&CertificateSubject { common_name: common_name.to_string(), ..CertificateSubject::default() }, days, bits)
}

/// [`create_self_signed_key_pair`] with a whole subject: the common name, an
/// organization and subjectAltName URIs.
pub fn create_self_signed_key_pair_for(subject: &CertificateSubject, days: i64, bits: usize) -> Result<KeyMaterial, SamlError> {
    let days = if days <= 0 { 1095 } else { days };
    let bits = if bits == 0 { 3072 } else { bits };
    let private_key = RsaPrivateKey::new(&mut rand::rng(), bits).map_err(|e| err("config", format!("the key could not be generated: {e}")))?;
    let pkcs8 = private_key.to_pkcs8_der().map_err(|e| err("config", format!("the key could not be encoded: {e}")))?;
    let rc_key = RcKeyPair::try_from(pkcs8.as_bytes()).map_err(|e| err("config", format!("the key could not be read for the certificate: {e}")))?;
    let not_before = OffsetDateTime::now_utc() - Duration::seconds(60);
    let not_after = not_before + Duration::days(days);
    let mut params = CertificateParams::default();
    params.not_before = not_before;
    params.not_after = not_after;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, subject.common_name.as_str());
    if !subject.organization.is_empty() {
        params.distinguished_name.push(DnType::OrganizationName, subject.organization.as_str());
    }
    for uri in &subject.uris {
        let name = rcgen::string::Ia5String::try_from(uri.as_str()).map_err(|e| err("config", format!("{uri} cannot be a subjectAltName URI: {e}")))?;
        params.subject_alt_names.push(rcgen::SanType::URI(name));
    }
    params.is_ca = IsCa::NoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature, KeyUsagePurpose::KeyEncipherment];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth, ExtendedKeyUsagePurpose::ClientAuth];
    let cert = params.self_signed(&rc_key).map_err(|e| err("config", format!("the certificate could not be signed: {e}")))?;
    let der = cert.der().to_vec();
    let certificate_pem = cert.pem();
    let private_key_pem = private_key.to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
        .map_err(|e| err("config", format!("the key could not be encoded: {e}")))?
        .to_string();
    Ok(KeyMaterial { private_key_pem, certificate_pem, private_key, certificate_der: der })
}

/// The service provider's signing key from PEM: RSA (2048 bits or more), EC
/// P-256/P-384/P-521, ML-DSA (RFC 9881 seed) or SLH-DSA (RFC 9909), as PKCS #8,
/// SEC 1 or PKCS #1. Other keys are refused: no XML signature method takes them.
pub(crate) fn load_signing_key(pem_text: &str) -> Result<crate::sigsign::SigningKey, SamlError> {
    if pem_text.contains("OPENSSH") {
        return Err(err("config", "the private key is openssh; give a PEM PKCS #8 key"));
    }
    let key = crate::sigsign::SigningKey::from_pem(pem_text).map_err(|e| err("config", format!("the private key or certificate cannot be read: {e}")))?;
    crate::xmlsign::default_method(&key).map_err(|e| err("config", format!("the private key cannot sign: {e}")))?;
    Ok(key)
}

/// Whether the certificate's public key is the signing key's.
pub(crate) fn signing_key_matches_certificate(key: &crate::sigsign::SigningKey, der: &[u8]) -> bool {
    if let crate::sigsign::SigningKey::Rsa(rsa) = key {
        return public_from_cert(der).map(|public| rsa.n() == public.n() && rsa.e() == public.e()).unwrap_or(false);
    }
    let Ok((_, cert)) = X509Certificate::from_der(der) else { return false };
    cert.public_key().subject_public_key.data.as_ref() == key.public_bytes().as_slice()
}

pub(crate) fn load_certificate_der(pem_text: &str) -> Result<Vec<u8>, SamlError> {
    pem_der(pem_text).map_err(|e| err("config", format!("the private key or certificate cannot be read: {e}")))
}

pub(crate) fn pem_der(pem_text: &str) -> Result<Vec<u8>, String> {
    let mut body = String::new();
    for line in pem_text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with("-----") {
            continue;
        }
        body.push_str(line);
    }
    if body.is_empty() {
        return Err("no PEM block".to_string());
    }
    base64::engine::general_purpose::STANDARD.decode(body).map_err(|e| e.to_string())
}

pub(crate) fn certificate_pem(der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut lines = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        lines.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        lines.push('\n');
    }
    lines.push_str("-----END CERTIFICATE-----\n");
    lines
}

pub(crate) fn pem_body(pem_text: &str) -> String {
    let mut body = String::new();
    for line in pem_text.replace('\r', "\n").lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with("-----") {
            continue;
        }
        body.push_str(line);
    }
    body
}

pub(crate) fn public_from_cert(der: &[u8]) -> Result<rsa::RsaPublicKey, SamlError> {
    let (_, cert) = X509Certificate::from_der(der).map_err(|e| err("metadata", format!("a certificate cannot be read: {e}")))?;
    let parsed = cert.public_key().parsed().map_err(|e| err("metadata", format!("a certificate cannot be read: {e}")))?;
    match parsed {
        PublicKey::RSA(key) => {
            let n = rsa::BoxedUint::from_be_slice_vartime(key.modulus);
            let e = rsa::BoxedUint::from_be_slice_vartime(key.exponent);
            rsa::RsaPublicKey::new(n, e).map_err(|e| err("metadata", format!("a certificate cannot be read: {e}")))
        }
        _ => Err(err("metadata", "a certificate is not an RSA key")),
    }
}

pub(crate) fn b64_standard(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

pub(crate) fn b64_decode(value: &str) -> Result<Vec<u8>, base64::DecodeError> {
    let compact: String = value.split_whitespace().collect();
    base64::engine::general_purpose::STANDARD.decode(compact)
}

/// A generated key and its certificate, as PEM (and the certificate's DER).
pub struct GeneratedKeyPair {
    pub private_key_pem: String,
    pub certificate_pem: String,
    pub certificate_der: Vec<u8>,
}

impl GeneratedKeyPair {
    pub fn fingerprint256(&self) -> String {
        let sum = Sha256::digest(&self.certificate_der);
        sum.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
    }

    pub fn valid_to(&self) -> String {
        let Ok((_, cert)) = X509Certificate::from_der(&self.certificate_der) else {
            return String::new();
        };
        format_valid_to(cert.validity().not_after.to_datetime())
    }
}

/// The signing key types `generate-keys --key-type` makes.
pub const SIGNING_KEY_TYPES: &[&str] = &[
    "rsa-2048", "rsa-3072", "rsa-4096", "ec-p256", "ec-p384", "ec-p521", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87", "slh-dsa-sha2-128s", "slh-dsa-shake-128s",
];

/// A new signing key of `key_type` (one of [`SIGNING_KEY_TYPES`]) and a
/// self-signed certificate for it (keyUsage digitalSignature).
pub fn create_signing_key_pair(subject: &CertificateSubject, days: i64, key_type: &str) -> Result<GeneratedKeyPair, SamlError> {
    if let Some(bits) = key_type.strip_prefix("rsa-") {
        let bits: usize = bits.parse().map_err(|_| err("config", format!("{key_type} is not a key type ({})", SIGNING_KEY_TYPES.join(", "))))?;
        if ![2048, 3072, 4096].contains(&bits) {
            return Err(err("config", "an RSA key is 2048, 3072 or 4096 bits"));
        }
        let pair = create_self_signed_key_pair_for(subject, days, bits)?;
        return Ok(GeneratedKeyPair { private_key_pem: pair.private_key_pem, certificate_pem: pair.certificate_pem, certificate_der: pair.certificate_der });
    }
    let alg = match key_type {
        "ec-p256" => "ES256",
        "ec-p384" => "ES384",
        "ec-p521" => "ES512",
        "ml-dsa-44" => "ML-DSA-44",
        "ml-dsa-65" => "ML-DSA-65",
        "ml-dsa-87" => "ML-DSA-87",
        "slh-dsa-sha2-128s" => "SLH-DSA-SHA2-128s",
        "slh-dsa-shake-128s" => "SLH-DSA-SHAKE-128s",
        _ => return Err(err("config", format!("{key_type} is not a key type ({})", SIGNING_KEY_TYPES.join(", ")))),
    };
    let key = crate::sigsign::SigningKey::generate(alg).map_err(|e| err("config", format!("the key could not be generated: {e}")))?;
    let spki = crate::certgen::signing_spki(&key).map_err(|e| err("config", e))?;
    let spec = crate::certgen::CertSpec { common_name: &subject.common_name, organization: &subject.organization, uris: &subject.uris, days, signing: true };
    let der = crate::certgen::certificate(&spki, &spec, &key, None).map_err(|e| err("config", format!("the certificate could not be signed: {e}")))?;
    Ok(GeneratedKeyPair { private_key_pem: key.to_pkcs8_pem(), certificate_pem: certificate_pem(&der), certificate_der: der })
}

/// A new ML-KEM decryption key (512, 768 or 1024) and its certificate
/// (keyUsage keyEncipherment, RFC 9935), issued by the service provider's
/// signing key and certificate: an ML-KEM key cannot sign its own.
pub fn create_encryption_key_pair(subject: &CertificateSubject, days: i64, level: u16, issuer_key_pem: &str, issuer_cert_pem: &str) -> Result<GeneratedKeyPair, SamlError> {
    let issuer = load_signing_key(issuer_key_pem)?;
    let issuer_der = load_certificate_der(issuer_cert_pem)?;
    if !signing_key_matches_certificate(&issuer, &issuer_der) {
        return Err(err("config", "the issuing certificate is not for the issuing key"));
    }
    let (issuer_cn, issuer_o) = {
        let (_, cert) = X509Certificate::from_der(&issuer_der).map_err(|e| err("config", format!("the issuing certificate cannot be read: {e}")))?;
        let cn = cert.subject().iter_common_name().next().and_then(|a| a.as_str().ok()).unwrap_or("").to_string();
        let o = cert.subject().iter_organization().next().and_then(|a| a.as_str().ok()).unwrap_or("").to_string();
        (cn, o)
    };
    let key = crate::encryption::DecryptionKey::generate_mlkem(level).map_err(|e| err("config", e))?;
    let spec = crate::certgen::CertSpec { common_name: &subject.common_name, organization: &subject.organization, uris: &subject.uris, days, signing: false };
    let der = crate::certgen::certificate(&key.spki(), &spec, &issuer, Some((&issuer_cn, &issuer_o))).map_err(|e| err("config", format!("the certificate could not be signed: {e}")))?;
    Ok(GeneratedKeyPair { private_key_pem: key.to_pkcs8_pem(), certificate_pem: certificate_pem(&der), certificate_der: der })
}
