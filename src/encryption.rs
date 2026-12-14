// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! XML Encryption to the service provider (sig-interop-vectors
//! OUTBOUND_SPEC.md section 10): the content key comes from
//!
//! * RSA-OAEP (`xmlenc#rsa-oaep-mgf1p`, `xmlenc11#rsa-oaep`), the OAEP
//!   digest and the MGF1 hash each as the message names them;
//! * ECDH-ES (`xmlenc11#ECDH-ES`, ConcatKDF with SHA-256, then
//!   `xmlenc#kw-aes128/192/256`) for an EC P-256/P-384/P-521 key;
//! * ML-KEM-512/768/1024 (`2026/08/xmldsig-more#ml-kem-*`): the shared
//!   secret through HKDF (`2021/04/xmldsig-more#hkdf`, PRF hmac-sha256/384/512,
//!   no salt, the message's Info, KeyLength = the cipher's key) is the content
//!   key; nothing is wrapped.
//!
//! The content is AES-GCM; AES-CBC only with `allowCbcEncryption`, its
//! padding read as XML Encryption defines it (only the last octet counts).
//! Every failure once the algorithms are known is the one error
//! [`DECRYPT_FAILED`], so the answer says nothing about which step failed.

use aes::Aes192;
use aes_gcm::aead::consts::U12;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, AesGcm, KeyInit};
use cipher::{BlockModeDecrypt, KeyIvInit};
use rsa::oaep::Oaep;
use rsa::PrivateKey as RsaPrivateKey;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};

use crate::error::{err, SamlError};
use crate::keys::b64_decode;
use crate::sigalg::Curve;
use crate::sigsign::{der_next, oid_text, pem_blocks, EcKey, SigningKey};
use crate::xml::{one, Elem, NS_DSIG, NS_XENC, NS_XENC11};

type Aes192Gcm = AesGcm<Aes192, U12>;

/// The one message for every decryption failure after the algorithms are read.
pub const DECRYPT_FAILED: &str = "the encrypted content could not be decrypted with this service provider's key";

const NS_DSIG_MORE: &str = "http://www.w3.org/2021/04/xmldsig-more#";
const NS_DSIG11: &str = "http://www.w3.org/2009/xmldsig11#";
const OAEP_MGF1P: &str = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p";
const OAEP11: &str = "http://www.w3.org/2009/xmlenc11#rsa-oaep";
const ECDH_ES: &str = "http://www.w3.org/2009/xmlenc11#ECDH-ES";
const CONCAT_KDF: &str = "http://www.w3.org/2009/xmlenc11#ConcatKDF";
const HKDF: &str = "http://www.w3.org/2021/04/xmldsig-more#hkdf";
pub(crate) const ML_KEM_512: &str = "http://www.w3.org/2026/08/xmldsig-more#ml-kem-512";
pub(crate) const ML_KEM_768: &str = "http://www.w3.org/2026/08/xmldsig-more#ml-kem-768";
pub(crate) const ML_KEM_1024: &str = "http://www.w3.org/2026/08/xmldsig-more#ml-kem-1024";

/// Content ciphers accepted: GCM always, CBC only with `allowCbcEncryption`.
pub const GCM_CIPHERS: &[&str] = &[
    "http://www.w3.org/2009/xmlenc11#aes128-gcm",
    "http://www.w3.org/2009/xmlenc11#aes192-gcm",
    "http://www.w3.org/2009/xmlenc11#aes256-gcm",
];
pub const CBC_CIPHERS: &[&str] = &[
    "http://www.w3.org/2001/04/xmlenc#aes128-cbc",
    "http://www.w3.org/2001/04/xmlenc#aes192-cbc",
    "http://www.w3.org/2001/04/xmlenc#aes256-cbc",
];

/// Key transport and agreement accepted, by recipient key type.
pub const KEY_METHODS: &[&str] = &[OAEP11, OAEP_MGF1P, ECDH_ES, ML_KEM_512, ML_KEM_768, ML_KEM_1024];

struct CipherSpec {
    gcm: bool,
    key_len: usize,
}

fn cipher_of(alg: &str) -> Option<CipherSpec> {
    Some(match alg {
        "http://www.w3.org/2009/xmlenc11#aes128-gcm" => CipherSpec { gcm: true, key_len: 16 },
        "http://www.w3.org/2009/xmlenc11#aes192-gcm" => CipherSpec { gcm: true, key_len: 24 },
        "http://www.w3.org/2009/xmlenc11#aes256-gcm" => CipherSpec { gcm: true, key_len: 32 },
        "http://www.w3.org/2001/04/xmlenc#aes128-cbc" => CipherSpec { gcm: false, key_len: 16 },
        "http://www.w3.org/2001/04/xmlenc#aes192-cbc" => CipherSpec { gcm: false, key_len: 24 },
        "http://www.w3.org/2001/04/xmlenc#aes256-cbc" => CipherSpec { gcm: false, key_len: 32 },
        _ => return None,
    })
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum H {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

fn oaep_digest(alg: &str) -> Option<H> {
    Some(match alg {
        "http://www.w3.org/2000/09/xmldsig#sha1" => H::Sha1,
        "http://www.w3.org/2001/04/xmlenc#sha256" => H::Sha256,
        "http://www.w3.org/2001/04/xmldsig-more#sha384" => H::Sha384,
        "http://www.w3.org/2001/04/xmlenc#sha512" => H::Sha512,
        _ => return None,
    })
}

fn oaep_mgf(alg: &str) -> Option<H> {
    Some(match alg {
        "http://www.w3.org/2009/xmlenc11#mgf1sha1" => H::Sha1,
        "http://www.w3.org/2009/xmlenc11#mgf1sha256" => H::Sha256,
        "http://www.w3.org/2009/xmlenc11#mgf1sha384" => H::Sha384,
        "http://www.w3.org/2009/xmlenc11#mgf1sha512" => H::Sha512,
        _ => return None,
    })
}

/// A key the service provider decrypts with.
#[derive(Clone)]
pub enum DecryptionKey {
    Rsa(Box<RsaPrivateKey>),
    /// EC P-256, P-384 or P-521 (ECDH-ES).
    Ec(EcKey),
    /// ML-KEM-512/768/1024: the 64-octet seed `d || z` (RFC 9935).
    MlKem { level: u16, seed: [u8; 64] },
}

impl DecryptionKey {
    /// From PEM: an ML-KEM PKCS #8 key (seed or seed-and-expanded), or an
    /// RSA (2048 bits or more) or EC P-256/384/521 key in any form the
    /// signing keys are read in.
    pub fn from_pem(pem: &str) -> Result<Self, String> {
        for (label, der) in pem_blocks(pem) {
            if label == "PRIVATE KEY" {
                if let Some(key) = mlkem_from_pkcs8(&der)? {
                    return Ok(key);
                }
            }
        }
        Self::from_signing_key(SigningKey::from_pem(pem)?)
    }

    pub fn from_signing_key(key: SigningKey) -> Result<Self, String> {
        match key {
            SigningKey::Rsa(rsa) => Ok(DecryptionKey::Rsa(rsa)),
            SigningKey::Ec(ec) if matches!(ec.curve(), Curve::P256 | Curve::P384 | Curve::P521) => Ok(DecryptionKey::Ec(ec)),
            other => Err(format!("a {} key cannot decrypt: XML Encryption to this service provider takes RSA, EC P-256/P-384/P-521 or ML-KEM", other.describe())),
        }
    }

    /// A new ML-KEM key (512, 768 or 1024).
    pub fn generate_mlkem(level: u16) -> Result<Self, String> {
        if ![512, 768, 1024].contains(&level) {
            return Err(format!("ML-KEM-{level} does not exist: 512, 768 or 1024"));
        }
        let mut seed = [0u8; 64];
        {
            use rand::RngExt;
            rand::rng().fill(&mut seed[..]);
        }
        Ok(DecryptionKey::MlKem { level, seed })
    }

    pub fn describe(&self) -> String {
        match self {
            DecryptionKey::Rsa(key) => {
                use rsa::traits::PublicKeyParts;
                format!("RSA-{}", key.size() * 8)
            }
            DecryptionKey::Ec(ec) => format!("EC {:?}", ec.curve()),
            DecryptionKey::MlKem { level, .. } => format!("ML-KEM-{level}"),
        }
    }

    /// The SubjectPublicKeyInfo this key's certificate must carry.
    pub(crate) fn spki(&self) -> Vec<u8> {
        match self {
            DecryptionKey::Rsa(rsa) => crate::certgen::signing_spki(&SigningKey::Rsa(rsa.clone())).unwrap_or_default(),
            DecryptionKey::Ec(ec) => crate::certgen::signing_spki(&SigningKey::Ec(ec.clone())).unwrap_or_default(),
            DecryptionKey::MlKem { level, seed } => crate::certgen::mlkem_spki(*level, &mlkem_public(*level, seed)),
        }
    }

    /// PKCS #8 PEM (ML-KEM in the seed form).
    pub fn to_pkcs8_pem(&self) -> String {
        match self {
            DecryptionKey::Rsa(rsa) => SigningKey::Rsa(rsa.clone()).to_pkcs8_pem(),
            DecryptionKey::Ec(ec) => SigningKey::Ec(ec.clone()).to_pkcs8_pem(),
            DecryptionKey::MlKem { level, seed } => {
                use crate::sigsign::der_tlv;
                let mut body = der_tlv(0x02, &[0]);
                body.extend(der_tlv(0x30, &crate::certgen::oid(crate::certgen::mlkem_oid(*level))));
                body.extend(der_tlv(0x04, &der_tlv(0x80, seed)));
                crate::sigsign::pem_encode("PRIVATE KEY", &der_tlv(0x30, &body))
            }
        }
    }

    /// Whether a certificate's SubjectPublicKeyInfo is this key's.
    pub(crate) fn matches_certificate(&self, cert_der: &[u8]) -> bool {
        use x509_parser::prelude::FromDer;
        let Ok((_, cert)) = x509_parser::certificate::X509Certificate::from_der(cert_der) else { return false };
        cert.public_key().raw == self.spki().as_slice() || {
            // An RSA SPKI may differ only in encoding details; compare the key.
            match (self, cert.public_key().parsed()) {
                (DecryptionKey::Rsa(rsa), Ok(x509_parser::public_key::PublicKey::RSA(public))) => {
                    use rsa::traits::PublicKeyParts;
                    rsa::BoxedUint::from_be_slice_vartime(public.modulus).to_be_bytes_trimmed_vartime() == rsa.n().to_be_bytes_trimmed_vartime()
                }
                (DecryptionKey::Ec(ec), _) => cert.public_key().subject_public_key.data.as_ref() == ec.point().as_slice(),
                _ => false,
            }
        }
    }
}

fn mlkem_level(oid: &str) -> Option<u16> {
    Some(match oid {
        "2.16.840.1.101.3.4.4.1" => 512,
        "2.16.840.1.101.3.4.4.2" => 768,
        "2.16.840.1.101.3.4.4.3" => 1024,
        _ => return None,
    })
}

/// An RFC 9935 ML-KEM PKCS #8 key, or `None` for another key type.
fn mlkem_from_pkcs8(der: &[u8]) -> Result<Option<DecryptionKey>, String> {
    let bad = || "the ML-KEM private key is not an RFC 9935 seed or seed-and-expanded key".to_string();
    let Some((0x30, body, _)) = der_next(der) else { return Ok(None) };
    let Some((0x02, _, rest)) = der_next(body) else { return Ok(None) };
    let Some((0x30, algid, rest)) = der_next(rest) else { return Ok(None) };
    let Some((0x06, oid, _)) = der_next(algid) else { return Ok(None) };
    let Some(level) = mlkem_level(&oid_text(oid)) else { return Ok(None) };
    let (tag, private, _) = der_next(rest).ok_or_else(bad)?;
    if tag != 0x04 {
        return Err(bad());
    }
    let (tag, content, _) = der_next(private).ok_or_else(bad)?;
    let seed = match tag {
        0x80 => content,
        0x30 => {
            let (tag, seed, _) = der_next(content).ok_or_else(bad)?;
            if tag != 0x04 {
                return Err(bad());
            }
            seed
        }
        0x04 => return Err("an expanded-only ML-KEM private key is not supported: give the seed (RFC 9935 seed or both)".into()),
        _ => return Err(bad()),
    };
    let seed: [u8; 64] = seed.try_into().map_err(|_| bad())?;
    Ok(Some(DecryptionKey::MlKem { level, seed }))
}

fn mlkem_public(level: u16, seed: &[u8; 64]) -> Vec<u8> {
    use ml_kem::{FromSeed, KeyExport};
    match level {
        512 => ml_kem::MlKem512::from_seed(&(*seed).into()).1.to_bytes().to_vec(),
        768 => ml_kem::MlKem768::from_seed(&(*seed).into()).1.to_bytes().to_vec(),
        _ => ml_kem::MlKem1024::from_seed(&(*seed).into()).1.to_bytes().to_vec(),
    }
}

fn mlkem_decaps(level: u16, seed: &[u8; 64], ct: &[u8]) -> Option<Vec<u8>> {
    use ml_kem::{Decapsulate, FromSeed};
    macro_rules! run {
        ($p:ty, $len:expr) => {{
            if ct.len() != $len {
                return None;
            }
            let (dk, _) = <$p>::from_seed(&(*seed).into());
            dk.decapsulate_slice(ct).ok()?.to_vec()
        }};
    }
    Some(match level {
        512 => run!(ml_kem::MlKem512, 768),
        768 => run!(ml_kem::MlKem768, 1088),
        _ => run!(ml_kem::MlKem1024, 1568),
    })
}

fn ecdh(key: &EcKey, curve_uri: &str, point: &[u8]) -> Option<Vec<u8>> {
    let want = match key.curve() {
        Curve::P256 => "urn:oid:1.2.840.10045.3.1.7",
        Curve::P384 => "urn:oid:1.3.132.0.34",
        Curve::P521 => "urn:oid:1.3.132.0.35",
        _ => return None,
    };
    if curve_uri != want {
        return None;
    }
    let d = key.scalar();
    macro_rules! run {
        ($m:ident) => {{
            let secret = $m::SecretKey::from_slice(&d).ok()?;
            let public = $m::PublicKey::from_sec1_bytes(point).ok()?;
            $m::ecdh::diffie_hellman(secret.to_nonzero_scalar(), public.as_affine()).raw_secret_bytes().to_vec()
        }};
    }
    Some(match key.curve() {
        Curve::P256 => run!(p256),
        Curve::P384 => run!(p384),
        _ => run!(p521),
    })
}

/// NIST SP 800-56A Concat KDF with SHA-256 (XML Encryption 1.1 section 5.4.1):
/// OtherInfo is AlgorithmID || PartyUInfo || PartyVInfo, each the bit string
/// after its leading padding-count octet.
fn concat_kdf(z: &[u8], other: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut counter = 1u32;
    while out.len() < out_len {
        let mut h = Sha256::new();
        h.update(counter.to_be_bytes());
        h.update(z);
        h.update(other);
        out.extend_from_slice(&h.finalize());
        counter += 1;
    }
    out.truncate(out_len);
    out
}

fn hex_bits(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    let bytes: Option<Vec<u8>> = (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok()).collect();
    let bytes = bytes?;
    // Only whole octets: the padding count must be 0.
    if bytes.first() != Some(&0) {
        return None;
    }
    Some(bytes[1..].to_vec())
}

fn aes_kw_unwrap(kek: &[u8], wrapped: &[u8]) -> Option<Vec<u8>> {
    if wrapped.len() < 24 || wrapped.len() % 8 != 0 {
        return None;
    }
    let mut buf = vec![0u8; wrapped.len() - 8];
    Some(match kek.len() {
        16 => aes_kw::KwAes128::new_from_slice(kek).ok()?.unwrap_key(wrapped, &mut buf).ok()?.to_vec(),
        24 => aes_kw::KwAes192::new_from_slice(kek).ok()?.unwrap_key(wrapped, &mut buf).ok()?.to_vec(),
        32 => aes_kw::KwAes256::new_from_slice(kek).ok()?.unwrap_key(wrapped, &mut buf).ok()?.to_vec(),
        _ => return None,
    })
}

fn kw_len(uri: &str) -> Option<usize> {
    Some(match uri {
        "http://www.w3.org/2001/04/xmlenc#kw-aes128" => 16,
        "http://www.w3.org/2001/04/xmlenc#kw-aes192" => 24,
        "http://www.w3.org/2001/04/xmlenc#kw-aes256" => 32,
        _ => return None,
    })
}

fn refused(message: impl Into<String>) -> SamlError {
    err("decryption", message)
}

fn failed() -> SamlError {
    err("decryption", DECRYPT_FAILED)
}

fn child<'a>(el: &'a Elem, ns: &str, local: &str) -> Option<&'a Elem> {
    el.children.iter().find(|c| c.ns == ns && c.name == local)
}

fn cipher_value(el: &Elem) -> Option<Vec<u8>> {
    let data = child(el, NS_XENC, "CipherData")?;
    let value = child(data, NS_XENC, "CipherValue")?;
    b64_decode(&value.text).ok()
}

/// How the content key is obtained, read from the EncryptedKey before any
/// key is used. A refusal here names the algorithm (public information).
enum Transport {
    Oaep { digest: H, mgf: H, blob: Vec<u8> },
    Ecdh { curve: String, point: Vec<u8>, other: Vec<u8>, kw: usize, wrapped: Vec<u8> },
    MlKem { level: u16, prf: H, info: Vec<u8>, len: usize, ct: Vec<u8> },
}

fn transport_of(encrypted_key: &Elem, key_len: usize) -> Result<Transport, SamlError> {
    let method = one(encrypted_key, NS_XENC, "EncryptionMethod")?;
    let alg = method.map(|m| m.attr_or("Algorithm")).unwrap_or("");
    let shown = if alg.is_empty() { "(none)" } else { alg };
    let blob = cipher_value(encrypted_key);
    match alg {
        OAEP_MGF1P | OAEP11 => {
            let mut digest = H::Sha1;
            let mut mgf = H::Sha1;
            if let Some(method) = method {
                if let Some(dm) = one(method, NS_DSIG, "DigestMethod")? {
                    let uri = dm.attr_or("Algorithm");
                    digest = oaep_digest(uri).ok_or_else(|| refused(format!("the OAEP digest {uri} is not supported")))?;
                }
                // rsa-oaep-mgf1p fixes MGF1 with SHA-1; xmlenc11#rsa-oaep names it (default SHA-1).
                if alg == OAEP11 {
                    if let Some(m) = one(method, NS_XENC11, "MGF")? {
                        let uri = m.attr_or("Algorithm");
                        if !uri.is_empty() {
                            mgf = oaep_mgf(uri).ok_or_else(|| refused(format!("the OAEP mask generation function {uri} is not supported")))?;
                        }
                    }
                }
            }
            Ok(Transport::Oaep { digest, mgf, blob: blob.unwrap_or_default() })
        }
        "http://www.w3.org/2001/04/xmlenc#kw-aes128" | "http://www.w3.org/2001/04/xmlenc#kw-aes192" | "http://www.w3.org/2001/04/xmlenc#kw-aes256" => {
            let kw = kw_len(alg).unwrap_or(32);
            let agreement = one(encrypted_key, NS_DSIG, "KeyInfo")?
                .and_then(|ki| child(ki, NS_XENC, "AgreementMethod"))
                .ok_or_else(|| refused(format!("the content key is wrapped with {alg} without a key agreement; only ECDH-ES is accepted with AES key wrap")))?;
            if agreement.attr_or("Algorithm") != ECDH_ES {
                return Err(refused(format!("the key agreement {} is not supported; only ECDH-ES is", agreement.attr_or("Algorithm"))));
            }
            let kdf = child(agreement, NS_XENC11, "KeyDerivationMethod").ok_or_else(|| refused("ECDH-ES without a KeyDerivationMethod is not supported"))?;
            if kdf.attr_or("Algorithm") != CONCAT_KDF {
                return Err(refused(format!("the key derivation {} is not supported; only ConcatKDF is", kdf.attr_or("Algorithm"))));
            }
            let params = child(kdf, NS_XENC11, "ConcatKDFParams").ok_or_else(|| refused("ConcatKDF without ConcatKDFParams is not supported"))?;
            let digest = child(params, NS_DSIG, "DigestMethod").map(|d| d.attr_or("Algorithm")).unwrap_or("");
            if digest != "http://www.w3.org/2001/04/xmlenc#sha256" {
                return Err(refused(format!("the ConcatKDF digest {} is not supported; only SHA-256 is", if digest.is_empty() { "(none)" } else { digest })));
            }
            let mut other = Vec::new();
            for name in ["AlgorithmID", "PartyUInfo", "PartyVInfo"] {
                other.extend(hex_bits(params.attr_or(name)).ok_or_else(|| refused(format!("ConcatKDFParams {name} is not a whole-octet hex bit string")))?);
            }
            let ec = child(agreement, NS_XENC, "OriginatorKeyInfo")
                .and_then(|o| child(o, NS_DSIG, "KeyValue"))
                .and_then(|k| child(k, NS_DSIG11, "ECKeyValue"))
                .ok_or_else(|| refused("ECDH-ES without the originator's ECKeyValue is not supported"))?;
            let curve = child(ec, NS_DSIG11, "NamedCurve").map(|c| c.attr_or("URI").to_string()).unwrap_or_default();
            let point = child(ec, NS_DSIG11, "PublicKey").and_then(|p| b64_decode(&p.text).ok()).unwrap_or_default();
            Ok(Transport::Ecdh { curve, point, other, kw, wrapped: blob.unwrap_or_default() })
        }
        ML_KEM_512 | ML_KEM_768 | ML_KEM_1024 => {
            let level = match alg {
                ML_KEM_512 => 512,
                ML_KEM_768 => 768,
                _ => 1024,
            };
            let kdf = method.and_then(|m| child(m, NS_XENC11, "KeyDerivationMethod")).filter(|k| k.attr_or("Algorithm") == HKDF).ok_or_else(|| refused(format!("{alg} without the HKDF key derivation is not supported")))?;
            let params = child(kdf, NS_DSIG_MORE, "HKDFParams").ok_or_else(|| refused("HKDF without HKDFParams is not supported"))?;
            let prf = match child(params, NS_DSIG_MORE, "PRF").map(|p| p.attr_or("Algorithm")).unwrap_or("") {
                "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256" => H::Sha256,
                "http://www.w3.org/2001/04/xmldsig-more#hmac-sha384" => H::Sha384,
                "http://www.w3.org/2001/04/xmldsig-more#hmac-sha512" => H::Sha512,
                other => return Err(refused(format!("the HKDF PRF {} is not supported", if other.is_empty() { "(none)" } else { other }))),
            };
            if child(params, NS_DSIG_MORE, "Salt").is_some() {
                return Err(refused("an HKDF salt is not supported (iya-sts sends none)"));
            }
            let info = child(params, NS_DSIG_MORE, "Info").map(|i| b64_decode(&i.text).unwrap_or_default()).unwrap_or_default();
            let len: usize = child(params, NS_DSIG_MORE, "KeyLength").and_then(|k| k.text.trim().parse().ok()).unwrap_or(0);
            if len != key_len {
                return Err(refused(format!("the HKDF KeyLength {len} is not the content cipher's key length {key_len}")));
            }
            Ok(Transport::MlKem { level, prf, info, len, ct: blob.unwrap_or_default() })
        }
        _ => Err(refused(format!("the content key is protected with {shown}; RSA-OAEP, ECDH-ES with AES key wrap, or ML-KEM is accepted"))),
    }
}

fn oaep_decrypt(key: &RsaPrivateKey, digest: H, mgf: H, blob: &[u8]) -> Option<Vec<u8>> {
    let mut rng = rand::rng();
    macro_rules! with_mgf {
        ($d:ty) => {
            match mgf {
                H::Sha1 => key.decrypt_blinded(&mut rng, Oaep::<$d, Sha1>::new_with_mgf_hash(), blob),
                H::Sha256 => key.decrypt_blinded(&mut rng, Oaep::<$d, Sha256>::new_with_mgf_hash(), blob),
                H::Sha384 => key.decrypt_blinded(&mut rng, Oaep::<$d, Sha384>::new_with_mgf_hash(), blob),
                H::Sha512 => key.decrypt_blinded(&mut rng, Oaep::<$d, Sha512>::new_with_mgf_hash(), blob),
            }
        };
    }
    let out = match digest {
        H::Sha1 => with_mgf!(Sha1),
        H::Sha256 => with_mgf!(Sha256),
        H::Sha384 => with_mgf!(Sha384),
        H::Sha512 => with_mgf!(Sha512),
    };
    out.ok()
}

fn hkdf(prf: H, ikm: &[u8], info: &[u8], len: usize) -> Option<Vec<u8>> {
    let mut out = vec![0u8; len];
    match prf {
        H::Sha256 => hkdf::Hkdf::<Sha256>::new(None, ikm).expand(info, &mut out).ok()?,
        H::Sha384 => hkdf::Hkdf::<Sha384>::new(None, ikm).expand(info, &mut out).ok()?,
        H::Sha512 => hkdf::Hkdf::<Sha512>::new(None, ikm).expand(info, &mut out).ok()?,
        H::Sha1 => return None,
    }
    Some(out)
}

fn content_key(transport: &Transport, key: &DecryptionKey) -> Option<Vec<u8>> {
    match (transport, key) {
        (Transport::Oaep { digest, mgf, blob }, DecryptionKey::Rsa(rsa)) => oaep_decrypt(rsa, *digest, *mgf, blob),
        (Transport::Ecdh { curve, point, other, kw, wrapped }, DecryptionKey::Ec(ec)) => {
            let z = ecdh(ec, curve, point)?;
            aes_kw_unwrap(&concat_kdf(&z, other, *kw), wrapped)
        }
        (Transport::MlKem { level, prf, info, len, ct }, DecryptionKey::MlKem { level: own, seed }) if level == own => {
            let ss = mlkem_decaps(*level, seed, ct)?;
            hkdf(*prf, &ss, info, *len)
        }
        _ => None,
    }
}

fn open_content(spec: &CipherSpec, key: &[u8], blob: &[u8]) -> Option<Vec<u8>> {
    if key.len() != spec.key_len {
        return None;
    }
    if spec.gcm {
        if blob.len() < 12 + 16 {
            return None;
        }
        let nonce = aes_gcm::Nonce::<U12>::try_from(&blob[..12]).ok()?;
        let payload = Payload { msg: &blob[12..], aad: b"" };
        return match spec.key_len {
            16 => Aes128Gcm::new_from_slice(key).ok()?.decrypt(&nonce, payload).ok(),
            24 => Aes192Gcm::new_from_slice(key).ok()?.decrypt(&nonce, payload).ok(),
            _ => Aes256Gcm::new_from_slice(key).ok()?.decrypt(&nonce, payload).ok(),
        };
    }
    if blob.len() < 32 || blob.len() % 16 != 0 {
        return None;
    }
    let mut plain = blob[16..].to_vec();
    let iv = &blob[..16];
    let opened = match spec.key_len {
        16 => cbc::Decryptor::<aes::Aes128>::new_from_slices(key, iv).ok()?.decrypt_padded::<cipher::block_padding::NoPadding>(&mut plain).ok()?.len(),
        24 => cbc::Decryptor::<aes::Aes192>::new_from_slices(key, iv).ok()?.decrypt_padded::<cipher::block_padding::NoPadding>(&mut plain).ok()?.len(),
        _ => cbc::Decryptor::<aes::Aes256>::new_from_slices(key, iv).ok()?.decrypt_padded::<cipher::block_padding::NoPadding>(&mut plain).ok()?.len(),
    };
    plain.truncate(opened);
    // XML Encryption 1.0 section 5.2: only the last octet, the padding
    // length (1 to the block size), is defined; the other padding octets
    // are arbitrary and are not checked.
    let pad = *plain.last()? as usize;
    if pad == 0 || pad > 16 || pad > plain.len() {
        return None;
    }
    plain.truncate(plain.len() - pad);
    Some(plain)
}

/// Decrypt an EncryptedAssertion / EncryptedID / EncryptedAttribute.
pub(crate) fn decrypt_element(encrypted: &Elem, keys: &[DecryptionKey], allow_cbc: bool) -> Result<String, SamlError> {
    let data = one(encrypted, NS_XENC, "EncryptedData")?.ok_or_else(|| refused(format!("<{}> has no EncryptedData", encrypted.name)))?;
    let method = one(data, NS_XENC, "EncryptionMethod")?;
    let alg = method.map(|m| m.attr_or("Algorithm")).unwrap_or("");
    let spec = cipher_of(alg).ok_or_else(|| refused(format!("the content is encrypted with {}, which is not supported", if alg.is_empty() { "(none)" } else { alg })))?;
    if !spec.gcm && !allow_cbc {
        return Err(refused(format!("the content is encrypted with {alg} (AES-CBC), which is refused unless allowCbcEncryption is true; ask the identity provider for AES-GCM")));
    }
    let encrypted_keys = crate::xml::descendants(encrypted, NS_XENC, "EncryptedKey");
    let encrypted_key = encrypted_keys.first().ok_or_else(|| refused(format!("<{}> carries no EncryptedKey", encrypted.name)))?;
    let transport = transport_of(encrypted_key, spec.key_len)?;
    if keys.is_empty() {
        return Err(refused("the content is encrypted and this service provider has no decryption key"));
    }
    let blob = cipher_value(data).ok_or_else(failed)?;
    for key in keys {
        if let Some(content) = content_key(&transport, key) {
            if let Some(plain) = open_content(&spec, &content, &blob) {
                return String::from_utf8(plain).map_err(|_| failed());
            }
        }
    }
    Err(failed())
}
