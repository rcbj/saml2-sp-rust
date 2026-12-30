// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! Certificates for the service provider's keys of every type this library
//! signs with or decrypts with: a minimal X.509 v3 builder (DER). A signing
//! key's certificate is self-signed; an ML-KEM key cannot sign, so its
//! certificate is issued by the service provider's signing key (keyUsage
//! keyEncipherment, as RFC 9935 asks). The RSA key pair of
//! `create_self_signed_key_pair` is made here too (`CertSpec::tls`), with the
//! extensions rcgen gave it before rcgen left the dependencies.

use rsa::traits::PublicKeyParts;
use time::OffsetDateTime;

use crate::sigalg::{Curve, MlDsa, SlhDsa};
use crate::sigsign::{der_tlv, SigningKey};

/// The DER of an OBJECT IDENTIFIER in dotted form.
pub(crate) fn oid(dotted: &str) -> Vec<u8> {
    let arcs: Vec<u64> = dotted.split('.').map(|a| a.parse().unwrap_or(0)).collect();
    let mut body = vec![(arcs[0] * 40 + arcs[1]) as u8];
    for &arc in &arcs[2..] {
        let mut stack = vec![(arc & 0x7f) as u8];
        let mut rest = arc >> 7;
        while rest > 0 {
            stack.push(((rest & 0x7f) as u8) | 0x80);
            rest >>= 7;
        }
        stack.reverse();
        body.extend(stack);
    }
    der_tlv(0x06, &body)
}

fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    der_tlv(0x30, &parts.concat())
}

fn bit_string(data: &[u8]) -> Vec<u8> {
    let mut body = vec![0];
    body.extend_from_slice(data);
    der_tlv(0x03, &body)
}

fn integer(be: &[u8]) -> Vec<u8> {
    let mut v: Vec<u8> = be.iter().copied().skip_while(|b| *b == 0).collect();
    if v.is_empty() || v[0] & 0x80 != 0 {
        v.insert(0, 0);
    }
    der_tlv(0x02, &v)
}

fn curve_oid(curve: Curve) -> &'static str {
    match curve {
        Curve::P256 => "1.2.840.10045.3.1.7",
        Curve::P384 => "1.3.132.0.34",
        Curve::P521 => "1.3.132.0.35",
        _ => "1.3.132.0.10",
    }
}

fn mldsa_oid(level: MlDsa) -> &'static str {
    match level {
        MlDsa::L44 => "2.16.840.1.101.3.4.3.17",
        MlDsa::L65 => "2.16.840.1.101.3.4.3.18",
        MlDsa::L87 => "2.16.840.1.101.3.4.3.19",
    }
}

fn slhdsa_oid(set: SlhDsa) -> &'static str {
    match set {
        SlhDsa::Sha2_128s => "2.16.840.1.101.3.4.3.20",
        SlhDsa::Shake128s => "2.16.840.1.101.3.4.3.26",
    }
}

/// The ML-KEM OIDs (RFC 9935), by level 512/768/1024.
pub(crate) fn mlkem_oid(level: u16) -> &'static str {
    match level {
        512 => "2.16.840.1.101.3.4.4.1",
        768 => "2.16.840.1.101.3.4.4.2",
        _ => "2.16.840.1.101.3.4.4.3",
    }
}

/// The SubjectPublicKeyInfo of a signing key (RSA, EC, ML-DSA, SLH-DSA).
pub(crate) fn signing_spki(key: &SigningKey) -> Result<Vec<u8>, String> {
    Ok(match key {
        SigningKey::Rsa(rsa) => {
            let public = seq(&[integer(&rsa.n().to_be_bytes_trimmed_vartime()), integer(&rsa.e().to_be_bytes_trimmed_vartime())]);
            seq(&[seq(&[oid("1.2.840.113549.1.1.1"), vec![0x05, 0x00]]), bit_string(&public)])
        }
        SigningKey::Ec(ec) => seq(&[seq(&[oid("1.2.840.10045.2.1"), oid(curve_oid(ec.curve()))]), bit_string(&ec.point())]),
        SigningKey::MlDsa(ml) => seq(&[seq(&[oid(mldsa_oid(ml.level))]), bit_string(&key.public_bytes())]),
        SigningKey::SlhDsa(slh) => seq(&[seq(&[oid(slhdsa_oid(slh.set))]), bit_string(&key.public_bytes())]),
        other => return Err(format!("no certificate is made for a {} key", other.describe())),
    })
}

/// The SubjectPublicKeyInfo of an ML-KEM encapsulation key.
pub(crate) fn mlkem_spki(level: u16, ek: &[u8]) -> Vec<u8> {
    seq(&[seq(&[oid(mlkem_oid(level))]), bit_string(ek)])
}

/// The signatureAlgorithm the issuer's key signs a certificate with, and how.
fn cert_signature(issuer: &SigningKey, tbs: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    Ok(match issuer {
        SigningKey::Rsa(_) => (seq(&[oid("1.2.840.113549.1.1.11"), vec![0x05, 0x00]]), issuer.sign("RS256", tbs)?),
        SigningKey::Ec(ec) => {
            let (alg, hash) = match ec.curve() {
                Curve::P384 => ("1.2.840.10045.4.3.3", crate::sigalg::Hash::Sha384),
                Curve::P521 => ("1.2.840.10045.4.3.4", crate::sigalg::Hash::Sha512),
                _ => ("1.2.840.10045.4.3.2", crate::sigalg::Hash::Sha256),
            };
            (seq(&[oid(alg)]), ec.sign_hash(hash, tbs, true)?)
        }
        SigningKey::MlDsa(ml) => {
            let alg = match ml.level {
                MlDsa::L44 => "ML-DSA-44",
                MlDsa::L65 => "ML-DSA-65",
                MlDsa::L87 => "ML-DSA-87",
            };
            (seq(&[oid(mldsa_oid(ml.level))]), issuer.sign(alg, tbs)?)
        }
        SigningKey::SlhDsa(slh) => {
            let alg = match slh.set {
                SlhDsa::Sha2_128s => "SLH-DSA-SHA2-128s",
                SlhDsa::Shake128s => "SLH-DSA-SHAKE-128s",
            };
            (seq(&[oid(slhdsa_oid(slh.set))]), issuer.sign(alg, tbs)?)
        }
        other => return Err(format!("a {} key does not sign certificates here", other.describe())),
    })
}

fn name(common_name: &str, organization: &str) -> Vec<u8> {
    let mut rdns = vec![der_tlv(0x31, &seq(&[oid("2.5.4.3"), der_tlv(0x0c, common_name.as_bytes())]))];
    if !organization.is_empty() {
        rdns.push(der_tlv(0x31, &seq(&[oid("2.5.4.10"), der_tlv(0x0c, organization.as_bytes())])));
    }
    seq(&rdns)
}

fn time(at: OffsetDateTime) -> Vec<u8> {
    let text = format!("{:04}{:02}{:02}{:02}{:02}{:02}Z", at.year(), at.month() as u8, at.day(), at.hour(), at.minute(), at.second());
    if (1950..2050).contains(&at.year()) {
        der_tlv(0x17, text[2..].as_bytes())
    } else {
        der_tlv(0x18, text.as_bytes())
    }
}

/// What a certificate says about its subject.
pub(crate) struct CertSpec<'a> {
    pub common_name: &'a str,
    pub organization: &'a str,
    pub uris: &'a [String],
    pub days: i64,
    /// keyUsage: true digitalSignature, false keyEncipherment.
    pub signing: bool,
    /// The RSA key pair's extensions instead: subjectAltName (when there are
    /// URIs), keyUsage digitalSignature and keyEncipherment (critical), and
    /// extKeyUsage serverAuth and clientAuth; no basicConstraints.
    pub tls: bool,
}

/// A certificate for `spki`, issued by `issuer` (named `issuer_name`), DER.
pub(crate) fn certificate(spki: &[u8], spec: &CertSpec<'_>, issuer: &SigningKey, issuer_name: Option<(&str, &str)>) -> Result<Vec<u8>, String> {
    let mut serial = [0u8; 16];
    {
        use rand::RngExt;
        rand::rng().fill(&mut serial[..]);
    }
    serial[0] &= 0x7f;
    serial[0] |= 0x01;
    let not_before = OffsetDateTime::now_utc() - time::Duration::seconds(60);
    let not_after = not_before + time::Duration::days(if spec.days <= 0 { 1095 } else { spec.days });
    let subject = name(spec.common_name, spec.organization);
    let issuer_dn = match issuer_name {
        Some((cn, o)) => name(cn, o),
        None => subject.clone(),
    };
    let san = (!spec.uris.is_empty()).then(|| {
        let names: Vec<Vec<u8>> = spec.uris.iter().map(|u| der_tlv(0x86, u.as_bytes())).collect();
        seq(&[oid("2.5.29.17"), der_tlv(0x04, &seq(&names))])
    });
    let extensions = if spec.tls {
        // keyUsage digitalSignature (bit 0) and keyEncipherment (bit 2),
        // critical; extKeyUsage serverAuth and clientAuth.
        let mut extensions: Vec<Vec<u8>> = san.into_iter().collect();
        extensions.push(seq(&[oid("2.5.29.15"), der_tlv(0x01, &[0xff]), der_tlv(0x04, &[0x03, 0x02, 0x05, 0xa0])]));
        extensions.push(seq(&[oid("2.5.29.37"), der_tlv(0x04, &seq(&[oid("1.3.6.1.5.5.7.3.1"), oid("1.3.6.1.5.5.7.3.2")]))]));
        extensions
    } else {
        // keyUsage: digitalSignature (bit 0) or keyEncipherment (bit 2), critical.
        let usage = if spec.signing { vec![0x03, 0x02, 0x07, 0x80] } else { vec![0x03, 0x02, 0x05, 0xa0] };
        let mut extensions = vec![
            seq(&[oid("2.5.29.15"), der_tlv(0x01, &[0xff]), der_tlv(0x04, &usage)]),
            seq(&[oid("2.5.29.19"), der_tlv(0x04, &seq(&[]))]),
        ];
        extensions.extend(san);
        extensions
    };
    let tbs_parts = |sig_alg: &[u8]| {
        seq(&[
            der_tlv(0xa0, &integer(&[2])),
            integer(&serial),
            sig_alg.to_vec(),
            issuer_dn.clone(),
            seq(&[time(not_before), time(not_after)]),
            subject.clone(),
            spki.to_vec(),
            der_tlv(0xa3, &seq(&extensions)),
        ])
    };
    let (sig_alg, _) = cert_signature(issuer, b"probe")?;
    let tbs = tbs_parts(&sig_alg);
    let (sig_alg, signature) = cert_signature(issuer, &tbs)?;
    Ok(seq(&[tbs, sig_alg, bit_string(&signature)]))
}
