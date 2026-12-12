// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! HTTP-Redirect query signatures (#68), through `ServiceProvider::acs`: the
//! binding accepts the SignatureMethods XML signatures accept, each only with
//! a key of its own kind, and RSA of 2048 bits or more. Every key and
//! certificate is made here; the certificate only carries the key into the
//! identity provider's metadata, so its own signature is a placeholder.

use rsa::pkcs1::EncodeRsaPublicKey;
use rsa::pkcs1v15::Pkcs1v15Sign;
use rsa::RsaPrivateKey;
use serde_json::{json, Map};
use sha2::{Digest, Sha256, Sha384, Sha512};
use signature::Signer;

use crate::bindings::{deflate_raw, uri_escape};
use crate::keys::{b64_standard, pem_body};
use crate::support::{assertion_xml, idp_key, idp_metadata, rejects, response_xml, test_config, AssertionOpt, ResponseOpt};
use crate::xmlsigalg::{
    ECDSA_SHA256, ECDSA_SHA384, ML_DSA_44, ML_DSA_65, ML_DSA_87, RSA_SHA256, RSA_SHA384, RSA_SHA512, SLH_DSA_SHA2_128S,
};
use crate::{AcsBody, SamlError, SamlLogin, ServiceProvider, XML_METHODS};

// ---------------------------------------------------------------------------
// A minimal X.509 certificate around a subjectPublicKeyInfo.

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = body.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes: Vec<u8> = len.to_be_bytes().iter().copied().skip_while(|b| *b == 0).collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
    out.extend_from_slice(body);
    out
}

fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

fn oid(dotted: &str) -> Vec<u8> {
    let arcs: Vec<u64> = dotted.split('.').map(|arc| arc.parse().unwrap()).collect();
    let mut body = vec![(arcs[0] * 40 + arcs[1]) as u8];
    for arc in &arcs[2..] {
        let mut chunk = vec![(arc & 0x7f) as u8];
        let mut rest = arc >> 7;
        while rest > 0 {
            chunk.insert(0, 0x80 | (rest & 0x7f) as u8);
            rest >>= 7;
        }
        body.extend(chunk);
    }
    tlv(0x06, &body)
}

fn bit_string(data: &[u8]) -> Vec<u8> {
    tlv(0x03, &[&[0u8][..], data].concat())
}

fn certificate(algorithm: Vec<u8>, public_key: &[u8]) -> Vec<u8> {
    let name = seq(&[tlv(0x31, &seq(&[oid("2.5.4.3"), tlv(0x0c, b"idp.test")]))]);
    let signature_algorithm = seq(&[oid("1.2.840.113549.1.1.11"), vec![0x05, 0x00]]);
    let tbs = seq(&[
        tlv(0xa0, &tlv(0x02, &[2])),
        tlv(0x02, &[1]),
        signature_algorithm.clone(),
        name.clone(),
        seq(&[tlv(0x17, b"250101000000Z"), tlv(0x17, b"491231235959Z")]),
        name,
        seq(&[algorithm, bit_string(public_key)]),
    ]);
    seq(&[tbs, signature_algorithm, bit_string(&[0u8; 64])])
}

fn rsa_certificate(key: &RsaPrivateKey) -> Vec<u8> {
    let pkcs1 = key.to_public_key().to_pkcs1_der().unwrap();
    certificate(seq(&[oid("1.2.840.113549.1.1.1"), vec![0x05, 0x00]]), pkcs1.as_bytes())
}

fn ec_certificate(curve: &str, point: &[u8]) -> Vec<u8> {
    certificate(seq(&[oid("1.2.840.10045.2.1"), oid(curve)]), point)
}

fn pq_certificate(algorithm: &str, public: &[u8]) -> Vec<u8> {
    certificate(seq(&[oid(algorithm)]), public)
}

// ---------------------------------------------------------------------------
// Signers: (the configured certificate, a function signing the query octets).

type Sign = Box<dyn Fn(&[u8]) -> Vec<u8>>;

fn rsa_signer(key: RsaPrivateKey, hash: &str) -> (Vec<u8>, Sign) {
    let cert = rsa_certificate(&key);
    let hash = hash.to_string();
    let sign: Sign = Box::new(move |data| match hash.as_str() {
        "sha256" => key.sign(Pkcs1v15Sign::new::<Sha256>(), &Sha256::digest(data)).unwrap(),
        "sha384" => key.sign(Pkcs1v15Sign::new::<Sha384>(), &Sha384::digest(data)).unwrap(),
        _ => key.sign(Pkcs1v15Sign::new::<Sha512>(), &Sha512::digest(data)).unwrap(),
    });
    (cert, sign)
}

fn idp_rsa_signer(hash: &str) -> (Vec<u8>, Sign) {
    let (_, sign) = rsa_signer(idp_key().private_key.clone(), hash);
    (idp_key().certificate_der.clone(), sign)
}

fn p256_signer(der: bool) -> (Vec<u8>, Sign) {
    let key = p256::ecdsa::SigningKey::from_slice(&[0x11; 32]).unwrap();
    let cert = ec_certificate("1.2.840.10045.3.1.7", key.verifying_key().to_sec1_point(false).as_bytes());
    let sign: Sign = Box::new(move |data| {
        let sig: p256::ecdsa::Signature = key.sign(data);
        if der { sig.to_der().as_bytes().to_vec() } else { sig.to_bytes().to_vec() }
    });
    (cert, sign)
}

fn p384_signer(der: bool) -> (Vec<u8>, Sign) {
    let key = p384::ecdsa::SigningKey::from_slice(&[0x22; 48]).unwrap();
    let cert = ec_certificate("1.3.132.0.34", key.verifying_key().to_sec1_point(false).as_bytes());
    let sign: Sign = Box::new(move |data| {
        let sig: p384::ecdsa::Signature = key.sign(data);
        if der { sig.to_der().as_bytes().to_vec() } else { sig.to_bytes().to_vec() }
    });
    (cert, sign)
}

fn mldsa_signer(level: u32) -> (Vec<u8>, Sign) {
    macro_rules! make {
        ($p:ty, $oid:expr) => {{
            let key = ml_dsa::ExpandedSigningKey::<$p>::from_seed(&[level as u8; 32].into());
            let cert = pq_certificate($oid, key.verifying_key().encode().as_slice());
            let sign: Sign = Box::new(move |data| key.sign_deterministic(data, &[]).unwrap().encode().to_vec());
            (cert, sign)
        }};
    }
    match level {
        44 => make!(ml_dsa::MlDsa44, "2.16.840.1.101.3.4.3.17"),
        65 => make!(ml_dsa::MlDsa65, "2.16.840.1.101.3.4.3.18"),
        _ => make!(ml_dsa::MlDsa87, "2.16.840.1.101.3.4.3.19"),
    }
}

fn slhdsa_signer() -> (Vec<u8>, Sign) {
    let key = slh_dsa::SigningKey::<slh_dsa::Sha2_128s>::slh_keygen_internal(&[1; 16], &[2; 16], &[3; 16]);
    let cert = pq_certificate("2.16.840.1.101.3.4.3.20", &key.as_ref().to_bytes());
    let sign: Sign = Box::new(move |data| key.try_sign_with_context(data, &[], None).unwrap().to_vec());
    (cert, sign)
}

// ---------------------------------------------------------------------------
// The service provider and the query.

/// A service provider whose identity provider metadata carries `cert` alone.
/// The assertion is unsigned, so the query signature alone authenticates the
/// Response (wantAssertionsSigned off).
fn sp_trusting(cert: &[u8]) -> ServiceProvider {
    let metadata = idp_metadata("").replace(&pem_body(&idp_key().certificate_pem), &b64_standard(cert));
    let mut extra = Map::new();
    extra.insert("idpMetadata".into(), json!(metadata));
    extra.insert("wantAssertionsSigned".into(), json!(false));
    ServiceProvider::create(&test_config(extra, ""), "", None).unwrap_or_else(|e| panic!("create: {e}"))
}

/// A Response on HTTP-Redirect, its query labelled `sig_alg` and signed by `sign`.
fn query(sig_alg: &str, sign: &Sign) -> String {
    let (assertion, _) = assertion_xml(&AssertionOpt { in_response_to: "_r".into(), ..AssertionOpt::default() });
    let xml = response_xml(&ResponseOpt { in_response_to: "_r".into(), assertion, has_assertion: true, ..ResponseOpt::default() });
    let signed = format!(
        "SAMLResponse={}&RelayState={}&SigAlg={}",
        uri_escape(&b64_standard(&deflate_raw(xml.as_bytes()).unwrap())),
        uri_escape("/back"),
        uri_escape(sig_alg)
    );
    let sig = sign(signed.as_bytes());
    format!("{signed}&Signature={}", uri_escape(&b64_standard(&sig)))
}

fn consume(signer: &(Vec<u8>, Sign), sig_alg: &str) -> Result<SamlLogin, SamlError> {
    let sp = sp_trusting(&signer.0);
    sp.acs("GET", &format!("/saml/acs?{}", query(sig_alg, &signer.1)), &AcsBody::None, &["_r".into()])
}

fn verifies(signer: &(Vec<u8>, Sign), sig_alg: &str) {
    let who = consume(signer, sig_alg).unwrap_or_else(|e| panic!("{sig_alg} must verify: {e}"));
    assert_eq!(who.binding, "redirect");
    assert_eq!(who.relay_state.as_deref(), Some("/back"));
}

fn does_not_verify(signer: &(Vec<u8>, Sign), sig_alg: &str) {
    rejects(consume(signer, sig_alg), "signature", "does not verify against the identity provider's certificate");
}

// ---------------------------------------------------------------------------

#[test]
fn a_query_signed_by_an_rsa_1024_key_is_refused() {
    let key = RsaPrivateKey::new(&mut rand::rng(), 1024).unwrap();
    let signer = rsa_signer(key, "sha256");
    does_not_verify(&signer, RSA_SHA256);
}

#[test]
fn an_rsa_sha256_label_on_an_ecdsa_signature_is_refused() {
    for der in [true, false] {
        does_not_verify(&p256_signer(der), RSA_SHA256);
        does_not_verify(&p384_signer(der), RSA_SHA384);
    }
}

#[test]
fn every_method_the_binding_accepts_verifies_with_its_own_key() {
    let cases: Vec<(&str, (Vec<u8>, Sign))> = vec![
        (RSA_SHA256, idp_rsa_signer("sha256")),
        (RSA_SHA384, idp_rsa_signer("sha384")),
        (RSA_SHA512, idp_rsa_signer("sha512")),
        (RSA_SHA512, rsa_signer(RsaPrivateKey::new(&mut rand::rng(), 3072).unwrap(), "sha512")),
        (ECDSA_SHA256, p256_signer(false)),
        (ECDSA_SHA256, p256_signer(true)),
        (ECDSA_SHA384, p384_signer(false)),
        (ECDSA_SHA384, p384_signer(true)),
        (ML_DSA_44, mldsa_signer(44)),
        (ML_DSA_65, mldsa_signer(65)),
        (ML_DSA_87, mldsa_signer(87)),
        (SLH_DSA_SHA2_128S, slhdsa_signer()),
    ];
    for (method, signer) in &cases {
        verifies(signer, method);
    }
    for method in XML_METHODS {
        assert!(cases.iter().any(|(m, _)| m == method), "{method} is an XML method with no redirect case");
    }
}

#[test]
fn a_method_runs_only_with_a_key_of_its_own_kind() {
    // Each signer signs; the label names another method.
    does_not_verify(&mldsa_signer(65), ML_DSA_44);
    does_not_verify(&mldsa_signer(44), ML_DSA_87);
    does_not_verify(&mldsa_signer(44), SLH_DSA_SHA2_128S);
    does_not_verify(&slhdsa_signer(), ML_DSA_44);
    does_not_verify(&idp_rsa_signer("sha256"), ECDSA_SHA256);
    does_not_verify(&p256_signer(false), ML_DSA_44);
}

#[test]
fn a_sigalg_outside_the_xml_methods_is_refused() {
    let signer = idp_rsa_signer("sha256");
    for alg in ["http://www.w3.org/2000/09/xmldsig#rsa-sha1", "http://www.w3.org/2001/04/xmldsig-more#rsa-sha224", "urn:example:unknown", ""] {
        rejects(consume(&signer, alg), "signature", "which is refused");
    }
}
