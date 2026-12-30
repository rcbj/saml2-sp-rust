// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! What the service provider signs and decrypts (#74, sig-interop-vectors
//! OUTBOUND_SPEC.md sections 7 and 10).
//!
//! * Every XML encryption vector iya-sts made (`src/tests/outbound/xmlenc/`)
//!   decrypts with its key, and fails with the one error with another key.
//! * The AuthnRequest (HTTP-Redirect `SigAlg` and HTTP-POST enveloped) and
//!   the ArtifactResolve are signed with every method offered, and verified
//!   here with the certificate's key.
//!
//! With `OUTBOUND_ARTIFACTS=<dir>` the signed messages are written in the
//! input format of sig-interop-vectors' harness (`outbound/tools/sts-verify.mjs`),
//! which runs iya-sts's own verifiers over them. CI cannot run that image.

use std::path::PathBuf;

use serde_json::{json, Map, Value};
use ua_cryptography_xml_c14n::roxmltree::Node;
use ua_cryptography_xml_c14n::{canonicalize, Algorithm, DocumentText};

use crate::canon::parse_tree;
use crate::encryption::{decrypt_element, DecryptionKey, DECRYPT_FAILED};
use crate::keys::{b64_decode, certificate_pem, create_encryption_key_pair, create_signing_key_pair, load_certificate_der, service_provider_subject, GeneratedKeyPair};
use crate::support::{login_options, test_config};
use crate::xmlsign::{self, SIGNING_METHODS};
use crate::{LoginOptions, ServiceProvider};

fn field<'a>(fields: &'a [(String, String)], name: &str) -> &'a str {
    fields.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str()).unwrap()
}

fn rejects(result: Result<ServiceProvider, crate::SamlError>, code: &str, pattern: &str) {
    let Err(e) = result else { panic!("expected a {code} error") };
    assert_eq!(e.code, code, "{}", e.message);
    assert!(e.message.contains(pattern), "{} does not contain {pattern}", e.message);
}

fn vectors() -> Vec<(String, Value)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/tests/outbound/xmlenc");
    let mut out: Vec<(String, Value)> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| {
            let path = e.unwrap().path();
            (path.file_name().unwrap().to_string_lossy().to_string(), serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap())
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(out.len(), 7);
    out
}

fn encrypted(vector: &Value) -> crate::xml::Elem {
    parse_tree(vector["encrypted_xml"].as_str().unwrap(), "the vector").unwrap()
}

fn canonical(text: &str) -> String {
    let doc = DocumentText::decode(text.as_bytes()).unwrap();
    let parsed = doc.parse().unwrap();
    String::from_utf8(canonicalize(parsed.root_element(), Algorithm::Exclusive, &[], None)).unwrap()
}

#[test]
fn every_xml_encryption_vector_decrypts_and_a_wrong_key_fails_uniformly() {
    let mut other_rsa = None;
    for (file, vector) in vectors() {
        assert_eq!(vector["expect"], "decrypts", "{file}");
        let key = DecryptionKey::from_pem(vector["recipient_private_key_pem"].as_str().unwrap()).unwrap_or_else(|e| panic!("{file}: {e}"));
        let cert = load_certificate_der(vector["recipient_certificate_pem"].as_str().unwrap()).unwrap();
        assert!(key.matches_certificate(&cert), "{file}: the key is not the certificate's");
        let plain = decrypt_element(&encrypted(&vector), &[key.clone()], false).unwrap_or_else(|e| panic!("{file}: {e}"));
        assert_eq!(canonical(&plain), canonical(vector["plaintext_xml"].as_str().unwrap()), "{file}");
        // The wrong key of the same type: the one error, whichever step failed.
        let wrong = match &key {
            DecryptionKey::MlKem { level, .. } => DecryptionKey::generate_mlkem(*level).unwrap(),
            DecryptionKey::Ec(_) => DecryptionKey::from_signing_key(crate::sigsign::test_key("ES256")).unwrap(),
            DecryptionKey::Rsa(_) => other_rsa.get_or_insert_with(|| DecryptionKey::from_signing_key(crate::sigsign::test_key("RS256")).unwrap()).clone(),
        };
        let e = decrypt_element(&encrypted(&vector), &[wrong], false).unwrap_err();
        assert_eq!((e.code.as_str(), e.message.as_str()), ("decryption", DECRYPT_FAILED), "{file}");
        // A key of another type never opens it, and fails the same way.
        let e = decrypt_element(&encrypted(&vector), &[DecryptionKey::generate_mlkem(512).unwrap()], false).unwrap_err();
        assert_eq!(e.message, DECRYPT_FAILED, "{file}");
    }
}

#[test]
fn every_accepted_key_method_and_gcm_cipher_has_a_vector() {
    let all: String = vectors().iter().map(|(_, v)| v["encrypted_xml"].as_str().unwrap().to_string()).collect();
    for uri in [
        "xmlenc11#rsa-oaep\"",
        "xmlenc#rsa-oaep-mgf1p",
        "xmlenc11#ECDH-ES",
        "xmldsig-more#ml-kem-512",
        "xmldsig-more#ml-kem-768",
        "xmldsig-more#ml-kem-1024",
        "xmlenc11#aes256-gcm",
        "xmlenc11#aes128-gcm",
    ] {
        assert!(all.contains(uri), "{uri} has no vector");
    }
}

/// An EncryptedAssertion made here, with the key transport given.
fn encrypted_by_hand(plain: &str, cipher_uri: &str, key_len: usize, key_method: &str, transported: &[u8], content: &[u8]) -> String {
    use base64::Engine as _;
    let b64 = |d: &[u8]| base64::engine::general_purpose::STANDARD.encode(d);
    let _ = (plain, key_len);
    format!(
        "<saml:EncryptedAssertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\"><xenc:EncryptedData xmlns:xenc=\"http://www.w3.org/2001/04/xmlenc#\" Type=\"http://www.w3.org/2001/04/xmlenc#Element\"><xenc:EncryptionMethod Algorithm=\"{cipher_uri}\"/><ds:KeyInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><xenc:EncryptedKey>{key_method}<xenc:CipherData><xenc:CipherValue>{}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue>{}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData></saml:EncryptedAssertion>",
        b64(transported),
        b64(content)
    )
}

fn rsa_key() -> (DecryptionKey, rsa::PublicKey) {
    let crate::sigsign::SigningKey::Rsa(key) = crate::sigsign::test_key("RS256") else { unreachable!() };
    let public = rsa::PublicKey::from(&*key);
    (DecryptionKey::Rsa(key), public)
}

fn gcm(key: &[u8], plain: &[u8]) -> Vec<u8> {
    use aes_gcm::aead::Aead;
    use aes_gcm::{Aes256Gcm, KeyInit};
    let nonce = [7u8; 12];
    let mut out = nonce.to_vec();
    out.extend(Aes256Gcm::new_from_slice(key).unwrap().encrypt(&nonce.into(), plain).unwrap());
    out
}

#[test]
fn the_oaep_digest_and_mgf_hash_are_independent() {
    // Refused before #74: rsa-oaep-mgf1p (MGF1 with SHA-1) with a SHA-256 digest.
    let (key, public) = rsa_key();
    let content_key = [9u8; 32];
    let plain = "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_a\"/>";
    let wrapped = public.encrypt(&mut rand::rng(), rsa::Oaep::<sha2::Sha256, sha1::Sha1>::new_with_mgf_hash(), &content_key).unwrap();
    let method = "<xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p\"><ds:DigestMethod xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/></xenc:EncryptionMethod>";
    let xml = encrypted_by_hand(plain, "http://www.w3.org/2009/xmlenc11#aes256-gcm", 32, method, &wrapped, &gcm(&content_key, plain.as_bytes()));
    assert_eq!(decrypt_element(&parse_tree(&xml, "t").unwrap(), &[key.clone()], false).unwrap(), plain);
    // xmlenc11#rsa-oaep with a SHA-512 digest and MGF1-SHA-256.
    let wrapped = public.encrypt(&mut rand::rng(), rsa::Oaep::<sha2::Sha512, sha2::Sha256>::new_with_mgf_hash(), &content_key).unwrap();
    let method = "<xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2009/xmlenc11#rsa-oaep\"><ds:DigestMethod xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha512\"/><xenc11:MGF xmlns:xenc11=\"http://www.w3.org/2009/xmlenc11#\" Algorithm=\"http://www.w3.org/2009/xmlenc11#mgf1sha256\"/></xenc:EncryptionMethod>";
    let xml = encrypted_by_hand(plain, "http://www.w3.org/2009/xmlenc11#aes256-gcm", 32, method, &wrapped, &gcm(&content_key, plain.as_bytes()));
    assert_eq!(decrypt_element(&parse_tree(&xml, "t").unwrap(), &[key], false).unwrap(), plain);
}

fn cbc(key: &[u8; 16], plain: &[u8], padding: &[u8]) -> Vec<u8> {
    use cipher::{BlockModeEncrypt, KeyIvInit};
    let iv = [3u8; 16];
    let mut data = plain.to_vec();
    data.extend_from_slice(padding);
    assert_eq!(data.len() % 16, 0);
    let len = data.len();
    cbc::Encryptor::<aes::Aes128>::new_from_slices(key, &iv).unwrap().encrypt_padded::<cipher::block_padding::NoPadding>(&mut data, len).unwrap();
    let mut out = iv.to_vec();
    out.extend(data);
    out
}

#[test]
fn cbc_padding_is_read_as_xml_encryption_defines_it_and_needs_the_switch() {
    let (key, public) = rsa_key();
    let content_key = [5u8; 16];
    let wrapped = public.encrypt(&mut rand::rng(), rsa::Oaep::<sha1::Sha1>::new(), &content_key).unwrap();
    let method = "<xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p\"/>";
    let plain = "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\"/>"; // 66 octets
    let padding = |last: u8| {
        let mut pad = vec![0xA5u8; 16 - plain.len() % 16 - 1];
        pad.push(last);
        pad
    };
    let cipher = "http://www.w3.org/2001/04/xmlenc#aes128-cbc";
    // Arbitrary padding octets with the right last octet: XML Encryption, not PKCS#7.
    let good = encrypted_by_hand(plain, cipher, 16, method, &wrapped, &cbc(&content_key, plain.as_bytes(), &padding((16 - plain.len() % 16) as u8)));
    assert_eq!(decrypt_element(&parse_tree(&good, "t").unwrap(), &[key.clone()], true).unwrap(), plain);
    // Refused without allowCbcEncryption, before the key is tried.
    let e = decrypt_element(&parse_tree(&good, "t").unwrap(), &[key.clone()], false).unwrap_err();
    assert!(e.message.contains("allowCbcEncryption"), "{e}");
    // A last octet over the block size is the one uniform error, not a padding error.
    let bad = encrypted_by_hand(plain, cipher, 16, method, &wrapped, &cbc(&content_key, plain.as_bytes(), &padding(0x31)));
    let e = decrypt_element(&parse_tree(&bad, "t").unwrap(), &[key], true).unwrap_err();
    assert_eq!(e.message, DECRYPT_FAILED);
}

// ---------------------------------------------------------------------------
// Signing.

fn find_by_id<'a, 'b>(root: Node<'a, 'b>, id: &str) -> Option<Node<'a, 'b>> {
    root.descendants().find(|n| n.is_element() && n.attribute("ID") == Some(id))
}

/// Check an enveloped signature this library made: the digest over the
/// exclusive canonical element without the Signature, then the signature
/// over the exclusive canonical SignedInfo, with the certificate's key.
fn enveloped_ok(xml: &str, cert: &[u8]) -> (bool, String) {
    let doc = DocumentText::decode(xml.as_bytes()).unwrap();
    let parsed = doc.parse().unwrap();
    let root = parsed.root_element();
    let id = root.attribute("ID").unwrap();
    let target = find_by_id(root, id).unwrap();
    let signature = target.children().find(|n| n.is_element() && n.tag_name().name() == "Signature").unwrap();
    let signed_info = signature.children().find(|n| n.is_element() && n.tag_name().name() == "SignedInfo").unwrap();
    let attr_of = |name: &str| signed_info.descendants().find(|n| n.tag_name().name() == name).and_then(|n| n.attribute("Algorithm")).unwrap().to_string();
    let method = attr_of("SignatureMethod");
    let digest_uri = attr_of("DigestMethod");
    let (want_uri, hash) = xmlsign::digest_for(&method);
    assert_eq!(digest_uri, want_uri);
    let text_of = |n: Node| n.descendants().filter(|c| c.is_text()).map(|c| c.text().unwrap_or("")).collect::<String>();
    let digest_value = signed_info.descendants().find(|n| n.tag_name().name() == "DigestValue").map(text_of).unwrap();
    let reference = canonicalize(target, Algorithm::Exclusive, &[], Some(signature));
    if b64_decode(&digest_value).unwrap() != hash.digest(&reference) {
        return (false, method);
    }
    let value = signature.children().find(|n| n.tag_name().name() == "SignatureValue").map(text_of).unwrap();
    let signed = canonicalize(signed_info, Algorithm::Exclusive, &[], None);
    (crate::xmlprovider::verify_raw(&method, &[cert.to_vec()], &signed, &b64_decode(&value).unwrap()), method)
}

fn sp_with(pair: &GeneratedKeyPair, extra: Value) -> ServiceProvider {
    let mut config = test_config(Map::new(), "");
    config.insert("privateKey".into(), json!(pair.private_key_pem));
    config.insert("certificate".into(), json!(pair.certificate_pem));
    for (k, v) in extra.as_object().unwrap() {
        config.insert(k.clone(), v.clone());
    }
    ServiceProvider::create(&config, "", None).unwrap_or_else(|e| panic!("create: {e}"))
}

fn write_artifact(name: &str, value: Value) {
    let Some(dir) = std::env::var("OUTBOUND_ARTIFACTS").ok().filter(|v| !v.is_empty()) else { return };
    let dir = PathBuf::from(dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(format!("{name}.json")), serde_json::to_string_pretty(&value).unwrap()).unwrap();
}

/// The key type that signs with each method, and the method's short name.
fn key_type_for(short: &str) -> &'static str {
    match short {
        "rsa-sha256" | "rsa-sha384" | "rsa-sha512" => "rsa-3072",
        "ecdsa-sha256" => "ec-p256",
        "ecdsa-sha384" => "ec-p384",
        "ecdsa-sha512" => "ec-p521",
        "ml-dsa-44" => "ml-dsa-44",
        "ml-dsa-65" => "ml-dsa-65",
        "ml-dsa-87" => "ml-dsa-87",
        "slh-dsa-sha2-128s" => "slh-dsa-sha2-128s",
        _ => "slh-dsa-shake-128s",
    }
}

#[test]
fn every_offered_method_signs_the_authn_request_and_artifact_resolve() {
    let subject = service_provider_subject("saml2-sp outbound test", crate::support::SP_ENTITY);
    let mut pairs: std::collections::HashMap<&str, GeneratedKeyPair> = std::collections::HashMap::new();
    for (short, uri) in SIGNING_METHODS {
        let key_type = key_type_for(short);
        if !pairs.contains_key(key_type) {
            pairs.insert(key_type, create_signing_key_pair(&subject, 30, key_type).unwrap_or_else(|e| panic!("{key_type}: {e}")));
        }
        let pair = &pairs[key_type];
        // The method is explicit for the RSA ones (the key alone says rsa-sha256).
        let sp = sp_with(pair, json!({"signatureAlgorithm": short, "requestBinding": "post"}));
        assert_eq!(sp.config.signature_method, *uri);
        let post = sp.login(&login_options()).unwrap();
        let xml = String::from_utf8(b64_decode(field(&post.fields, "SAMLRequest")).unwrap()).unwrap();
        let (ok, method) = enveloped_ok(&xml, &pair.certificate_der);
        assert!(ok, "{short}: the POST AuthnRequest does not verify");
        assert_eq!(method, *uri);
        let cert_pem = certificate_pem(&pair.certificate_der);
        write_artifact(&format!("saml-post--{short}"), json!({"kind": "saml_post", "method": short, "sig_alg": uri, "xml": xml, "root": "AuthnRequest", "sp_certificate_pem": cert_pem, "expect": "accepted"}));

        let sp = sp_with(pair, json!({"signatureAlgorithm": uri}));
        let redirect = sp.login(&LoginOptions { relay_state: Some("rs-1".into()), ..login_options() }).unwrap();
        let query = redirect.url.split_once('?').unwrap().1.to_string();
        let (signed, signature) = query.rsplit_once("&Signature=").unwrap();
        assert!(signed.ends_with(&format!("SigAlg={}", crate::bindings::uri_escape(uri))));
        let sig = b64_decode(&crate::bindings::uri_unescape(signature).unwrap()).unwrap();
        let certs = [pair.certificate_der.clone()];
        assert!(crate::xmlprovider::verify_raw(uri, &certs, signed.as_bytes(), &sig), "{short}: the Redirect signature does not verify");
        assert!(!crate::xmlprovider::verify_raw(uri, &certs, b"SAMLRequest=other", &sig));
        write_artifact(&format!("saml-redirect--{short}"), json!({"kind": "saml_redirect", "method": short, "sig_alg": uri, "query": query, "message_field": "SAMLRequest", "root": "AuthnRequest", "sp_certificate_pem": cert_pem, "expect": "accepted"}));

        // ArtifactResolve is the same enveloped signer (artifact::resolve_artifact).
        let resolve = format!("<samlp:ArtifactResolve xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_ar1\" Version=\"2.0\" IssueInstant=\"2026-12-12T00:00:00Z\" Destination=\"https://idp.test/saml2/ars\"><saml:Issuer>{}</saml:Issuer><samlp:Artifact>AAQAAA==</samlp:Artifact></samlp:ArtifactResolve>", crate::support::SP_ENTITY);
        let signed = crate::canon::sign_enveloped(&resolve, "_ar1", &sp.config.private_key, uri, &pair.certificate_der).unwrap();
        assert!(enveloped_ok(&signed, &pair.certificate_der).0, "{short}: ArtifactResolve");
        write_artifact(&format!("saml-artifact--{short}"), json!({"kind": "saml_post", "method": short, "sig_alg": uri, "xml": signed, "root": "ArtifactResolve", "sp_certificate_pem": cert_pem, "expect": "accepted"}));
    }
}

#[test]
fn the_method_comes_from_the_key_and_an_explicit_one_must_fit() {
    let subject = service_provider_subject("t", "");
    let ec = create_signing_key_pair(&subject, 30, "ec-p384").unwrap();
    assert_eq!(sp_with(&ec, json!({})).config.signature_method, xmlsign::ECDSA_SHA384);
    let mut config = test_config(Map::new(), "");
    config.insert("privateKey".into(), json!(ec.private_key_pem));
    config.insert("certificate".into(), json!(ec.certificate_pem));
    config.insert("signatureAlgorithm".into(), json!("rsa-sha256"));
    rejects(ServiceProvider::create(&config, "", None), "config", "does not fit");
    config.insert("signatureAlgorithm".into(), json!("rsa-sha1"));
    rejects(ServiceProvider::create(&config, "", None), "config", "signatureAlgorithm must be one of");
    // A key no XML method takes: Ed25519.
    let ed = crate::sigsign::test_key("EdDSA").to_pkcs8_pem();
    config.insert("privateKey".into(), json!(ed));
    config.remove("signatureAlgorithm");
    rejects(ServiceProvider::create(&config, "", None), "config", "cannot sign");
    // RSA under 2048 bits.
    use rsa::pkcs8::EncodePrivateKey;
    let small = rsa::PrivateKey::new(&mut rand::rng(), 1024).unwrap().to_pkcs8_pem(rsa::pkcs8::LineEnding::LF).unwrap().to_string();
    config.insert("privateKey".into(), json!(small));
    rejects(ServiceProvider::create(&config, "", None), "config", "2048");
}

#[test]
fn an_ml_kem_encryption_key_is_made_published_and_used() {
    let subject = service_provider_subject("saml2-sp outbound test", crate::support::SP_ENTITY);
    let signing = create_signing_key_pair(&subject, 30, "ml-dsa-65").unwrap();
    let enc = create_encryption_key_pair(&subject, 30, 768, &signing.private_key_pem, &signing.certificate_pem).unwrap();
    let key = DecryptionKey::from_pem(&enc.private_key_pem).unwrap();
    assert!(key.matches_certificate(&enc.certificate_der));
    let sp = sp_with(&signing, json!({"encryptionPrivateKey": enc.private_key_pem, "encryptionCertificate": enc.certificate_pem}));
    let metadata = crate::metadata_document(&sp.config);
    let body = crate::keys::pem_body(&enc.certificate_pem);
    assert!(metadata.contains(&format!("<md:KeyDescriptor use=\"encryption\">\n      <ds:KeyInfo><ds:X509Data><ds:X509Certificate>{body}")), "{metadata}");
    assert!(metadata.contains("xmldsig-more#ml-kem-768"));
    // An ML-DSA key alone publishes no encryption key.
    let alone = crate::metadata_document(&sp_with(&signing, json!({})).config);
    assert!(!alone.contains("use=\"encryption\""), "{alone}");
    // An EC key is not published for encryption (rcbj/iya-sts#2710).
    let ec = create_signing_key_pair(&subject, 30, "ec-p256").unwrap();
    assert!(!crate::metadata_document(&sp_with(&ec, json!({})).config).contains("use=\"encryption\""));
    // The vector's ML-KEM key and certificate as the configured encryption key.
    let (_, vector) = vectors().into_iter().find(|(f, _)| f == "ml-kem-768__aes256-gcm.json").unwrap();
    let sp = sp_with(&signing, json!({"encryptionPrivateKey": vector["recipient_private_key_pem"], "encryptionCertificate": vector["recipient_certificate_pem"]}));
    let plain = decrypt_element(&encrypted(&vector), &sp.config.decryption_keys, false).unwrap();
    assert_eq!(canonical(&plain), canonical(vector["plaintext_xml"].as_str().unwrap()));
    // A certificate that is not the key's is refused.
    let mut config = test_config(Map::new(), "");
    config.insert("encryptionPrivateKey".into(), json!(enc.private_key_pem));
    config.insert("encryptionCertificate".into(), vector["recipient_certificate_pem"].clone());
    rejects(ServiceProvider::create(&config, "", None), "config", "not for encryptionPrivateKey");
}

#[test]
fn a_content_key_longer_than_the_cipher_needs_is_refused() {
    let (key, public) = rsa_key();
    let content_key = [5u8; 32];
    let wrapped = public.encrypt(&mut rand::rng(), rsa::Oaep::<sha1::Sha1>::new(), &content_key).unwrap();
    let method = "<xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p\"/>";
    let plain = "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\"/>";
    let pad = 16 - plain.len() % 16;
    let first: [u8; 16] = content_key[..16].try_into().unwrap();
    // The content is encrypted under the first 16 octets, which a reader
    // that cut the 32-octet key down to aes128's length would accept.
    let xml = encrypted_by_hand(plain, "http://www.w3.org/2001/04/xmlenc#aes128-cbc", 16, method, &wrapped, &cbc(&first, plain.as_bytes(), &vec![pad as u8; pad]));
    let e = decrypt_element(&parse_tree(&xml, "t").unwrap(), &[key], true).unwrap_err();
    assert_eq!(e.message, DECRYPT_FAILED);
}

#[test]
fn oaep_parameters_outside_the_policy_are_refused() {
    let (key, public) = rsa_key();
    let content_key = [9u8; 32];
    let plain = "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_a\"/>";
    let wrapped = public.encrypt(&mut rand::rng(), rsa::Oaep::<sha1::Sha1>::new(), &content_key).unwrap();
    let ds = "<ds:DigestMethod xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" Algorithm=\"http://www.w3.org/2000/09/xmldsig#sha1\"/>";
    let methods = [
        // An MGF under rsa-oaep-mgf1p, which fixes MGF1 with SHA-1.
        "<xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p\"><xenc11:MGF xmlns:xenc11=\"http://www.w3.org/2009/xmlenc11#\" Algorithm=\"http://www.w3.org/2009/xmlenc11#mgf1sha1\"/></xenc:EncryptionMethod>".to_string(),
        // Two DigestMethods.
        format!("<xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2009/xmlenc11#rsa-oaep\">{ds}{ds}</xenc:EncryptionMethod>"),
        // An OAEPparams label.
        "<xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p\"><xenc:OAEPparams>AAAA</xenc:OAEPparams></xenc:EncryptionMethod>".to_string(),
    ];
    for method in methods {
        let xml = encrypted_by_hand(plain, "http://www.w3.org/2009/xmlenc11#aes256-gcm", 32, &method, &wrapped, &gcm(&content_key, plain.as_bytes()));
        let e = decrypt_element(&parse_tree(&xml, "t").unwrap(), &[key.clone()], false).unwrap_err();
        assert_eq!(e.code, "decryption", "{method}: {e}");
        assert!(e.message.contains("is not accepted"), "{method}: {e}");
    }
}

#[test]
fn a_decrypted_document_is_not_an_element() {
    let (key, public) = rsa_key();
    let content_key = [9u8; 32];
    let plain = "<?xml version=\"1.0\"?><saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_a\"/>";
    let wrapped = public.encrypt(&mut rand::rng(), rsa::Oaep::<sha1::Sha1>::new(), &content_key).unwrap();
    let method = "<xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p\"/>";
    let xml = encrypted_by_hand(plain, "http://www.w3.org/2009/xmlenc11#aes256-gcm", 32, method, &wrapped, &gcm(&content_key, plain.as_bytes()));
    let e = decrypt_element(&parse_tree(&xml, "t").unwrap(), &[key], false).unwrap_err();
    assert_eq!(e.message, DECRYPT_FAILED);
}

#[test]
fn concat_kdf_bit_strings_are_read_as_ascii_hex_digits_only() {
    let text = std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/tests/outbound/xmlenc/enc-ec-p256__aes256-gcm.json")).unwrap();
    let vector: Value = serde_json::from_str(&text).unwrap();
    let key = DecryptionKey::from_pem(vector["recipient_private_key_pem"].as_str().unwrap()).unwrap();
    let xml = vector["encrypted_xml"].as_str().unwrap();
    for name in ["AlgorithmID", "PartyUInfo", "PartyVInfo"] {
        let at = xml.find(&format!("{name}=\"")).unwrap() + name.len() + 2;
        let end = at + xml[at..].find('"').unwrap();
        // A character that is not an ASCII hex digit, a sign, an odd length,
        // and a padding count that is not 0.
        for value in ["a\u{e9}0", "+0", "0g", "000", "01"] {
            let altered = format!("{}{}{}", &xml[..at], value, &xml[end..]);
            let e = decrypt_element(&parse_tree(&altered, "t").unwrap(), &[key.clone()], false).unwrap_err();
            assert_eq!(e.code, "decryption", "{name}={value}: {e}");
            assert!(e.message.contains(&format!("{name} is not a whole-octet hex bit string")), "{name}={value}: {e}");
        }
    }
}

#[test]
fn a_decrypted_byte_order_mark_is_not_an_element() {
    let (key, public) = rsa_key();
    let content_key = [9u8; 32];
    let wrapped = public.encrypt(&mut rand::rng(), rsa::Oaep::<sha1::Sha1>::new(), &content_key).unwrap();
    let method = "<xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p\"/>";
    for plain in ["\u{feff}<?xml version=\"1.0\"?><saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_a\"/>", "\u{feff}<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_a\"/>"] {
        let xml = encrypted_by_hand(plain, "http://www.w3.org/2009/xmlenc11#aes256-gcm", 32, method, &wrapped, &gcm(&content_key, plain.as_bytes()));
        let e = decrypt_element(&parse_tree(&xml, "t").unwrap(), &[key.clone()], false).unwrap_err();
        assert_eq!(e.message, DECRYPT_FAILED);
    }
}

#[test]
fn decrypted_content_that_does_not_parse_is_the_one_error() {
    for text in ["<!DOCTYPE x [<!ENTITY e \"e\">]><saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\"/>", "<saml:Assertion", "not xml"] {
        let e = crate::encryption::parse_decrypted(text, "the decrypted assertion").unwrap_err();
        assert_eq!((e.code.as_str(), e.message.as_str()), ("decryption", DECRYPT_FAILED), "{text}");
    }
}

#[test]
fn this_crate_refuses_every_xml_method_the_table_gives_to_the_xml_library() {
    use crate::cryptotable::{provider, Kind, Provider};
    let subject = service_provider_subject("saml2-sp outbound test", crate::support::SP_ENTITY);
    let mut pairs: std::collections::HashMap<&str, GeneratedKeyPair> = std::collections::HashMap::new();
    let mut standard = 0;
    for (short, uri) in SIGNING_METHODS {
        if provider(Kind::XmlSignature, uri) != Some(Provider::Standard) {
            continue;
        }
        standard += 1;
        let key_type = key_type_for(short);
        let pair = pairs.entry(key_type).or_insert_with(|| create_signing_key_pair(&subject, 30, key_type).unwrap_or_else(|e| panic!("{key_type}: {e}")));
        let key = crate::keys::load_signing_key(&pair.private_key_pem).unwrap();
        let data = format!("signing input for {short}");
        // bergshamra signs it and verifies it.
        let sig = crate::xmlprovider::sign_raw(&key, uri, data.as_bytes()).unwrap();
        assert!(crate::xmlprovider::verify_raw(uri, &[pair.certificate_der.clone()], data.as_bytes(), &sig), "{short}");
        // This crate's own XML signer and verifier refuse it.
        let cert_key = crate::xmlsigalg::XmlKey::from_certificate(&pair.certificate_der).unwrap();
        assert!(!xmlsign::verify(&cert_key, uri, data.as_bytes(), &sig), "{short} verified here");
        assert!(xmlsign::sign(&key, uri, data.as_bytes()).is_err(), "{short} signed here");
    }
    assert!(standard > 0);
    // The identity provider's methods are all the XML library's.
    for uri in crate::xmlsigalg::XML_METHODS {
        assert_eq!(provider(Kind::XmlSignature, uri), Some(Provider::Standard), "{uri}");
    }
}
