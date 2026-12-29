// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! Every signature iya-sts can put on what this service provider receives: XML
//! signatures on assertions and Responses (the SAML signature check
//! `canon::verify_signed_id`, and through `response::validate_response`) and
//! JWS on Security Event Tokens (`verify_compact_jws`), from the vectors in
//! `src/tests/sig_interop/` (see its README). Each allow-list must have a
//! vector that verifies.

use crate::canon::verify_signed_id;
use crate::keys::load_certificate_der;
use crate::response::{validate_response, Received, ValidationContext};
use crate::xmlsigalg::XML_METHOD_NAMES;
use crate::{verify_compact_jws, MemoryReplayCache, SamlError, JWS_ALGORITHMS, XML_METHODS};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Map, Value};
use std::path::PathBuf;

const ACS: &str = "https://sp.example.test/acs";

fn load(file: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/tests/sig_interop").join(file);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{file}: {e}"));
    serde_json::from_str(&text).unwrap()
}

/// The vectors of `index.json` of one kind: (file, alg or method, expected valid).
fn vectors(kind: &str) -> Vec<(String, String, bool)> {
    let index = load("index.json");
    let name = if kind == "jws" { "alg" } else { "method" };
    index["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|one| one["kind"] == kind)
        .map(|one| (one["file"].as_str().unwrap().to_string(), one[name].as_str().unwrap().to_string(), one["expect"] == "valid"))
        .collect()
}

fn keys_of(vector: &Value) -> Vec<Map<String, Value>> {
    vector["jwks"]["keys"].as_array().unwrap().iter().map(|key| key.as_object().unwrap().clone()).collect()
}

fn document_of(vector: &Value) -> String {
    vector.get("assertion_xml").or_else(|| vector.get("response_xml")).and_then(|v| v.as_str()).unwrap().to_string()
}

fn cert_of(vector: &Value) -> Vec<u8> {
    load_certificate_der(vector["certificate_pem"].as_str().unwrap()).unwrap()
}

fn signed_id(xml: &str) -> String {
    let start = xml.find(" ID=\"").unwrap() + 5;
    xml[start..start + xml[start..].find('"').unwrap()].to_string()
}

fn check_xml(xml: &str, cert: Vec<u8>) -> Result<Option<String>, SamlError> {
    verify_signed_id(xml, &signed_id(xml), &[cert], "the assertion")
}

#[test]
fn every_xml_vector_gets_its_expected_verdict() {
    let list = vectors("xml");
    assert!(list.len() >= 33, "{}", list.len());
    for (file, method, valid) in list {
        let vector = load(&file);
        assert!(vector["method_uri"].as_str().is_some_and(|uri| XML_METHODS.contains(&uri)), "{file}");
        let result = check_xml(&document_of(&vector), cert_of(&vector));
        if valid {
            let signed = result.unwrap_or_else(|e| panic!("{file} ({method}) must verify: {e}"));
            assert!(signed.is_some_and(|text| text.contains("NameID")), "{file}");
        } else {
            let e = result.err().unwrap_or_else(|| panic!("{file} ({method}) must be refused"));
            assert_eq!(e.code, "signature", "{file}: {e}");
            assert!(e.message.contains("does not verify"), "{file}: {e}");
        }
    }
}

/// Runs a Response through the assertion consumer's validation, with the
/// vector's certificate as the identity provider's. The vectors sign only the
/// signature's subject matter, so a claims check after the signatures refuses
/// every one; the error tells which step refused it.
fn consume_with(vector: &Value, response: &str) -> SamlError {
    let replay = MemoryReplayCache::new(10);
    let certs = vec![cert_of(vector)];
    let ctx = ValidationContext {
        entity_id: "https://sp.example.test",
        acs_url: ACS,
        idp_entity_id: "https://sts.example.test/realms/interop",
        idp_certificates: &certs,
        decryption_keys: &[],
        allow_cbc: false,
        clock_skew_ms: 0,
        want_assertions_signed: true,
        want_assertions_encrypted: false,
        allow_unsolicited: true,
        replay: &replay,
        expected_request_ids: &[],
    };
    let received = Received { xml: response.to_string(), binding: "post".into(), relay_state: None, authenticated_by_binding: false, response_id: signed_id(response) };
    validate_response(&received, &ctx).err().expect("the vector is not a complete SAML sign-in")
}

/// An unsigned Response around the vector's assertion, as the assertion consumer receives it.
fn wrapped(assertion: &str) -> String {
    format!("<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ID=\"_wrapper\" Version=\"2.0\" IssueInstant=\"2026-12-12T00:00:00Z\" Destination=\"{ACS}\"><samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status>{assertion}</samlp:Response>")
}

#[test]
fn the_assertion_consumer_passes_the_signature_of_every_exclusive_c14n_vector() {
    for (file, method, valid) in vectors("xml") {
        let vector = load(&file);
        if method.starts_with("ecdsa") {
            continue;
        }
        let document = document_of(&vector);
        let response = if vector["signed_element"] == "Assertion" { wrapped(&document) } else { document };
        let e = consume_with(&vector, &response);
        if valid {
            assert_ne!(e.code, "signature", "{file} ({method}): {e}");
        } else {
            assert_eq!(e.code, "signature", "{file} ({method}): {e}");
        }
    }
}

#[test]
fn an_ecdsa_assertion_inside_a_response_is_canonicalized_inclusively() {
    // iya-sts's ECDSA signatures list no canonicalization Transform, so the
    // reference is inclusive C14N 1.0 (XMLDSig 4.4.3.2): inside the Response the
    // assertion picks up `xmlns:samlp`, and the digest no longer matches. This is
    // sig-interop-vectors/SPEC.md section 4, finding 1; it is not "fixed" here
    // by assuming exclusive c14n.
    for file in ["xml/ecdsa-sha256.json", "xml/ecdsa-sha384.json"] {
        let vector = load(file);
        let e = consume_with(&vector, &wrapped(&document_of(&vector)));
        assert_eq!(e.code, "signature", "{file}: {e}");
    }
}

#[test]
fn every_listed_xml_method_has_a_vector_that_verifies() {
    let list = vectors("xml");
    for uri in XML_METHODS {
        let passing = list.iter().filter(|(_, _, valid)| *valid).filter(|(file, _, _)| {
            let vector = load(file);
            vector["method_uri"] == json!(uri) && check_xml(&document_of(&vector), cert_of(&vector)).is_ok()
        });
        assert!(passing.count() > 0, "{uri} is listed but no vector verifies");
    }
    assert_eq!(XML_METHOD_NAMES.split(", ").count(), XML_METHODS.len());
}

#[test]
fn an_xml_method_must_match_the_certificate_key() {
    let vector = load("xml/ml-dsa-44.json");
    let doc = document_of(&vector).replace("xmldsig-more#ml-dsa-44", "xmldsig-more#ml-dsa-65");
    assert_eq!(check_xml(&doc, cert_of(&vector)).err().unwrap().code, "signature");
    let ecdsa = load("xml/ecdsa-sha256.json");
    let rsa = load("xml/rsa-sha256.json");
    let e = check_xml(&document_of(&ecdsa), cert_of(&rsa)).err().unwrap();
    assert!(e.message.contains("does not verify"), "{e}");
    let sha1 = document_of(&rsa).replace("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", "http://www.w3.org/2000/09/xmldsig#rsa-sha1");
    let e = check_xml(&sha1, cert_of(&rsa)).err().unwrap();
    assert!(e.message.contains("is refused"), "{e}");
}

#[test]
fn every_set_vector_gets_its_expected_verdict() {
    let list = vectors("jws");
    assert!(list.len() >= 140, "{}", list.len());
    for (file, alg, valid) in list {
        let vector = load(&file);
        let result = verify_compact_jws(vector["token"].as_str().unwrap(), &keys_of(&vector));
        if alg.starts_with("HS") {
            let e = result.err().unwrap();
            assert!(e.message.contains(&format!("signed with {alg}, which this receiver does not verify")), "{file}: {e}");
        } else if valid {
            let (header, payload) = result.unwrap_or_else(|e| panic!("{file} must verify: {e}"));
            assert_eq!(Value::Object(payload), vector["payload"], "{file}");
            assert_eq!(header["alg"], json!(alg), "{file}");
        } else {
            let e = result.err().unwrap_or_else(|| panic!("{file} must be refused"));
            assert_eq!(e.code, "signature", "{file}: {e}");
            assert!(e.message.contains("does not verify"), "{file}: {e}");
        }
    }
}

/// `Ed25519` as a JWS `alg` has no iya-sts vector (iya-sts uses RFC 9864 names
/// only in COSE), so this signs one.
fn ed25519_named_token() -> (String, Vec<Map<String, Value>>) {
    use ed25519_dalek::Signer;
    let b64 = |data: &[u8]| URL_SAFE_NO_PAD.encode(data);
    let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let input = format!("{}.{}", b64(br#"{"alg":"Ed25519","kid":"ed","typ":"secevent+jwt"}"#), b64(br#"{"iss":"https://sts.example.test"}"#));
    let token = format!("{input}.{}", b64(&key.sign(input.as_bytes()).to_bytes()));
    let jwk = json!({"kty": "OKP", "crv": "Ed25519", "kid": "ed", "use": "sig", "x": b64(key.verifying_key().as_bytes())});
    (token, vec![jwk.as_object().unwrap().clone()])
}

#[test]
fn every_listed_jws_algorithm_has_a_vector_that_verifies() {
    let list = vectors("jws");
    for alg in JWS_ALGORITHMS {
        if *alg == "Ed25519" {
            let (token, keys) = ed25519_named_token();
            verify_compact_jws(&token, &keys).unwrap();
            continue;
        }
        let passing = list.iter().filter(|(_, one, valid)| one == alg && *valid).filter(|(file, _, _)| {
            let vector = load(file);
            verify_compact_jws(vector["token"].as_str().unwrap(), &keys_of(&vector)).is_ok()
        });
        assert!(passing.count() > 0, "{alg} is listed but no vector verifies");
    }
    for alg in ["HS256", "none", "Ed448", "ESP256"] {
        assert!(!JWS_ALGORITHMS.contains(&alg), "{alg}");
    }
}

#[test]
fn eddsa_runs_the_curve_the_key_names() {
    for curve in ["ed25519", "ed448"] {
        let vector = load(&format!("jws/EdDSA-{curve}.json"));
        let token = vector["token"].as_str().unwrap();
        let mut keys = keys_of(&vector);
        verify_compact_jws(token, &keys).unwrap();
        keys[0].insert("crv".into(), json!(if curve == "ed25519" { "Ed448" } else { "Ed25519" }));
        assert!(verify_compact_jws(token, &keys).err().unwrap().message.contains("does not verify"), "{curve}");
    }
}

#[test]
fn composite_message_representatives_match_the_signer() {
    for (file, alg, valid) in vectors("jws") {
        let Some(comp) = crate::sigalg::composite(&alg) else { continue };
        if !valid {
            continue;
        }
        let vector = load(&file);
        let token = vector["token"].as_str().unwrap();
        let input = &token[..token.rfind('.').unwrap()];
        let built: String = crate::sigalg::composite_message(&comp, input.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(built, vector["composite"]["message_representative_hex"].as_str().unwrap(), "{file}");
    }
}

/// The same token with the last character of one base64url segment replaced
/// by the character that differs only in the bits after the last whole octet.
fn non_canonical(token: &str, segment: usize) -> Option<String> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut parts: Vec<String> = token.split('.').map(str::to_string).collect();
    let part = &mut parts[segment];
    if part.len() % 4 == 0 {
        return None;
    }
    let last = part.pop()?;
    let value = ALPHABET.iter().position(|c| *c as char == last)?;
    part.push(ALPHABET[value ^ 1] as char);
    Some(parts.join("."))
}

#[test]
fn base64url_segments_are_decoded_strictly() {
    for alg in ["ES256", "ML-DSA-44"] {
        let vector = load(&format!("jws/{alg}.json"));
        let token = vector["token"].as_str().unwrap();
        let keys = keys_of(&vector);
        assert!(verify_compact_jws(token, &keys).is_ok(), "{alg}");
        for segment in 0..3 {
            if let Some(altered) = non_canonical(token, segment) {
                assert!(verify_compact_jws(&altered, &keys).is_err(), "{alg}: segment {segment} with a non-canonical last character verified");
            }
        }
        // A JWK member with a non-canonical last character is not a key.
        let mut bad = keys.clone();
        for key in &mut bad {
            for name in ["x", "n", "pub"] {
                if let Some(text) = key.get(name).and_then(|v| v.as_str()).map(str::to_string) {
                    if let Some(altered) = non_canonical(&text, 0) {
                        key.insert(name.to_string(), Value::String(altered));
                    }
                }
            }
        }
        assert!(verify_compact_jws(token, &bad).is_err(), "{alg}: a JWK with a non-canonical member verified");
    }
}

#[test]
fn a_signature_method_with_parameters_is_refused() {
    let vector = load("xml/ml-dsa-44.json");
    let document = document_of(&vector);
    let uri = vector["method_uri"].as_str().unwrap();
    let with_context = document.replacen(&format!("Algorithm=\"{uri}\"/>"), &format!("Algorithm=\"{uri}\"><x:MLDSAContextString xmlns:x=\"http://www.aleksey.com/xmlsec/2025/12/xmldsig-more#\">AAAA</x:MLDSAContextString></ds:SignatureMethod>"), 1);
    assert_ne!(with_context, document, "the vector's SignatureMethod is not self-closing");
    let e = check_xml(&with_context, cert_of(&vector)).err().unwrap();
    assert_eq!(e.code, "signature", "{e}");
    assert!(e.message.contains("empty context"), "{e}");
}

#[test]
fn a_message_with_too_many_signatures_is_refused() {
    let vector = load("xml/rsa-sha256.json");
    let document = document_of(&vector);
    let junk = format!("<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:SignedInfo><ds:Reference URI=\"#{}\"/></ds:SignedInfo></ds:Signature>", signed_id(&document));
    let at = document.rfind("</").unwrap();
    let crowded = format!("{}<x:Junk xmlns:x=\"urn:example:junk\">{}</x:Junk>{}", &document[..at], junk.repeat(50), &document[at..]);
    let e = check_xml(&crowded, cert_of(&vector)).err().unwrap();
    assert_eq!(e.code, "signature", "{e}");
    assert!(e.message.contains("at most"), "{e}");
}
