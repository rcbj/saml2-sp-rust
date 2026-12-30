// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! Both providers at once: threads released together by a barrier verify JWS
//! (josekit, and this crate's own post-quantum verifier through josekit's
//! trait), XML signatures (bergshamra) and decrypt XML Encryption (bergshamra,
//! and the ML-KEM key transport this crate derives), each with the iya-sts
//! vectors, and every one must get the same answer it gets alone. Neither
//! library keeps a registry this crate writes to; each call builds its own
//! verifier, key manager and context.

use std::path::PathBuf;
use std::sync::{Arc, Barrier};

use serde_json::{Map, Value};

use crate::canon::{parse_tree, verify_signed_id};
use crate::cryptotable::{self, Kind, Provider};
use crate::encryption::{decrypt_element, DecryptionKey};
use crate::keys::load_certificate_der;
use crate::verify_compact_jws;

fn load(path: &str) -> Value {
    let full = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/tests").join(path);
    serde_json::from_str(&std::fs::read_to_string(&full).unwrap_or_else(|e| panic!("{path}: {e}"))).unwrap()
}

fn keys_of(vector: &Value) -> Vec<Map<String, Value>> {
    vector["jwks"]["keys"].as_array().unwrap().iter().map(|key| key.as_object().unwrap().clone()).collect()
}

fn signed_id(xml: &str) -> String {
    let start = xml.find(" ID=\"").unwrap() + 5;
    xml[start..start + xml[start..].find('"').unwrap()].to_string()
}

#[test]
fn standard_and_iya_algorithms_verify_and_decrypt_in_parallel() {
    let jws: Vec<(String, Value)> = ["ES256", "RS256", "ML-DSA-44", "ML-DSA-65-ES256-draft07"].iter().map(|alg| (alg.to_string(), load(&format!("sig_interop/jws/{alg}.json")))).collect();
    let xml: Vec<Value> = ["rsa-sha256", "ecdsa-sha256", "ml-dsa-44"].iter().map(|m| load(&format!("sig_interop/xml/{m}.json"))).collect();
    let enc: Vec<Value> = ["enc-rsa__aes256-gcm__rsa-oaep", "ml-kem-768__aes256-gcm"].iter().map(|f| load(&format!("outbound/xmlenc/{f}.json"))).collect();
    // Mixed on purpose: some of each provider.
    assert_eq!(cryptotable::provider(Kind::Jws, "ES256"), Some(Provider::Standard));
    assert_eq!(cryptotable::provider(Kind::Jws, "ML-DSA-44"), Some(Provider::Iya));
    assert_eq!(cryptotable::provider(Kind::XmlKeyTransport, crate::encryption::ML_KEM_768), Some(Provider::Iya));
    let data = Arc::new((jws, xml, enc));
    let threads = 8;
    let barrier = Arc::new(Barrier::new(threads));
    let handles: Vec<_> = (0..threads)
        .map(|n| {
            let data = Arc::clone(&data);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                let (jws, xml, enc) = &*data;
                barrier.wait();
                for round in 0..3 {
                    let (alg, vector) = &jws[(n + round) % jws.len()];
                    let token = vector["jws"].as_str().or_else(|| vector["token"].as_str()).unwrap();
                    verify_compact_jws(token, &keys_of(vector)).unwrap_or_else(|e| panic!("{alg}: {e}"));
                    let vector = &xml[(n + round) % xml.len()];
                    let document = vector.get("assertion_xml").or_else(|| vector.get("response_xml")).and_then(|v| v.as_str()).unwrap();
                    let cert = load_certificate_der(vector["certificate_pem"].as_str().unwrap()).unwrap();
                    let signed = verify_signed_id(document, &signed_id(document), &[cert], "the assertion").unwrap();
                    assert!(signed.is_some_and(|text| text.contains("NameID")));
                    let vector = &enc[(n + round) % enc.len()];
                    let key = DecryptionKey::from_pem(vector["recipient_private_key_pem"].as_str().unwrap()).unwrap();
                    let encrypted = parse_tree(vector["encrypted_xml"].as_str().unwrap(), "the vector").unwrap();
                    decrypt_element(&encrypted, &[key], false).unwrap();
                }
            })
        })
        .collect();
    for handle in handles {
        handle.join().expect("a thread failed");
    }
}
