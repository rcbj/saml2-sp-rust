// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! The XML provider: XML Signature and XML Encryption by bergshamra (its
//! RustCrypto provider) for every `Standard` row of the algorithm table
//! (`cryptotable.rs`), and by this crate's own code for the `Iya` rows.
//!
//! The policy above it is the callers': `canon.rs` (exactly one Reference, to
//! the element being consumed, the method, digest, canonicalization and
//! transform allow-lists, only the identity provider's configured
//! certificates), `bindings.rs` (the HTTP-Redirect query signature) and
//! `encryption.rs` (which algorithms, the CBC switch, the one error). What
//! this module adds is the library's own checks, switched to their strictest:
//! only the keys it is given (`trusted_keys_only`, never a KeyInfo
//! certificate), the reference-position check against signature wrapping
//! (`strict_verification`), duplicate IDs refused, and the element handed
//! back is the subtree the library reports it verified.

pub(crate) use bergshamra::c14n::C14nMode;
use bergshamra::dsig::verify::verify_all_document_with_source;
use bergshamra::crypto::keytransport::KeyTransportAlgorithm as _;
use bergshamra::crypto::keywrap::KeyWrapAlgorithm as _;
use bergshamra::keys::loader;
use bergshamra::xml::{uppsala, NodeId, NodeSet};
use bergshamra::{DsigContext, EncContext, Key, KeysManager, VerifyResult};

use crate::cryptotable::{self, Kind, Provider};
use crate::encryption::DecryptionKey;
use crate::sigalg::RSA_MIN_BITS;
use crate::sigsign::SigningKey;
use crate::xml::{Elem, NS_DSIG};
use crate::xmlsigalg::XmlKey;

/// The attributes that carry an ID, as the old check read them. bergshamra
/// refuses a document in which one value is carried twice, across all three.
const ID_ATTRIBUTES: &[&str] = &["ID", "Id", "id"];

/// The provider of a SignatureMethod. An unknown method has none, and the
/// caller has already refused it.
pub(crate) fn signature_provider(method: &str) -> Option<Provider> {
    cryptotable::provider(Kind::XmlSignature, method)
}

/// Whether a configured certificate may verify anything: a key type the
/// metadata reader accepts, and RSA of RSA_MIN_BITS or more.
fn usable(der: &[u8]) -> bool {
    match XmlKey::from_certificate(der) {
        Some(XmlKey::Rsa(key)) => {
            use rsa::traits::PublicKeyParts;
            key.size() * 8 >= RSA_MIN_BITS
        }
        Some(_) => true,
        None => false,
    }
}

fn certificate_keys(certs: &[Vec<u8>]) -> Vec<Key> {
    certs.iter().filter(|der| usable(der)).filter_map(|der| loader::load_x509_cert_der(der).ok()).collect()
}

fn local(doc: &uppsala::Document<'_>, id: NodeId) -> Option<(String, String)> {
    let (ns, _, name) = doc.element_qname_parts(id)?;
    Some((ns.unwrap_or("").to_string(), name.to_string()))
}

fn is(doc: &uppsala::Document<'_>, id: NodeId, ns: &str, name: &str) -> bool {
    local(doc, id).is_some_and(|(n, l)| n == ns && l == name)
}

fn carries_id(doc: &uppsala::Document<'_>, id: NodeId, value: &str) -> bool {
    doc.element(id).is_some_and(|el| ID_ATTRIBUTES.iter().any(|name| el.get_attribute(name) == Some(value)))
}

/// Verifies the enveloped signature of the element with `element_id` against
/// the configured certificates, with bergshamra. `Some` is the element's
/// canonical form in `output` (with `prefixes` for an exclusive form) with
/// that signature removed (a nested signature remains), taken from the node
/// bergshamra resolved and verified; `None` means it does not verify.
pub(crate) fn verify_enveloped(xml: &str, element_id: &str, certs: &[Vec<u8>], output: C14nMode, prefixes: &[String]) -> Option<String> {
    let keys = certificate_keys(certs);
    if keys.is_empty() {
        return None;
    }
    let mut manager = KeysManager::new();
    manager.add_keys(keys);
    let mut ctx = DsigContext::new(manager).with_trusted_keys_only(true).with_strict_verification(true).with_require_reference_digests(true);
    for name in ID_ATTRIBUTES {
        ctx.add_id_attr(name);
    }
    let doc = uppsala::parse(xml).ok()?;
    let mut elements = doc.descendants(doc.root()).into_iter().filter(|id| carries_id(&doc, *id, element_id));
    let element = elements.next()?;
    if elements.next().is_some() {
        return None;
    }
    let signatures: Vec<NodeId> = doc.children(element).into_iter().filter(|id| is(&doc, *id, NS_DSIG, "Signature")).collect();
    let [signature] = signatures[..] else { return None };
    let results = verify_all_document_with_source(&ctx, &doc, Some(xml)).ok()?;
    let want_uri = format!("#{element_id}");
    let verified = results.iter().any(|result| match result {
        VerifyResult::Valid { signature_node, references, .. } => {
            *signature_node == signature
                && references.len() == 1
                && references[0].uri == want_uri
                && references[0].resolved_node == Some(element)
                && references[0].digest_verified
        }
        _ => false,
    });
    if !verified {
        return None;
    }
    let tree = if output.with_comments() { NodeSet::tree_with_comments(element, &doc) } else { NodeSet::tree_without_comments(element, &doc) };
    let subtree = tree.subtract(&NodeSet::tree_with_comments(signature, &doc));
    let bytes = bergshamra::c14n::canonicalize_doc(&doc, output, Some(&subtree), prefixes).ok()?;
    String::from_utf8(bytes).ok()
}

/// The verification of a signature over octets (the HTTP-Redirect binding's
/// query) with the SignatureMethod `method`, by any of the configured
/// certificates of the method's key type.
pub(crate) fn verify_raw(method: &str, certs: &[Vec<u8>], data: &[u8], sig: &[u8]) -> bool {
    match signature_provider(method) {
        Some(Provider::Standard) => {
            let Ok(algorithm) = bergshamra::crypto::sign::from_uri(method) else { return false };
            certificate_keys(certs).iter().any(|key| {
                bergshamra::crypto::sign::key_algorithm_matches_signature_uri(method, key.data.algorithm())
                    && matches!(key.to_signing_key(), Ok(Some(public)) if matches!(algorithm.verify(&public, data, sig), Ok(true)))
            })
        }
        Some(Provider::Iya) => certs
            .iter()
            .filter(|der| usable(der))
            .filter_map(|der| XmlKey::from_certificate(der))
            .any(|key| crate::xmlsign::verify(&key, method, data, sig)),
        None => false,
    }
}

fn signing_key(key: &SigningKey) -> Result<Key, String> {
    loader::load_pem_auto(key.to_pkcs8_pem().as_bytes(), None).map_err(|e| format!("the XML library cannot read the {} key: {e}", key.describe()))
}

/// The signature value over octets with the SignatureMethod `method`.
pub(crate) fn sign_raw(key: &SigningKey, method: &str, data: &[u8]) -> Result<Vec<u8>, String> {
    crate::xmlsign::check_method(key, method)?;
    match signature_provider(method) {
        Some(Provider::Standard) => {
            let algorithm = bergshamra::crypto::sign::from_uri(method).map_err(|e| e.to_string())?;
            let private = signing_key(key)?.to_signing_key().map_err(|e| e.to_string())?.ok_or("the key cannot sign")?;
            algorithm.sign(&private, data).map_err(|e| e.to_string())
        }
        Some(Provider::Iya) => crate::xmlsign::sign(key, method, data),
        None => Err(format!("{method} is not a signature method this library signs with")),
    }
}

/// Signs a template (a `ds:Signature` with an empty DigestValue and
/// SignatureValue, enveloped in the element with `element_id`) with
/// bergshamra.
pub(crate) fn sign_template(template: &str, key: &SigningKey) -> Result<String, String> {
    let mut manager = KeysManager::new();
    manager.add_key(signing_key(key)?);
    let mut ctx = DsigContext::new(manager);
    for name in ID_ATTRIBUTES {
        ctx.add_id_attr(name);
    }
    bergshamra::sign(&ctx, template).map_err(|e| e.to_string())
}

/// The XML text of an owned element, every element declaring its own
/// namespace. Only for XML Encryption structures handed to bergshamra,
/// whose meaning does not depend on prefixes or whitespace.
fn to_xml(el: &Elem, out: &mut String) {
    use crate::xml::escape_xml;
    out.push('<');
    out.push_str(&el.name);
    out.push_str(" xmlns=\"");
    out.push_str(&escape_xml(&el.ns));
    out.push('"');
    for (name, value) in &el.attrs {
        out.push(' ');
        out.push_str(name);
        out.push_str("=\"");
        out.push_str(&escape_xml(value));
        out.push('"');
    }
    out.push('>');
    if el.children.is_empty() {
        out.push_str(&escape_xml(&el.text));
    } else {
        for child in &el.children {
            to_xml(child, out);
        }
    }
    out.push_str("</");
    out.push_str(&el.name);
    out.push('>');
}

/// An `xenc:EncryptedData` for bergshamra: its EncryptionMethod and CipherData,
/// and, when given, a KeyInfo holding exactly the EncryptedKey the policy read.
pub(crate) fn encrypted_data_xml(data: &Elem) -> String {
    let mut shaped = data.clone();
    // The caller has already read Type and puts the plaintext back itself, so
    // bergshamra is handed opaque content: it then returns the decrypted
    // octets exactly, never a document it rewrote around them. The content
    // key is handed over alone, so the KeyInfo goes.
    shaped.attrs.retain(|(name, _)| name != "Type" && name != "MimeType");
    shaped.attrs.push(("MimeType".to_string(), "application/octet-stream".to_string()));
    shaped.children.retain(|c| !(c.ns == NS_DSIG && c.name == "KeyInfo"));
    let mut out = String::new();
    to_xml(&shaped, &mut out);
    out
}

fn decrypt_with(manager: KeysManager, xml: &str) -> Option<Vec<u8>> {
    let ctx = EncContext::new(manager).with_disable_cipher_reference(true);
    bergshamra::decrypt_to_bytes(&ctx, xml).ok()
}

fn software_key(key: &DecryptionKey) -> Option<(Key, bergshamra::SoftwareKey)> {
    if matches!(key, DecryptionKey::MlKem { .. }) {
        return None;
    }
    let loaded = loader::load_pem_auto(key.to_pkcs8_pem().as_bytes(), None).ok()?;
    let software = loaded.software_key().ok()??;
    Some((loaded, software))
}

/// Unwraps an RSA-OAEP content key by bergshamra (RSA blinded with the
/// system RNG). `digest` and `mgf` are the policy's, already allow-listed;
/// no OAEPparams label is ever passed.
pub(crate) fn unwrap_oaep(key: &DecryptionKey, method: &str, digest: Option<&str>, mgf: Option<&str>, blob: &[u8]) -> Option<Vec<u8>> {
    let (_, private) = software_key(key)?;
    let params = bergshamra::crypto::keytransport::OaepParams { digest_uri: digest.map(str::to_string), mgf_uri: mgf.map(str::to_string), oaep_params: None };
    bergshamra::crypto::keytransport::from_uri_with_params(method, params).ok()?.decrypt(&private, blob).ok()
}

/// Unwraps an ECDH-ES content key by bergshamra: the agreement on the
/// recipient's curve, ConcatKDF with SHA-256 over the policy's OtherInfo
/// parts (each the bit string after its padding octet, XML Encryption 1.1
/// section 5.4.1), and AES key unwrap.
pub(crate) fn unwrap_ecdh(key: &DecryptionKey, curve_uri: &str, point: &[u8], other: &[Vec<u8>; 3], kw: &str, wrapped: &[u8]) -> Option<Vec<u8>> {
    use kryptering::{EcCurve, KeyAlgorithm};
    let (loaded, private) = software_key(key)?;
    let curve = match loaded.data.algorithm() {
        KeyAlgorithm::Ec(curve) => curve,
        _ => return None,
    };
    let named = match curve {
        EcCurve::P256 => "urn:oid:1.2.840.10045.3.1.7",
        EcCurve::P384 => "urn:oid:1.3.132.0.34",
        EcCurve::P521 => "urn:oid:1.3.132.0.35",
        _ => return None,
    };
    if curve_uri != named {
        return None;
    }
    let z = bergshamra::crypto::keyagreement::ecdh(curve, point, &private).ok()?;
    let wrap = bergshamra::crypto::keywrap::from_uri(kw).ok()?;
    let params = bergshamra::crypto::kdf::ConcatKdfParams {
        digest_uri: Some("http://www.w3.org/2001/04/xmlenc#sha256".to_string()),
        algorithm_id: Some(other[0].clone()),
        party_u_info: Some(other[1].clone()),
        party_v_info: Some(other[2].clone()),
    };
    let kek_len = match kw {
        "http://www.w3.org/2001/04/xmlenc#kw-aes128" => 16,
        "http://www.w3.org/2001/04/xmlenc#kw-aes192" => 24,
        _ => 32,
    };
    let kek = bergshamra::crypto::kdf::concat_kdf(&z, kek_len, &params).ok()?;
    wrap.unwrap(&kek, wrapped).ok()
}

/// Decrypts an EncryptedData (from [`encrypted_data_xml`], without a KeyInfo)
/// with a content key of exactly the cipher's length, by bergshamra.
pub(crate) fn decrypt_with_content_key(xml: &str, content_key: &[u8]) -> Option<Vec<u8>> {
    let mut manager = KeysManager::new();
    manager.add_key(loader::load_aes_key(content_key).ok()?);
    decrypt_with(manager, xml)
}
