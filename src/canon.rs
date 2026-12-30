// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

use ua_cryptography_xml_c14n::roxmltree::{Document, Node};
use ua_cryptography_xml_c14n::{canonicalize, Algorithm, DocumentText};

use crate::error::{err, SamlError};
use crate::cryptotable::Provider;
use crate::keys::{b64_standard, certificate_pem, pem_body};
use crate::xmlprovider;
use crate::xmlsigalg;
use crate::xml::{
    escape_xml, has_doctype, or_none, or_nothing, Elem, C14N10, C14N10_COMMENTS, DIGEST_256, DIGEST_384, DIGEST_512,
    ENVELOPED, EXC_C14N, EXC_C14N_COMMENTS, NS_DSIG, NS_SAML,
};

pub(crate) fn parse_tree(text: &str, what: &str) -> Result<Elem, SamlError> {
    if has_doctype(text) {
        return Err(err("xml", format!("{what} carries a DOCTYPE or an entity declaration, which SAML never needs")));
    }
    let decoded = DocumentText::decode(text.as_bytes()).map_err(|e| err("xml", format!("{what} is not well-formed XML: {e}")))?;
    let doc = decoded.parse().map_err(|e| err("xml", format!("{what} is not well-formed XML: {e}")))?;
    let root = doc.root_element();
    Ok(owned(root))
}

fn owned(node: Node<'_, '_>) -> Elem {
    let mut text = String::new();
    let mut children = Vec::new();
    for child in node.children() {
        if child.is_element() {
            let element = owned(child);
            text.push_str(&element.text);
            children.push(element);
        } else if let Some(piece) = child.text() {
            text.push_str(piece);
        }
    }
    let mut attrs = Vec::new();
    for attr in node.attributes() {
        if attr.namespace().is_some() {
            continue;
        }
        attrs.push((attr.name().to_string(), attr.value().to_string()));
    }
    Elem {
        ns: node.tag_name().namespace().unwrap_or("").to_string(),
        name: node.tag_name().name().to_string(),
        attrs,
        children,
        text,
    }
}

fn same(node: Node<'_, '_>, ns: &str, local: &str) -> bool {
    node.is_element() && node.tag_name().name() == local && node.tag_name().namespace().unwrap_or("") == ns
}

fn direct_children<'a, 'b>(node: Node<'a, 'b>, ns: &str, local: &str) -> Vec<Node<'a, 'b>> {
    node.children().filter(|c| same(*c, ns, local)).collect()
}

fn algorithm_of(parent: Node<'_, '_>, local: &str) -> String {
    direct_children(parent, NS_DSIG, local).first().and_then(|n| n.attribute("Algorithm")).unwrap_or("").to_string()
}

fn find_id<'a, 'b>(doc: &'a Document<'b>, id: &str) -> Option<Node<'a, 'b>> {
    doc.descendants().find(|n| {
        n.is_element() && ["ID", "Id", "id"].iter().any(|name| n.attribute(*name) == Some(id))
    })
}

/// Verifies the enveloped signature of the element with `element_id`.
/// `Ok(None)` means the element is not signed. `Ok(Some(xml))` is its exclusive
/// canonical form with that signature removed, so a nested signature remains.
/// The most ds:Signature elements a SAML message may carry.
const MAX_SIGNATURES: usize = 3;

pub(crate) fn verify_signed_id(xml: &str, element_id: &str, certs: &[Vec<u8>], what: &str) -> Result<Option<String>, SamlError> {
    if has_doctype(xml) {
        return Err(err("xml", format!("{what} carries a DOCTYPE or an entity declaration, which SAML never needs")));
    }
    let text = DocumentText::decode(xml.as_bytes()).map_err(|e| err("xml", format!("{what} is not well-formed XML: {e}")))?;
    let doc = text.parse().map_err(|e| err("xml", format!("{what} is not well-formed XML: {e}")))?;
    let Some(element) = find_id(&doc, element_id) else {
        return Err(err("signature", format!("no element has ID {element_id}")));
    };
    let signatures = direct_children(element, NS_DSIG, "Signature");
    if signatures.is_empty() {
        return Ok(None);
    }
    if signatures.len() > 1 {
        return Err(err("validation", format!("<{}> has more than one <Signature>", element.tag_name().name())));
    }
    let signature = signatures[0];
    // bergshamra verifies every ds:Signature in the document; a SAML message
    // carries at most MAX_SIGNATURES (ArtifactResponse, Response, assertion).
    let all = doc.descendants().filter(|n| same(*n, NS_DSIG, "Signature")).count();
    if all > MAX_SIGNATURES {
        return Err(err("signature", format!("{what} is in a message with {all} signatures; at most {MAX_SIGNATURES} are accepted")));
    }
    let signed_info = direct_children(signature, NS_DSIG, "SignedInfo");
    if signed_info.len() != 1 {
        return Err(err("signature", format!("{what}'s signature has no SignedInfo")));
    }
    let signed_info = signed_info[0];
    let c14n_method = algorithm_of(signed_info, "CanonicalizationMethod");
    if !matches!(c14n_method.as_str(), EXC_C14N | EXC_C14N_COMMENTS | C14N10 | C14N10_COMMENTS) {
        return Err(err("signature", format!("{what}'s signature uses the canonicalization {}, which is refused", or_none(&c14n_method))));
    }
    let sig_alg = algorithm_of(signed_info, "SignatureMethod");
    // A SignatureMethod carries no parameters here: no HMAC output length,
    // and post-quantum XML signatures require the empty context.
    let methods = direct_children(signed_info, NS_DSIG, "SignatureMethod");
    if methods.len() != 1 || methods[0].children().any(|c| c.is_element()) {
        return Err(err("signature", format!("{what}'s SignatureMethod carries parameters, which are refused: post-quantum XML signatures require the empty context")));
    }
    if !xmlsigalg::is_method(&sig_alg) {
        return Err(err("signature", format!("{what}'s signature uses {}, which is refused (accepted: {}; SHA-1 is not)", or_none(&sig_alg), xmlsigalg::XML_METHOD_NAMES)));
    }
    let refs = direct_children(signed_info, NS_DSIG, "Reference");
    if refs.len() != 1 {
        return Err(err("signature", format!("{what}'s signature has {} references; exactly one is accepted", refs.len())));
    }
    let reference = refs[0];
    let uri = reference.attribute("URI").unwrap_or("");
    if uri != format!("#{element_id}") {
        return Err(err("signature", format!("{what}'s signature refers to {}, not to {what} itself (#{element_id})", or_nothing(uri))));
    }
    let digest_alg = algorithm_of(reference, "DigestMethod");
    if !matches!(digest_alg.as_str(), DIGEST_256 | DIGEST_384 | DIGEST_512) {
        return Err(err("signature", format!("{what}'s signature digests with {}, which is refused", or_none(&digest_alg))));
    }
    let mut transforms = Vec::new();
    if let Some(transforms_el) = direct_children(reference, NS_DSIG, "Transforms").into_iter().next() {
        transforms = direct_children(transforms_el, NS_DSIG, "Transform");
    }
    // XMLDSig 4.4.3.2: with no canonicalization Transform (none at all, or only
    // enveloped-signature, as iya-sts's ECDSA signatures list), the node-set is
    // serialized with inclusive Canonical XML 1.0. The provider does that; what
    // is checked here is only that every Transform is one this library allows.
    for transform in &transforms {
        let alg = transform.attribute("Algorithm").unwrap_or("");
        if matches!(alg, ENVELOPED | EXC_C14N | EXC_C14N_COMMENTS | C14N10 | C14N10_COMMENTS) {
            continue;
        }
        return Err(err("signature", format!("{what}'s signature uses the transform {}, which is refused", or_none(alg))));
    }
    if certs.is_empty() {
        return Err(err("signature", format!("no signing certificate is known for the identity provider, so {what} cannot be verified")));
    }
    // The canonicalization, the digest, the SignatureValue and the key are the
    // provider's (cryptotable.rs); every SignatureMethod this library accepts
    // from an identity provider is a `Standard` row, verified by bergshamra.
    let verified = match xmlprovider::signature_provider(&sig_alg) {
        Some(Provider::Standard) => xmlprovider::verify_enveloped(xml, element_id, certs, xmlprovider::C14nMode::Exclusive, &[]),
        _ => None,
    };
    match verified {
        Some(stripped) => Ok(Some(stripped)),
        None => Err(err("signature", format!("{what}'s signature does not verify against the identity provider's certificate: the signature does not verify"))),
    }
}


pub(crate) fn sign_enveloped(xml: &str, element_id: &str, key: &crate::sigsign::SigningKey, method: &str, cert_der: &[u8]) -> Result<String, SamlError> {
    crate::xmlsign::check_method(key, method).map_err(|e| err("signature", format!("the message could not be signed: {e}")))?;
    let text = DocumentText::decode(xml.as_bytes()).map_err(|e| err("xml", format!("the message to sign is not well-formed XML: {e}")))?;
    let doc = text.parse().map_err(|e| err("xml", format!("the message to sign is not well-formed XML: {e}")))?;
    let Some(target) = find_id(&doc, element_id) else {
        return Err(err("signature", format!("no element has ID {element_id}")));
    };
    let insert_at = issuer_end(text.as_str(), target);
    let (digest_uri, hash) = crate::xmlsign::digest_for(method);
    if xmlprovider::signature_provider(method) == Some(Provider::Standard) {
        // bergshamra fills the template's DigestValue and SignatureValue.
        let mut template = text.as_str().to_string();
        template.insert_str(insert_at, &signature_xml(element_id, method, digest_uri, "", cert_der).replacen("@@SIG@@", "", 1));
        return xmlprovider::sign_template(&template, key).map_err(|e| err("signature", format!("the message could not be signed: {e}")));
    }
    // An `Iya` row (cryptotable.rs): this crate canonicalizes and signs.
    let reference = canonicalize(target, Algorithm::Exclusive, &[], None);
    let digest = b64_standard(&hash.digest(&reference));
    let signature = signature_xml(element_id, method, digest_uri, &digest, cert_der);
    let mut with_sig = text.as_str().to_string();
    with_sig.insert_str(insert_at, &signature);
    let text2 = DocumentText::decode(with_sig.as_bytes()).map_err(|e| err("xml", format!("the message to sign is not well-formed XML: {e}")))?;
    let doc2 = text2.parse().map_err(|e| err("xml", format!("the message to sign is not well-formed XML: {e}")))?;
    let signed_info = find_signed_info(&doc2, element_id).ok_or_else(|| err("signature", "the message could not be signed"))?;
    let signed_bytes = canonicalize(signed_info, Algorithm::Exclusive, &[], None);
    let sig = crate::xmlsign::sign(key, method, &signed_bytes).map_err(|e| err("signature", format!("the message could not be signed: {e}")))?;
    let b64 = b64_standard(&sig);
    Ok(with_sig.replacen("@@SIG@@", &b64, 1))
}

fn find_signed_info<'a, 'b>(doc: &'a Document<'b>, element_id: &str) -> Option<Node<'a, 'b>> {
    let want = format!("#{element_id}");
    for node in doc.descendants() {
        if !same(node, NS_DSIG, "Reference") {
            continue;
        }
        if node.attribute("URI") != Some(want.as_str()) {
            continue;
        }
        let mut parent = node.parent();
        while let Some(current) = parent {
            if same(current, NS_DSIG, "SignedInfo") {
                return Some(current);
            }
            parent = current.parent();
        }
    }
    None
}

fn issuer_end(text: &str, target: Node<'_, '_>) -> usize {
    for child in target.children() {
        if same(child, NS_SAML, "Issuer") {
            return child.range().end;
        }
    }
    let start = target.range().start;
    text[start..].find('>').map(|i| start + i + 1).unwrap_or(start)
}

fn signature_xml(element_id: &str, method: &str, digest_uri: &str, digest: &str, cert_der: &[u8]) -> String {
    let body = pem_body(&certificate_pem(cert_der));
    format!(
        "<ds:Signature xmlns:ds=\"{NS_DSIG}\"><ds:SignedInfo xmlns:ds=\"{NS_DSIG}\"><ds:CanonicalizationMethod Algorithm=\"{EXC_C14N}\"/><ds:SignatureMethod Algorithm=\"{method}\"/><ds:Reference URI=\"#{id}\"><ds:Transforms><ds:Transform Algorithm=\"{ENVELOPED}\"/><ds:Transform Algorithm=\"{EXC_C14N}\"/></ds:Transforms><ds:DigestMethod Algorithm=\"{digest_uri}\"/><ds:DigestValue>{digest}</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>@@SIG@@</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{body}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>",
        id = escape_xml(element_id),
    )
}

