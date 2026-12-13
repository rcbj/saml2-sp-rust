// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

use std::collections::HashMap;

use crate::canon::parse_tree;
use crate::config::Config;
use crate::error::{err, SamlError};
use crate::keys::{load_certificate_der, pem_body, certificate_pem};
use crate::xml::{
    descendants, escape_xml, kids, Elem, BINDING_ARTIFACT, BINDING_POST, BINDING_REDIRECT, BINDING_SOAP, NS_DSIG, NS_MD,
    NS_SAMLP,
};

/// The content ciphers listed under the encryption key (iya-sts ignores
/// `md:EncryptionMethod`; they tell other identity providers what is taken).
const CONTENT_METHODS: &[&str] = &["http://www.w3.org/2009/xmlenc11#aes256-gcm", "http://www.w3.org/2009/xmlenc11#aes128-gcm"];

/// The key transport listed for each decryption key type.
fn key_methods(key: &crate::encryption::DecryptionKey) -> Vec<&'static str> {
    use crate::encryption::DecryptionKey;
    match key {
        DecryptionKey::Rsa(_) => vec!["http://www.w3.org/2009/xmlenc11#rsa-oaep", "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"],
        DecryptionKey::Ec(_) => vec!["http://www.w3.org/2009/xmlenc11#ECDH-ES"],
        DecryptionKey::MlKem { level: 512, .. } => vec![crate::encryption::ML_KEM_512],
        DecryptionKey::MlKem { level: 768, .. } => vec![crate::encryption::ML_KEM_768],
        DecryptionKey::MlKem { .. } => vec![crate::encryption::ML_KEM_1024],
    }
}

/// The identity provider material this service provider needs.
pub struct IdpMetadata {
    pub entity_id: String,
    pub sso: HashMap<String, String>,
    pub artifact_resolution_services: HashMap<i32, String>,
    pub(crate) first_ars: String,
    pub certs: Vec<Vec<u8>>,
    pub want_authn_requests_signed: bool,
}

fn certificates_of(role: &Elem, use_name: &str) -> Result<Vec<Vec<u8>>, SamlError> {
    let mut out = Vec::new();
    for descriptor in kids(role, NS_MD, "KeyDescriptor") {
        let declared = descriptor.attr_or("use");
        if !declared.is_empty() && declared != use_name {
            continue;
        }
        for data in descendants(descriptor, NS_DSIG, "X509Data") {
            let first = kids(data, NS_DSIG, "X509Certificate");
            if first.is_empty() {
                continue;
            }
            let pem = to_pem(first[0].text.trim());
            let der = load_certificate_der(&pem).map_err(|e| err("metadata", format!("a {use_name} certificate in the identity provider's metadata cannot be read: {}", e.message)))?;
            if crate::xmlsigalg::XmlKey::from_certificate(&der).is_none() {
                return Err(err("metadata", format!("a {use_name} certificate in the identity provider's metadata cannot be read: its key is not RSA, EC P-256/P-384/P-521, ML-DSA or SLH-DSA")));
            }
            out.push(der);
        }
    }
    Ok(out)
}

fn to_pem(b64: &str) -> String {
    let b64: String = b64.split_whitespace().collect();
    let mut lines = Vec::new();
    let bytes = b64.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let j = (i + 64).min(bytes.len());
        lines.push(std::str::from_utf8(&bytes[i..j]).unwrap_or("").to_string());
        i = j;
    }
    format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", lines.join("\n"))
}

pub(crate) fn read_idp_metadata_filtered(xml: &str, entity_id: &str) -> Result<IdpMetadata, SamlError> {
    let root = parse_tree(xml, "the identity provider metadata")?;
    let entity = if root.ns == NS_MD && root.name == "EntityDescriptor" {
        root
    } else if root.ns == NS_MD && root.name == "EntitiesDescriptor" {
        let all: Vec<&Elem> = descendants(&root, NS_MD, "EntityDescriptor").into_iter()
            .filter(|e| !descendants(e, NS_MD, "IDPSSODescriptor").is_empty()).collect();
        let chosen = if !entity_id.is_empty() {
            all.iter().find(|e| e.attr_or("entityID") == entity_id).copied()
        } else if all.len() == 1 {
            Some(all[0])
        } else {
            None
        };
        let Some(chosen) = chosen else {
            if !entity_id.is_empty() {
                return Err(err("metadata", format!("the metadata aggregate has no identity provider {entity_id}")));
            }
            return Err(err("metadata", format!("the metadata aggregate holds {} identity providers; name one with idpEntityId", all.len())));
        };
        chosen.clone()
    } else {
        return Err(err("metadata", "the identity provider metadata is not an EntityDescriptor"));
    };
    let identifier = entity.attr_or("entityID").to_string();
    if identifier.is_empty() {
        return Err(err("metadata", "the identity provider metadata has no entityID"));
    }
    if !entity_id.is_empty() && identifier != entity_id {
        return Err(err("metadata", format!("the metadata describes {identifier}, not {entity_id}")));
    }
    let roles = kids(&entity, NS_MD, "IDPSSODescriptor");
    if roles.is_empty() {
        return Err(err("metadata", format!("{identifier}'s metadata has no IDPSSODescriptor")));
    }
    let role = roles[0];
    let mut sso = HashMap::new();
    for item in kids(role, NS_MD, "SingleSignOnService") {
        let location = item.attr_or("Location");
        if location.is_empty() {
            continue;
        }
        let binding = item.attr_or("Binding");
        if binding == BINDING_REDIRECT && !sso.contains_key("redirect") {
            sso.insert("redirect".to_string(), location.to_string());
        }
        if binding == BINDING_POST && !sso.contains_key("post") {
            sso.insert("post".to_string(), location.to_string());
        }
    }
    let mut services = HashMap::new();
    let mut first = String::new();
    for ars in kids(role, NS_MD, "ArtifactResolutionService") {
        let location = ars.attr_or("Location");
        if ars.attr_or("Binding") == BINDING_SOAP && !location.is_empty() {
            let index = ars.attr_or("index").parse::<i32>().unwrap_or(0);
            if !services.contains_key(&index) {
                services.insert(index, location.to_string());
                if first.is_empty() {
                    first = location.to_string();
                }
            }
        }
    }
    let signing = certificates_of(role, "signing")?;
    if signing.is_empty() {
        return Err(err("metadata", format!("{identifier}'s metadata names no signing certificate")));
    }
    if !sso.contains_key("redirect") && !sso.contains_key("post") {
        return Err(err("metadata", format!("{identifier}'s metadata has no HTTP-Redirect or HTTP-POST SingleSignOnService")));
    }
    Ok(IdpMetadata {
        entity_id: identifier,
        sso,
        artifact_resolution_services: services,
        first_ars: first,
        certs: signing,
        want_authn_requests_signed: role.attr_or("WantAuthnRequestsSigned") == "true",
    })
}

/// Reads an identity provider's metadata document.
pub fn read_idp_metadata(xml: &str) -> Result<IdpMetadata, SamlError> {
    read_idp_metadata_filtered(xml, "")
}

/// This service provider's metadata, without contacting the identity provider.
pub fn metadata_document(cfg: &Config) -> String {
    // The encryption KeyDescriptor carries the decryption key's certificate
    // (the encryption certificate, else the signing certificate when the
    // signing key is RSA). An EC key is left out: iya-sts refuses SP metadata
    // with an EC encryption key until rcbj/iya-sts#2710 (register it as the
    // application's samlEncryptionCertificate instead, which works). An
    // ML-DSA or SLH-DSA signing key cannot decrypt, so without an
    // encryption key there is no encryption KeyDescriptor.
    let encryption = cfg.decryption_keys.first().filter(|k| !matches!(k, crate::encryption::DecryptionKey::Ec(_))).map(|key| {
        let cert = cfg.encryption_certificate_der.as_deref().unwrap_or(&cfg.certificate_der);
        let mut methods: Vec<&str> = CONTENT_METHODS.to_vec();
        methods.extend(key_methods(key));
        (cert.to_vec(), methods)
    });
    write_sp_metadata(&cfg.entity_id, &cfg.acs_url, &cfg.certificate_der, encryption, cfg.want_assertions_signed, &cfg.name_id_format)
}

fn write_sp_metadata(entity_id: &str, acs_url: &str, cert: &[u8], encryption: Option<(Vec<u8>, Vec<&str>)>, want_assertions_signed: bool, name_id_format: &str) -> String {
    let key_info = |der: &[u8]| {
        let body = pem_body(&certificate_pem(der));
        format!("<ds:KeyInfo><ds:X509Data><ds:X509Certificate>{body}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>")
    };
    let key = |use_name: &str| {
        if use_name == "signing" {
            return format!("    <md:KeyDescriptor use=\"signing\">\n      {}\n    </md:KeyDescriptor>", key_info(cert));
        }
        match &encryption {
            Some((der, methods)) => {
                let extra: String = methods.iter().map(|m| format!("\n      <md:EncryptionMethod Algorithm=\"{m}\"/>")).collect();
                format!("\n    <md:KeyDescriptor use=\"encryption\">\n      {}{extra}\n    </md:KeyDescriptor>", key_info(der))
            }
            None => String::new(),
        }
    };
    let name_id = if name_id_format.is_empty() {
        String::new()
    } else {
        format!("\n    <md:NameIDFormat>{}</md:NameIDFormat>", escape_xml(name_id_format))
    };
    let want = if want_assertions_signed { "true" } else { "false" };
    let acs = escape_xml(acs_url);
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<md:EntityDescriptor xmlns:md=\"{NS_MD}\" xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" entityID=\"{}\">\n  <md:SPSSODescriptor protocolSupportEnumeration=\"{NS_SAMLP}\" AuthnRequestsSigned=\"true\" WantAssertionsSigned=\"{want}\">\n{}{}{}\n    <md:AssertionConsumerService Binding=\"{BINDING_POST}\" Location=\"{acs}\" index=\"0\" isDefault=\"true\"/>\n    <md:AssertionConsumerService Binding=\"{BINDING_REDIRECT}\" Location=\"{acs}\" index=\"1\"/>\n    <md:AssertionConsumerService Binding=\"{BINDING_ARTIFACT}\" Location=\"{acs}\" index=\"2\"/>\n  </md:SPSSODescriptor>\n</md:EntityDescriptor>\n",
        escape_xml(entity_id),
        key("signing"),
        key("encryption"),
        name_id
    )
}

