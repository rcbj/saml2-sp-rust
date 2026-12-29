// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! The algorithm table: the one place a cryptographic provider is chosen.
//!
//! Every JWS `alg`, XML SignatureMethod, DigestMethod, key transport and
//! content encryption URI this library accepts or produces has one row. A
//! `Standard` row is done by a maintained library: josekit 0.11.1 (JOSE,
//! RustCrypto backends) or bergshamra 0.12.3 (XML Signature and XML
//! Encryption, RustCrypto provider). An `Iya` row is done by this crate's own
//! code, kept because no released version of those libraries supports it
//! yet; its `until` names what is missing, so that moving it is a checklist
//! item: change `Iya` to `Standard` here, run the interoperability vectors
//! (`src/sig_interop_test.rs`, `src/outbound_test.rs`), and delete the code
//! the row no longer reaches.
//!
//! What an algorithm is ALLOWED to do (the allow-lists, key sizes, the
//! refusals) is not decided here: the wrapper above both providers
//! (`jws.rs`, `canon.rs`, `bindings.rs`, `encryption.rs`) decides it, the
//! same for either provider.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A JWS `alg` on a Security Event Token.
    Jws,
    /// An XML SignatureMethod URI, verified (assertions, Responses,
    /// ArtifactResponses, HTTP-Redirect query signatures) or signed.
    XmlSignature,
    /// An XML DigestMethod URI in a signature Reference.
    XmlDigest,
    /// An XML Encryption key transport or key agreement URI.
    XmlKeyTransport,
    /// An XML Encryption content encryption URI.
    XmlContent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Provider {
    /// josekit (JOSE) or bergshamra (XML).
    Standard,
    /// This crate's own code (`sigalg.rs`, `sigsign.rs`, `encryption.rs`).
    Iya,
}

#[derive(Clone, Copy, Debug)]
pub struct Row {
    pub kind: Kind,
    pub id: &'static str,
    pub provider: Provider,
    /// For an `Iya` row: what the standard library lacks, and the release
    /// expected to add it. Empty for a `Standard` row.
    pub until: &'static str,
}

const fn std_row(kind: Kind, id: &'static str) -> Row {
    Row { kind, id, provider: Provider::Standard, until: "" }
}

const fn iya_row(kind: Kind, id: &'static str, until: &'static str) -> Row {
    Row { kind, id, provider: Provider::Iya, until }
}

const JOSE_PQ: &str = "josekit 0.11.1 has no post-quantum JWS; expected in a josekit release after ML-DSA/SLH-DSA JOSE support lands";
const JOSE_COMPOSITE: &str = "josekit 0.11.1 has no composite ML-DSA JWS (draft-ietf-jose-pq-composite-sigs); expected once the draft is an RFC";
const JOSE_ED25519: &str = "josekit 0.11.1 accepts only the EdDSA name, not RFC 9864's Ed25519; expected in a josekit release with RFC 9864";
const XML_SHAKE: &str = "bergshamra 0.12.3 has no SLH-DSA-SHAKE XML method; expected in a bergshamra release with the SHAKE SLH-DSA URIs";
const XML_MLKEM: &str = "bergshamra 0.12.3 has no ML-KEM key transport (draft-eastlake-rfc9231bis-xmlsec-uris ml-kem-* with HKDF); expected once bergshamra adds ML-KEM to XML Encryption";

pub const TABLE: &[Row] = &[
    std_row(Kind::Jws, "RS256"),
    std_row(Kind::Jws, "RS384"),
    std_row(Kind::Jws, "RS512"),
    std_row(Kind::Jws, "PS256"),
    std_row(Kind::Jws, "PS384"),
    std_row(Kind::Jws, "PS512"),
    std_row(Kind::Jws, "ES256"),
    std_row(Kind::Jws, "ES384"),
    std_row(Kind::Jws, "ES512"),
    std_row(Kind::Jws, "ES256K"),
    std_row(Kind::Jws, "EdDSA"),
    iya_row(Kind::Jws, "Ed25519", JOSE_ED25519),
    iya_row(Kind::Jws, "ML-DSA-44", JOSE_PQ),
    iya_row(Kind::Jws, "ML-DSA-65", JOSE_PQ),
    iya_row(Kind::Jws, "ML-DSA-87", JOSE_PQ),
    iya_row(Kind::Jws, "SLH-DSA-SHA2-128s", JOSE_PQ),
    iya_row(Kind::Jws, "SLH-DSA-SHAKE-128s", JOSE_PQ),
    iya_row(Kind::Jws, "ML-DSA-44-ES256", JOSE_COMPOSITE),
    iya_row(Kind::Jws, "ML-DSA-65-ES256", JOSE_COMPOSITE),
    iya_row(Kind::Jws, "ML-DSA-65-ES384", JOSE_COMPOSITE),
    iya_row(Kind::Jws, "ML-DSA-87-ES384", JOSE_COMPOSITE),
    iya_row(Kind::Jws, "ML-DSA-44-Ed25519", JOSE_COMPOSITE),
    iya_row(Kind::Jws, "ML-DSA-65-Ed25519", JOSE_COMPOSITE),
    iya_row(Kind::Jws, "ML-DSA-87-Ed448", JOSE_COMPOSITE),
    std_row(Kind::XmlSignature, "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"),
    std_row(Kind::XmlSignature, "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384"),
    std_row(Kind::XmlSignature, "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"),
    std_row(Kind::XmlSignature, "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"),
    std_row(Kind::XmlSignature, "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384"),
    std_row(Kind::XmlSignature, "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512"),
    std_row(Kind::XmlSignature, "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44"),
    std_row(Kind::XmlSignature, "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65"),
    std_row(Kind::XmlSignature, "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87"),
    std_row(Kind::XmlSignature, "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s"),
    iya_row(Kind::XmlSignature, "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-128s", XML_SHAKE),
    std_row(Kind::XmlDigest, "http://www.w3.org/2001/04/xmlenc#sha256"),
    std_row(Kind::XmlDigest, "http://www.w3.org/2001/04/xmldsig-more#sha384"),
    std_row(Kind::XmlDigest, "http://www.w3.org/2001/04/xmlenc#sha512"),
    std_row(Kind::XmlKeyTransport, "http://www.w3.org/2009/xmlenc11#rsa-oaep"),
    std_row(Kind::XmlKeyTransport, "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"),
    std_row(Kind::XmlKeyTransport, "http://www.w3.org/2009/xmlenc11#ECDH-ES"),
    iya_row(Kind::XmlKeyTransport, "http://www.w3.org/2026/08/xmldsig-more#ml-kem-512", XML_MLKEM),
    iya_row(Kind::XmlKeyTransport, "http://www.w3.org/2026/08/xmldsig-more#ml-kem-768", XML_MLKEM),
    iya_row(Kind::XmlKeyTransport, "http://www.w3.org/2026/08/xmldsig-more#ml-kem-1024", XML_MLKEM),
    std_row(Kind::XmlContent, "http://www.w3.org/2009/xmlenc11#aes128-gcm"),
    std_row(Kind::XmlContent, "http://www.w3.org/2009/xmlenc11#aes192-gcm"),
    std_row(Kind::XmlContent, "http://www.w3.org/2009/xmlenc11#aes256-gcm"),
    std_row(Kind::XmlContent, "http://www.w3.org/2001/04/xmlenc#aes128-cbc"),
    std_row(Kind::XmlContent, "http://www.w3.org/2001/04/xmlenc#aes192-cbc"),
    std_row(Kind::XmlContent, "http://www.w3.org/2001/04/xmlenc#aes256-cbc"),
];

/// The row of an algorithm, `None` when this library does not know it (the
/// wrapper refuses it before any provider is asked).
pub fn row(kind: Kind, id: &str) -> Option<&'static Row> {
    TABLE.iter().find(|row| row.kind == kind && row.id == id)
}

/// The provider of an algorithm.
pub fn provider(kind: Kind, id: &str) -> Option<Provider> {
    row(kind, id).map(|row| row.provider)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The migration checklist: every row still on this crate's own code,
    /// with what the standard library lacks. Moving one is: flip the row,
    /// run the vectors, delete the code it no longer reaches.
    #[test]
    fn every_iya_row_names_what_the_standard_library_lacks() {
        for row in TABLE {
            match row.provider {
                Provider::Iya => assert!(!row.until.is_empty(), "{} has no `until`", row.id),
                Provider::Standard => assert!(row.until.is_empty(), "{} is standard and still has an `until`", row.id),
            }
        }
        let iya: Vec<&str> = TABLE.iter().filter(|row| row.provider == Provider::Iya).map(|row| row.id).collect();
        assert_eq!(iya.len(), 17, "{iya:?}");
    }

    #[test]
    fn no_algorithm_has_two_rows() {
        for (i, a) in TABLE.iter().enumerate() {
            for b in &TABLE[i + 1..] {
                assert!(!(a.kind == b.kind && a.id == b.id), "{} twice", a.id);
            }
        }
    }

    #[test]
    fn every_accepted_algorithm_has_a_row() {
        for alg in crate::JWS_ALGORITHMS {
            assert!(row(Kind::Jws, alg).is_some(), "{alg}");
        }
        for uri in crate::XML_METHODS {
            assert!(row(Kind::XmlSignature, uri).is_some(), "{uri}");
        }
        for (_, uri) in crate::SIGNING_METHODS {
            assert!(row(Kind::XmlSignature, uri).is_some(), "{uri}");
        }
        for uri in crate::KEY_METHODS {
            assert!(row(Kind::XmlKeyTransport, uri).is_some(), "{uri}");
        }
        for uri in crate::GCM_CIPHERS.iter().chain(crate::CBC_CIPHERS) {
            assert!(row(Kind::XmlContent, uri).is_some(), "{uri}");
        }
    }
}
