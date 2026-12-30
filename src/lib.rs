// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! SAML 2.0 service provider and Shared Signals poll receiver.

mod artifact;
mod bindings;
mod canon;
mod certgen;
mod clock;
mod config;
mod cryptotable;
mod encryption;
mod error;
mod events;
mod http;
mod http_url;
mod joseprovider;
mod jws;
mod keys;
mod metadata;
#[cfg(feature = "pep")]
pub mod pep;
mod provider;
mod receiver;
mod replay;
mod response;
mod session;
mod tlsprovider;
mod sigalg;
mod sigsign;
pub mod token_cache;
mod xml;
mod xmlprovider;
mod xmlsigalg;
mod xmlsign;

pub use bindings::post_form_html;
pub use config::{resolve_config, Config};
pub use error::{SamlError, SamlStatus};
pub use events::{caep_events, default_ending_events, default_events_requested, event, risc_events, subject_of};
pub use http::TlsOptions;
pub use jws::{verify_compact_jws, JWS_ALGORITHMS};
pub use xmlsigalg::XML_METHODS;
pub use keys::{create_encryption_key_pair, create_self_signed_key_pair, create_self_signed_key_pair_for, create_signing_key_pair, service_provider_subject, CertificateSubject, GeneratedKeyPair, KeyMaterial, SIGNING_KEY_TYPES};
pub use encryption::{DecryptionKey, CBC_CIPHERS, DECRYPT_FAILED, GCM_CIPHERS, KEY_METHODS};
pub use sigsign::SigningKey;
pub use xmlsign::SIGNING_METHODS;
pub use metadata::{metadata_document, read_idp_metadata, IdpMetadata};
pub use provider::{AcsBody, LoginOptions, LoginRequest, ServiceProvider};
pub use receiver::{ssf_add_subjects, Logger, ReceiverOptions, SignalEvent, SignalsReceiver};
pub use replay::MemoryReplayCache;
pub use response::{SamlLogin, USERNAME_ATTRIBUTES};
pub use session::{tracked_from, MemorySessionIndex, SessionRecord, DEFAULT_SUBJECT_ATTRIBUTE};

#[cfg(test)]
mod support;
#[cfg(test)]
mod sig_interop_test;
#[cfg(test)]
mod redirect_sigalg_test;
#[cfg(test)]
mod sp_test;
#[cfg(test)]
mod outbound_test;
#[cfg(test)]
mod ssf_test;
#[cfg(test)]
mod concurrency_test;
#[cfg(test)]
mod provider_concurrency_test;
#[cfg(test)]
mod plain_http_test;
#[cfg(test)]
mod configure_test;
#[cfg(test)]
mod trust_chain_test;
#[cfg(all(test, feature = "pep"))]
mod pep_test;
#[cfg(all(test, feature = "local"))]
mod authzen_test;
#[cfg(test)]
mod x509_strictness_test;
