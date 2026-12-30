// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

use serde_json::{json, Value};

use crate::replay::now_ms;
use crate::token_cache::SealedIndex;
use crate::response::SamlLogin;

/// The SAML attribute a Shared Signals subject is taken from when none is named.
pub const DEFAULT_SUBJECT_ATTRIBUTE: &str = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier";

const MAIL: &[&str] = &[
    "urn:oid:0.9.2342.19200300.100.1.3",
    "mail",
    "email",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
];
const EMAIL_NAMEID: &str = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";

/// One local session the receiver can end.
#[derive(Clone)]
pub struct SessionRecord {
    pub local_id: String,
    pub person: String,
    pub email: String,
    pub idp_session: String,
    pub expires_at_ms: Option<i64>,
}

/// The local session id (the application's session handle) is redacted.
impl std::fmt::Debug for SessionRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionRecord")
            .field("local_id", &crate::token_cache::redact(&self.local_id))
            .field("person", &self.person)
            .field("email", &self.email)
            .field("idp_session", &self.idp_session)
            .field("expires_at_ms", &self.expires_at_ms)
            .finish()
    }
}

impl SessionRecord {
    fn to_value(&self) -> Value {
        json!({"local_id": self.local_id, "person": self.person, "email": self.email, "idp_session": self.idp_session, "expires_at_ms": self.expires_at_ms})
    }

    fn from_value(value: &Value) -> Option<Self> {
        let text = |name: &str| value.get(name).and_then(Value::as_str).unwrap_or("").to_string();
        Some(Self {
            local_id: value.get("local_id")?.as_str()?.to_string(),
            person: text("person"),
            email: text("email"),
            idp_session: text("idp_session"),
            expires_at_ms: value.get("expires_at_ms").and_then(Value::as_i64),
        })
    }

    fn live(&self, now: i64) -> bool {
        self.expires_at_ms.map_or(true, |t| t > now)
    }
}

/// Which local sessions belong to which person, SEALED (#87): every record
/// is AES-256-GCM under a key generated for the index and held only in
/// memory, and records are found by HMACs of the local id, person, email
/// and IdP session, never by the values themselves. Bounded: past
/// `max_entries` the oldest-written record goes.
pub struct MemorySessionIndex {
    sealed: SealedIndex,
}

impl std::fmt::Debug for MemorySessionIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemorySessionIndex").field("entries", &self.len()).finish()
    }
}

impl MemorySessionIndex {
    pub fn new(max_entries: usize) -> Self {
        Self { sealed: SealedIndex::new("saml2-sp/sessions", if max_entries == 0 { 100_000 } else { max_entries }) }
    }

    pub fn add(&self, mut session: SessionRecord) {
        if !session.email.is_empty() {
            session.email = session.email.to_ascii_lowercase();
        }
        let facets = [("person", session.person.as_str()), ("email", session.email.as_str()), ("idp_session", session.idp_session.as_str())];
        // The expiry lets the bound remove an expired session first.
        self.sealed.put_until(&session.local_id, &session.to_value(), &facets, session.expires_at_ms.filter(|at| *at > 0).map(|at| at as u64));
    }

    pub fn remove(&self, local_id: &str) {
        self.sealed.remove(local_id);
    }

    /// Removes `local_id` and answers its record, if it was tracked.
    pub fn take(&self, local_id: &str) -> Option<SessionRecord> {
        self.sealed.take(local_id).as_ref().and_then(SessionRecord::from_value)
    }

    /// Whether `local_id` is tracked and has not expired.
    pub fn contains(&self, local_id: &str) -> bool {
        self.get(local_id).is_some()
    }

    /// The record for `local_id`, if it is tracked and has not expired.
    pub fn get(&self, local_id: &str) -> Option<SessionRecord> {
        self.sealed.get(local_id).as_ref().and_then(SessionRecord::from_value).filter(|s| s.live(now_ms()))
    }

    /// The number of tracked records, expired ones included until a lookup
    /// or an insert drops them.
    pub fn len(&self) -> usize {
        self.sealed.len()
    }

    /// Whether nothing is tracked.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// When `local_id` was first tracked (its sign-in), if it is.
    pub fn created_at_ms(&self, local_id: &str) -> Option<u64> {
        self.sealed.created_at_ms(local_id)
    }

    /// The marker of `local_id`'s last write (every track changes it).
    pub fn marker(&self, local_id: &str) -> Option<String> {
        self.sealed.marker(local_id)
    }

    /// Takes `local_id` only while it still carries `marker`: atomic
    /// against a track landing at any moment before the delete.
    pub fn take_if_marker(&self, local_id: &str, marker: &str) -> Option<SessionRecord> {
        self.sealed.take_if_marker(local_id, marker).as_ref().and_then(SessionRecord::from_value)
    }

    pub fn by_person(&self, person: &str) -> Vec<String> {
        self.find("person", person)
    }

    pub fn by_email(&self, email: &str) -> Vec<String> {
        self.find("email", &email.to_ascii_lowercase())
    }

    pub fn by_idp_session(&self, idp_session: &str) -> Vec<String> {
        self.find("idp_session", idp_session)
    }

    /// The live records of a facet, in the order they were indexed; an
    /// expired one found on the way is dropped.
    fn find(&self, kind: &str, value: &str) -> Vec<String> {
        let now = now_ms();
        let mut out = Vec::new();
        for record in self.sealed.find(kind, value).iter().filter_map(SessionRecord::from_value) {
            if record.live(now) {
                out.push(record.local_id);
            } else {
                self.sealed.remove(&record.local_id);
            }
        }
        out
    }

    /// Every stored text, for a test that looks at what is held.
    pub fn sealed_entries(&self) -> Vec<String> {
        self.sealed.raw()
    }
}

/// Whether `record` is the one `tracked_from` made for `login`: the same IdP
/// session and the same email address, and a person that is the first value
/// of one of the login's attributes (the subject attribute is the receiver's
/// choice, so any attribute may hold it; a login without it has no person).
pub(crate) fn record_is_for(record: &SessionRecord, login: &SamlLogin) -> bool {
    let fresh = tracked_from(&record.local_id, login, DEFAULT_SUBJECT_ATTRIBUTE, None);
    if record.idp_session != fresh.idp_session || record.email != fresh.email.to_ascii_lowercase() {
        return false;
    }
    record.person.is_empty() || login.attributes.values().any(|values| values.first() == Some(&record.person))
}

/// The index record for a SAML login.
pub fn tracked_from(local_id: &str, login: &SamlLogin, subject_attribute: &str, expires_at_ms: Option<i64>) -> SessionRecord {
    let attribute = if subject_attribute.is_empty() { DEFAULT_SUBJECT_ATTRIBUTE } else { subject_attribute };
    let person = login.attributes.get(attribute).and_then(|v| v.first()).cloned().unwrap_or_default();
    let mut email = String::new();
    for name in MAIL {
        if let Some(value) = login.attributes.get(*name).and_then(|v| v.first()) {
            if !value.is_empty() {
                email = value.clone();
                break;
            }
        }
    }
    if email.is_empty() && login.name_id_format == EMAIL_NAMEID {
        email = login.name_id.clone();
    }
    let when = expires_at_ms.or(login.session_not_on_or_after_ms);
    SessionRecord {
        local_id: local_id.to_string(),
        person,
        email,
        idp_session: login.session_index.clone(),
        expires_at_ms: when,
    }
}
