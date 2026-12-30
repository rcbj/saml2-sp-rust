// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! The embedded PEP wired into the service provider (#40): the `pep` section
//! and its defaults, the key refusal, the `SamlLogin` adapter, `decide` and
//! `decide_session` against a stub PDP, and the `pep-policies-changed` event
//! handed over by `SignalsReceiver`. The PEP's own behaviour (the
//! credential, both modes, the engine) is iya-pep's suite.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Map, Value};

use super::support::*;
use crate::pep::{subject_of, Access, Decision, POLICIES_CHANGED_EVENT};
use crate::session::{MemorySessionIndex, SessionRecord};
use crate::ssf_test::start_transmitter;
use crate::{ReceiverOptions, SamlLogin, ServiceProvider, SignalsReceiver};

/// A stub PDP at `<url>/realm/r1`: the token endpoint, register, heartbeat,
/// the catalogue, the policy pull and the AuthZEN evaluation. `decisions`
/// are answered in order, then Permit.
struct Pdp {
    _server: TestServer,
    url: String,
    seen: Arc<Mutex<Vec<(String, Value)>>>,
    decisions: Arc<Mutex<Vec<bool>>>,
    /// `local`: whether the policy pull answers.
    policies_up: Arc<AtomicBool>,
}

impl Pdp {
    fn count(&self, path: &str) -> usize {
        self.seen.lock().unwrap().iter().filter(|(p, _)| p == path).count()
    }

    fn bodies(&self, path: &str) -> Vec<Value> {
        self.seen.lock().unwrap().iter().filter(|(p, _)| p == path).map(|(_, b)| b.clone()).collect()
    }
}

/// Permits `read`, and nothing else.
const READ_ONLY: &str = r#"<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicyId="orders" Version="1.0" RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit"><Target/><Rule RuleId="read" Effect="Permit"><Target><AnyOf><AllOf><Match MatchId="urn:oasis:names:tc:xacml:1.0:function:string-equal"><AttributeValue DataType="http://www.w3.org/2001/XMLSchema#string">read</AttributeValue><AttributeDesignator Category="urn:oasis:names:tc:xacml:3.0:attribute-category:action" AttributeId="urn:oasis:names:tc:xacml:1.0:action:action-id" DataType="http://www.w3.org/2001/XMLSchema#string" MustBePresent="false"/></Match></AllOf></AnyOf></Target></Rule></Policy>"#;

fn start_pdp() -> Pdp {
    let seen: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
    let decisions: Arc<Mutex<Vec<bool>>> = Arc::new(Mutex::new(Vec::new()));
    let policies_up = Arc::new(AtomicBool::new(true));
    let (log, queue, up) = (seen.clone(), decisions.clone(), policies_up.clone());
    let server = serve(Arc::new(move |req| {
        let path = req.path.trim_start_matches("/realm/r1").to_string();
        log.lock().unwrap().push((path.clone(), serde_json::from_slice(&req.body).unwrap_or(Value::Null)));
        let write = |status: u16, value: Value| (status, "application/json", serde_json::to_vec(&value).unwrap_or_default());
        if path != "/oauth2/token" && !req.headers.get("authorization").is_some_and(|a| a.starts_with("DPoP ")) {
            return write(401, json!({"error": "invalid_token"}));
        }
        match path.as_str() {
            "/oauth2/token" => write(200, json!({"access_token": "pep-token", "token_type": "DPoP", "expires_in": 300})),
            "/xacml/pep/register" => write(201, json!({"registered": true})),
            "/xacml/pep/heartbeat" => write(200, json!({"acknowledged": true, "current": true})),
            "/xacml/pep/authzen-catalogue" => write(
                200,
                json!({"syncToken": "c1", "realm": "r1", "rows": [
                    {"object": "subject", "property": "acr", "attributeId": "urn:example:acr"},
                    {"object": "subject", "property": "mail", "attributeId": "urn:example:mail"}
                ], "settings": {"obligationsProfile": false}}),
            ),
            "/xacml/pep/policies" if up.load(Ordering::SeqCst) => write(200, json!({"syncToken": "p1", "root": "orders", "policies": [{
                "name": "orders", "policyId": "orders", "kind": "Policy", "version": "1.0", "isRoot": true, "description": "",
                "combiningAlgId": "urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit", "document": READ_ONLY}], "withheld": [], "note": ""})),
            "/xacml/pep/policies" => write(503, json!({"error": "server_error", "error_description": "not now"})),
            "/admin-api/pep-audit" => write(200, json!({"acknowledged": 0})),
            "/access/v1/evaluation" => {
                let mut queue = queue.lock().unwrap();
                let decision = if queue.is_empty() { true } else { queue.remove(0) };
                write(200, json!({"decision": decision}))
            }
            _ => write(404, json!({"error": "not_found"})),
        }
    }));
    let url = format!("{}/realm/r1", server.url);
    Pdp { _server: server, url, seen, decisions, policies_up }
}

fn key_file(tag: &str, pem: &str) -> String {
    let path = std::env::temp_dir().join(format!("saml2-sp-pep-{tag}-{}.pem", std::process::id()));
    std::fs::write(&path, pem).unwrap();
    path.to_string_lossy().into_owned()
}

/// A fresh EC P-256 key, PKCS #8 PEM: the PEP's own.
fn ec_pem() -> String {
    rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap().serialize_pem()
}

fn pep_section(pdp: &Pdp, tag: &str, extra: Value) -> Value {
    // central by name: these tests ask the stub PDP for each decision, and
    // a section that names no mode is local (iya-pep's default).
    let mut section = json!({"name": "pep-demo", "mode": "central", "assertionKey": key_file(tag, &ec_pem()), "pdpUrl": pdp.url, "heartbeatIntervalMs": 60000});
    for (k, v) in extra.as_object().unwrap() {
        section[k] = v.clone();
    }
    section
}

fn extra(value: Value) -> Map<String, Value> {
    value.as_object().cloned().unwrap()
}

/// The stub identity provider's metadata, under another entityID.
fn metadata_for(entity_id: &str) -> String {
    idp_metadata("").replace(&format!("entityID=\"{IDP_ENTITY}\""), &format!("entityID=\"{entity_id}\""))
}

fn create(over: Value) -> Result<ServiceProvider, crate::SamlError> {
    ServiceProvider::create(&test_config(extra(over), ""), "", None)
}

/// A sign-in as iya-sts writes one: a persistent NameID that is the username,
/// `uid` under the LDAP profile's OID and bare, and the mail address.
fn login() -> SamlLogin {
    let mut attributes = HashMap::new();
    attributes.insert("urn:oid:0.9.2342.19200300.100.1.1".to_string(), vec!["alice".to_string()]);
    attributes.insert("uid".to_string(), vec!["alice".to_string()]);
    attributes.insert("urn:oid:0.9.2342.19200300.100.1.3".to_string(), vec!["alice@example.com".to_string()]);
    attributes.insert("groups".to_string(), vec!["staff".to_string(), "admins".to_string()]);
    let mut friendly = HashMap::new();
    friendly.insert("urn:oid:0.9.2342.19200300.100.1.1".to_string(), "uid".to_string());
    friendly.insert("urn:oid:0.9.2342.19200300.100.1.3".to_string(), "mail".to_string());
    SamlLogin {
        name_id: "_3f9a-transient".into(),
        name_id_format: "urn:oasis:names:tc:SAML:2.0:nameid-format:transient".into(),
        name_qualifier: String::new(),
        sp_name_qualifier: String::new(),
        session_index: "IDP-S1".into(),
        session_not_on_or_after_ms: None,
        authn_instant_ms: 1_700_000_000_123,
        authn_context_class_ref: "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport".into(),
        attributes,
        attribute_friendly_names: friendly,
        issuer: IDP_ENTITY.into(),
        in_response_to: None,
        relay_state: None,
        binding: "post".into(),
        encrypted: false,
        response_id: String::new(),
        assertion_id: String::new(),
    }
}

#[test]
fn a_pep_section_builds_a_started_pep_with_the_librarys_defaults() {
    let pdp = start_pdp();
    // iya-sts's entityID is the realm's issuer: the PDP, realm prefix included.
    let mut section = pep_section(&pdp, "defaults", json!({}));
    section.as_object_mut().unwrap().remove("pdpUrl");
    let sp = create(json!({"idpMetadata": metadata_for(&pdp.url), "pep": section})).unwrap();
    let pep = sp.pep().expect("a PEP");
    assert_eq!(pep.config().pdp_url, pdp.url, "pdpUrl defaults to the identity provider's entityID");
    assert_eq!(pep.config().realm(), "r1");
    assert_eq!(pep.config().application, SP_ENTITY, "application defaults to entityId");
    assert!(!pep.config().signals, "no ssf block, no receiver");
    assert!(pep.config().tls_ca.is_empty());
    assert!(pep.status().running);
    let register = pdp.bodies("/xacml/pep/register");
    assert!(!register.is_empty(), "registered at create");
    assert_eq!(register[0]["kind"], "embedded");
    assert_eq!(register[0]["application"], SP_ENTITY);
    assert!(pep.status().registered);

    // signals follow the receiver: an ssf block, unless signals is false.
    let ssf = json!({"transmitter": "https://sts.test"});
    let on = create(json!({"ssf": ssf, "pep": pep_section(&pdp, "ssf", json!({}))})).unwrap();
    assert!(on.pep().unwrap().config().signals);
    let off = create(json!({"ssf": ssf, "signals": false, "pep": pep_section(&pdp, "nosignals", json!({}))})).unwrap();
    assert!(!off.pep().unwrap().config().signals);
    let named = create(json!({"pep": pep_section(&pdp, "named", json!({"signals": true, "application": "orders"}))})).unwrap();
    assert!(named.pep().unwrap().config().signals, "the section's own value wins");
    assert_eq!(named.pep().unwrap().config().application, "orders");

    // tlsCa is idpCa; a relative assertionKey is read from the configuration's directory.
    let dir = std::env::temp_dir().join(format!("saml2-sp-pep-dir-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("pep-key.pem"), ec_pem()).unwrap();
    let ca = idp_key().certificate_pem.clone();
    let config = test_config(extra(json!({"idpCa": ca, "pep": {"name": "pep-demo", "mode": "central", "assertionKey": "file:pep-key.pem", "pdpUrl": pdp.url, "heartbeatIntervalMs": 60000}})), "");
    let sp = ServiceProvider::create(&config, &dir.to_string_lossy(), None).unwrap();
    assert_eq!(sp.pep().unwrap().config().tls_ca, ca);
    assert_eq!(sp.pep().unwrap().config().assertion_key, dir.join("pep-key.pem").to_string_lossy());

    assert!(create(json!({})).unwrap().pep().is_none(), "no section, no PEP");
    assert!(create(json!({"pep": null})).unwrap().pep().is_none());
}

/// `from_file` reads the `pep` section as `create` does, and the PEP it
/// builds is started: the live run of oidc-caep-risc (its #46) found that
/// library's file reader dropped the section, so this one is held to it too.
#[test]
fn from_file_keeps_the_pep_section() {
    let pdp = start_pdp();
    let dir = std::env::temp_dir().join(format!("saml2-sp-pep-from-file-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("pep-key.pem"), ec_pem()).unwrap();
    let doc = test_config(extra(json!({"pep": {"name": "pep-demo", "mode": "central", "assertionKey": "file:pep-key.pem", "pdpUrl": pdp.url, "heartbeatIntervalMs": 60000}})), "");
    let path = dir.join("saml.json");
    std::fs::write(&path, Value::Object(doc).to_string()).unwrap();
    let sp = ServiceProvider::from_file(&path.to_string_lossy(), None, None).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let pep = sp.pep().expect("the configuration file's pep section built a PEP");
    assert_eq!(pep.config().name, "pep-demo");
    assert_eq!(pep.config().assertion_key, dir.join("pep-key.pem").to_string_lossy(), "relative to the file's directory");
    assert!(pep.status().running);
    assert!(pdp.count("/xacml/pep/register") >= 1, "and started it");
}

#[test]
fn a_bad_section_is_refused_at_create() {
    let pdp = start_pdp();
    for (over, says) in [
        (json!({"pep": "on"}), "pep must be an object"),
        (json!({"pep": pep_section(&pdp, "bad-mode", json!({"mode": "remote"}))}), "pep.mode"),
        (json!({"pep": pep_section(&pdp, "bad-member", json!({"polIntervalMs": 1}))}), "polIntervalMs"),
        (json!({"pep": {"name": "pep-demo", "mode": "central", "pdpUrl": pdp.url}}), "assertionKey"),
        (json!({"pep": {"name": "pep-demo", "mode": "central", "assertionKey": "/nowhere.pem", "pdpUrl": pdp.url}}), "could not be read"),
        // An identity provider that is not iya-sts gives no pdpUrl to default to.
        (json!({"idpMetadata": metadata_for("urn:example:idp"), "pep": {"name": "pep-demo", "mode": "central", "assertionKey": key_file("urn", &ec_pem())}}), "name the service in pep.pdpUrl"),
    ] {
        let err = create(over).err().expect("refused");
        assert_eq!(err.code, "config");
        assert!(err.message.contains(says), "{} / {says}", err.message);
    }
}

#[test]
fn the_pep_key_must_differ_from_the_service_providers_key() {
    let pdp = start_pdp();
    // privateKey signs requests, decrypts assertions and is the receiver's
    // TLS client key: the one key this library holds.
    let same = json!({"name": "pep-demo", "mode": "central", "assertionKey": key_file("same", &sp_key().private_key_pem), "pdpUrl": pdp.url});
    let err = create(json!({"pep": same})).err().expect("refused");
    assert_eq!(err.code, "config");
    assert!(err.message.contains("privateKey"), "{}", err.message);
    assert_eq!(pdp.count("/xacml/pep/register"), 0, "refused before anything is sent");

    // Another RSA key is fine.
    let other = create_self_signed_key_pair_pem();
    let sp = create(json!({"pep": {"name": "pep-demo", "mode": "central", "assertionKey": key_file("other", &other), "pdpUrl": pdp.url}})).unwrap();
    assert!(sp.pep().is_some());
}

fn create_self_signed_key_pair_pem() -> String {
    crate::create_self_signed_key_pair("pep.test", 1, 2048).unwrap().private_key_pem
}

#[test]
fn a_saml_login_becomes_the_peps_subject() {
    let s = subject_of(&login());
    assert_eq!((s.kind.as_str(), s.id.as_str()), ("user", "alice"), "the uid attribute: the username the PIP resolves, not a transient NameID");
    assert_eq!(s.properties["acr"], "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport");
    assert_eq!(s.properties["auth_time"], 1_700_000_000, "AuthnInstant in epoch seconds");
    assert_eq!(s.properties["urn:oid:0.9.2342.19200300.100.1.3"], "alice@example.com");
    assert_eq!(s.properties["mail"], "alice@example.com", "under its FriendlyName too");
    assert_eq!(s.properties["groups"], json!(["staff", "admins"]), "several values are an array");
    assert!(s.properties.get("amr").is_none());

    let mut bare = login();
    bare.attributes.remove("urn:oid:0.9.2342.19200300.100.1.1");
    bare.attributes.remove("uid");
    bare.attributes.insert("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name".into(), vec!["alice-ad".into()]);
    assert_eq!(subject_of(&bare).id, "alice-ad", "the AD FS name claim");
    bare.attributes.remove("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name");
    bare.name_id = "alice-nameid".into();
    assert_eq!(subject_of(&bare).id, "alice-nameid", "the NameID when no attribute names the user");

    let mut named = login();
    named.attributes.insert("preferred_username".into(), vec!["alice-p".into()]);
    assert_eq!(subject_of(&named).id, "alice-p", "preferred_username before uid");
    named.attributes.insert("username".into(), vec![String::new(), "alice-u".into()]);
    assert_eq!(subject_of(&named).id, "alice-u", "a username attribute first, its first non-empty value");
    assert_eq!(named.username(), Some("alice-u"));
    named.attributes.clear();
    assert_eq!(named.username(), None, "no attribute: no username, only the NameID");

    let mut amr = login();
    amr.attributes.insert("amr".into(), vec!["pwd".into()]);
    amr.authn_context_class_ref.clear();
    amr.authn_instant_ms = 0;
    let s = subject_of(&amr);
    assert_eq!(s.properties["amr"], json!(["pwd"]), "always an array");
    assert!(s.properties.get("acr").is_none() && s.properties.get("auth_time").is_none());
}

#[test]
fn decide_asks_the_service_with_the_declared_claims_only() {
    let pdp = start_pdp();
    let sp = create(json!({"pep": pep_section(&pdp, "decide", json!({}))})).unwrap();
    pdp.decisions.lock().unwrap().extend([true, false]);
    assert!(sp.decide(&login(), &Access::new("read", "order", "42")).is_permit());
    assert!(matches!(sp.decide(&login(), &Access::new("delete", "order", "42")), Decision::Deny { .. }));
    let bodies = pdp.bodies("/access/v1/evaluation");
    assert_eq!(bodies.len(), 2);
    let body = &bodies[0];
    assert_eq!(body["subject"]["type"], "user");
    assert_eq!(body["subject"]["id"], "alice");
    assert_eq!(
        body["subject"]["properties"],
        json!({"acr": "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport", "mail": "alice@example.com"}),
        "auth_time, groups and the URN-named attributes are not in the catalogue"
    );
    assert_eq!(body["action"]["name"], "read");
    assert_eq!(body["resource"], json!({"type": "order", "id": "42"}));
    assert_eq!(body["context"]["application"], SP_ENTITY);

    // A session that is not tracked (signed out, expired, or ended by
    // session-revoked) has no subject, and nothing is asked.
    let index = MemorySessionIndex::new(0);
    let before = pdp.count("/access/v1/evaluation");
    let access = Access::new("read", "order", "42");
    assert!(matches!(sp.decide_session(&index, "L1", &login(), &access), Decision::Deny { .. }));
    assert_eq!(pdp.count("/access/v1/evaluation"), before);
    index.add(SessionRecord { local_id: "L1".into(), person: "alice".into(), email: "alice@example.com".into(), idp_session: "IDP-S1".into(), expires_at_ms: None });
    assert!(sp.decide_session(&index, "L1", &login(), &access).is_permit());
    index.remove("L1");
    assert!(matches!(sp.decide_session(&index, "L1", &login(), &access), Decision::Deny { .. }));
    index.add(SessionRecord { local_id: "L2".into(), person: "alice".into(), email: "alice@example.com".into(), idp_session: "IDP-S1".into(), expires_at_ms: Some(1) });
    assert!(matches!(sp.decide_session(&index, "L2", &login(), &access), Decision::Deny { .. }), "expired");
    assert_eq!(pdp.count("/access/v1/evaluation"), before + 1);

    let none = create(json!({})).unwrap();
    assert!(matches!(none.decide(&login(), &access), Decision::Unavailable { .. }), "no section never permits");
}

#[test]
fn the_receiver_asks_for_the_policy_event_and_hands_it_to_the_pep() {
    let pdp = start_pdp();
    let tx = start_transmitter(false);
    // central with a Permit cache: the event clears it.
    let sp = create(json!({"pep": pep_section(&pdp, "event", json!({"permitCacheMs": 30000}))})).unwrap();
    let options = |pep| ReceiverOptions {
        transmitter: tx.url.clone(),
        on_end_sessions: Some(Arc::new(|_: &[String], _: &crate::SignalEvent| Ok(()))),
        poll_interval_ms: 60_000,
        log: Some(Arc::new(Quiet)),
        pep,
        ..ReceiverOptions::default()
    };
    let without = SignalsReceiver::new(options(None)).unwrap();
    assert!(!without.events_requested().iter().any(|e| e == POLICIES_CHANGED_EVENT), "no PEP, no event asked for");
    let plain = create(json!({"pep": pep_section(&pdp, "plain", json!({}))})).unwrap();
    let central = SignalsReceiver::new(options(plain.pep().cloned())).unwrap();
    assert!(!central.events_requested().iter().any(|e| e == POLICIES_CHANGED_EVENT), "central without a cache has nothing to refresh");
    let receiver = SignalsReceiver::new(options(sp.pep().cloned())).unwrap();
    assert!(receiver.events_requested().iter().any(|e| e == POLICIES_CHANGED_EVENT), "asked for on the service provider's own stream");
    assert!(receiver.events_requested().len() > 1, "as well as the CAEP and RISC events");

    let access = Access::new("read", "order", "42");
    assert!(sp.decide(&login(), &access).is_permit());
    assert!(sp.decide(&login(), &access).is_permit());
    assert_eq!(pdp.count("/access/v1/evaluation"), 1, "the second came from the Permit cache");

    receiver.start().unwrap();
    receiver.stop();
    let subject = json!({"format": "opaque", "id": SP_ENTITY});
    let body = extra(json!({"pep": "pep-demo", "changed": ["policies"], "sync_token": "p2"}));
    // A SET signed by another key is refused and never reaches the PEP.
    tx.put_set(POLICIES_CHANGED_EVENT, subject.clone(), body.clone(), Some(other_key()), "", "");
    receiver.poll_once().unwrap();
    assert!(sp.decide(&login(), &access).is_permit());
    assert_eq!(pdp.count("/access/v1/evaluation"), 1, "an unverified event changes nothing");

    // A verified one is handed to the PEP, which clears its cache.
    tx.put_set(POLICIES_CHANGED_EVENT, subject, body, None, "", "");
    receiver.poll_once().unwrap();
    assert!(sp.decide(&login(), &access).is_permit());
    assert_eq!(pdp.count("/access/v1/evaluation"), 2, "the event cleared the cache");
}

/// Waits up to 10 s for a heartbeat whose `policyEvents` is `want` (one
/// built before the receiver started can still be on its way).
fn assert_policy_events(pdp: &Pdp, want: &str) {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let last = pdp.bodies("/xacml/pep/heartbeat").last().map(|beat| beat["policyEvents"].clone());
        if last.as_ref().is_some_and(|value| value == want) {
            return;
        }
        assert!(std::time::Instant::now() < deadline, "no heartbeat said {want}; the last said {last:?}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

struct Errors(Mutex<Vec<String>>);
impl crate::Logger for Errors {
    fn info(&self, _: &str) {}
    fn warn(&self, _: &str) {}
    fn error(&self, message: &str) { self.0.lock().unwrap().push(message.to_string()); }
}

/// oidc-caep-risc's live run (#46): a stream made while the PEP was
/// `central` (no event asked for) was found and reused by the `local` PEP's
/// receiver, so iya-sts never sent it `pep-policies-changed`. A reused stream
/// now gets the missing type PATCHed in, and the PEP's heartbeat says
/// `requested`, or `excluded` when the transmitter won't.
#[test]
fn a_reused_stream_gets_the_policy_event_added() {
    let pdp = start_pdp();
    let caep = "https://schemas.openid.net/secevent/caep/event-type/session-revoked";
    let old = |tx: &crate::ssf_test::Transmitter, id: &str| json!({
        "stream_id": id, "iss": tx.url, "aud": "my-app",
        "delivery": {"method": "urn:ietf:rfc:8936", "endpoint_url": format!("{}/ssf/poll/{id}", tx.url)},
        "events_requested": [caep], "events_delivered": [caep]
    });
    let errors = Arc::new(Errors(Mutex::new(Vec::new())));
    let options = |tx: &crate::ssf_test::Transmitter, pep| ReceiverOptions {
        transmitter: tx.url.clone(),
        on_end_sessions: Some(Arc::new(|_: &[String], _: &crate::SignalEvent| Ok(()))),
        poll_interval_ms: 60_000,
        log: Some(errors.clone() as Arc<dyn crate::Logger>),
        pep,
        ..ReceiverOptions::default()
    };
    // No ssf block, so the PEP starts out reporting `none`: a `requested`
    // heartbeat can only come from the receiver.
    let sp = create(json!({"pep": pep_section(&pdp, "reuse", json!({"permitCacheMs": 30000, "heartbeatIntervalMs": 1000}))})).unwrap();
    let tx = start_transmitter(false);
    tx.add_stream(old(&tx, "old"));
    let receiver = SignalsReceiver::new(options(&tx, sp.pep().cloned())).unwrap();
    receiver.start().unwrap();
    assert_eq!(tx.created(), 0, "the stream was reused, not made again");
    let patches = tx.patches();
    assert_eq!(patches.len(), 1, "{patches:?}");
    assert_eq!(patches[0]["stream_id"], "old");
    let asked: Vec<&str> = patches[0]["events_requested"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    assert!(asked.contains(&caep), "what it asked for before is kept: {asked:?}");
    assert!(asked.contains(&POLICIES_CHANGED_EVENT), "the policy event is added: {asked:?}");
    let stream = receiver.stream();
    assert!(stream["events_delivered"].as_array().unwrap().iter().any(|e| e == POLICIES_CHANGED_EVENT));
    assert_eq!(stream["delivery"]["endpoint_url"], format!("{}/ssf/poll/old", tx.url), "the delivery the listing gave is kept");
    assert!(errors.0.lock().unwrap().is_empty(), "{:?}", errors.0.lock().unwrap());
    assert_policy_events(&pdp, "requested");
    receiver.stop();

    // Nothing missing: no PATCH.
    let again = SignalsReceiver::new(options(&tx, sp.pep().cloned())).unwrap();
    again.start().unwrap();
    again.stop();
    assert_eq!(tx.patches().len(), 1, "a stream that already carries the event is left alone");

    // A transmitter that refuses: the receiver still starts, says so, and
    // the PEP's heartbeat reports the event excluded.
    let tx = start_transmitter(false);
    tx.refuse_patch();
    tx.add_stream(old(&tx, "fixed"));
    let refused = SignalsReceiver::new(options(&tx, sp.pep().cloned())).unwrap();
    refused.start().unwrap();
    assert_eq!(tx.patches().len(), 1);
    assert!(errors.0.lock().unwrap().iter().any(|l| l.contains("answered 405")), "{:?}", errors.0.lock().unwrap());
    let pep = sp.pep().cloned().unwrap();
    assert_eq!(pep.status().event_stream, crate::pep::EventStream::Excluded, "running, and the stream does not carry the event");
    assert_policy_events(&pdp, "excluded");
    refused.stop();
    assert_eq!(pep.status().event_stream, crate::pep::EventStream::Down, "a stopped receiver hears nothing");
}

/// The PEP's view of the stream follows the receiver's polls: a failed poll
/// is `down` (the PEP then polls its own policies), the next good one is
/// what the stream carries again, and `stop` is `down`.
#[test]
fn the_peps_stream_state_follows_the_polls() {
    let pdp = start_pdp();
    let tx = start_transmitter(false);
    let sp = create(json!({"pep": pep_section(&pdp, "polls", json!({"permitCacheMs": 30000}))})).unwrap();
    let receiver = SignalsReceiver::new(ReceiverOptions {
        transmitter: tx.url.clone(),
        on_end_sessions: Some(Arc::new(|_: &[String], _: &crate::SignalEvent| Ok(()))),
        poll_interval_ms: 60_000,
        log: Some(Arc::new(Quiet)),
        pep: sp.pep().cloned(),
        ..ReceiverOptions::default()
    })
    .unwrap();
    let pep = sp.pep().cloned().unwrap();
    receiver.start().unwrap();
    assert_eq!(pep.status().event_stream, crate::pep::EventStream::Requested);
    tx.poll_status(503);
    assert!(receiver.poll_once().is_err());
    assert_eq!(pep.status().event_stream, crate::pep::EventStream::Down, "a failed poll: down");
    tx.poll_status(0);
    receiver.poll_once().unwrap();
    assert_eq!(pep.status().event_stream, crate::pep::EventStream::Requested, "a good poll: what the stream carries");
    receiver.stop();
    assert_eq!(pep.status().event_stream, crate::pep::EventStream::Down, "stopped");
}

/// A poll an application started that finishes after `stop` reports
/// nothing: the PEP is left `down`. `start` polls once before it returns and
/// the next scheduled poll is a minute away, so the application's poll is
/// the next one; it is held, once the transmitter has answered, until `stop`
/// has been called, which is the order a slow transmitter produces by chance.
#[test]
fn a_poll_that_finishes_after_stop_leaves_the_stream_down() {
    let pdp = start_pdp();
    let tx = start_transmitter(false);
    let sp = create(json!({"pep": pep_section(&pdp, "held", json!({"permitCacheMs": 30000}))})).unwrap();
    let receiver = SignalsReceiver::new(ReceiverOptions {
        transmitter: tx.url.clone(),
        on_end_sessions: Some(Arc::new(|_: &[String], _: &crate::SignalEvent| Ok(()))),
        poll_interval_ms: 60_000,
        log: Some(Arc::new(Quiet)),
        pep: sp.pep().cloned(),
        ..ReceiverOptions::default()
    })
    .unwrap();
    let pep = sp.pep().cloned().unwrap();
    receiver.start().unwrap();
    assert_eq!(pep.status().event_stream, crate::pep::EventStream::Requested);
    let hold = receiver.hold_next_poll();
    let app = {
        let receiver = receiver.clone();
        std::thread::spawn(move || receiver.poll_once())
    };
    // The application's poll has its answer and waits for the stop.
    hold.wait_until_held();
    receiver.stop();
    assert!(app.join().unwrap().is_ok(), "the held poll finished");
    assert_eq!(pep.status().event_stream, crate::pep::EventStream::Down, "a poll that finished after stop reported the stream up");

    // A new start after that stop reports the stream again.
    receiver.start().unwrap();
    assert_eq!(pep.status().event_stream, crate::pep::EventStream::Requested);
    receiver.stop();
    assert_eq!(pep.status().event_stream, crate::pep::EventStream::Down);
}

/// A scheduled iteration whose poll is still in flight across a `stop` and
/// a new `start` (which does not wait for the stop) schedules nothing when
/// its poll finishes: only the new start's iteration schedules the next poll.
/// With a 1 ms interval, the first poll after `start` returns is a scheduled
/// iteration's; it is held until the stop and the new start have happened.
#[test]
fn an_iteration_overtaken_by_stop_and_start_schedules_nothing() {
    let pdp = start_pdp();
    let tx = start_transmitter(false);
    let sp = create(json!({"pep": pep_section(&pdp, "overtaken", json!({"permitCacheMs": 30000}))})).unwrap();
    let receiver = SignalsReceiver::new(ReceiverOptions {
        transmitter: tx.url.clone(),
        on_end_sessions: Some(Arc::new(|_: &[String], _: &crate::SignalEvent| Ok(()))),
        poll_interval_ms: 1,
        log: Some(Arc::new(Quiet)),
        pep: sp.pep().cloned(),
        ..ReceiverOptions::default()
    })
    .unwrap();
    let pep = sp.pep().cloned().unwrap();
    receiver.start().unwrap();
    let started = receiver.epoch();
    let hold = receiver.hold_next_poll_across(2);
    // A scheduled iteration's poll has its answer and waits.
    hold.wait_until_held();
    let stopping = {
        let receiver = receiver.clone();
        std::thread::spawn(move || receiver.stop())
    };
    // The stop has counted itself and waits for the held iteration; the new
    // start does not wait for it.
    receiver.wait_for_epoch(started + 1);
    receiver.start().unwrap();
    stopping.join().unwrap();
    assert_eq!(receiver.stale_schedules(), 0, "an overtaken iteration scheduled a poll");
    assert_eq!(pep.status().event_stream, crate::pep::EventStream::Requested, "the new start's stream");
    receiver.stop();
    assert_eq!(pep.status().event_stream, crate::pep::EventStream::Down);
}

struct Quiet;
impl crate::Logger for Quiet {
    fn info(&self, _: &str) {}
    fn warn(&self, _: &str) {}
    fn error(&self, _: &str) {}
}

#[cfg(feature = "local")]
#[test]
fn local_mode_fails_closed_then_decides_in_process() {
    let pdp = start_pdp();
    pdp.policies_up.store(false, Ordering::SeqCst);
    let sp = create(json!({"pep": pep_section(&pdp, "local", json!({"mode": "local", "pollIntervalMs": 1000}))})).unwrap();
    let pep = sp.pep().unwrap();
    assert!(!pep.config().signals, "no receiver: the PEP polls at pollIntervalMs");
    assert!(matches!(sp.decide(&login(), &Access::new("read", "order", "42")), Decision::Unavailable { .. }), "no policy held yet");

    pdp.policies_up.store(true, Ordering::SeqCst);
    let held = (0..50).any(|_| {
        std::thread::sleep(Duration::from_millis(100));
        pep.status().holds_policy
    });
    assert!(held, "the poll pulled once the service answered");
    assert!(sp.decide(&login(), &Access::new("read", "order", "42")).is_permit());
    assert!(matches!(sp.decide(&login(), &Access::new("write", "order", "42")), Decision::Deny { .. }));
    assert_eq!(pdp.count("/access/v1/evaluation"), 0, "decided in process");
    assert!(pdp.count("/xacml/pep/policies") >= 2);
}

/// A `pep` section that names no mode is `local`: the PEP pulls the
/// application's policies and decides in process.
#[cfg(feature = "local")]
#[test]
fn a_section_without_a_mode_is_local() {
    let pdp = start_pdp();
    let mut section = pep_section(&pdp, "default-mode", json!({}));
    section.as_object_mut().unwrap().remove("mode");
    let sp = create(json!({"pep": section})).unwrap();
    assert_eq!(sp.pep().unwrap().status().mode, crate::pep::Mode::Local);
}

/// A stream that names subjects carries only events about them (iya-sts
/// #2234), and `pep-policies-changed` is about the application: a receiver
/// that adds people names the application too, at `start`, first, and never
/// removes it.
#[test]
fn a_receiver_adding_subjects_names_the_application_its_pep_hears_about() {
    let pdp = start_pdp();
    let tx = start_transmitter(false);
    let local = create(json!({"pep": pep_section(&pdp, "subjects", json!({"mode": "local"}))})).unwrap();
    let options = |pep, add_subjects| ReceiverOptions {
        transmitter: tx.url.clone(),
        on_end_sessions: Some(Arc::new(|_: &[String], _: &crate::SignalEvent| Ok(()))),
        poll_interval_ms: 60_000,
        log: Some(Arc::new(Quiet)),
        add_subjects,
        pep,
        ..ReceiverOptions::default()
    };
    let receiver = SignalsReceiver::new(options(local.pep().cloned(), true)).unwrap();
    receiver.start().unwrap();
    receiver.stop();
    let application = ("add".to_string(), "opaque".to_string(), SP_ENTITY.to_string());
    assert_eq!(tx.subject_calls(), vec![application.clone()], "named at start");
    let body = tx.state.lock().unwrap().subject_calls[0].1.clone();
    assert_eq!(body, json!({"stream_id": "s1", "subject": {"format": "opaque", "id": SP_ENTITY}, "verified": true}));
    let mut person = login();
    person.attributes.insert(crate::DEFAULT_SUBJECT_ATTRIBUTE.into(), vec!["urn:uuid:alice".into()]);
    receiver.track("L1", &person, None);
    receiver.untrack("L1");
    receiver.poll_once().unwrap();
    let calls = tx.subject_calls();
    assert!(calls.iter().any(|c| c.0 == "add" && c.1 == "iss_sub") && calls.iter().any(|c| c.0 == "remove" && c.1 == "iss_sub"), "{calls:?}");
    assert!(!calls.iter().any(|c| c.0 == "remove" && c.1 == "opaque"), "the application is never removed: {calls:?}");
    assert_eq!(calls.iter().filter(|c| **c == application).count(), 1);

    // Switched off, or a PEP that wants no events (central without a Permit
    // cache): the application is not named.
    let before = tx.subject_calls().len();
    let off = SignalsReceiver::new(options(local.pep().cloned(), false)).unwrap();
    off.start().unwrap();
    off.stop();
    off.poll_once().unwrap();
    let central = create(json!({"pep": pep_section(&pdp, "subjects-central", json!({}))})).unwrap();
    let quiet = SignalsReceiver::new(options(central.pep().cloned(), true)).unwrap();
    quiet.start().unwrap();
    quiet.stop();
    quiet.poll_once().unwrap();
    assert_eq!(tx.subject_calls().len(), before, "{:?}", tx.subject_calls());
}

/// An EC P-256 key as the install script makes them (`openssl genpkey`),
/// or rcgen's (also PKCS#8 P-256) where there is no openssl.
fn ec_key_from_openssl(tag: &str) -> String {
    let path = std::env::temp_dir().join(format!("saml2-sp-ec-{tag}-{}.pem", std::process::id()));
    let made = std::process::Command::new("openssl").args(["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out"]).arg(&path).output();
    let pem = match made {
        Ok(out) if out.status.success() => std::fs::read_to_string(&path).unwrap(),
        _ => ec_pem(),
    };
    let _ = std::fs::remove_file(&path);
    pem
}

/// The PEP's key is its own: not `privateKey` (held above), and not the
/// receiver's TLS client key either, whether that is a separate
/// `ssf.clientKey` or the SP key pair it falls back to.
#[test]
fn the_pep_key_must_differ_from_the_receivers_tls_client_key() {
    let pdp = start_pdp();
    let shared = ec_key_from_openssl("shared");
    let cert = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap().self_signed(&rcgen::KeyPair::from_pem(&shared).unwrap()).unwrap().pem();
    let ssf = |key: &str| json!({"transmitter": "https://idp.test", "clientCertificate": cert.clone(), "clientKey": key});
    let section = |tag: &str, key: &str| json!({"name": "pep-demo", "mode": "central", "assertionKey": key_file(tag, key), "pdpUrl": pdp.url});

    // ServiceProvider: pep.assertionKey == ssf.clientKey is refused, naming both.
    let err = create(json!({"ssf": ssf(&shared), "pep": section("ssf-same", &shared)})).err().expect("refused");
    assert_eq!(err.code, "config");
    assert!(err.message.contains("pep.assertionKey") && err.message.contains("ssf.clientKey"), "{}", err.message);
    assert_eq!(pdp.count("/xacml/pep/register"), 0, "refused before anything is sent");

    // All three keys different: accepted.
    let other = ec_key_from_openssl("other");
    let sp = create(json!({"ssf": ssf(&shared), "pep": section("ssf-other", &other)})).unwrap();
    assert!(sp.pep().is_some() && sp.config.ssf_client_is_separate());

    // SignalsReceiver: a TLS client key that is the PEP's key is refused, both
    // a separate one and, through ServiceProvider, the SP key pair it falls back to.
    let tx = start_transmitter(false);
    let options = |key: String| ReceiverOptions {
        transmitter: tx.url.clone(),
        on_end_sessions: Some(Arc::new(|_: &[String], _: &crate::SignalEvent| Ok(()))),
        tls: Some(crate::TlsOptions { cert: cert.clone(), key, ca: String::new() }),
        log: Some(Arc::new(Quiet)),
        pep: sp.pep().cloned(),
        ..ReceiverOptions::default()
    };
    let err = SignalsReceiver::new(options(other.clone())).err().expect("refused");
    assert_eq!(err.code, "config");
    assert!(err.message.contains("TLS client key") && err.message.contains("pep.assertionKey"), "{}", err.message);
    assert!(SignalsReceiver::new(options(shared.clone())).is_ok(), "ssf.clientKey, not the PEP's");
    assert!(SignalsReceiver::new(options(sp.config.ssf_tls().key)).is_ok(), "the receiver's own key");
    let fallback = create(json!({"pep": section("fallback", &other)})).unwrap();
    assert!(!fallback.config.ssf_client_is_separate());
    assert_ne!(fallback.config.ssf_tls().key, other, "the fallback is the SP key pair, which the PEP key may not be (held by the privateKey check)");
}

/// `decide_session` decides a person's access only on the session tracked
/// for that person's sign-in: another user's login presented with this
/// `local_id` (or the same person's login from another IdP session) is a
/// Deny without asking. Threads deciding at once for their own sessions each
/// get their own answer.
#[test]
fn decide_session_refuses_a_login_that_is_not_the_sessions_own() {
    let pdp = start_pdp();
    let sp = Arc::new(create(json!({"pep": pep_section(&pdp, "decide-own", json!({}))})).unwrap());
    let access = Access::new("read", "order", "42");
    let index = Arc::new(MemorySessionIndex::new(0));
    let alice = login();
    let mut bob = login();
    for values in bob.attributes.values_mut() {
        *values = values.iter().map(|v| v.replace("alice", "bob")).collect();
    }
    bob.session_index = "IDP-S9".into();
    index.add(crate::session::tracked_from("A", &alice, "uid", None));
    index.add(crate::session::tracked_from("B", &bob, "uid", None));
    let before = pdp.count("/access/v1/evaluation");
    assert!(matches!(sp.decide_session(&index, "A", &bob, &access), Decision::Deny { .. }), "bob's login on alice's session");
    assert!(matches!(sp.decide_session(&index, "B", &alice, &access), Decision::Deny { .. }), "alice's login on bob's session");
    let mut other_idp_session = alice.clone();
    other_idp_session.session_index = "IDP-OTHER".into();
    assert!(matches!(sp.decide_session(&index, "A", &other_idp_session, &access), Decision::Deny { .. }), "another IdP session");
    assert_eq!(pdp.count("/access/v1/evaluation"), before, "nothing was asked");
    pdp.decisions.lock().unwrap().extend(std::iter::repeat(true).take(16));
    let barrier = Arc::new(std::sync::Barrier::new(16));
    let handles: Vec<_> = (0..16).map(|i| {
        let (sp, index, barrier) = (sp.clone(), index.clone(), barrier.clone());
        let (own, local) = if i % 2 == 0 { (alice.clone(), "A") } else { (bob.clone(), "B") };
        std::thread::spawn(move || {
            barrier.wait();
            sp.decide_session(&index, local, &own, &Access::new("read", "order", "42")).is_permit()
        })
    }).collect();
    for handle in handles {
        assert!(handle.join().unwrap(), "each user's own session is decided");
    }
    let subjects: Vec<String> = pdp.bodies("/access/v1/evaluation").iter().skip(before).map(|b| b["subject"]["id"].as_str().unwrap_or("").to_string()).collect();
    // A decision cache may answer repeats; every one asked is alice or bob.
    assert!(subjects.iter().all(|s| s == "alice" || s == "bob"), "{subjects:?}");
    assert!(subjects.iter().any(|s| s == "alice") && subjects.iter().any(|s| s == "bob"), "{subjects:?}");
}
