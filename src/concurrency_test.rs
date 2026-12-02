// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! The concurrency suite: several users at once, one-time values raced by
//! threads released together, the shared stores under concurrent use, and
//! the Shared Signals receiver's sessions and subjects under concurrent
//! sign-in, sign-out, poll, start and stop. Every test barrier-starts its
//! threads and repeats enough rounds to catch the race it guards; each
//! takes a few seconds at most.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::json;

use crate::error::SamlError;
use crate::events::event;
use crate::receiver::{Logger, ReceiverOptions, SignalEvent, SignalsReceiver};
use crate::replay::MemoryReplayCache;
use crate::response::SamlLogin;
use crate::session::{MemorySessionIndex, SessionRecord, DEFAULT_SUBJECT_ATTRIBUTE};
use crate::ssf_test::{start_transmitter, Transmitter};
use crate::ServiceProvider;

use super::support::*;

struct Quiet;
impl Logger for Quiet {
    fn info(&self, _: &str) {}
    fn warn(&self, _: &str) {}
    fn error(&self, _: &str) {}
}

/// Runs `n` threads released together by one barrier, and answers their results.
fn together<T: Send + 'static>(n: usize, work: impl Fn(usize) -> T + Send + Sync + 'static) -> Vec<T> {
    let barrier = Arc::new(Barrier::new(n));
    let work = Arc::new(work);
    let handles: Vec<_> = (0..n).map(|i| {
        let barrier = barrier.clone();
        let work = work.clone();
        thread::spawn(move || {
            barrier.wait();
            work(i)
        })
    }).collect();
    handles.into_iter().map(|h| h.join().expect("a thread panicked")).collect()
}

fn person_of(user: &str) -> String { format!("urn:uuid:{user}") }

/// A login for `user` as the receiver indexes it: the subject attribute and
/// an email address of their own.
fn login_of(user: &str, idp_session: &str) -> SamlLogin {
    let mut attributes = HashMap::new();
    attributes.insert(DEFAULT_SUBJECT_ATTRIBUTE.to_string(), vec![person_of(user)]);
    attributes.insert("urn:oid:0.9.2342.19200300.100.1.3".to_string(), vec![format!("{user}@example.com")]);
    SamlLogin {
        name_id: user.to_string(), name_id_format: String::new(), name_qualifier: String::new(), sp_name_qualifier: String::new(),
        session_index: idp_session.to_string(), session_not_on_or_after_ms: None, authn_instant_ms: 0, authn_context_class_ref: String::new(),
        attributes, attribute_friendly_names: HashMap::new(), issuer: String::new(), in_response_to: None, relay_state: None,
        binding: String::new(), encrypted: false, response_id: String::new(), assertion_id: String::new(),
    }
}

fn receiver_for(url: &str, ended: Arc<Mutex<Vec<String>>>) -> SignalsReceiver {
    SignalsReceiver::new(ReceiverOptions {
        transmitter: url.to_string(),
        on_end_sessions: Some(Arc::new(move |ids: &[String], _: &SignalEvent| -> Result<(), SamlError> {
            ended.lock().unwrap().extend(ids.iter().cloned());
            Ok(())
        })),
        poll_interval_ms: 60_000,
        log: Some(Arc::new(Quiet)),
        ..ReceiverOptions::default()
    }).unwrap()
}

/// The Add/Remove Subject calls the transmitter heard about `value`, in order.
fn calls_about(tx: &Transmitter, value: &str) -> Vec<String> {
    tx.subject_calls().into_iter().filter(|(_, _, v)| v == value).map(|(kind, _, _)| kind).collect()
}

#[test]
fn concurrency_the_types_shared_across_request_threads_are_send_and_sync() {
    fn shareable<T: Send + Sync>() {}
    shareable::<ServiceProvider>();
    shareable::<SignalsReceiver>();
    shareable::<MemorySessionIndex>();
    shareable::<MemoryReplayCache>();
}

/// N users sign in at once through ONE shared provider. Each ends with their
/// own login and their own tracked session; none is lost or crossed; one
/// user's sign-out leaves every other signed in.
#[test]
fn concurrency_users_sign_in_at_once_each_with_their_own_session() {
    const USERS: usize = 12;
    let sp = Arc::new(must_sp(serde_json::Map::new(), ""));
    let receiver = receiver_for("http://127.0.0.1:9", Arc::new(Mutex::new(Vec::new())));
    // Each user's Response, made before the race so the threads only consume.
    let responses: Vec<(String, String)> = (0..USERS).map(|i| {
        let user = format!("user{i}");
        let request_id = format!("_req{i}");
        let extra = format!("<saml:Attribute Name=\"{DEFAULT_SUBJECT_ATTRIBUTE}\"><saml:AttributeValue>{}</saml:AttributeValue></saml:Attribute>", person_of(&user));
        let (assertion, _) = signed_assertion(&AssertionOpt { in_response_to: request_id.clone(), name_id: user, extra, ..AssertionOpt::default() });
        let xml = response_xml(&ResponseOpt { in_response_to: request_id.clone(), assertion, has_assertion: true, ..ResponseOpt::default() });
        (xml, request_id)
    }).collect();
    let responses = Arc::new(responses);
    let (sp2, rx2) = (sp.clone(), receiver.clone());
    let logins = together(USERS, move |i| {
        let (xml, request_id) = &responses[i];
        let login = post_acs(&sp2, xml, request_id, Some(&format!("/u{i}"))).unwrap_or_else(|e| panic!("user{i}: {e}"));
        rx2.track(&format!("sid{i}"), &login, None);
        login
    });
    let index = receiver.session_index();
    assert_eq!(index.len(), USERS, "no session is lost");
    for (i, login) in logins.iter().enumerate() {
        assert_eq!(login.name_id, format!("user{i}"), "each user gets their own login");
        assert_eq!(login.relay_state.as_deref(), Some(format!("/u{i}").as_str()));
        assert_eq!(index.by_person(&person_of(&format!("user{i}"))), vec![format!("sid{i}")], "no session is crossed");
    }
    receiver.untrack("sid3");
    assert!(!index.contains("sid3"));
    for i in (0..USERS).filter(|i| *i != 3) {
        assert!(index.contains(&format!("sid{i}")), "user{i} stays signed in when user3 signs out");
    }
}

/// One Response replayed by threads released together: its assertion ID is
/// accepted exactly once, over many rounds.
#[test]
fn concurrency_an_assertion_is_accepted_exactly_once() {
    const THREADS: usize = 8;
    const ROUNDS: usize = 15;
    let sp = Arc::new(must_sp(serde_json::Map::new(), ""));
    for round in 0..ROUNDS {
        let request_id = format!("_r{round}");
        let xml = Arc::new(response_xml(&ResponseOpt { in_response_to: request_id.clone(), sign: true, ..ResponseOpt::default() }));
        let sp = sp.clone();
        let outcomes = together(THREADS, move |_| match post_acs(&sp, &xml, &request_id, None) {
            Ok(_) => "ok".to_string(),
            Err(error) => error.code,
        });
        assert_eq!(outcomes.iter().filter(|o| *o == "ok").count(), 1, "round {round}: {outcomes:?}");
        assert!(outcomes.iter().filter(|o| *o != "ok").all(|o| o == "replay"), "round {round}: {outcomes:?}");
    }
}

/// The replay cache's check-and-record is atomic: N threads recording the
/// same ID, exactly one is first; distinct IDs recorded at once are all kept.
#[test]
fn concurrency_the_replay_cache_records_each_id_once_and_loses_none() {
    let cache = Arc::new(MemoryReplayCache::new(100_000));
    let until = crate::replay::now_ms() + 600_000;
    for round in 0..200 {
        let c = cache.clone();
        let firsts = together(8, move |_| !c.check_and_record(&format!("same{round}"), until).unwrap());
        assert_eq!(firsts.iter().filter(|f| **f).count(), 1, "round {round}");
    }
    let c = cache.clone();
    together(8, move |t| for i in 0..1000 {
        assert!(!c.check_and_record(&format!("t{t}-{i}"), until).unwrap());
    });
    for t in 0..8 {
        for i in 0..1000 {
            assert!(cache.check_and_record(&format!("t{t}-{i}"), until).unwrap(), "t{t}-{i} was lost");
        }
    }
}

/// The session index under concurrent add, remove, take, get and the
/// lookups that iterate it: no panic, and no entry a thread kept is lost.
#[test]
fn concurrency_the_session_index_loses_nothing_under_concurrent_use() {
    let index = Arc::new(MemorySessionIndex::new(0));
    let ix = index.clone();
    together(8, move |t| {
        for i in 0..400 {
            let id = format!("t{t}-{i}");
            ix.add(SessionRecord { local_id: id.clone(), person: format!("p{t}"), email: format!("P{t}@X"), idp_session: format!("s{t}-{i}"), expires_at_ms: None });
            assert!(ix.contains(&id));
            assert!(ix.get(&id).is_some());
            if i % 2 == 1 {
                if i % 4 == 1 { ix.remove(&id) } else { assert!(ix.take(&id).is_some()) }
            }
            let _ = ix.by_person(&format!("p{}", (t + 1) % 8));
            let _ = ix.by_email(&format!("p{t}@x"));
            let _ = ix.by_idp_session("none");
        }
    });
    for t in 0..8 {
        let kept = index.by_person(&format!("p{t}"));
        assert_eq!(kept.len(), 200, "thread {t}'s even sessions are all there");
        assert_eq!(index.by_email(&format!("p{t}@x")).len(), 200);
    }
    assert_eq!(index.len(), 8 * 200);
}

/// A session-revoked event for A while A and B are signed in ends A's
/// sessions only.
#[test]
fn concurrency_session_revoked_for_one_user_ends_only_that_users_sessions() {
    let tx = start_transmitter(false);
    let ended = Arc::new(Mutex::new(Vec::new()));
    let receiver = receiver_for(&tx.url, ended.clone());
    receiver.track("a1", &login_of("alice", "idp-a1"), None);
    receiver.track("a2", &login_of("alice", "idp-a2"), None);
    receiver.track("b1", &login_of("bob", "idp-b1"), None);
    receiver.start().unwrap();
    let sub = json!({"format": "complex", "user": {"format": "iss_sub", "iss": tx.url, "sub": person_of("alice")}});
    tx.put_set(&event("session_revoked"), sub, serde_json::Map::new(), None, "", "");
    receiver.poll_once().unwrap();
    let mut gone = ended.lock().unwrap().clone();
    gone.sort();
    assert_eq!(gone, vec!["a1".to_string(), "a2".to_string()]);
    let index = receiver.session_index();
    assert!(!index.contains("a1") && !index.contains("a2"));
    assert!(index.contains("b1"), "bob is still signed in");
    receiver.stop();
}

/// Concurrent sign-out and sign-in of the same person: whatever the
/// interleaving, the LAST call the transmitter hears about the person
/// matches the index (they are signed in, so it is never Remove).
///
/// The race this guards: `untrack` checks "nobody else holds this person",
/// a racing `track` queues its Add, and the Remove lands after it, so the
/// transmitter stops sending events about a person who is signed in. The
/// window is a few instructions wide, so this test rarely hits it on the
/// code before the fix (it passed 100 rounds there); it was shown
/// deterministically by holding that window open in a scratch build, which
/// queued ["add", "add", "remove"] for a signed-in person. It stays in the
/// suite as a guard: it never fails on correct code.
#[test]
fn concurrency_track_and_untrack_of_one_person_keep_the_subject_right() {
    const PAIRS: usize = 8;
    const ROUNDS: usize = 40;
    let tx = start_transmitter(false);
    let receiver = receiver_for(&tx.url, Arc::new(Mutex::new(Vec::new())));
    receiver.start().unwrap();
    let mut wrong = Vec::new();
    for round in 0..ROUNDS {
        let users: Vec<String> = (0..PAIRS).map(|p| format!("r{round}p{p}")).collect();
        for user in &users {
            receiver.track(&format!("{user}-old"), &login_of(user, "s-old"), None);
        }
        let rx = receiver.clone();
        let names = users.clone();
        together(PAIRS * 2, move |i| {
            let user = &names[i / 2];
            if i % 2 == 0 {
                rx.untrack(&format!("{user}-old"));
            } else {
                rx.track(&format!("{user}-new"), &login_of(user, "s-new"), None);
            }
        });
        receiver.poll_once().unwrap();
        for user in &users {
            for value in [person_of(user), format!("{user}@example.com")] {
                let calls = calls_about(&tx, &value);
                if calls.last().map(String::as_str) != Some("add") {
                    wrong.push(format!("{value}: {calls:?}"));
                }
            }
        }
    }
    receiver.stop();
    assert!(wrong.is_empty(), "{} subject(s) left removed while signed in, e.g. {:?}", wrong.len(), &wrong[..wrong.len().min(3)]);
}

/// Concurrent starts discover the transmitter and create ONE poll stream.
#[test]
fn concurrency_concurrent_starts_make_one_stream() {
    for _ in 0..5 {
        let tx = start_transmitter(false);
        let receiver = receiver_for(&tx.url, Arc::new(Mutex::new(Vec::new())));
        let rx = receiver.clone();
        let results = together(6, move |_| rx.start().is_ok());
        assert!(results.iter().all(|ok| *ok));
        assert_eq!(tx.created(), 1, "one stream, not one per start");
        receiver.stop();
    }
}

/// Polls racing a stop: stop returns promptly, every caller gets an answer,
/// and once stop has returned the receiver's own poll thread polls no more.
#[test]
fn concurrency_poll_versus_stop() {
    for round in 0..5 {
        let tx = start_transmitter(false);
        let receiver = SignalsReceiver::new(ReceiverOptions {
            transmitter: tx.url.clone(),
            on_end_sessions: Some(Arc::new(|_: &[String], _: &SignalEvent| -> Result<(), SamlError> { Ok(()) })),
            poll_interval_ms: 5,
            log: Some(Arc::new(Quiet)),
            ..ReceiverOptions::default()
        }).unwrap();
        receiver.start().unwrap();
        let answered = Arc::new(AtomicUsize::new(0));
        let (rx, count) = (receiver.clone(), answered.clone());
        let began = Instant::now();
        together(7, move |i| {
            if i == 0 {
                thread::sleep(Duration::from_millis(30));
                rx.stop();
            } else {
                for _ in 0..20 {
                    let _ = rx.poll_once();
                    count.fetch_add(1, Ordering::SeqCst);
                }
            }
        });
        assert!(began.elapsed() < Duration::from_secs(10), "round {round}: nothing hung");
        assert_eq!(answered.load(Ordering::SeqCst), 6 * 20);
        let after_stop = tx.state.lock().unwrap().polls;
        thread::sleep(Duration::from_millis(100));
        assert_eq!(tx.state.lock().unwrap().polls, after_stop, "round {round}: the poll thread stopped");
    }
}
