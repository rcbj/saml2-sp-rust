// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use crate::error::{err, SamlError};
use crate::events::{default_ending_events, default_events_requested, event, string_of, subject_of};
use crate::http::{send, TlsOptions};
use crate::jws::verify_compact_jws;
use crate::response::SamlLogin;
use crate::session::{tracked_from, MemorySessionIndex, SessionRecord};

const POLL_METHOD: &str = "urn:ietf:rfc:8936";

/// Operational messages from the receiver.
pub trait Logger: Send + Sync {
    fn info(&self, message: &str);
    fn warn(&self, message: &str);
    fn error(&self, message: &str);
}

struct PrintLogger;
impl Logger for PrintLogger {
    fn info(&self, message: &str) { println!("{message}"); }
    fn warn(&self, message: &str) { println!("{message}"); }
    fn error(&self, message: &str) { println!("{message}"); }
}

/// One event inside a Security Event Token.
#[derive(Clone)]
pub struct SignalEvent {
    pub event_type: String,
    pub payload: Map<String, Value>,
    pub subject: HashMap<String, String>,
    pub jti: String,
    pub sessions: Vec<String>,
    pub ended: bool,
    pub iat: Option<f64>,
    pub txn: Option<String>,
}

/// Prints the event without the local session ids it ended, or the
/// subject's values: only their count and kinds.
impl std::fmt::Debug for SignalEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut kinds: Vec<&str> = self.subject.keys().map(String::as_str).collect();
        kinds.sort_unstable();
        f.debug_struct("SignalEvent")
            .field("event_type", &self.event_type)
            .field("jti", &self.jti)
            .field("subject", &format_args!("[redacted: {}]", kinds.join(", ")))
            .field("sessions", &format_args!("[{} redacted]", self.sessions.len()))
            .field("ended", &self.ended)
            .field("iat", &self.iat)
            .field("txn", &self.txn)
            .finish_non_exhaustive()
    }
}

type Handler = Arc<dyn Fn(&SignalEvent) -> Result<(), SamlError> + Send + Sync>;
type EndFn = Arc<dyn Fn(&[String], &SignalEvent) -> Result<(), SamlError> + Send + Sync>;

/// Configures a Shared Signals poll receiver.
pub struct ReceiverOptions {
    pub transmitter: String,
    pub on_end_sessions: Option<EndFn>,
    pub tls: Option<TlsOptions>,
    pub headers: Option<Arc<dyn Fn() -> Vec<(String, String)> + Send + Sync>>,
    pub events_requested: Option<Vec<String>>,
    pub end_on: Option<Vec<String>>,
    pub session_index: Option<Arc<MemorySessionIndex>>,
    pub subject_attribute: String,
    pub description: String,
    pub poll_interval_ms: u64,
    pub max_events: u64,
    pub log: Option<Arc<dyn Logger>>,
    /// Tell the transmitter which subjects this receiver cares about (SSF 1.0
    /// Add Subject / Remove Subject): add a signed-in person's identifiers
    /// when `track` starts a session, remove them when the last local session
    /// for them ends. With `pep` (a PEP that wants policy events), the
    /// application (`{format: opaque, id}`) is added at `start` and never
    /// removed, so `pep-policies-changed` still reaches a stream that names
    /// people. Default `true` (`ssf.addSubjects` in a configuration
    /// file; [`ssf_add_subjects`] reads it). Without the transmitter's
    /// `add_subject_endpoint` / `remove_subject_endpoint` nothing is sent.
    pub add_subjects: bool,
    /// The service provider's embedded PEP (`ServiceProvider::pep`). When it
    /// wants policy events, the stream asks for `pep-policies-changed` and
    /// each verified one is handed to it.
    #[cfg(feature = "pep")]
    pub pep: Option<Arc<crate::pep::Pep>>,
}

impl Default for ReceiverOptions {
    fn default() -> Self {
        Self {
            transmitter: String::new(),
            on_end_sessions: None,
            tls: None,
            headers: None,
            events_requested: None,
            end_on: None,
            session_index: None,
            subject_attribute: String::new(),
            description: String::new(),
            poll_interval_ms: 0,
            max_events: 0,
            log: None,
            add_subjects: true,
            #[cfg(feature = "pep")]
            pep: None,
        }
    }
}

/// What an `ssf` block's `addSubjects` says: `true` when it is absent, an
/// error when it is not a boolean.
pub fn ssf_add_subjects(ssf: Option<&Value>) -> Result<bool, SamlError> {
    match ssf.and_then(|block| block.get("addSubjects")) {
        None | Some(Value::Null) => Ok(true),
        Some(Value::Bool(on)) => Ok(*on),
        Some(_) => Err(err("config", "ssf.addSubjects must be true or false")),
    }
}

/// The most Add/Remove Subject calls held for the next poll; the oldest go first.
const MAX_SUBJECT_CALLS: usize = 1000;

/// One Add Subject or Remove Subject call waiting for the poll thread: the
/// identifier format (`iss_sub` or `email`, the ones events are matched on)
/// and its value.
#[derive(Clone, Debug)]
struct SubjectCall {
    add: bool,
    format: &'static str,
    value: String,
}

struct Flight {
    result: Mutex<Option<Result<bool, SamlError>>>,
    cv: Condvar,
}

struct Gate {
    count: Mutex<i32>,
    cv: Condvar,
}

impl Gate {
    fn new() -> Self { Self { count: Mutex::new(0), cv: Condvar::new() } }
    fn add(&self) { *self.count.lock().expect("gate") += 1; }
    fn done(&self) {
        let mut count = self.count.lock().expect("gate");
        *count -= 1;
        if *count == 0 { self.cv.notify_all(); }
    }
    fn wait(&self) {
        let mut count = self.count.lock().expect("gate");
        while *count > 0 {
            count = self.cv.wait(count).expect("gate");
        }
    }
}

struct State {
    config: Map<String, Value>,
    stream: Map<String, Value>,
    keys: Vec<Map<String, Value>>,
    keys_at: Option<Instant>,
    ack: Vec<String>,
    errs: Map<String, Value>,
    handlers: HashMap<String, Vec<Handler>>,
}

struct Sched {
    running: bool,
    /// Bumped by every scheduled iteration and by `stop`: a scheduled
    /// iteration runs only in the generation it was scheduled in.
    generation: u64,
    /// Counts the starts and stops. A poll remembers the one it began in and
    /// reports a stream state to the PEP only under this lock, only while
    /// running and only if it is still the current one, so a poll that
    /// finishes after `stop` (or after a stop and a new start) never
    /// overwrites the `down` that `stop` reported.
    epoch: u64,
    inflight: Option<Arc<Flight>>,
}

/// For a test: a poll held until `stop` (see `SignalsReceiver::hold_next_poll`).
#[cfg(test)]
pub(crate) struct PollHold {
    /// How many starts and stops the held poll waits for.
    epochs: u64,
    held: Mutex<bool>,
    wake: Condvar,
}

#[cfg(test)]
impl PollHold {
    /// Waits until the held poll has reached the hold.
    pub(crate) fn wait_until_held(&self) {
        let mut held = self.held.lock().expect("hold");
        while !*held {
            held = self.wake.wait(held).expect("hold");
        }
    }
}

struct Inner {
    transmitter: String,
    on_end: EndFn,
    tls: Option<TlsOptions>,
    headers: Option<Arc<dyn Fn() -> Vec<(String, String)> + Send + Sync>>,
    events_requested: Vec<String>,
    end_on: HashMap<String, bool>,
    index: Arc<MemorySessionIndex>,
    subject_attribute: String,
    description: String,
    poll_interval: Duration,
    max_events: u64,
    log: Arc<dyn Logger>,
    add_subjects: bool,
    /// Add/Remove Subject calls for the poll thread, in order.
    subject_calls: Mutex<Vec<SubjectCall>>,
    /// The last Add/Remove Subject refusal or failure, for the receiver's health.
    subject_error: Mutex<Option<String>>,
    /// The PEP whose policy events this stream carries, told by `start`
    /// whether the stream does.
    #[cfg(feature = "pep")]
    pep: Option<Arc<crate::pep::Pep>>,
    /// What the stream carries for the PEP (`requested` or `excluded`), once
    /// `start` knows: a failed poll reports `down`, and the next good one this.
    #[cfg(feature = "pep")]
    pep_stream: Mutex<Option<crate::pep::EventStream>>,
    state: Mutex<State>,
    sched: Mutex<Sched>,
    /// Held for the whole of `start`, so concurrent starts make one stream.
    starting: Mutex<()>,
    gate: Gate,
    /// For a test: woken when `Sched::epoch` changes.
    #[cfg(test)]
    epoch_changed: Condvar,
    /// For a test: holds the next poll, after the transmitter answered and
    /// before it is reported, until `stop` has been called.
    #[cfg(test)]
    poll_hold: Mutex<Option<Arc<PollHold>>>,
    /// For a test: how many iterations scheduled the next poll from a
    /// generation that was no longer the current one.
    #[cfg(test)]
    stale_schedules: std::sync::atomic::AtomicUsize,
}

/// Polls one RFC 8936 stream of CAEP and RISC events.
#[derive(Clone)]
pub struct SignalsReceiver {
    inner: Arc<Inner>,
}

impl SignalsReceiver {
    /// Builds a receiver. It does not contact the transmitter until `start`.
    pub fn new(opt: ReceiverOptions) -> Result<Self, SamlError> {
        let on_end = opt.on_end_sessions.ok_or_else(|| err("config", "onEndSessions is required"))?;
        if !(opt.transmitter.starts_with("http://") || opt.transmitter.starts_with("https://")) {
            return Err(err("config", "transmitter must be an http(s) URL"));
        }
        let interval = if opt.poll_interval_ms == 0 { 5000 } else { opt.poll_interval_ms };
        let max_events = if opt.max_events == 0 { 50 } else { opt.max_events };
        #[allow(unused_mut)]
        let mut requested = opt.events_requested.unwrap_or_else(default_events_requested);
        #[allow(unused_mut)]
        let mut handlers: HashMap<String, Vec<Handler>> = HashMap::new();
        // The embedded PEP's policy events ride this stream (iya-sts#1206 D4).
        // D1: the PEP's key is its own, and the TLS client key (ssf.clientKey,
        // or the SP key pair it falls back to) is the receiver's.
        #[cfg(feature = "pep")]
        if let (Some(pep), Some(tls)) = (&opt.pep, &opt.tls) {
            if crate::pep::pem_thumbprint(&tls.key).is_some_and(|thumbprint| thumbprint == pep.key_thumbprint()) {
                return Err(err("config", "the receiver's TLS client key (ssf.clientKey, or the SP's privateKey it falls back to) is pep.assertionKey; the PEP needs a key of its own"));
            }
        }
        #[cfg(feature = "pep")]
        let event_pep = opt.pep.filter(|pep| crate::pep::wants_events(pep));
        #[cfg(feature = "pep")]
        if let Some(pep) = event_pep.clone() {
            if !requested.iter().any(|e| e == crate::pep::POLICIES_CHANGED_EVENT) {
                requested.push(crate::pep::POLICIES_CHANGED_EVENT.to_string());
            }
            // `handle` verified the SET before any handler sees it. The payload
            // is the event's body under its type; the PEP treats it as a hint
            // and pulls with its own token.
            let handler: Handler = Arc::new(move |signal: &SignalEvent| {
                pep.on_policy_event(&Value::Object(signal.payload.clone()));
                Ok(())
            });
            handlers.insert(crate::pep::POLICIES_CHANGED_EVENT.to_string(), vec![handler]);
        }
        let ending = opt.end_on.unwrap_or_else(default_ending_events);
        let mut end_on = HashMap::new();
        for item in ending {
            end_on.insert(item, true);
        }
        let index = opt.session_index.unwrap_or_else(|| Arc::new(MemorySessionIndex::new(0)));
        let log = opt.log.unwrap_or_else(|| Arc::new(PrintLogger));
        Ok(Self {
            inner: Arc::new(Inner {
                transmitter: opt.transmitter.trim_end_matches('/').to_string(),
                on_end,
                tls: opt.tls,
                headers: opt.headers,
                events_requested: requested,
                end_on,
                index,
                subject_attribute: opt.subject_attribute,
                description: opt.description,
                poll_interval: Duration::from_millis(interval),
                max_events,
                log,
                add_subjects: opt.add_subjects,
                subject_calls: Mutex::new(Vec::new()),
                subject_error: Mutex::new(None),
                #[cfg(feature = "pep")]
                pep: event_pep,
                #[cfg(feature = "pep")]
                pep_stream: Mutex::new(None),
                state: Mutex::new(State {
                    config: Map::new(),
                    stream: Map::new(),
                    keys: Vec::new(),
                    keys_at: None,
                    ack: Vec::new(),
                    errs: Map::new(),
                    handlers,
                }),
                sched: Mutex::new(Sched { running: false, generation: 0, epoch: 0, inflight: None }),
                starting: Mutex::new(()),
                gate: Gate::new(),
                #[cfg(test)]
                epoch_changed: Condvar::new(),
                #[cfg(test)]
                poll_hold: Mutex::new(None),
                #[cfg(test)]
                stale_schedules: std::sync::atomic::AtomicUsize::new(0),
            }),
        })
    }

    /// Tracks a local session, so an event about its person or IdP session
    /// can end it. With `add_subjects` (the default) it also queues an Add
    /// Subject call for each identifier events are matched on (`iss_sub` with
    /// the subject attribute, `email`), sent from the poll thread before the
    /// next poll: sign-in never waits for the transmitter.
    pub fn track(&self, local_id: &str, login: &SamlLogin, expires_at_ms: Option<i64>) {
        let record = tracked_from(local_id, login, &self.inner.subject_attribute, expires_at_ms);
        // The index change and its Add Subject calls happen under the queue's
        // lock, the lock `forget` holds across its "does anybody else still
        // hold this identifier?" check, so the transmitter always hears the
        // calls in the order the index changed (see `forget`).
        let mut calls = self.inner.subject_calls.lock().expect("subject calls");
        self.inner.index.add(record.clone());
        if self.inner.add_subjects {
            for (format, value) in identifiers(&record) {
                self.push_subject(&mut calls, SubjectCall { add: true, format, value });
            }
        }
    }

    /// Stops tracking a local session (a local sign-out or a single logout).
    /// When it was the last one for its person, Remove Subject is queued for
    /// each identifier no other session holds.
    pub fn untrack(&self, local_id: &str) {
        self.forget(local_id);
    }

    /// The last Add/Remove Subject refusal or failure, if any. These are never
    /// fatal and never retried: the logger heard each one too.
    pub fn subject_error(&self) -> Option<String> {
        self.inner.subject_error.lock().expect("subject error").clone()
    }

    /// Untracks `local_id` and queues Remove Subject for each identifier no
    /// other session holds. The take, the check and the enqueue happen under
    /// the queue's lock, which `track` also holds while it adds a session and
    /// queues its Add Subject: otherwise a sign-in for the same person landing
    /// between this check ("nobody else holds it") and this enqueue would
    /// queue its Add first, and the transmitter would hear Add then Remove and
    /// stop sending events about a person who is signed in.
    fn forget(&self, local_id: &str) {
        self.forget_with(local_id, None);
    }

    // `marker`: take the session only while it still carries it.
    fn forget_with(&self, local_id: &str, marker: Option<&str>) {
        let mut calls = self.inner.subject_calls.lock().expect("subject calls");
        let taken = match marker {
            Some(marker) => self.inner.index.take_if_marker(local_id, marker),
            None => self.inner.index.take(local_id),
        };
        let Some(record) = taken else { return };
        if !self.inner.add_subjects {
            return;
        }
        for (format, value) in identifiers(&record) {
            let others = if format == "email" { self.inner.index.by_email(&value) } else { self.inner.index.by_person(&value) };
            if others.is_empty() {
                self.push_subject(&mut calls, SubjectCall { add: false, format, value });
            }
        }
    }

    /// Appends one call to the held queue, dropping the oldest past the bound.
    fn push_subject(&self, calls: &mut Vec<SubjectCall>, call: SubjectCall) {
        if calls.len() >= MAX_SUBJECT_CALLS {
            calls.remove(0);
            self.inner.log.warn("ssf: too many Add/Remove Subject calls waiting for the transmitter; dropped the oldest");
        }
        calls.push(call);
    }

    /// Sends the waiting Add/Remove Subject calls (SSF 1.0 §8.1.3.2 and
    /// §8.1.3.3), once each, on the poll thread. A transmitter that publishes
    /// no such endpoint gets none. A refusal is reported, never retried: a
    /// 403 is expected when the transmitter knows no active session for the
    /// subject yet (iya-sts#2234), and the next sign-in adds it again.
    fn send_subject_calls(&self) {
        let (add_endpoint, remove_endpoint, issuer, stream_id) = {
            let state = self.inner.state.lock().expect("state");
            let text = |name: &str| string_of(state.config.get(name).unwrap_or(&Value::Null));
            (text("add_subject_endpoint"), text("remove_subject_endpoint"), text("issuer"), string_of(state.stream.get("stream_id").unwrap_or(&Value::Null)))
        };
        if stream_id.is_empty() {
            return; // not started yet: they wait for the first poll
        }
        let calls = std::mem::take(&mut *self.inner.subject_calls.lock().expect("subject calls"));
        for call in calls {
            let (endpoint, what) = if call.add { (&add_endpoint, "adding") } else { (&remove_endpoint, "removing") };
            if endpoint.is_empty() {
                continue;
            }
            let subject = if call.format == "email" {
                json!({"format": "email", "email": call.value})
            } else if call.format == "opaque" {
                json!({"format": "opaque", "id": call.value})
            } else {
                json!({"format": "iss_sub", "iss": issuer, "sub": call.value})
            };
            let mut body = json!({"stream_id": stream_id, "subject": subject});
            if call.add {
                body["verified"] = Value::Bool(true);
            }
            let problem = match self.call("POST", endpoint, Some(&body)) {
                Ok((200 | 204, _)) => None,
                Ok((403, _)) => Some((false, format!("ssf: {what} an {} subject on stream {stream_id} was refused (403; the transmitter may know no active session for it yet); not retried", call.format))),
                Ok((status, parsed)) => {
                    let mut text = parsed.to_string();
                    if text.len() > 300 { text.truncate(300); }
                    Some((true, format!("ssf: {what} an {} subject on stream {stream_id} answered {status}: {text}", call.format)))
                }
                Err(error) => Some((true, format!("ssf: {what} an {} subject on stream {stream_id} failed: {error}", call.format))),
            };
            if let Some((unexpected, line)) = problem {
                if unexpected { self.inner.log.error(&line) } else { self.inner.log.warn(&line) }
                *self.inner.subject_error.lock().expect("subject error") = Some(line);
            }
        }
    }

    /// The index of tracked local sessions (`ServiceProvider::decide_session`).
    pub fn session_index(&self) -> Arc<MemorySessionIndex> {
        self.inner.index.clone()
    }

    /// The event types this receiver asks its stream for.
    pub fn events_requested(&self) -> &[String] {
        &self.inner.events_requested
    }

    pub fn on<F>(&self, event_type: &str, handler: F) -> &Self
    where
        F: Fn(&SignalEvent) -> Result<(), SamlError> + Send + Sync + 'static,
    {
        self.inner.state.lock().expect("state").handlers.entry(event_type.to_string()).or_default().push(Arc::new(handler));
        self
    }

    pub fn stream(&self) -> Map<String, Value> {
        self.inner.state.lock().expect("state").stream.clone()
    }

    /// Discovers the transmitter, ensures one poll stream, and polls once before returning.
    pub fn start(&self) -> Result<(), SamlError> {
        // One start at a time: two racing callers would each discover the
        // transmitter and, with no poll stream yet, each create one. The
        // second waits here and then finds the receiver running.
        let _starting = self.inner.starting.lock().expect("starting");
        {
            let sched = self.inner.sched.lock().expect("sched");
            if sched.running {
                return Ok(());
            }
        }
        let config = self.discover()?;
        self.inner.state.lock().expect("state").config = config;
        self.jwks(true)?;
        let stream = self.ensure_stream()?;
        // The PEP's heartbeat says whether this stream carries its event.
        #[cfg(feature = "pep")]
        if let Some(pep) = &self.inner.pep {
            let carries = |name: &str| stream.get(name).and_then(Value::as_array).map(|list| list.iter().any(|v| v.as_str() == Some(crate::pep::POLICIES_CHANGED_EVENT)));
            let carried = carries("events_delivered").or_else(|| carries("events_requested")).unwrap_or(true);
            let state = if carried { crate::pep::EventStream::Requested } else { crate::pep::EventStream::Excluded };
            pep.set_event_stream(state);
            *self.inner.pep_stream.lock().expect("pep stream") = Some(state);
        }
        let endpoint = stream.get("delivery").and_then(|d| d.get("endpoint_url")).and_then(|v| v.as_str()).unwrap_or("");
        if endpoint.is_empty() {
            return Err(err("ssf", "the stream has no poll endpoint_url"));
        }
        let generation = {
            let mut sched = self.inner.sched.lock().expect("sched");
            if sched.running {
                return Ok(());
            }
            self.inner.state.lock().expect("state").stream = stream.clone();
            sched.running = true;
            sched.epoch += 1;
            #[cfg(test)]
            self.inner.epoch_changed.notify_all();
            sched.generation
        };
        // A transmitter narrows a stream that names subjects to those subjects
        // (iya-sts, #2234; SSF 1.0 8.1.3), and `pep-policies-changed` is about
        // the application the PEP is embedded in: a complex subject whose
        // `application` member is {format: opaque, id: <application>}. Once
        // people are added the stream would stop carrying it, so a receiver
        // whose PEP wants events names the application first, at start, and
        // never removes it.
        #[cfg(feature = "pep")]
        if self.inner.add_subjects {
            if let Some(pep) = &self.inner.pep {
                let application = pep.config().application.clone();
                if !application.is_empty() {
                    self.inner.subject_calls.lock().expect("subject calls").insert(0, SubjectCall { add: true, format: "opaque", value: application });
                }
            }
        }
        let delivered = stream.get("events_delivered").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
        let stream_id = string_of(stream.get("stream_id").unwrap_or(&Value::Null));
        self.inner.log.info(&format!("ssf: polling stream {stream_id} at {endpoint}, delivering {delivered} event type(s)"));
        self.iteration(generation);
        Ok(())
    }

    /// Cancels the next poll and waits until a poll already running has finished.
    ///
    /// The PEP is told `down` here, and nothing after this reports anything
    /// else: a poll still in flight (a scheduled one, or one an application
    /// started with `poll_once`) reports a stream state only under the same
    /// lock, only while running and only in the start it began in.
    pub fn stop(&self) {
        {
            let mut sched = self.inner.sched.lock().expect("sched");
            if sched.running {
                sched.epoch += 1;
            }
            sched.running = false;
            sched.generation += 1;
            // A stopped receiver hears nothing: the PEP polls its own
            // policies. Reported under the lock a poll reports under, so no
            // poll can report between the lines above and this one.
            #[cfg(feature = "pep")]
            if let Some(pep) = &self.inner.pep {
                pep.set_event_stream(crate::pep::EventStream::Down);
            }
            #[cfg(test)]
            self.inner.epoch_changed.notify_all();
        }
        self.inner.gate.wait();
    }

    /// For a test: the next poll is held, once the transmitter has answered
    /// and before it is reported, until `stop` has been called.
    #[cfg(test)]
    pub(crate) fn hold_next_poll(&self) -> Arc<PollHold> {
        self.hold_next_poll_across(1)
    }

    /// For a test: as `hold_next_poll`, but the poll is held until
    /// `epochs` starts and stops have happened (2: a stop and a new start).
    #[cfg(test)]
    pub(crate) fn hold_next_poll_across(&self, epochs: u64) -> Arc<PollHold> {
        let hold = Arc::new(PollHold { epochs, held: Mutex::new(false), wake: Condvar::new() });
        *self.inner.poll_hold.lock().expect("hold") = Some(Arc::clone(&hold));
        hold
    }

    /// For a test: the count of starts and stops so far.
    #[cfg(test)]
    pub(crate) fn epoch(&self) -> u64 {
        self.inner.sched.lock().expect("sched").epoch
    }

    /// For a test: waits until the count of starts and stops is `epoch`.
    #[cfg(test)]
    pub(crate) fn wait_for_epoch(&self, epoch: u64) {
        let mut sched = self.inner.sched.lock().expect("sched");
        while sched.epoch < epoch {
            sched = self.inner.epoch_changed.wait(sched).expect("sched");
        }
    }

    /// For a test: how many iterations scheduled a poll from a generation
    /// that was no longer the current one.
    #[cfg(test)]
    pub(crate) fn stale_schedules(&self) -> usize {
        self.inner.stale_schedules.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// For a test: waits, if `hold_next_poll` asked for it, until the start
    /// the poll began in (`epoch`) has ended (and, with
    /// `hold_next_poll_across`, the starts and stops after it).
    #[cfg(test)]
    fn hold_until_stop(&self, epoch: u64) {
        let Some(hold) = self.inner.poll_hold.lock().expect("hold").take() else {
            return;
        };
        *hold.held.lock().expect("hold") = true;
        hold.wake.notify_all();
        let mut sched = self.inner.sched.lock().expect("sched");
        while sched.epoch < epoch + hold.epochs {
            sched = self.inner.epoch_changed.wait(sched).expect("sched");
        }
    }

    /// The PEP's view of the stream follows the polls: `down` while they
    /// fail (it polls its own policies instead), and what the stream carries
    /// again once one succeeds. Reported under the lock `stop` reports
    /// `down` under, and only while the receiver is running in the start the
    /// poll began in (`epoch`), so a poll that finishes after `stop` reports
    /// nothing.
    #[cfg(feature = "pep")]
    fn report_pep_stream(&self, ok: bool, epoch: u64) {
        let Some(pep) = &self.inner.pep else { return };
        let sched = self.inner.sched.lock().expect("sched");
        if !sched.running || sched.epoch != epoch {
            return;
        }
        let state = if ok { *self.inner.pep_stream.lock().expect("pep stream") } else { Some(crate::pep::EventStream::Down) };
        if let Some(state) = state {
            pep.set_event_stream(state);
        }
    }

    /// One scheduled poll, then the next one scheduled. `generation` is the
    /// one this iteration was scheduled in: checked under the same lock as
    /// the gate is entered, so an iteration a stop (or a stop and a new
    /// start) overtook never polls.
    fn iteration(&self, generation: u64) {
        {
            let sched = self.inner.sched.lock().expect("sched");
            if !sched.running || sched.generation != generation {
                return;
            }
            self.inner.gate.add();
        }
        let mut delay = self.inner.poll_interval;
        match self.poll_once() {
            Err(error) => {
                self.inner.log.warn(&format!("ssf: poll failed: {error}"));
                delay = (self.inner.poll_interval * 4).min(Duration::from_secs(60));
            }
            Ok(true) => delay = Duration::ZERO,
            Ok(false) => {}
        }
        // Checked again after the poll: a stop (and a new start, which does
        // not wait for the stop) may have come while it ran, and only the
        // iteration of the current generation schedules the next one.
        let next = {
            let mut sched = self.inner.sched.lock().expect("sched");
            if !sched.running || sched.generation != generation {
                self.inner.gate.done();
                return;
            }
            #[cfg(test)]
            if sched.generation != generation {
                self.inner.stale_schedules.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            sched.generation += 1;
            sched.generation
        };
        let again = self.clone();
        thread::spawn(move || {
            if !delay.is_zero() {
                thread::sleep(delay);
            }
            again.iteration(next);
        });
        self.inner.gate.done();
    }

    /// Fetches one batch. Concurrent callers share that single request.
    pub fn poll_once(&self) -> Result<bool, SamlError> {
        let (existing, epoch) = {
            let mut sched = self.inner.sched.lock().expect("sched");
            if let Some(current) = &sched.inflight {
                (Some(current.clone()), sched.epoch)
            } else {
                let flight = Arc::new(Flight { result: Mutex::new(None), cv: Condvar::new() });
                sched.inflight = Some(flight.clone());
                (None, sched.epoch)
            }
        };
        if let Some(current) = existing {
            let mut slot = current.result.lock().expect("flight");
            while slot.is_none() {
                slot = current.cv.wait(slot).expect("flight");
            }
            return slot.clone().unwrap();
        }
        let result = self.poll_now();
        #[cfg(test)]
        self.hold_until_stop(epoch);
        #[cfg(feature = "pep")]
        self.report_pep_stream(result.is_ok(), epoch);
        #[cfg(not(any(test, feature = "pep")))]
        let _ = epoch;
        let flight = self.inner.sched.lock().expect("sched").inflight.clone();
        if let Some(flight) = flight {
            let mut slot = flight.result.lock().expect("flight");
            *slot = Some(result.clone());
            flight.cv.notify_all();
        }
        self.inner.sched.lock().expect("sched").inflight = None;
        result
    }

    fn poll_now(&self) -> Result<bool, SamlError> {
        self.send_subject_calls();
        let (url, ack, set_errs) = {
            let mut state = self.inner.state.lock().expect("state");
            let url = state.stream.get("delivery").and_then(|d| d.get("endpoint_url")).and_then(|v| v.as_str()).unwrap_or("").to_string();
            let ack = std::mem::take(&mut state.ack);
            let set_errs = std::mem::take(&mut state.errs);
            (url, ack, set_errs)
        };
        let mut body = Map::new();
        body.insert("maxEvents".to_string(), json!(self.inner.max_events));
        body.insert("returnImmediately".to_string(), Value::Bool(true));
        if !ack.is_empty() {
            body.insert("ack".to_string(), Value::Array(ack.iter().cloned().map(Value::String).collect()));
        }
        if !set_errs.is_empty() {
            body.insert("setErrs".to_string(), Value::Object(set_errs.clone()));
        }
        let sent = self.call("POST", &url, Some(&Value::Object(body)));
        let (status, parsed) = match sent {
            Ok(value) => value,
            Err(error) => {
                self.restore(ack, set_errs);
                return Err(error);
            }
        };
        if status != 200 {
            self.restore(ack, set_errs);
            let mut text = parsed.to_string();
            if text.len() > 300 { text.truncate(300); }
            return Err(err("ssf", format!("the poll answered {status}: {text}")));
        }
        let sets = parsed.get("sets").and_then(|v| v.as_object()).cloned().unwrap_or_default();
        for (jti, token) in sets {
            let token = string_of(&token);
            if let Err(error) = self.handle(&jti, &token) {
                let description = error.to_string();
                self.inner.log.warn(&format!("ssf: SET {jti} refused: {description}"));
                let kind = if error.code == "signature" { "invalid_key" } else { "invalid_request" };
                self.inner.state.lock().expect("state").errs.insert(jti, json!({"err": kind, "description": description}));
                continue;
            }
            self.inner.state.lock().expect("state").ack.push(jti);
        }
        Ok(parsed.get("moreAvailable").and_then(|v| v.as_bool()).unwrap_or(false))
    }

    fn restore(&self, ack: Vec<String>, set_errs: Map<String, Value>) {
        let mut state = self.inner.state.lock().expect("state");
        let mut merged = ack;
        merged.append(&mut state.ack);
        state.ack = merged;
        let mut errs = set_errs;
        let current = std::mem::take(&mut state.errs);
        for (k, v) in current {
            errs.insert(k, v);
        }
        state.errs = errs;
    }

    fn handle(&self, jti: &str, token: &str) -> Result<(), SamlError> {
        let keys = self.jwks(false)?;
        let verified = match verify_compact_jws(token, &keys) {
            Ok(value) => Ok(value),
            Err(error) => {
                if error.code == "signature" && (error.message.contains("publishes no") || error.message.contains("does not verify")) {
                    let keys = self.jwks(true).map_err(|_| error.clone())?;
                    verify_compact_jws(token, &keys)
                } else {
                    Err(error)
                }
            }
        };
        let (header, payload) = verified?;
        if header.get("typ").is_some() && string_of(header.get("typ").unwrap()).to_ascii_lowercase() != "secevent+jwt" {
            return Err(err("validation", format!("the SET's typ is {}", string_of(header.get("typ").unwrap()))));
        }
        let (issuer, want) = {
            let state = self.inner.state.lock().expect("state");
            (string_of(state.config.get("issuer").unwrap_or(&Value::Null)), state.stream.get("aud").cloned())
        };
        if string_of(payload.get("iss").unwrap_or(&Value::Null)) != issuer {
            return Err(err("validation", format!("the SET was issued by {}, not {issuer}", string_of(payload.get("iss").unwrap_or(&Value::Null)))));
        }
        let wanted = audience_list(want.as_ref());
        let audience = audience_list(payload.get("aud"));
        if !wanted.is_empty() && !audience.iter().any(|item| wanted.iter().any(|allowed| item == allowed)) {
            return Err(err("validation", format!("the SET is for {}, not this stream", audience.join(", "))));
        }
        if payload.get("jti").is_some() && string_of(payload.get("jti").unwrap()) != jti {
            return Err(err("validation", "the SET's jti is not the one it was delivered under"));
        }
        let events = payload.get("events").and_then(|v| v.as_object()).cloned().unwrap_or_default();
        if events.is_empty() {
            return Err(err("validation", "the SET carries no events"));
        }
        for (event_type, raw_body) in events {
            let body = raw_body.as_object().cloned().unwrap_or_default();
            let subject_source = if payload.get("sub_id").is_some() {
                payload.get("sub_id").cloned().unwrap_or(Value::Null)
            } else {
                body.get("subject").cloned().unwrap_or(Value::Null)
            };
            let subject = subject_of(&subject_source, &issuer);
            let iat = payload.get("iat").and_then(|v| v.as_f64());
            let sessions = self.signed_in_by(self.sessions_for(&event_type, &subject), iat);
            let mut ends = self.inner.end_on.get(&event_type).copied().unwrap_or(false) && !sessions.is_empty();
            let txn = payload.get("txn").and_then(|v| v.as_str()).map(str::to_string);
            let mut signal = SignalEvent {
                event_type: event_type.clone(),
                payload: body,
                subject,
                jti: jti.to_string(),
                sessions: sessions.clone(),
                ended: ends,
                iat,
                txn,
            };
            if ends {
                let before: Vec<_> = sessions.iter().map(|local_id| self.inner.index.marker(local_id)).collect();
                if let Err(error) = (self.inner.on_end)(&sessions, &signal) {
                    self.inner.log.error(&format!("ssf: onEndSessions threw for {event_type} (SET {jti} is still acknowledged): {error}"));
                    ends = false;
                    signal.ended = false;
                }
                if ends {
                    // A sign-in tracked again while the callback ran is a
                    // new one, and stays followed: each is taken only while
                    // it still carries the marker read before.
                    for (local_id, marker) in sessions.iter().zip(&before) {
                        if let Some(marker) = marker {
                            self.forget_with(local_id, Some(marker));
                        }
                    }
                }
            }
            let handlers = {
                let state = self.inner.state.lock().expect("state");
                let mut handlers = state.handlers.get(&event_type).cloned().unwrap_or_default();
                if let Some(star) = state.handlers.get("*") {
                    handlers.extend(star.iter().cloned());
                }
                handlers
            };
            for handler in handlers {
                if let Err(error) = handler(&signal) {
                    self.inner.log.error(&format!("ssf: a handler for {event_type} threw (SET {jti} is still acknowledged): {error}"));
                }
            }
        }
        Ok(())
    }

    fn sessions_for(&self, event_type: &str, subject: &HashMap<String, String>) -> Vec<String> {
        if event_type == event("verification") || event_type == event("stream_updated") {
            return Vec::new();
        }
        let mut by_session = Vec::new();
        if let Some(idp_session) = subject.get("idp_session").filter(|s| !s.is_empty()) {
            let found = self.inner.index.by_idp_session(idp_session);
            // Only CAEP session-revoked is about one session; every other
            // event naming `{user, session}` is about the whole account.
            if event_type == event("session_revoked") {
                return found;
            }
            by_session = found;
        }
        if let Some(person) = subject.get("person").filter(|s| !s.is_empty()) {
            return self.inner.index.by_person(person);
        }
        if let Some(email) = subject.get("email").filter(|s| !s.is_empty()) {
            return self.inner.index.by_email(email);
        }
        // An account-wide event that names only a session: every session of
        // the people who own a session there, and that session's alone when
        // nobody does.
        let mut owners: Vec<String> = by_session.iter().filter_map(|local_id| self.inner.index.get(local_id)).map(|record| record.person).filter(|person| !person.is_empty()).collect();
        owners.sort();
        owners.dedup();
        if owners.is_empty() {
            return by_session;
        }
        let mut out: Vec<String> = owners.iter().flat_map(|person| self.inner.index.by_person(person)).collect();
        for local_id in by_session {
            if !out.contains(&local_id) {
                out.push(local_id);
            }
        }
        out
    }

    /// A SET ends only sessions signed in at or before the earlier of its
    /// `iat` and its arrival plus a minute; a session whose sign-in time is
    /// unknown counts as covered.
    fn signed_in_by(&self, sessions: Vec<String>, iat: Option<f64>) -> Vec<String> {
        let arrival = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
        let iat_ms = iat.filter(|at| at.is_finite() && *at > 0.0 && *at < (u64::MAX / 1000) as f64).map(|at| (at * 1000.0) as u64).unwrap_or(arrival);
        let cutoff = iat_ms.min(arrival).saturating_add(60_000);
        sessions.into_iter().filter(|local_id| self.inner.index.created_at_ms(local_id).map_or(true, |at| at <= cutoff)).collect()
    }


    /// Asks the transmitter to deliver a verification event.
    pub fn verify(&self, state_value: &str) -> Result<(), SamlError> {
        let (endpoint, stream_id) = {
            let state = self.inner.state.lock().expect("state");
            (
                string_of(state.config.get("verification_endpoint").unwrap_or(&Value::Null)),
                string_of(state.stream.get("stream_id").unwrap_or(&Value::Null)),
            )
        };
        if endpoint.is_empty() {
            return Err(err("ssf", "the transmitter publishes no verification_endpoint"));
        }
        let mut body = Map::new();
        body.insert("stream_id".to_string(), Value::String(stream_id));
        if !state_value.is_empty() {
            body.insert("state".to_string(), Value::String(state_value.to_string()));
        }
        let (status, _) = self.call("POST", &endpoint, Some(&Value::Object(body)))?;
        if status != 200 && status != 204 {
            return Err(err("ssf", format!("verification answered {status}")));
        }
        Ok(())
    }

    fn call(&self, method: &str, raw_url: &str, body: Option<&Value>) -> Result<(u16, Value), SamlError> {
        let mut headers = vec![("accept".to_string(), "application/json".to_string())];
        if let Some(extra) = &self.inner.headers {
            for (key, value) in extra() {
                headers.push((key, value));
            }
        }
        let payload = if let Some(body) = body {
            headers.push(("content-type".to_string(), "application/json".to_string()));
            body.to_string()
        } else {
            String::new()
        };
        let header_refs: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let answer = send(raw_url, method, &header_refs, &payload, self.inner.tls.as_ref(), "ssf")?;
        let parsed = if answer.body.is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&answer.body).unwrap_or(Value::String(answer.body))
        };
        Ok((answer.status, parsed))
    }

    fn discover(&self) -> Result<Map<String, Value>, SamlError> {
        let url = format!("{}/.well-known/ssf-configuration", self.inner.transmitter);
        let (status, parsed) = self.call("GET", &url, None)?;
        let config = parsed.as_object().cloned().unwrap_or_default();
        if status != 200 || string_of(config.get("configuration_endpoint").unwrap_or(&Value::Null)).is_empty() || string_of(config.get("jwks_uri").unwrap_or(&Value::Null)).is_empty() {
            return Err(err("ssf", format!("{url} answered {status} without a usable transmitter configuration")));
        }
        if let Some(supported) = config.get("delivery_methods_supported").and_then(|v| v.as_array()) {
            if !supported.is_empty() && !supported.iter().any(|item| string_of(item) == POLL_METHOD) {
                return Err(err("ssf", "the transmitter does not offer poll delivery (RFC 8936)"));
            }
        }
        Ok(config)
    }

    fn jwks(&self, force: bool) -> Result<Vec<Map<String, Value>>, SamlError> {
        let cached = {
            let state = self.inner.state.lock().expect("state");
            if !force && !state.keys.is_empty() && state.keys_at.is_some_and(|at| at.elapsed() < Duration::from_secs(3600)) {
                Some(state.keys.clone())
            } else {
                None
            }
        };
        if let Some(keys) = cached {
            return Ok(keys);
        }
        let uri = string_of(self.inner.state.lock().expect("state").config.get("jwks_uri").unwrap_or(&Value::Null));
        let (status, parsed) = self.call("GET", &uri, None)?;
        let raw = parsed.get("keys").and_then(|v| v.as_array()).cloned();
        let Some(raw) = raw else {
            return Err(err("ssf", format!("the transmitter's JWKS answered {status}")));
        };
        if status != 200 {
            return Err(err("ssf", format!("the transmitter's JWKS answered {status}")));
        }
        let keys: Vec<Map<String, Value>> = raw.into_iter().filter_map(|item| item.as_object().cloned()).collect();
        let mut state = self.inner.state.lock().expect("state");
        state.keys = keys.clone();
        state.keys_at = Some(Instant::now());
        Ok(keys)
    }

    fn ensure_stream(&self) -> Result<Map<String, Value>, SamlError> {
        let endpoint = string_of(self.inner.state.lock().expect("state").config.get("configuration_endpoint").unwrap_or(&Value::Null));
        let (status, parsed) = self.call("GET", &endpoint, None)?;
        if status == 200 {
            let all: Vec<Value> = match &parsed {
                Value::Array(items) => items.clone(),
                Value::Object(_) => vec![parsed.clone()],
                _ => Vec::new(),
            };
            for item in all {
                let Some(stream) = item.as_object() else { continue };
                if string_of(stream.get("stream_id").unwrap_or(&Value::Null)).is_empty() {
                    continue;
                }
                let method = stream.get("delivery").and_then(|d| d.get("method")).map(string_of).unwrap_or_default();
                if method == POLL_METHOD {
                    return Ok(self.with_requested_events(stream.clone(), &endpoint));
                }
            }
        } else if status != 404 {
            let mut text = parsed.to_string();
            if text.len() > 300 { text.truncate(300); }
            return Err(err("ssf", format!("listing the streams at {endpoint} answered {status}: {text}")));
        }
        let mut body = Map::new();
        body.insert("delivery".to_string(), json!({"method": POLL_METHOD}));
        body.insert("events_requested".to_string(), Value::Array(self.inner.events_requested.iter().cloned().map(Value::String).collect()));
        if !self.inner.description.is_empty() {
            body.insert("description".to_string(), Value::String(self.inner.description.clone()));
        }
        let (created_status, created) = self.call("POST", &endpoint, Some(&Value::Object(body)))?;
        let stream = created.as_object().cloned().unwrap_or_default();
        if (created_status != 200 && created_status != 201) || string_of(stream.get("stream_id").unwrap_or(&Value::Null)).is_empty() {
            let mut text = created.to_string();
            if text.len() > 300 { text.truncate(300); }
            return Err(err("ssf", format!("creating a stream at {endpoint} answered {created_status}: {text}")));
        }
        Ok(stream)
    }

    /// A stream found rather than created can predate an event type this
    /// receiver asks for now: the embedded PEP's `pep-policies-changed`,
    /// added once the configuration gained a `pep` section (or moved from
    /// `central` to `local`). Reused as it was, the transmitter never sends
    /// that type and the PEP hears of a change only on its fallback poll.
    /// PATCH merges the missing types in (SSF 1.0, updating a stream). A
    /// transmitter that refuses leaves the stream as it was, and the refusal
    /// goes to the logger's `error`; the receiver still starts.
    fn with_requested_events(&self, stream: Map<String, Value>, endpoint: &str) -> Map<String, Value> {
        let listed = |name: &str| stream.get(name).and_then(Value::as_array).map(|list| list.iter().filter_map(|v| v.as_str().map(str::to_string)).collect::<Vec<_>>());
        let Some(requested) = listed("events_requested").or_else(|| listed("events_delivered")) else {
            return stream;
        };
        let missing: Vec<String> = self.inner.events_requested.iter().filter(|e| !requested.contains(e)).cloned().collect();
        if missing.is_empty() {
            return stream;
        }
        let stream_id = string_of(stream.get("stream_id").unwrap_or(&Value::Null));
        let mut merged = requested;
        merged.extend(missing.iter().cloned());
        let body = json!({"stream_id": stream_id, "events_requested": merged});
        let line = match self.call("PATCH", endpoint, Some(&body)) {
            Ok((200, Value::Object(mut updated))) if string_of(updated.get("stream_id").unwrap_or(&Value::Null)) == stream_id => {
                if !updated.contains_key("delivery") {
                    if let Some(delivery) = stream.get("delivery") {
                        updated.insert("delivery".into(), delivery.clone());
                    }
                }
                return updated;
            }
            Ok((status, parsed)) => {
                let mut text = parsed.to_string();
                if text.len() > 300 { text.truncate(300); }
                format!("ssf: adding {} to stream {stream_id} answered {status}: {text}", missing.join(", "))
            }
            Err(error) => format!("ssf: adding {} to stream {stream_id} failed: {error}", missing.join(", ")),
        };
        self.inner.log.error(&line);
        stream
    }
}

/// The identifiers a session's events are matched on, as Add/Remove Subject
/// formats: the subject attribute as `iss_sub`'s `sub`, and the email address.
fn identifiers(record: &SessionRecord) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    if !record.person.is_empty() {
        out.push(("iss_sub", record.person.clone()));
    }
    if !record.email.is_empty() {
        out.push(("email", record.email.clone()));
    }
    out
}

fn audience_list(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::Array(items)) => items.iter().map(string_of).filter(|s| !s.is_empty()).collect(),
        Some(Value::String(text)) if !text.is_empty() => vec![text.clone()],
        Some(Value::Null) | None => Vec::new(),
        Some(other) => vec![other.to_string()],
    }
}
