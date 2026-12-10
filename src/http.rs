// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

use std::fmt;
use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ureq::unversioned::resolver::DefaultResolver;
use ureq::unversioned::transport::{Buffers, ConnectionDetails, Connector, Either, LazyBuffers, NextTimeout, TcpConnector, Transport, TransportAdapter};

use crate::error::{err, SamlError};

const MAX_BYTES: u64 = 2 * 1024 * 1024;

/// Trust and client certificate for the back channel.
#[derive(Clone, Default)]
pub struct TlsOptions {
    pub ca: String,
    pub cert: String,
    pub key: String,
}

pub(crate) struct HttpAnswer {
    pub status: u16,
    pub body: String,
}

pub(crate) fn send(raw_url: &str, method: &str, headers: &[(&str, &str)], body: &str, tls: Option<&TlsOptions>, code: &str) -> Result<HttpAnswer, SamlError> {
    if !(raw_url.starts_with("https://") || raw_url.starts_with("http://")) {
        return Err(err(code, format!("{raw_url} is not an http(s) URL")));
    }
    refuse_whitespace_or_control(raw_url, code)?;
    // Every fetch this library makes comes through here: the identity
    // provider's metadata (its signing keys), the ArtifactResolve (the signed
    // request out, the assertion back) and the Shared Signals transmitter
    // (SETs and the bearer token). None of them may travel in the clear off
    // this machine, so plain http is refused before any DNS lookup or
    // connection unless the host is loopback, and so is every redirect, which
    // is why redirects are followed here rather than by ureq.
    let agent = agent(tls, code)?;
    let mut target = raw_url.to_string();
    let mut method = method.to_string();
    let mut body = body.to_string();
    let mut hop = 0;
    let (status, response) = loop {
        let url = url::Url::parse(&target).map_err(|e| err(code, format!("{raw_url}: {e}")))?;
        refuse_plain_http_off_loopback(&url, code)?;
        let uri = dialled_uri(&url, code)?;
        let mut request = ureq::http::Request::builder().method(method.as_str()).uri(uri);
        for (key, value) in headers {
            request = request.header(*key, *value);
        }
        let without_body = method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD") || (body.is_empty() && !method.eq_ignore_ascii_case("POST") && !method.eq_ignore_ascii_case("PUT"));
        let result = if without_body {
            request.body(()).map_err(|e| err(code, format!("{raw_url}: {e}"))).map(|request| agent.run(request))?
        } else {
            request.body(body.clone()).map_err(|e| err(code, format!("{raw_url}: {e}"))).map(|request| agent.run(request))?
        };
        // ureq 3 hands back every status as a response (`http_status_as_error`
        // is off), so an error here is a failure to get any answer at all.
        let response = match result {
            Ok(response) => response,
            Err(error) => {
                if is_timeout(&error) {
                    return Err(err(code, format!("{raw_url} did not answer within 15 s")));
                }
                return Err(err(code, format!("{raw_url}: {error}")));
            }
        };
        let status = response.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) && hop < MAX_REDIRECTS {
            let location = response.headers().get("location").and_then(|value| value.to_str().ok()).unwrap_or("").to_string();
            refuse_whitespace_or_control(&location, code)?;
            if let Some(next) = url.join(&location).ok().filter(|_| !location.is_empty()) {
                // As ureq does: never from https down to http, and never to
                // anything but http(s); then the 3xx is the answer.
                let downgrade = url.scheme() == "https" && next.scheme() == "http";
                if !downgrade && (next.scheme() == "http" || next.scheme() == "https") {
                    if status == 303 && !method.eq_ignore_ascii_case("HEAD") || matches!(status, 301 | 302) && method.eq_ignore_ascii_case("POST") {
                        method = "GET".to_string();
                        body.clear();
                    }
                    target = next.to_string();
                    hop += 1;
                    continue;
                }
            }
        }
        break (status, response);
    };
    let mut payload = Vec::new();
    response.into_body().into_reader().take(MAX_BYTES + 1).read_to_end(&mut payload)
        .map_err(|e| err(code, format!("{raw_url}: {e}")))?;
    if payload.len() as u64 > MAX_BYTES {
        return Err(err(code, format!("{raw_url} answered more than {MAX_BYTES} bytes")));
    }
    let body = String::from_utf8_lossy(&payload).into_owned();
    Ok(HttpAnswer { status, body })
}

/// Whether ureq gave up because the 15 s ran out, however the transport
/// reported it: ureq's own timeout, or an I/O timeout from under the TLS
/// stream.
fn is_timeout(error: &ureq::Error) -> bool {
    if let ureq::Error::Timeout(_) = error {
        return true;
    }
    if let ureq::Error::Io(io_error) = error {
        if matches!(io_error.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) {
            return true;
        }
    }
    let lower = error.to_string().to_ascii_lowercase();
    lower.contains("timeout") || lower.contains("timed out")
}

/// The request URI ureq will dial, built from the URL the checks above read.
///
/// ureq 3 parses `http::Uri`, not the url crate's `Url` that the loopback
/// check and the redirect join use, so the two parsers must agree on what is
/// dialled: the URI is parsed from the url crate's own serialization, and it
/// is refused unless its scheme, host and port are the ones that were
/// checked. Nothing here resolves a name.
fn dialled_uri(url: &url::Url, code: &str) -> Result<ureq::http::Uri, SamlError> {
    let uri: ureq::http::Uri = url.as_str().parse().map_err(|_| err(code, "the URL is refused: it cannot be dialled as written"))?;
    let bare = |host: &str| host.trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
    let same_scheme = uri.scheme_str() == Some(url.scheme());
    let same_host = uri.host().map(bare) == url.host_str().map(bare);
    let default_port = match url.scheme() {
        "https" => 443,
        _ => 80,
    };
    let same_port = uri.port_u16().unwrap_or(default_port) == url.port_or_known_default().unwrap_or(default_port);
    if !(same_scheme && same_host && same_port) {
        return Err(err(code, "the URL is refused: it does not name one host unambiguously"));
    }
    Ok(uri)
}

const MAX_REDIRECTS: u32 = 5;

/// Refuses a URL holding whitespace or a control character. The URL parser
/// ureq uses silently drops tabs and newlines and trims spaces, so such a URL
/// can name one host to a reader and another to the dial; none is ever valid.
/// The message never repeats the URL.
fn refuse_whitespace_or_control(raw: &str, code: &str) -> Result<(), SamlError> {
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(err(code, "the URL is refused: it holds whitespace or a control character"));
    }
    Ok(())
}

/// Refuses a plain http URL unless its host is loopback: 127.0.0.0/8, ::1 or
/// the name localhost, where the bytes never leave the machine. The URL is the
/// one ureq will dial (`dialled_uri` holds the two parsers to the same
/// scheme, host and port), and nothing here resolves a name.
/// A URL with userinfo is never loopback, so `http://localhost:80@host/` cannot
/// pass as localhost. The message names the scheme and host[:port] only: never
/// userinfo, path, query or a secret.
fn refuse_plain_http_off_loopback(url: &url::Url, code: &str) -> Result<(), SamlError> {
    if url.scheme() != "http" {
        return Ok(());
    }
    let host = url.host_str().unwrap_or("");
    if url.username().is_empty() && url.password().is_none() && is_loopback_host(host) {
        return Ok(());
    }
    let shown = match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    };
    Err(err(code, format!("http://{shown} is refused: plain http is allowed only to a loopback host (127.0.0.0/8, ::1, localhost); use https")))
}

pub(crate) fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Ok(v4) = host.parse::<std::net::Ipv4Addr>() {
        return v4.octets()[0] == 127;
    }
    if let Some(literal) = host.strip_prefix('[').and_then(|rest| rest.strip_suffix(']')) {
        return literal.parse::<std::net::Ipv6Addr>().map(|v6| v6 == std::net::Ipv6Addr::LOCALHOST).unwrap_or(false);
    }
    false
}

/// Every certificate in `ca`, each one a root of the trust store.
///
/// `ca` is a PEM file that may hold a whole chain, as iya-sts publishes it at
/// `GET /tls/server-certificate`: leaf, TLS Issuing CA, Intermediate, Root.
/// `native_tls::Certificate::from_pem` reads only the first block, which is the
/// leaf; OpenSSL then cannot end the path at a self-signed certificate and
/// refuses the handshake. So each block is read and added, and the Root is
/// among them.
pub(crate) fn trust_anchors(ca: &str) -> Result<Vec<native_tls::Certificate>, String> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut out = Vec::new();
    let mut rest = ca;
    while let Some(start) = rest.find(BEGIN) {
        let Some(length) = rest[start..].find(END) else {
            return Err("the CA certificate cannot be read: a PEM block has no END line".to_string());
        };
        let block = &rest[start..start + length + END.len()];
        let certificate = native_tls::Certificate::from_pem(block.as_bytes())
            .map_err(|e| format!("the CA certificate cannot be read: {e}"))?;
        out.push(certificate);
        rest = &rest[start + length + END.len()..];
    }
    if out.is_empty() {
        return Err("the CA certificate cannot be read: it holds no PEM certificate".to_string());
    }
    Ok(out)
}

/// The agent every fetch uses: a 15 s budget for the whole exchange, no
/// redirect followed by ureq (`send` follows them), every status returned as
/// an answer rather than an error, and no proxy (ureq 3 would otherwise read
/// one from the environment, which ureq 2 never did).
///
/// TLS is native-tls, configured exactly as it was under ureq 2: the
/// platform's trust store, plus every certificate of `ca` as a root, TLS 1.2
/// at least, and the client certificate when one is given; with neither a CA
/// nor a client certificate, native-tls's defaults. ureq 3's own native-tls
/// support cannot say that (its roots are either the platform's or a given
/// list, and it sets no minimum version), so the connector here wraps a
/// `native_tls::TlsConnector` built by this function.
fn agent(tls: Option<&TlsOptions>, code: &str) -> Result<ureq::Agent, SamlError> {
    let connector = tls_connector(tls, code)?;
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(15)))
        .max_redirects(0)
        .http_status_as_error(false)
        .proxy(None)
        .allow_non_standard_methods(true)
        .build();
    let chain = ().chain(TcpConnector::default()).chain(NativeTls { connector: Arc::new(connector) });
    Ok(ureq::Agent::with_parts(config, chain, DefaultResolver::default()))
}

fn tls_connector(tls: Option<&TlsOptions>, code: &str) -> Result<native_tls::TlsConnector, SamlError> {
    if let Some(opt) = tls {
        if !opt.ca.is_empty() || (!opt.cert.is_empty() && !opt.key.is_empty()) {
            let mut tls_builder = native_tls::TlsConnector::builder();
            tls_builder.min_protocol_version(Some(native_tls::Protocol::Tlsv12));
            if !opt.ca.is_empty() {
                for ca in trust_anchors(&opt.ca).map_err(|message| err(code, message))? {
                    tls_builder.add_root_certificate(ca);
                }
            }
            if !opt.cert.is_empty() && !opt.key.is_empty() {
                let identity = native_tls::Identity::from_pkcs8(opt.cert.as_bytes(), opt.key.as_bytes()).map_err(|e| err(code, format!("the client certificate cannot be read: {e}")))?;
                tls_builder.identity(identity);
            }
            return tls_builder.build().map_err(|e| err(code, format!("the TLS configuration cannot be used: {e}")));
        }
    }
    native_tls::TlsConnector::new().map_err(|e| err(code, format!("the TLS configuration cannot be used: {e}")))
}

/// Wraps an https connection in TLS through the given native-tls connector;
/// http passes through. Modelled on ureq 3's own `NativeTlsConnector`
/// (MIT OR Apache-2.0), which builds its connector from ureq's `TlsConfig`
/// instead.
struct NativeTls {
    connector: Arc<native_tls::TlsConnector>,
}

impl fmt::Debug for NativeTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeTls").finish()
    }
}

impl<In: Transport> Connector<In> for NativeTls {
    type Out = Either<In, NativeTlsTransport>;

    fn connect(&self, details: &ConnectionDetails, chained: Option<In>) -> Result<Option<Self::Out>, ureq::Error> {
        let Some(transport) = chained else {
            return Ok(None);
        };
        if !details.needs_tls() || transport.is_tls() {
            return Ok(Some(Either::A(transport)));
        }
        let domain = details.uri.host().unwrap_or("").trim_start_matches('[').trim_end_matches(']').to_string();
        let mut adapter = TransportAdapter::new(transport.boxed(), details.current_time.clone());
        adapter.set_timeout(details.timeout);
        let adapter = ErrorCapture::wrap(adapter);
        let capture = adapter.capture.clone();
        let stream = match self.connector.connect(&domain, adapter) {
            Ok(stream) => stream,
            Err(handshake) => {
                // A timeout or other ureq error underneath is the better
                // report than native-tls's generic one.
                if let Some(error) = capture.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).take() {
                    return Err(error);
                }
                let message = match handshake {
                    native_tls::HandshakeError::Failure(e) => e.to_string(),
                    native_tls::HandshakeError::WouldBlock(_) => "the TLS handshake did not complete".to_string(),
                };
                return Err(ureq::Error::Io(io::Error::other(message)));
            }
        };
        let buffers = LazyBuffers::new(details.config.input_buffer_size(), details.config.output_buffer_size());
        Ok(Some(Either::B(NativeTlsTransport { buffers, stream })))
    }
}

struct NativeTlsTransport {
    buffers: LazyBuffers,
    stream: native_tls::TlsStream<ErrorCapture<TransportAdapter>>,
}

impl fmt::Debug for NativeTlsTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeTlsTransport").finish()
    }
}

impl Transport for NativeTlsTransport {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        self.stream.get_mut().stream.set_timeout(timeout);
        let output = &self.buffers.output()[..amount];
        let written = self.stream.write_all(output);
        self.stream.get_ref().take_captured()?;
        written?;
        Ok(())
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        self.stream.get_mut().stream.set_timeout(timeout);
        let input = self.buffers.input_append_buf();
        let amount = match self.stream.read(input) {
            Ok(amount) => {
                if amount == 0 {
                    // native-tls turns some failures into an end of stream.
                    self.stream.get_ref().take_captured()?;
                }
                amount
            }
            Err(e) => {
                self.stream.get_ref().take_captured()?;
                return Err(e.into());
            }
        };
        self.buffers.input_appended(amount);
        Ok(amount > 0)
    }

    fn is_open(&mut self) -> bool {
        self.stream.get_mut().stream.get_mut().is_open()
    }

    fn is_tls(&self) -> bool {
        true
    }
}

/// Keeps the ureq error (a timeout above all) that an I/O failure under the
/// TLS stream carried, which native-tls would otherwise flatten.
struct ErrorCapture {
    stream: TransportAdapter,
    capture: Arc<Mutex<Option<ureq::Error>>>,
}

impl ErrorCapture {
    fn wrap(stream: TransportAdapter) -> Self {
        ErrorCapture { stream, capture: Arc::new(Mutex::new(None)) }
    }

    fn take_captured(&self) -> Result<(), ureq::Error> {
        if let Some(error) = self.capture.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).take() {
            return Err(error);
        }
        Ok(())
    }

    fn captured(&self, e: io::Error) -> io::Error {
        let message = e.to_string();
        *self.capture.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(ureq::Error::from(e));
        io::Error::other(message)
    }
}

impl Read for ErrorCapture {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.stream.read(buf) {
            Ok(amount) => Ok(amount),
            Err(e) => Err(self.captured(e)),
        }
    }
}

impl Write for ErrorCapture {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self.stream.write(buf) {
            Ok(amount) => Ok(amount),
            Err(e) => Err(self.captured(e)),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.stream.flush() {
            Ok(()) => Ok(()),
            Err(e) => Err(self.captured(e)),
        }
    }
}
