// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

use std::io::{self, Read};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use crate::error::{err, SamlError};
use crate::http_url::{without_userinfo, HttpUrl};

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
        refuse_userinfo(&target, code)?;
        let url = HttpUrl::parse(&target).map_err(|e| err(code, format!("{raw_url}: {e}")))?;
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
            refuse_userinfo(&location, code)?;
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
/// ureq 3 parses `http::Uri`, not the `HttpUrl` (src/http_url.rs) that the
/// loopback check and the redirect join use, so the two parsers must agree on
/// what is dialled: the URI is parsed from `HttpUrl`'s own serialization, and
/// it is refused unless its scheme, host and port are the ones that were
/// checked. Nothing here resolves a name.
fn dialled_uri(url: &HttpUrl, code: &str) -> Result<ureq::http::Uri, SamlError> {
    let uri: ureq::http::Uri = url.as_str().parse().map_err(|_| err(code, "the URL is refused: it cannot be dialled as written"))?;
    let bare = |host: &str| host.trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
    let same_scheme = uri.scheme_str() == Some(url.scheme());
    let same_host = uri.host().map(bare) == Some(bare(url.host_str()));
    let default_port = match url.scheme() {
        "https" => 443,
        _ => 80,
    };
    let same_port = uri.port_u16().unwrap_or(default_port) == url.port_or_default();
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
/// A URL with userinfo is refused by `HttpUrl::parse` before it gets here, so
/// `http://localhost:80@host/` cannot pass as localhost. The message names the
/// scheme and host[:port] only: never path, query or a secret.
fn refuse_plain_http_off_loopback(url: &HttpUrl, code: &str) -> Result<(), SamlError> {
    if url.scheme() != "http" {
        return Ok(());
    }
    if is_loopback_host(url.host_str()) {
        return Ok(());
    }
    Err(plain_http_refused(url, code))
}

/// Refuses a URL with userinfo (`user:pass@host`), which is never sent. A
/// plain http one is refused as plain http to the host after the `@`, which
/// is never loopback however it is named, so `http://localhost:80@host/`
/// reads as `http://host`; neither message shows the userinfo.
fn refuse_userinfo(raw: &str, code: &str) -> Result<(), SamlError> {
    let Some(bare) = without_userinfo(raw) else { return Ok(()) };
    match HttpUrl::parse(&bare) {
        Ok(url) if url.scheme() == "http" => Err(plain_http_refused(&url, code)),
        _ => Err(err(code, "the URL is refused: it holds userinfo (user@host)")),
    }
}

fn plain_http_refused(url: &HttpUrl, code: &str) -> SamlError {
    let host = url.host_str();
    let shown = match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    };
    err(code, format!("http://{shown} is refused: plain http is allowed only to a loopback host (127.0.0.0/8, ::1, localhost); use https"))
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
/// Each block is read and added, so the Root is among them; each must be a
/// certificate rustls can take as a trust anchor.
pub(crate) fn trust_anchors(ca: &str) -> Result<Vec<ureq::tls::Certificate<'static>>, String> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::CertificateDer;
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut out = Vec::new();
    let mut rest = ca;
    while let Some(start) = rest.find(BEGIN) {
        let Some(length) = rest[start..].find(END) else {
            return Err("the CA certificate cannot be read: a PEM block has no END line".to_string());
        };
        let block = &rest[start..start + length + END.len()];
        let der = CertificateDer::from_pem_slice(block.as_bytes()).map_err(|e| format!("the CA certificate cannot be read: {e}"))?;
        rustls::RootCertStore::empty().add(der.clone()).map_err(|e| format!("the CA certificate cannot be read: {e}"))?;
        out.push(ureq::tls::Certificate::from_der(der.as_ref()).to_owned());
        rest = &rest[start + length + END.len()..];
    }
    if out.is_empty() {
        return Err("the CA certificate cannot be read: it holds no PEM certificate".to_string());
    }
    Ok(out)
}

/// The operating system's trusted certificates (rustls-native-certs: the
/// store native-tls read on every platform), loaded once per process.
fn platform_roots() -> Arc<Vec<ureq::tls::Certificate<'static>>> {
    static ROOTS: OnceLock<Arc<Vec<ureq::tls::Certificate<'static>>>> = OnceLock::new();
    ROOTS
        .get_or_init(|| {
            let found = rustls_native_certs::load_native_certs();
            for error in &found.errors {
                log::warn!("the operating system's trusted certificates could not all be read: {error}");
            }
            if found.certs.is_empty() {
                log::warn!("the operating system's trust store holds no certificate: only idpCa is trusted");
            }
            Arc::new(found.certs.iter().map(|der| ureq::tls::Certificate::from_der(der.as_ref()).to_owned()).collect())
        })
        .clone()
}

/// The certificate chain (leaf first) and PKCS#8 key of a TLS client
/// identity, or why rustls cannot present them.
fn client_identity(cert: &str, key: &str) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), String> {
    use rustls::pki_types::pem::PemObject;
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert.as_bytes()).collect::<Result<_, _>>().map_err(|e| e.to_string())?;
    if certs.is_empty() {
        return Err("the certificate holds no CERTIFICATE block".to_string());
    }
    let key = match PrivateKeyDer::from_pem_slice(key.as_bytes()).map_err(|e| e.to_string())? {
        key @ PrivateKeyDer::Pkcs8(_) => key,
        _ => return Err("the key is not a PKCS#8 PRIVATE KEY".to_string()),
    };
    rustls::ClientConfig::builder_with_provider(crate::tlsprovider::provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_client_auth_cert(certs.clone(), key.clone_key())
        .map_err(|e| e.to_string())?;
    Ok((certs, key))
}

/// Why `cert` and `key` (PEM) cannot be this library's TLS client identity,
/// or `None` when rustls takes them: the check the first connection would
/// make, at configuration time.
pub(crate) fn client_identity_problem(cert: &str, key: &str) -> Option<String> {
    client_identity(cert, key).err()
}

/// The agent every fetch uses: a 15 s budget for the whole exchange, no
/// redirect followed by ureq (`send` follows them), every status returned as
/// an answer rather than an error, and no proxy (ureq 3 would otherwise read
/// one from the environment, which ureq 2 never did).
///
/// TLS is rustls (TLS 1.2 or 1.3) on this crate's provider
/// (`tlsprovider.rs`): the operating system's trust store plus every
/// certificate of `ca` as a root, and the client certificate when one is
/// given.
fn agent(tls: Option<&TlsOptions>, code: &str) -> Result<ureq::Agent, SamlError> {
    let mut roots = platform_roots().as_ref().clone();
    let mut builder = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(crate::tlsprovider::provider());
    if let Some(opt) = tls {
        if !opt.ca.is_empty() {
            roots.extend(trust_anchors(&opt.ca).map_err(|message| err(code, message))?);
        }
        if !opt.cert.is_empty() && !opt.key.is_empty() {
            let (certs, _) = client_identity(&opt.cert, &opt.key).map_err(|e| err(code, format!("the client certificate cannot be read: {e}")))?;
            let certs: Vec<ureq::tls::Certificate<'static>> = certs.iter().map(|der| ureq::tls::Certificate::from_der(der.as_ref()).to_owned()).collect();
            // KeyKind is not exported, so the PEM parser is the public door;
            // client_identity has already required PKCS#8.
            let key = ureq::tls::PrivateKey::from_pem(opt.key.as_bytes()).map_err(|e| err(code, format!("the client certificate cannot be read: {e}")))?.to_owned();
            builder = builder.client_cert(Some(ureq::tls::ClientCert::new_with_certs(&certs, key)));
        }
    }
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(15)))
        .max_redirects(0)
        .http_status_as_error(false)
        .proxy(None)
        .allow_non_standard_methods(true)
        .tls_config(builder.root_certs(ureq::tls::RootCerts::Specific(Arc::new(roots))).build())
        .build();
    Ok(config.into())
}

#[cfg(test)]
mod userinfo_tests {
    /// Only an authority holds userinfo: a relative Location whose query
    /// carries a URL is followed, and a network-path one with userinfo is not.
    #[test]
    fn only_an_authority_holds_userinfo() {
        // A Location with a scheme and too little after it ("https:") is no
        // authority, and reading it does not panic.
        for location in ["/login?next=https://u@h.example/", "?next=http://u:p@h.example/", "login#https://u@h.example/", "https://h.example/?next=https://u@x.example/", "https:", "https:/", "a:x\u{e9}"] {
            assert!(super::refuse_userinfo(location, "test").is_ok(), "{location}");
        }
        for location in ["//u:p@h.example/", "https://u@h.example/", "HTTPS://u@h.example/", "http://localhost:80@h.example/"] {
            let refused = super::refuse_userinfo(location, "test").expect_err(location);
            assert!(!refused.message.contains("u:p") && !refused.message.contains("localhost:80@"), "{location}: {}", refused.message);
        }
    }
}
