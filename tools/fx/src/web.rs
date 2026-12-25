//! An identity provider's own HTTPS endpoints, from the person's computer
//! (sign-in.md, "Registering an IdP" and "The flow"): its discovery
//! document and key set for `fx idp`, and its token endpoint for `fx
//! login`. These are public web servers, so the server is checked against
//! the system's roots, never the cluster's.
//!
//! One HTTPS/1.1 request per connection, TLS 1.2 or 1.3 on ring, no
//! redirect followed, at most [`MAX_ANSWER`] read. Nothing else is sent.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use rustls_pki_types::ServerName;
use zeroize::Zeroizing;

use crate::render::escape;

/// The most of an answer read.
pub(crate) const MAX_ANSWER: usize = 1024 * 1024;
/// How long one request may take.
pub(crate) const TIMEOUT: Duration = Duration::from_secs(30);

/// An `https` URL's parts, as these requests take one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Url {
    /// The host: a DNS name or an IPv4 address.
    pub(crate) host: String,
    pub(crate) port: u16,
    /// The path and query, starting with `/`.
    pub(crate) path: String,
}

impl Url {
    /// Reads `https://host[:port][/path][?query]`: no user, no fragment, no
    /// IPv6 literal, and only visible ASCII.
    pub(crate) fn parse(text: &str) -> Result<Url, String> {
        let bad = || format!("{:?} is not an https URL fx takes", escape(text.as_bytes()));
        if !text.bytes().all(|b| b.is_ascii_graphic()) || text.contains('#') {
            return Err(bad());
        }
        let rest = text.strip_prefix("https://").ok_or_else(bad)?;
        let (authority, path) = match rest.find(['/', '?']) {
            Some(at) => {
                let (a, p) = rest.split_at(at);
                (a, p.to_owned())
            }
            None => (rest, "/".to_owned()),
        };
        let path = if path.starts_with('?') {
            format!("/{path}")
        } else {
            path
        };
        if authority.contains(['@', '[', ']']) || authority.is_empty() {
            return Err(bad());
        }
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) => (h, p.parse::<u16>().map_err(|_| bad())?),
            None => (authority, 443),
        };
        if host.is_empty() || port == 0 || ServerName::try_from(host.to_owned()).is_err() {
            return Err(bad());
        }
        Ok(Url {
            host: host.to_ascii_lowercase(),
            port,
            path,
        })
    }
}

/// The calls fx makes to an identity provider. Tests use a fake.
pub(crate) trait Web {
    /// GET `url`: the body of a 200 answer.
    fn get(&mut self, url: &str) -> Result<Vec<u8>, String>;
    /// POST `form` to `url`, form-encoded: the status and body of the
    /// answer, which may hold a token.
    fn post_form(
        &mut self,
        url: &str,
        form: &[(&str, &str)],
    ) -> Result<(u16, Zeroizing<Vec<u8>>), String>;
}

/// The identity provider over HTTPS, checked against the system's roots.
pub(crate) struct Https {
    config: Arc<rustls::ClientConfig>,
}

impl Https {
    /// Loads the system's roots.
    pub(crate) fn new() -> Result<Https, String> {
        let found = rustls_native_certs::load_native_certs();
        let mut roots = rustls::RootCertStore::empty();
        let (added, _) = roots.add_parsable_certificates(found.certs);
        if added == 0 {
            return Err(
                "no system root certificates were found, so no identity provider can be checked"
                    .to_owned(),
            );
        }
        // ring, as fx's other TLS: no second crypto library.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Https {
            config: Arc::new(config),
        })
    }

    fn request(
        &self,
        url: &Url,
        head: &str,
        body: &[u8],
    ) -> Result<(u16, Zeroizing<Vec<u8>>), String> {
        let name = ServerName::try_from(url.host.clone())
            .map_err(|_| format!("{} is not a host name", escape(url.host.as_bytes())))?;
        let shown = escape(url.host.as_bytes());
        let addresses = (url.host.as_str(), url.port)
            .to_socket_addrs()
            .map_err(|e| format!("{shown}: {e}"))?;
        let mut last = None;
        let mut tcp = None;
        for address in addresses {
            match TcpStream::connect_timeout(&address, TIMEOUT) {
                Ok(t) => {
                    tcp = Some(t);
                    break;
                }
                Err(e) => last = Some(e),
            }
        }
        let tcp = tcp.ok_or_else(|| match last {
            Some(e) => format!("could not reach {shown}: {e}"),
            None => format!("{shown} resolves to nothing"),
        })?;
        tcp.set_read_timeout(Some(TIMEOUT))
            .and_then(|()| tcp.set_write_timeout(Some(TIMEOUT)))
            .map_err(|e| e.to_string())?;
        let client = rustls::ClientConnection::new(Arc::clone(&self.config), name)
            .map_err(|e| e.to_string())?;
        let mut tls = rustls::StreamOwned::new(client, tcp);
        let mut request = Zeroizing::new(head.as_bytes().to_vec());
        request.extend_from_slice(body);
        tls.write_all(&request)
            .and_then(|()| tls.flush())
            .map_err(|e| format!("the request to {shown} failed: {e}"))?;
        let mut answer = Zeroizing::new(Vec::new());
        let read = Read::by_ref(&mut tls)
            .take(
                u64::try_from(MAX_ANSWER)
                    .unwrap_or(u64::MAX)
                    .saturating_add(1),
            )
            .read_to_end(&mut answer);
        if let Err(e) = read
            && e.kind() != std::io::ErrorKind::UnexpectedEof
        {
            return Err(format!("reading {shown}'s answer failed: {e}"));
        }
        if answer.len() > MAX_ANSWER {
            return Err(format!("{shown}'s answer is too long"));
        }
        parse_answer(&answer)
    }
}

impl Web for Https {
    fn get(&mut self, url: &str) -> Result<Vec<u8>, String> {
        let parsed = Url::parse(url)?;
        let head = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
            parsed.path,
            host_header(&parsed)
        );
        let (status, body) = self.request(&parsed, &head, &[])?;
        if status != 200 {
            return Err(format!("{} answered {status}", escape(url.as_bytes())));
        }
        Ok(body.to_vec())
    }

    fn post_form(
        &mut self,
        url: &str,
        form: &[(&str, &str)],
    ) -> Result<(u16, Zeroizing<Vec<u8>>), String> {
        let parsed = Url::parse(url)?;
        let body = Zeroizing::new(form_encode(form).into_bytes());
        let head = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\n\
             Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n",
            parsed.path,
            host_header(&parsed),
            body.len()
        );
        self.request(&parsed, &head, &body)
    }
}

fn host_header(url: &Url) -> String {
    if url.port == 443 {
        url.host.clone()
    } else {
        format!("{}:{}", url.host, url.port)
    }
}

/// Percent-encodes everything but RFC 3986's unreserved characters.
pub(crate) fn percent_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Reads `%XX` escapes and, in a form or query, `+` as a space.
pub(crate) fn percent_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        match b {
            b'%' => {
                let hex = bytes.get(i.checked_add(1)?..i.checked_add(3)?)?;
                let hex = std::str::from_utf8(hex).ok()?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i = i.checked_add(3)?;
            }
            b'+' => {
                out.push(b' ');
                i = i.checked_add(1)?;
            }
            _ => {
                out.push(b);
                i = i.checked_add(1)?;
            }
        }
    }
    String::from_utf8(out).ok()
}

/// `a=b&c=d`, each part percent-encoded.
pub(crate) fn form_encode(form: &[(&str, &str)]) -> String {
    form.iter()
        .map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

/// The status and body of an HTTP/1.1 answer read to the connection's end:
/// a body of its Content-Length, or chunked, or to the end.
pub(crate) fn parse_answer(answer: &[u8]) -> Result<(u16, Zeroizing<Vec<u8>>), String> {
    let bad = || "the identity provider's answer is not HTTP".to_owned();
    let end = answer
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(bad)?;
    let head = std::str::from_utf8(answer.get(..end).ok_or_else(bad)?).map_err(|_| bad())?;
    let body = answer.get(end.saturating_add(4)..).unwrap_or_default();
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|l| {
            l.strip_prefix("HTTP/1.1 ")
                .or_else(|| l.strip_prefix("HTTP/1.0 "))
        })
        .and_then(|l| l.get(..3))
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(bad)?;
    let mut length = None;
    let mut chunked = false;
    for line in lines {
        let (field, value) = line.split_once(':').ok_or_else(bad)?;
        if field.eq_ignore_ascii_case("transfer-encoding") {
            if !value.trim().eq_ignore_ascii_case("chunked") {
                return Err(
                    "the identity provider's answer has an encoding fx does not read".to_owned(),
                );
            }
            chunked = true;
        }
        if field.eq_ignore_ascii_case("content-length") {
            length = Some(value.trim().parse::<usize>().map_err(|_| bad())?);
        }
    }
    let body = if chunked {
        dechunk(body).ok_or("the identity provider's chunked answer does not read")?
    } else {
        match length {
            Some(n) => body
                .get(..n)
                .ok_or("the identity provider's answer ended early")?
                .to_vec(),
            None => body.to_vec(),
        }
    };
    Ok((status, Zeroizing::new(body)))
}

/// A chunked body's bytes, to its last chunk.
fn dechunk(mut body: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let end = body.windows(2).position(|w| w == b"\r\n")?;
        let line = std::str::from_utf8(body.get(..end)?).ok()?;
        let size = line.split(';').next()?.trim();
        let n = usize::from_str_radix(size, 16).ok()?;
        let start = end.checked_add(2)?;
        if n == 0 {
            return Some(out);
        }
        let stop = start.checked_add(n)?;
        out.extend_from_slice(body.get(start..stop)?);
        if out.len() > MAX_ANSWER {
            return None;
        }
        body = body.get(stop..)?.strip_prefix(b"\r\n")?;
    }
}

#[cfg(test)]
mod tests;
