//! One request to the authority: HTTPS, one connection each, with limits on
//! size and time. An order is a dozen requests in a minute, so nothing is kept
//! open.

use std::io::{ErrorKind, Read, Write};
use std::net::ToSocketAddrs;
use std::sync::Arc;
use std::time::Duration;

use ninelives_join::tls::Until;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned, version};

use super::{Error, shown};

/// An answer that is larger isn't one to these requests.
const MAX_ANSWER: u64 = 256 << 10;
const WITHIN: Duration = Duration::from_secs(30);

/// What of an answer is used.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Answer {
    pub status: u16,
    /// `replay-nonce`, for the next request.
    pub nonce: Option<String>,
    pub location: Option<String>,
    /// `retry-after` in seconds. A date in its place counts as nothing said.
    pub retry_after: Option<u64>,
    pub body: Vec<u8>,
}

/// The authority, by the host that its directory is on.
#[derive(Debug, Clone)]
pub struct Authority {
    config: Arc<ClientConfig>,
    host: String,
    port: u16,
}

impl Authority {
    /// The one that `directory` is on. `roots` are the certificates its own
    /// server is checked against, in DER.
    pub fn new(directory: &str, roots: &[Vec<u8>]) -> Result<Authority, Error> {
        let (host, port, _) =
            parts(directory).ok_or(Error::Answer("its directory isn't an https address"))?;
        let bad = |_| Error::Machine("the authority's root certificates can't be read".into());
        let mut store = RootCertStore::empty();
        for root in roots {
            store.add(CertificateDer::from(root.clone())).map_err(bad)?;
        }
        // rustls marks ring's provider deprecated because ring has no
        // post-quantum key exchange. The join has the same one, and says why.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&version::TLS13])
            .map_err(bad)?
            .with_root_certificates(store)
            .with_no_client_auth();
        Ok(Authority {
            config: Arc::new(config),
            host: host.to_owned(),
            port,
        })
    }

    /// Sends `body` to `url`, or asks for it without one. `url` comes from the
    /// authority's own answers, and has to be on its own host: an answer can't
    /// send this machine to another one.
    pub fn send(&self, method: &str, url: &str, body: Option<&str>) -> Result<Answer, Error> {
        let (host, port, path) = parts(url).ok_or(Error::Answer("an address isn't https"))?;
        if (host, port) != (&*self.host, self.port) {
            return Err(Error::Answer("an address is on another host"));
        }
        let request = request(method, url, path, body);
        let bytes = self
            .exchange(request.as_bytes())
            .map_err(|e| Error::Unreachable(shown(&e.to_string())))?;
        read(&bytes, method == "HEAD").ok_or(Error::Answer("it isn't an HTTP answer"))
    }

    fn exchange(&self, request: &[u8]) -> std::io::Result<Vec<u8>> {
        let name = ServerName::try_from(self.host.clone()).map_err(std::io::Error::other)?;
        let mut last = std::io::Error::from(ErrorKind::NotFound);
        let mut addresses = (&*self.host, self.port).to_socket_addrs()?.take(4);
        let connection = loop {
            let Some(address) = addresses.next() else {
                return Err(last);
            };
            match Until::connect(&address, WITHIN) {
                Ok(connection) => break connection,
                Err(e) => last = e,
            }
        };
        let session =
            ClientConnection::new(self.config.clone(), name).map_err(std::io::Error::other)?;
        let mut stream = StreamOwned::new(session, connection);
        stream.write_all(request)?;
        stream.flush()?;
        let mut answer = Vec::new();
        // A server that closes without saying so in TLS gives an error here.
        // What it sent counts only if the answer says itself that it is whole,
        // which `read` checks.
        match stream.take(MAX_ANSWER).read_to_end(&mut answer) {
            Err(e) if e.kind() != ErrorKind::UnexpectedEof => Err(e),
            _ => Ok(answer),
        }
    }
}

fn request(method: &str, url: &str, path: &str, body: Option<&str>) -> String {
    // As the address has it, with a port or without. The authority makes its
    // own addresses from this header, and compares them with those that are
    // signed.
    let host = url.split('/').nth(2).unwrap_or_default();
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nhost: {host}\r\nuser-agent: nl-web-certs/{}\r\n\
         accept-encoding: identity\r\nconnection: close\r\n",
        env!("CARGO_PKG_VERSION"),
    );
    if let Some(body) = body {
        request.push_str(&format!(
            "content-type: application/jose+json\r\ncontent-length: {}\r\n",
            body.len()
        ));
    }
    request.push_str("\r\n");
    request.push_str(body.unwrap_or_default());
    request
}

/// Host, port and path of an https address with nothing unusual in it.
fn parts(url: &str) -> Option<(&str, u16, &str)> {
    let rest = url.strip_prefix("https://")?;
    if !rest.bytes().all(|b| b.is_ascii_graphic()) || rest.contains(['#', '@', '\\', '[']) {
        return None;
    }
    let (authority, path) = rest.split_at_checked(rest.find('/')?)?;
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, port.parse().ok()?),
        None => (authority, 443),
    };
    (!host.is_empty()).then_some((host, port, path))
}

/// An HTTP/1.1 answer that is there to its last byte. One without a length
/// that ends when the connection does isn't accepted, since nothing would tell
/// a whole one from one that was cut off.
fn read(bytes: &[u8], head_only: bool) -> Option<Answer> {
    let end = bytes.windows(4).position(|w| w == b"\r\n\r\n")?;
    let (head, body) = bytes.split_at_checked(end)?;
    let body = body.get(4..)?;
    let head = std::str::from_utf8(head).ok()?;
    let mut lines = head.split("\r\n");
    let status = lines.next()?.strip_prefix("HTTP/1.1 ")?.get(..3)?;
    let mut answer = Answer {
        status: number(status)?.try_into().ok()?,
        ..Answer::default()
    };
    let (mut length, mut chunked) = (None, false);
    for line in lines {
        let (name, value) = line.split_once(':')?;
        let value = value.trim_matches([' ', '\t']);
        match name.to_ascii_lowercase().as_str() {
            "content-length" if length.is_none() => length = Some(number(value)?),
            "content-length" => return None,
            "transfer-encoding" if value.eq_ignore_ascii_case("chunked") => chunked = true,
            "transfer-encoding" => return None,
            "replay-nonce" => answer.nonce = Some(value.to_owned()).filter(|n| is_nonce(n)),
            "location" => answer.location = Some(value.to_owned()),
            "retry-after" => answer.retry_after = number(value).and_then(|n| n.try_into().ok()),
            _ => {}
        }
    }
    answer.body = match (head_only || status == "204", chunked, length) {
        (true, ..) => Vec::new(),
        (_, true, None) => dechunked(body)?,
        (_, false, Some(length)) if length == body.len() => body.to_vec(),
        _ => return None,
    };
    Some(answer)
}

/// RFC 8555, 6.5.1: base64url, and nothing else goes into a signed head.
fn is_nonce(text: &str) -> bool {
    (1..=256).contains(&text.len()) && is_base64url(text)
}

pub(super) fn is_base64url(text: &str) -> bool {
    text.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn number(text: &str) -> Option<usize> {
    let digits = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    digits.then(|| text.parse().ok())?
}

fn dechunked(mut bytes: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let end = bytes.windows(2).position(|w| w == b"\r\n")?;
        let line = std::str::from_utf8(bytes.get(..end)?).ok()?;
        let size = line.split(';').next()?.trim();
        if size.is_empty() || !size.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let size = usize::from_str_radix(size, 16).ok()?;
        bytes = bytes.get(end.checked_add(2)?..)?;
        if size == 0 {
            // Trailers are left alone, but the end has to be there.
            return bytes.ends_with(b"\r\n").then_some(out);
        }
        let (chunk, rest) = bytes.split_at_checked(size)?;
        out.extend_from_slice(chunk);
        bytes = rest.strip_prefix(b"\r\n")?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_is_read_whole_or_not_at_all() {
        let answer = read(
            b"HTTP/1.1 201 Created\r\nReplay-Nonce: aB-_9\r\nLocation: https://a/1\r\nRetry-After: 3\r\n\
              Content-Length: 2\r\n\r\n{}",
            false,
        )
        .expect("an answer");
        assert_eq!((answer.status, &answer.body[..]), (201, &b"{}"[..]));
        assert_eq!(answer.nonce.as_deref(), Some("aB-_9"));
        assert_eq!(answer.location.as_deref(), Some("https://a/1"));
        assert_eq!(answer.retry_after, Some(3));

        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n1;x=y\r\nd\r\n0\r\n\r\n";
        assert_eq!(read(chunked, false).expect("chunks").body, b"abcd");
        for cut in 0..chunked.len() {
            assert_eq!(read(&chunked[..cut], false), None, "{cut}");
        }
        let head = b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n";
        assert!(read(head, true).is_some());
        assert_eq!(read(head, false), None);
    }

    #[test]
    fn what_can_be_read_in_two_ways_is_refused() {
        for headers in [
            "", // Ends with the connection.
            "Content-Length: 1\r\n",
            "Content-Length: 3\r\n",
            "Content-Length: +2\r\n",
            "Content-Length: 2\r\nContent-Length: 2\r\n",
            "Content-Length: 2\r\nTransfer-Encoding: chunked\r\n",
            "Transfer-Encoding: gzip, chunked\r\n",
            "no colon\r\n",
        ] {
            let answer = format!("HTTP/1.1 200 OK\r\n{headers}\r\n{{}}");
            assert_eq!(read(answer.as_bytes(), false), None, "{headers:?}");
        }
        assert_eq!(
            read(b"HTTP/1.1 2x0 OK\r\nContent-Length: 0\r\n\r\n", false),
            None
        );
        // It would go into the head of the next request.
        let odd = read(
            b"HTTP/1.1 200 OK\r\nReplay-Nonce: a\"b\r\nContent-Length: 0\r\n\r\n",
            false,
        );
        assert_eq!(odd.expect("an answer").nonce, None);
    }

    #[test]
    fn a_request_names_the_host_as_its_address_does() {
        for host in ["acme.example", "acme.example:443", "acme.example:14000"] {
            let url = format!("https://{host}/new-order?a=b");
            let (_, _, path) = parts(&url).expect("an address");
            let request = request("POST", &url, path, Some("{}"));
            assert!(
                request.starts_with(&format!("POST /new-order?a=b HTTP/1.1\r\nhost: {host}\r\n")),
                "{request}"
            );
            assert!(
                request.ends_with("content-length: 2\r\n\r\n{}"),
                "{request}"
            );
        }
    }

    #[test]
    fn requests_go_to_the_authority_alone() {
        let authority = Authority::new("https://acme.example:14000/dir", &[]).expect("an address");
        for url in [
            "http://acme.example:14000/x",
            "https://acme.example/x",
            "https://other.example:14000/x",
            "https://acme.example:14000@other.example/x",
            "https://acme.example:14000",
            "https://acme.example:14000/a b",
            "https://acme.example:14000/\r\nx: y",
            "https:///x",
            "/x",
            "",
        ] {
            assert!(
                matches!(authority.send("GET", url, None), Err(Error::Answer(_))),
                "{url:?}"
            );
        }
    }
}
