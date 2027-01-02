//! Bounded, strict HTTP/1.1 request parsing and response writing with zero
//! `unsafe` code.
//!
//! Enforces T133 (request smuggling refusal) and T134 (header/body size and
//! time bounds): rejects ambiguous framing (`Transfer-Encoding` alongside
//! `Content-Length`), duplicate single-value headers (`Host`,
//! `Content-Length`), malformed targets, and control characters in header
//! names or values.

use std::fmt::Write as _;
use std::io::{self, Read, Write};

use nl_web::headers;

/// Maximum request head size in bytes (16 KiB, T134).
pub const MAX_HEAD_BYTES: usize = 16 * 1024;
/// Maximum number of HTTP headers per request (T134).
pub const MAX_HEADERS: usize = 128;
/// Maximum request target length in bytes.
pub const MAX_TARGET_BYTES: usize = 4 * 1024;

/// A strictly parsed HTTP/1.1 request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: String,
    pub target: String,
    pub version: String,
    /// Lowercase header names paired with trimmed values, preserving order.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpRequest {
    /// Returns the first value for `name` (case-insensitive ASCII lookup).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Returns all values for `name` (case-insensitive ASCII lookup).
    pub fn headers_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.headers
            .iter()
            .filter(move |(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Splits `target` into `(path, optional_query)`.
    pub fn path_and_query(&self) -> (&str, Option<&str>) {
        match self.target.split_once('?') {
            Some((path, query)) => (path, Some(query)),
            None => (&self.target, None),
        }
    }
}

/// An HTTP/1.1 response ready to serialize.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Builds a plain-text response carrying the gateway's mandatory security
    /// headers (`ALWAYS` + `POLICY`).
    pub fn plain(status: u16, body: impl Into<Vec<u8>>) -> Self {
        let body = body.into();
        let mut hdrs: Vec<(String, String)> = headers::ALWAYS
            .into_iter()
            .chain([headers::POLICY])
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        hdrs.push(("cache-control".to_owned(), "no-store".to_owned()));
        hdrs.push((
            "content-type".to_owned(),
            "text/plain; charset=utf-8".to_owned(),
        ));
        Self {
            status,
            headers: hdrs,
            body,
        }
    }

    /// Builds a JSON response carrying the gateway's mandatory security headers.
    pub fn json(status: u16, value: &serde_json::Value) -> Self {
        let body = value.to_string().into_bytes();
        let mut hdrs: Vec<(String, String)> = headers::ALWAYS
            .into_iter()
            .chain([headers::POLICY])
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        hdrs.push(("cache-control".to_owned(), "no-store".to_owned()));
        hdrs.push(("content-type".to_owned(), "application/json".to_owned()));
        Self {
            status,
            headers: hdrs,
            body,
        }
    }

    /// Returns the first header value matching `name` (case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Appends a header `(name, value)`.
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Serializes this response as HTTP/1.1 bytes with `Connection: close` and
    /// an exact `Content-Length`.
    pub fn write_to(&self, mut writer: impl Write) -> io::Result<()> {
        let reason = reason_phrase(self.status);
        let mut head = format!("HTTP/1.1 {} {reason}\r\n", self.status);
        let mut has_length = false;
        let mut has_conn = false;
        for (name, value) in &self.headers {
            if name.eq_ignore_ascii_case("content-length") {
                has_length = true;
            }
            if name.eq_ignore_ascii_case("connection") {
                has_conn = true;
            }
            if is_valid_header_name(name) && is_valid_header_value(value) {
                let _ = write!(head, "{name}: {value}\r\n");
            }
        }
        if !has_length {
            let _ = write!(head, "content-length: {}\r\n", self.body.len());
        }
        if !has_conn {
            head.push_str("connection: close\r\n");
        }
        head.push_str("\r\n");
        writer.write_all(head.as_bytes())?;
        writer.write_all(&self.body)?;
        writer.flush()
    }
}

/// Why parsing an incoming HTTP/1.1 request failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// Client closed the connection before sending a request.
    Eof,
    /// Malformed or ambiguous HTTP/1.1 request (answer `400 Bad Request`).
    BadRequest(&'static str),
    /// Request head exceeded [`MAX_HEAD_BYTES`] (answer `431`).
    HeadersTooLarge,
    /// Request body exceeded the configured cap (answer `413`).
    PayloadTooLarge,
    /// Underlying socket error or timeout.
    Io(String),
}

/// Reads and strictly validates one HTTP/1.1 request from `reader` with a
/// hard body cap of `max_body_bytes`.
pub fn read_request(
    mut reader: impl Read,
    max_body_bytes: usize,
) -> Result<HttpRequest, ParseError> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let head_end = loop {
        if let Some(pos) = find_crlf_crlf(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HEAD_BYTES {
            return Err(ParseError::HeadersTooLarge);
        }
        let n = reader
            .read(&mut chunk)
            .map_err(|e| ParseError::Io(e.to_string()))?;
        if n == 0 {
            if buf.is_empty() {
                return Err(ParseError::Eof);
            }
            return Err(ParseError::BadRequest("incomplete request head"));
        }
        if let Some(slice) = chunk.get(..n) {
            buf.extend_from_slice(slice);
        }
    };

    if head_end > MAX_HEAD_BYTES {
        return Err(ParseError::HeadersTooLarge);
    }
    let body_start = head_end.checked_add(4).ok_or(ParseError::HeadersTooLarge)?;
    let head_bytes = buf.get(..head_end).ok_or(ParseError::BadRequest("head"))?;
    let head_str = std::str::from_utf8(head_bytes)
        .map_err(|_| ParseError::BadRequest("non-utf8 request head"))?;

    let mut lines = head_str.split("\r\n");
    let request_line = lines
        .next()
        .ok_or(ParseError::BadRequest("missing request line"))?;
    let mut parts = request_line.split(' ');
    let method = parts
        .next()
        .filter(|m| !m.is_empty() && m.len() <= 16 && m.bytes().all(|b| b.is_ascii_uppercase()))
        .ok_or(ParseError::BadRequest("invalid HTTP method"))?;
    let target = parts
        .next()
        .filter(|t| {
            !t.is_empty()
                && t.len() <= MAX_TARGET_BYTES
                && t.starts_with('/')
                && t.bytes().all(|b| b.is_ascii_graphic())
        })
        .ok_or(ParseError::BadRequest("invalid request target"))?;
    let version = parts
        .next()
        .filter(|v| *v == "HTTP/1.1" || *v == "HTTP/1.0")
        .ok_or(ParseError::BadRequest("unsupported HTTP version"))?;
    if parts.next().is_some() {
        return Err(ParseError::BadRequest("trailing data on request line"));
    }

    let mut headers = Vec::new();
    let mut host_count: usize = 0;
    let mut content_length: Option<usize> = None;
    let mut has_transfer_encoding = false;

    for line in lines {
        if headers.len() >= MAX_HEADERS {
            return Err(ParseError::HeadersTooLarge);
        }
        // Reject obsolete line folding (RFC 9112 §5.2).
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(ParseError::BadRequest("obsolete header folding rejected"));
        }
        let Some((raw_name, raw_value)) = line.split_once(':') else {
            return Err(ParseError::BadRequest("malformed header line"));
        };
        if !is_valid_header_name(raw_name) {
            return Err(ParseError::BadRequest("invalid header name"));
        }
        let value = raw_value.trim_matches(|c| c == ' ' || c == '\t');
        if !is_valid_header_value(value) {
            return Err(ParseError::BadRequest("invalid header value"));
        }
        let name = raw_name.to_ascii_lowercase();
        if name == "host" {
            host_count = host_count.saturating_add(1);
            if host_count > 1 {
                return Err(ParseError::BadRequest("duplicate Host header"));
            }
        } else if name == "content-length" {
            if content_length.is_some() {
                return Err(ParseError::BadRequest("duplicate Content-Length header"));
            }
            if !value.bytes().all(|b| b.is_ascii_digit()) || value.is_empty() {
                return Err(ParseError::BadRequest("invalid Content-Length"));
            }
            let parsed = value
                .parse::<usize>()
                .map_err(|_| ParseError::PayloadTooLarge)?;
            content_length = Some(parsed);
        } else if name == "transfer-encoding" {
            has_transfer_encoding = true;
        }
        headers.push((name, value.to_owned()));
    }

    // Reject ambiguous framing (RFC 9112 §6.3; T133 smuggling defence).
    if has_transfer_encoding && content_length.is_some() {
        return Err(ParseError::BadRequest(
            "both Transfer-Encoding and Content-Length present",
        ));
    }
    if has_transfer_encoding {
        return Err(ParseError::BadRequest(
            "Transfer-Encoding is not accepted; send Content-Length",
        ));
    }

    let expected_len = content_length.unwrap_or(0);
    if expected_len > max_body_bytes {
        return Err(ParseError::PayloadTooLarge);
    }

    let already = buf.get(body_start..).unwrap_or_default();
    let mut body = Vec::with_capacity(expected_len.min(64 * 1024));
    if already.len() >= expected_len {
        if let Some(slice) = already.get(..expected_len) {
            body.extend_from_slice(slice);
        }
    } else {
        body.extend_from_slice(already);
        let remaining = expected_len.saturating_sub(body.len());
        let mut limited = reader.take(u64::try_from(remaining).unwrap_or(u64::MAX));
        limited
            .read_to_end(&mut body)
            .map_err(|e| ParseError::Io(e.to_string()))?;
        if body.len() != expected_len {
            return Err(ParseError::BadRequest("truncated request body"));
        }
    }

    Ok(HttpRequest {
        method: method.to_owned(),
        target: target.to_owned(),
        version: version.to_owned(),
        headers,
        body,
    })
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

pub(crate) fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

pub(crate) fn is_valid_header_value(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b == b'\t' || (0x20..=0x7e).contains(&b))
}

pub(crate) fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        302 => "Found",
        304 => "Not Modified",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Status",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_smuggling_and_duplicate_headers() {
        let te_cl = b"POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\ntest";
        assert!(matches!(
            read_request(&te_cl[..], 1024),
            Err(ParseError::BadRequest(_))
        ));

        let dup_cl = b"POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\ntest";
        assert!(matches!(
            read_request(&dup_cl[..], 1024),
            Err(ParseError::BadRequest(_))
        ));

        let dup_host = b"GET / HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n\r\n";
        assert!(matches!(
            read_request(&dup_host[..], 1024),
            Err(ParseError::BadRequest(_))
        ));

        let huge = b"POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 2000\r\n\r\n";
        assert_eq!(
            read_request(&huge[..], 1024),
            Err(ParseError::PayloadTooLarge)
        );
    }

    #[test]
    fn parses_clean_request() {
        let raw = b"POST /api/items?draft=1 HTTP/1.1\r\nHost: receipts.example.org\r\nContent-Type: application/json\r\nContent-Length: 10\r\n\r\n{\"ok\":123}";
        let req = read_request(&raw[..], 1024).unwrap();
        assert_eq!(req.method, "POST");
        assert_eq!(req.path_and_query(), ("/api/items", Some("draft=1")));
        assert_eq!(req.header("host"), Some("receipts.example.org"));
        assert_eq!(req.body, br#"{"ok":123}"#);
    }
}
