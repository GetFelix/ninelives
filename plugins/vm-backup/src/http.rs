//! Reading an HTTP/1.1 response from the bytes received so far, as the S3
//! transport gets them. Pure, so every framing case is tested without a
//! server.
//!
//! Only what S3 stores send is taken: a `Content-Length` or `chunked`
//! body, or none for HEAD, 204 and 304. A body with neither, which ends
//! when the connection does, is refused: a cut connection would look like
//! a shorter body.

/// Longest status line and headers read, any `100 Continue` before them
/// included.
pub const MAX_HEAD: usize = 64 * 1024;

/// Most bytes worth holding for a body of at most `max_body`: the head, the
/// trailers, and as much again as the body for chunk framing. A transport
/// stops there, or a server that sends its chunks a byte at a time or pads
/// them with extensions would grow the buffer without end.
pub const fn max_response(max_body: usize) -> usize {
    max_body
        .saturating_mul(2)
        .saturating_add(MAX_HEAD.saturating_mul(2))
}

/// A whole response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    /// Header names in lower case, values trimmed.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

/// Why the bytes are not a response this reader takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpError {
    /// The status line or a header is malformed.
    Head,
    /// The head is longer than [`MAX_HEAD`].
    HeadTooLong,
    /// The body is longer than the caller allows.
    BodyTooLong,
    /// Neither a length nor chunked, or both, a length that is not a
    /// number, or another transfer coding.
    Framing,
    /// A chunk's size line or its end is malformed.
    Chunk,
}

impl std::fmt::Display for HttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Head => "malformed response head",
            Self::HeadTooLong => "response head too long",
            Self::BodyTooLong => "response body too long",
            Self::Framing => "response body has no usable length",
            Self::Chunk => "malformed chunked body",
        })
    }
}

impl std::error::Error for HttpError {}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// The response in `buf`, `Ok(None)` while more bytes are needed.
/// `no_body` is set for a HEAD request. A body over `max_body` is refused
/// as soon as its length is known.
pub fn parse(buf: &[u8], no_body: bool, max_body: usize) -> Result<Option<Response>, HttpError> {
    let Some(((status, headers), at)) = head(buf)? else {
        return Ok(None);
    };
    let rest = buf.get(at..).unwrap_or_default();
    parse_body(status, headers, rest, no_body, max_body)
}

/// The head that `buf` starts with, passing over interim ones (1xx), and where
/// its body begins, or `None` while more is needed.
pub fn head(buf: &[u8]) -> Result<Option<(Head, usize)>, HttpError> {
    let mut at = 0usize;
    loop {
        let from = buf.get(at..).unwrap_or_default();
        let Some(end) = find(from, b"\r\n\r\n") else {
            return if buf.len() > MAX_HEAD {
                Err(HttpError::HeadTooLong)
            } else {
                Ok(None)
            };
        };
        if at.saturating_add(end) > MAX_HEAD {
            return Err(HttpError::HeadTooLong);
        }
        let read = parse_head(from.get(..end).unwrap_or_default())?;
        at = at.saturating_add(end).saturating_add(4);
        if !(100..200).contains(&read.0) {
            return Ok(Some((read, at)));
        }
    }
}

pub type Head = (u16, Vec<(String, String)>);

fn parse_head(head: &[u8]) -> Result<Head, HttpError> {
    let head = std::str::from_utf8(head).map_err(|_| HttpError::Head)?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or(HttpError::Head)?;
    let mut parts = status_line.splitn(3, ' ');
    let status = match (parts.next(), parts.next()) {
        (Some("HTTP/1.1" | "HTTP/1.0"), Some(code))
            if code.len() == 3 && code.bytes().all(|b| b.is_ascii_digit()) =>
        {
            code.parse::<u16>().map_err(|_| HttpError::Head)?
        }
        _ => return Err(HttpError::Head),
    };
    let mut headers = Vec::new();
    for line in lines {
        let (k, v) = line.split_once(':').ok_or(HttpError::Head)?;
        if k.is_empty() || !k.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(HttpError::Head);
        }
        headers.push((k.to_ascii_lowercase(), v.trim().to_owned()));
    }
    Ok((status, headers))
}

fn parse_body(
    status: u16,
    headers: Vec<(String, String)>,
    rest: &[u8],
    no_body: bool,
    max_body: usize,
) -> Result<Option<Response>, HttpError> {
    let lengths: Vec<&str> = headers
        .iter()
        .filter(|(k, _)| k == "content-length")
        .map(|(_, v)| v.as_str())
        .collect();
    let codings: Vec<&str> = headers
        .iter()
        .filter(|(k, _)| k == "transfer-encoding")
        .map(|(_, v)| v.as_str())
        .collect();
    let body = if no_body || status == 204 || status == 304 {
        Some(Vec::new())
    } else {
        body(&lengths, &codings, rest, max_body)?
    };
    Ok(body.map(|body| Response {
        status,
        headers,
        body,
    }))
}

fn body(
    lengths: &[&str],
    codings: &[&str],
    rest: &[u8],
    max_body: usize,
) -> Result<Option<Vec<u8>>, HttpError> {
    match (lengths, codings) {
        ([n], []) => {
            if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
                return Err(HttpError::Framing);
            }
            let n: usize = n.parse().map_err(|_| HttpError::Framing)?;
            if n > max_body {
                return Err(HttpError::BodyTooLong);
            }
            Ok(rest.get(..n).map(<[u8]>::to_vec))
        }
        // Chunked alone: `gzip, chunked` would hand back compressed bytes
        // as the object's.
        ([], [c]) if c.eq_ignore_ascii_case("chunked") => dechunk(rest, max_body),
        _ => Err(HttpError::Framing),
    }
}

/// A chunked body's bytes, `Ok(None)` until its last chunk and the blank
/// line after any trailers have arrived.
fn dechunk(mut rest: &[u8], max_body: usize) -> Result<Option<Vec<u8>>, HttpError> {
    let mut body = Vec::new();
    loop {
        let Some(eol) = find(rest, b"\r\n") else {
            return if rest.len() > 1024 {
                Err(HttpError::Chunk)
            } else {
                Ok(None)
            };
        };
        let line = std::str::from_utf8(rest.get(..eol).unwrap_or_default())
            .map_err(|_| HttpError::Chunk)?;
        let size_text = line.split(';').next().unwrap_or_default().trim();
        if size_text.is_empty()
            || size_text.len() > 16
            || !size_text.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(HttpError::Chunk);
        }
        let size = usize::from_str_radix(size_text, 16).map_err(|_| HttpError::Chunk)?;
        rest = rest.get(eol.saturating_add(2)..).unwrap_or_default();
        if size == 0 {
            // Trailers, if any, then a blank line.
            if rest.starts_with(b"\r\n") {
                return Ok(Some(body));
            }
            return match find(rest, b"\r\n\r\n") {
                Some(_) => Ok(Some(body)),
                None if rest.len() > MAX_HEAD => Err(HttpError::Chunk),
                None => Ok(None),
            };
        }
        if body.len().saturating_add(size) > max_body {
            return Err(HttpError::BodyTooLong);
        }
        let Some(data) = rest.get(..size) else {
            return Ok(None);
        };
        let after = rest.get(size..).unwrap_or_default();
        if after.len() < 2 {
            return Ok(None);
        }
        if !after.starts_with(b"\r\n") {
            return Err(HttpError::Chunk);
        }
        body.extend_from_slice(data);
        rest = after.get(2..).unwrap_or_default();
    }
}

#[cfg(test)]
mod tests;
