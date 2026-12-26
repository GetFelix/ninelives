//! A browser's request, read strictly (#548): what isn't plain HTTP/1.1 with
//! one length is refused before anything is published, so two readers of the
//! same bytes can never see two requests.
//!
//! Everything here is a function of its arguments.

use crate::host;

/// The most bytes a request's head may have, its line and headers together.
pub const MAX_HEAD: usize = 16 * 1024;

/// The most headers a request may have.
pub const MAX_HEADERS: usize = 100;

/// The longest a request target may be.
const MAX_TARGET: usize = 8 * 1024;

/// The methods the gateway takes. Others are refused with 501.
const METHODS: [&str; 7] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];

/// A request's head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    pub method: String,
    /// The path, as sent: it begins with `/`.
    pub path: String,
    /// What follows `?`, without it.
    pub query: Option<String>,
    /// Each header with its name in lower case, in the order sent.
    pub headers: Vec<(String, String)>,
    /// The host it names, without a port.
    pub host: String,
    /// The body's length: `content-length`, or 0.
    pub length: u64,
    /// Whether the connection may carry another request after this one.
    pub keep_alive: bool,
}

impl Head {
    /// The value of the header `name` (lower case), if it was sent once.
    pub fn header(&self, name: &str) -> Option<&str> {
        let mut found = self.headers.iter().filter(|(n, _)| n == name);
        let first = found.next()?;
        found.next().is_none().then_some(first.1.as_str())
    }
}

/// Why a request isn't taken, and the status it is answered with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bad {
    /// Its head is longer than [`MAX_HEAD`], or has more than [`MAX_HEADERS`]: 431.
    HeadTooLarge,
    /// Its target is too long: 414.
    TargetTooLong,
    /// A method the gateway doesn't take: 501.
    Method,
    /// Not HTTP/1.1 or 1.0: 505.
    Version,
    /// Its body is longer than the address takes: 413.
    TooLarge,
    /// A body without a length, by `transfer-encoding`: 411.
    NoLength,
    /// Anything else unclear: 400, with what.
    Unclear(&'static str),
}

impl Bad {
    /// The status the browser gets.
    pub fn status(self) -> u16 {
        match self {
            Bad::HeadTooLarge => 431,
            Bad::TargetTooLong => 414,
            Bad::Method => 501,
            Bad::Version => 505,
            Bad::TooLarge => 413,
            Bad::NoLength => 411,
            Bad::Unclear(_) => 400,
        }
    }

    /// What is wrong, in words.
    pub fn detail(self) -> &'static str {
        match self {
            Bad::HeadTooLarge => "the request's head is too large",
            Bad::TargetTooLong => "the address asked for is too long",
            Bad::Method => "that method isn't taken here",
            Bad::Version => "only HTTP/1.1 is spoken here",
            Bad::TooLarge => "the body is too large",
            Bad::NoLength => "send the body with a content-length",
            Bad::Unclear(what) => what,
        }
    }
}

/// The head at the start of `bytes`, and how many bytes it took, or `None`
/// when it hasn't all arrived. `body` is the most a body may be.
pub fn parse(bytes: &[u8], body: u64) -> Result<Option<(Head, usize)>, Bad> {
    let Some(end) = find(bytes, b"\r\n\r\n") else {
        return if bytes.len() > MAX_HEAD {
            Err(Bad::HeadTooLarge)
        } else {
            Ok(None)
        };
    };
    let taken = end.checked_add(4).ok_or(Bad::HeadTooLarge)?;
    if taken > MAX_HEAD {
        return Err(Bad::HeadTooLarge);
    }
    let text = std::str::from_utf8(bytes.get(..end).ok_or(Bad::HeadTooLarge)?)
        .map_err(|_| Bad::Unclear("the head isn't text"))?;
    let mut lines = text.split("\r\n");
    let line = lines.next().unwrap_or_default();
    let mut parts = line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Bad::Unclear("the request line isn't one"));
    };
    let old = match version {
        "HTTP/1.1" => false,
        "HTTP/1.0" => true,
        _ => return Err(Bad::Version),
    };
    if !METHODS.contains(&method) {
        return Err(Bad::Method);
    }
    if target.len() > MAX_TARGET {
        return Err(Bad::TargetTooLong);
    }
    if !target.starts_with('/')
        || !target.bytes().all(|b| b.is_ascii_graphic())
        || target.contains('#')
    {
        return Err(Bad::Unclear("the address asked for isn't a path"));
    }
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path, Some(query.to_owned())),
        None => (target, None),
    };
    let mut headers = Vec::new();
    for line in lines {
        if headers.len() >= MAX_HEADERS {
            return Err(Bad::HeadTooLarge);
        }
        // A line that goes on from the one before (obs-fold) is refused.
        let (name, value) = line
            .split_once(':')
            .ok_or(Bad::Unclear("a header has no colon"))?;
        if name.is_empty() || !name.bytes().all(is_token) {
            return Err(Bad::Unclear("a header's name isn't one"));
        }
        let value = value.trim_matches(|c| c == ' ' || c == '\t');
        if value.bytes().any(|b| b.is_ascii_control() && b != b'\t') {
            return Err(Bad::Unclear("a header's value has a control character"));
        }
        headers.push((name.to_ascii_lowercase(), value.to_owned()));
    }
    let named = |name: &'static str| headers.iter().filter(move |(n, _)| n == name);
    if named("transfer-encoding").next().is_some() {
        return Err(Bad::NoLength);
    }
    let length = match named("content-length").collect::<Vec<_>>().as_slice() {
        [] => 0,
        [(_, value)] if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) => {
            value.parse().map_err(|_| Bad::TooLarge)?
        }
        [_] => return Err(Bad::Unclear("content-length isn't a number")),
        _ => return Err(Bad::Unclear("content-length is sent more than once")),
    };
    if length > body {
        return Err(Bad::TooLarge);
    }
    let host = match named("host").collect::<Vec<_>>().as_slice() {
        [(_, value)] => host::asked(value).ok_or(Bad::Unclear("the host isn't a name"))?,
        [] => return Err(Bad::Unclear("no host is named")),
        _ => return Err(Bad::Unclear("the host is named more than once")),
    };
    let connection = named("connection")
        .flat_map(|(_, v)| v.split(','))
        .map(|token| token.trim().to_ascii_lowercase())
        .collect::<Vec<_>>();
    let keep_alive = if old {
        connection.iter().any(|t| t == "keep-alive")
    } else {
        !connection.iter().any(|t| t == "close")
    };
    let head = Head {
        method: method.to_owned(),
        path: path.to_owned(),
        query,
        headers,
        host,
        length,
        keep_alive,
    };
    Ok(Some((head, taken)))
}

fn find(bytes: &[u8], needle: &[u8]) -> Option<usize> {
    bytes.windows(needle.len()).position(|w| w == needle)
}

/// A token character (RFC 9110, 5.6.2).
fn is_token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

#[cfg(test)]
mod tests;
