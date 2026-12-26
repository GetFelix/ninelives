//! A browser's request to a file of a site.

use crate::headers;
use crate::site::{File, Site};

/// The largest path of a request that is looked at, before it is decoded.
const MAX_TARGET: usize = 4 << 10;

/// What the server sends. `HEAD` has the headers of `GET` and no body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer<'a> {
    pub status: u16,
    pub headers: Vec<(&'static str, String)>,
    pub body: &'a [u8],
}

impl Answer<'_> {
    /// The value of a header, by its name in lower case.
    pub fn header(&self, name: &str) -> Option<&str> {
        let (_, value) = self.headers.iter().find(|(n, _)| *n == name)?;
        Some(value)
    }
}

/// Answers a request for `target`, the path and query as the browser sent
/// them, from `site`. `if_none_match` is that header, if it came.
///
/// A file comes whole: a range is not looked at, which a server may do. It is
/// kept by the browser alone and asked for again each time, so an update of
/// the app is seen at once and an unchanged file costs one short answer.
pub fn answer<'a>(
    site: &'a Site,
    method: &str,
    target: &str,
    if_none_match: Option<&str>,
) -> Answer<'a> {
    let head = method == "HEAD";
    if !head && method != "GET" {
        let mut answer = plain(
            405,
            b"This address has a file here. It can only be read.\n",
            false,
        );
        answer.headers.push(("allow", "GET, HEAD".to_owned()));
        return answer;
    }
    let (raw, query) = match target.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (target, None),
    };
    let Some(path) = decoded(raw) else {
        return plain(400, b"This path can't be read.\n", head);
    };
    let wanted = if path.is_empty() || path.ends_with('/') {
        format!("{path}index.html")
    } else {
        path
    };
    if let Some((path, file)) = site.file(&wanted) {
        return found(path, file, head, if_none_match);
    }
    // `/docs` for `/docs/`: without the slash, the page's own links would point
    // beside it.
    if site.file(&format!("{wanted}/index.html")).is_some() {
        let mut answer = plain(308, b"", head);
        let mut to = format!("/{}/", encoded(&wanted));
        if let Some(query) = query.filter(|q| q.bytes().all(|b| b.is_ascii_graphic())) {
            to.push('?');
            to.push_str(query);
        }
        answer.headers.push(("location", to));
        return answer;
    }
    plain(404, b"There is nothing here.\n", head)
}

fn found<'a>(path: &str, file: &'a File, head: bool, if_none_match: Option<&str>) -> Answer<'a> {
    let same = if_none_match.is_some_and(|given| matches_etag(given, &file.etag));
    let mut headers = common(headers::FILE_POLICY);
    headers.push(("etag", file.etag.clone()));
    headers.push(("cache-control", "private, no-cache".to_owned()));
    if same {
        return Answer {
            status: 304,
            headers,
            body: b"",
        };
    }
    headers.push(("content-type", content_type(path).to_owned()));
    headers.push(("content-length", file.bytes.len().to_string()));
    Answer {
        status: 200,
        headers,
        body: if head { b"" } else { &file.bytes },
    }
}

fn plain(status: u16, body: &'static [u8], head: bool) -> Answer<'static> {
    let mut headers = common(headers::POLICY);
    headers.push(("cache-control", "no-store".to_owned()));
    headers.push(("content-type", "text/plain; charset=utf-8".to_owned()));
    headers.push(("content-length", body.len().to_string()));
    Answer {
        status,
        headers,
        body: if head { b"" } else { body },
    }
}

fn common(policy: (&'static str, &str)) -> Vec<(&'static str, String)> {
    headers::ALWAYS
        .into_iter()
        .chain([policy])
        .map(|(name, value)| (name, value.to_owned()))
        .collect()
}

/// The path without its first slash, decoded once. `None` for one that is no
/// path, or whose decoded form holds what no file's name may: a slash or a
/// backslash that was hidden, a control character, or a step up.
fn decoded(raw: &str) -> Option<String> {
    if raw.len() > MAX_TARGET {
        return None;
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut bytes = raw.strip_prefix('/')?.bytes();
    while let Some(byte) = bytes.next() {
        if byte != b'%' {
            out.push(byte);
            continue;
        }
        let high = char::from(bytes.next()?).to_digit(16)?;
        let low = char::from(bytes.next()?).to_digit(16)?;
        let byte = u8::try_from(high.checked_mul(16)?.checked_add(low)?).ok()?;
        if byte == b'/' {
            return None;
        }
        out.push(byte);
    }
    let path = String::from_utf8(out).ok()?;
    let bad = path.chars().any(|c| c.is_control() || c == '\\')
        || path.split('/').any(|part| part == "." || part == "..");
    (!bad).then_some(path)
}

/// A path for a `location` header, with everything but plain letters, digits
/// and a few marks written as `%XX`. It never starts with a slash, since no
/// file's path does, so what is sent can't name another host.
fn encoded(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for byte in path.bytes() {
        match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(char::from(byte));
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// Whether `if-none-match` names this file. A cache on the way may have marked
/// the etag as weak, which says enough for this.
fn matches_etag(given: &str, etag: &str) -> bool {
    given
        .split(',')
        .map(str::trim)
        .any(|one| one == "*" || one.strip_prefix("W/").unwrap_or(one) == etag)
}

/// By the end of the name. Browsers are told not to guess, so what isn't here
/// is offered as a download.
fn content_type(path: &str) -> &'static str {
    let name = path.rsplit('/').next().unwrap_or(path);
    let ending = name.rsplit_once('.').map_or("", |(_, ending)| ending);
    match ending.to_ascii_lowercase().as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "json" | "map" => "application/json",
        "webmanifest" => "application/manifest+json",
        "txt" | "md" => "text/plain; charset=utf-8",
        "csv" => "text/csv; charset=utf-8",
        "xml" => "application/xml",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        "wasm" => "application/wasm",
        "pdf" => "application/pdf",
        "mp3" => "audio/mpeg",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        _ => "application/octet-stream",
    }
}
