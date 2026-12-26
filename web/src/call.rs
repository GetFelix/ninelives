//! A request under a `calls` path becomes a call to a program, and its
//! answer becomes what the browser gets (web-gateway.md, "A request becomes a
//! call"; felixd's requests with answers, #457).
//!
//! Everything here is a function of its arguments: the id, the time and the
//! gateway's own name come from the caller.

use serde_json::{Value, json};

use crate::headers;
use crate::request::Head;

/// The latest a call may be taken up by default: 30 s after it is sent.
pub const BY_S: u64 = 30;

/// A body a call carries by default, and at most.
pub const BODY: u64 = 1 << 20;
pub const MOST_BODY: u64 = 4 << 20;

/// Headers a browser sends that go into the call. Never `cookie`,
/// `authorization` or its address: a call stays on the log.
const PASSED: [&str; 5] = [
    "accept",
    "accept-language",
    "content-type",
    "if-none-match",
    "if-match",
];

/// Headers that are never passed on, whatever an address lists.
const NEVER: [&str; 8] = [
    "cookie",
    "authorization",
    "proxy-authorization",
    "forwarded",
    "x-forwarded-for",
    "x-real-ip",
    "host",
    "content-length",
];

/// Headers an answer can't set: the gateway's own, and those of the
/// connection.
const DROPPED: [&str; 9] = [
    "set-cookie",
    "connection",
    "keep-alive",
    "transfer-encoding",
    "content-length",
    "upgrade",
    "trailer",
    "te",
    "proxy-authenticate",
];

/// Which program hears what is under a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    /// It begins and ends with `/`, or is `/`.
    pub path: String,
    /// The workload's id.
    pub to: String,
    /// The interface and function, for the program to read.
    pub what: String,
}

/// One open address, as piece 1 serves it: `anyone`, no sign-in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    pub host: String,
    pub calls: Vec<Route>,
    /// Headers passed on beside those every call has (`accept`,
    /// `accept-language`, `content-type`, `if-none-match`, `if-match`).
    pub headers: Vec<String>,
    /// Seconds a call may wait, at most [`BY_S`].
    pub by_s: u64,
    /// The largest body taken, at most [`MOST_BODY`].
    pub body: u64,
    /// Calls a second from one client address, in bursts of four times as
    /// many.
    pub per_s: u32,
}

impl Address {
    /// The route for `path`: the longest whose path it is under.
    pub fn route(&self, path: &str) -> Option<&Route> {
        self.calls
            .iter()
            .filter(|r| {
                r.path == "/" || path.starts_with(&r.path) || path == r.path.trim_end_matches('/')
            })
            .max_by_key(|r| r.path.len())
    }
}

/// The record that asks `route`'s program for `head` and `body`: a 4-byte
/// length, the head as JSON, and the body. `as` is `anyone`: piece 1 has no
/// sign-in, and a browser can't set it.
pub fn call(
    address: &Address,
    route: &Route,
    head: &Head,
    body: &[u8],
    id: &str,
    now_micros: u64,
) -> Vec<u8> {
    let headers: Vec<Value> = head
        .headers
        .iter()
        .filter(|(name, _)| {
            !NEVER.contains(&name.as_str())
                && (PASSED.contains(&name.as_str()) || address.headers.contains(name))
        })
        .map(|(name, value)| json!([name, value]))
        .collect();
    let mut web = serde_json::Map::new();
    web.insert("method".into(), json!(head.method));
    web.insert("path".into(), json!(head.path));
    if let Some(query) = &head.query {
        web.insert("query".into(), json!(query));
    }
    web.insert("headers".into(), Value::Array(headers));
    let by_s = address.by_s.min(BY_S);
    let by = now_micros.saturating_add(by_s.saturating_mul(1_000_000));
    let head = json!({"call": 1, "id": id, "what": route.what, "by": by, "as": "anyone",
                      "web": web});
    framed(&head, body)
}

/// A head and a body as calls and answers carry them.
fn framed(head: &Value, body: &[u8]) -> Vec<u8> {
    let head = head.to_string().into_bytes();
    let length = u32::try_from(head.len()).unwrap_or(u32::MAX).to_be_bytes();
    let mut record =
        Vec::with_capacity(4usize.saturating_add(head.len()).saturating_add(body.len()));
    record.extend(length);
    record.extend(head);
    record.extend(body);
    record
}

/// The key the answer to call `id` is under in cache `views`, for a gateway
/// that publishes as `principal` to `program`.
pub fn answer_key(program: &str, principal: &str, id: &str) -> String {
    format!("{program}/answer/p/{}/{id}", escape(principal))
}

/// `/` and `%` percent-encoded, as #457 names a caller.
fn escape(text: &str) -> String {
    text.replace('%', "%25").replace('/', "%2F")
}

/// What the browser gets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Reply {
    /// A reply of the gateway's own: JSON, with the headers every answer has.
    pub fn own(status: u16, body: &Value) -> Reply {
        let mut headers = always();
        headers.push(("content-type".to_owned(), "application/json".to_owned()));
        Reply {
            status,
            headers,
            body: body.to_string().into_bytes(),
        }
    }
}

fn always() -> Vec<(String, String)> {
    headers::ALWAYS
        .iter()
        .chain([&headers::POLICY])
        .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
        .collect()
}

/// Nothing came by `by`: the call may still be carried out if it was taken
/// up in time.
pub fn timed_out(id: &str) -> Reply {
    Reply::own(
        504,
        &json!({"id": id, "detail": "no answer in time; the call may still be carried out"}),
    )
}

/// The call couldn't be sent, or it is unsure whether it was.
pub fn unavailable(id: &str) -> Reply {
    Reply::own(
        503,
        &json!({"id": id, "detail": "the call couldn't be sent; try again"}),
    )
}

/// What the browser gets for the answer `payload` to call `id`. An answer is
/// felixd's (#457): a head with its `outcome`, and a body. For `answered`
/// the body is the web's own answer, framed the same way: a head with
/// `status` and `headers`, and the bytes.
pub fn reply(payload: &[u8], id: &str) -> Reply {
    let bad = || {
        Reply::own(
            502,
            &json!({"id": id, "detail": "the program's answer isn't one"}),
        )
    };
    let Some((outcome, body)) = unframed(payload) else {
        return bad();
    };
    let text = |key: &str| outcome.get(key).and_then(Value::as_str).unwrap_or_default();
    match text("outcome") {
        "answered" => {}
        "refused" => {
            let Some(code) = outcome.get("code").and_then(Value::as_u64) else {
                return bad();
            };
            return Reply::own(409, &json!({"code": code, "detail": text("detail")}));
        }
        "expired" => return timed_out(id),
        "unknown" => {
            return Reply::own(
                502,
                &json!({"id": id, "detail": "the call was taken up, and whether it was carried out is unknown"}),
            );
        }
        _ => return bad(),
    }
    let Some((head, body)) = unframed(body) else {
        return bad();
    };
    let Some(status) = head.get("status").and_then(Value::as_u64) else {
        return bad();
    };
    let Ok(status) = u16::try_from(status) else {
        return bad();
    };
    if !(200..600).contains(&status) {
        return bad();
    }
    let mut headers = always();
    let own: Vec<&str> = headers::ALWAYS
        .iter()
        .map(|(n, _)| *n)
        .chain([headers::POLICY.0])
        .collect();
    for pair in head
        .get("headers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let (Some(name), Some(value)) = (
            pair.get(0).and_then(Value::as_str),
            pair.get(1).and_then(Value::as_str),
        ) else {
            return bad();
        };
        let name = name.to_ascii_lowercase();
        let fits = !name.is_empty()
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !value.bytes().any(|b| b.is_ascii_control() && b != b'\t');
        if !fits {
            return bad();
        }
        if DROPPED.contains(&name.as_str()) || own.contains(&name.as_str()) {
            continue;
        }
        headers.push((name, value.to_owned()));
    }
    Reply {
        status,
        headers,
        body: body.to_vec(),
    }
}

fn unframed(payload: &[u8]) -> Option<(Value, &[u8])> {
    let (length, rest) = payload.split_first_chunk::<4>()?;
    let length = usize::try_from(u32::from_be_bytes(*length)).ok()?;
    let head = rest.get(..length)?;
    let body = rest.get(length..)?;
    let head: Value = serde_json::from_slice(head).ok()?;
    head.is_object().then_some((head, body))
}

#[cfg(test)]
mod tests;
