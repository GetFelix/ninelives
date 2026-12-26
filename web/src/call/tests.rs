#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use serde_json::{Value, json};

use super::*;
use crate::request::parse;

fn address() -> Address {
    Address {
        host: "desk.example".into(),
        calls: vec![
            Route {
                path: "/api/".into(),
                to: "desk".into(),
                what: "receipts:desk/web@1".into(),
            },
            Route {
                path: "/api/admin/".into(),
                to: "admin".into(),
                what: "receipts:admin/web@1".into(),
            },
        ],
        headers: vec!["x-request-kind".into(), "cookie".into()],
        by_s: 60,
        body: BODY,
        per_s: 10,
    }
}

fn asked(text: &str) -> Head {
    parse(text.as_bytes(), BODY).unwrap().unwrap().0
}

fn unframe(record: &[u8]) -> (Value, Vec<u8>) {
    let length = u32::from_be_bytes(record[..4].try_into().unwrap()) as usize;
    (
        serde_json::from_slice(&record[4..4 + length]).unwrap(),
        record[4 + length..].to_vec(),
    )
}

#[test]
fn the_longest_path_wins() {
    let a = address();
    assert_eq!(a.route("/api/receipts").unwrap().to, "desk");
    assert_eq!(a.route("/api").unwrap().to, "desk");
    assert_eq!(a.route("/api/admin/users").unwrap().to, "admin");
    assert_eq!(a.route("/apix"), None);
    assert_eq!(a.route("/index.html"), None);
}

/// What the browser can't set, and what never goes on the log.
#[test]
fn a_call_carries_only_what_it_may() {
    let a = address();
    let h = asked(
        "POST /api/receipts?draft=1 HTTP/1.1\r\nHost: desk.example\r\nCookie: s=secret\r\n\
         Authorization: Bearer t\r\nX-Forwarded-For: 1.2.3.4\r\nContent-Type: text/plain\r\n\
         X-Request-Kind: quick\r\nX-Other: no\r\nContent-Length: 2\r\n\r\n",
    );
    let record = call(&a, &a.calls[0], &h, b"hi", "c-1", 1_000_000);
    let (head, body) = unframe(&record);
    assert_eq!(body, b"hi");
    assert_eq!(
        head,
        json!({"call": 1, "id": "c-1", "what": "receipts:desk/web@1",
               "by": 1_000_000 + 30 * 1_000_000, "as": "anyone",
               "web": {"method": "POST", "path": "/api/receipts", "query": "draft=1",
                       "headers": [["content-type", "text/plain"], ["x-request-kind", "quick"]]}})
    );
    let text = String::from_utf8_lossy(&record);
    assert!(!text.contains("secret") && !text.contains("Bearer") && !text.contains("1.2.3.4"));
    // A browser's own `as` is a header like any other, and isn't passed on.
    let h = asked("GET /api/x HTTP/1.1\r\nHost: desk.example\r\nAs: p:admin\r\n\r\n");
    let (head, _) = unframe(&call(&a, &a.calls[0], &h, b"", "c-2", 0));
    assert_eq!(head["as"], "anyone");
    assert_eq!(head["web"]["headers"], json!([]));
}

#[test]
fn an_answer_key_names_the_gateway_escaped() {
    assert_eq!(
        answer_key("desk", "p:web/edge-1%", "c-1"),
        "desk/answer/p/p:web%2Fedge-1%25/c-1"
    );
}

fn answer(head: Value, body: &[u8]) -> Vec<u8> {
    let head = head.to_string().into_bytes();
    let mut out = (head.len() as u32).to_be_bytes().to_vec();
    out.extend(head);
    out.extend(body);
    out
}

/// felixd's answer, whose body for `answered` is the web's answer.
fn answered(web: Value, body: &[u8]) -> Vec<u8> {
    answer(json!({"outcome": "answered"}), &answer(web, body))
}

#[test]
fn an_answer_becomes_a_reply() {
    let ok = answered(
        json!({"status": 201,
               "headers": [["Content-Type", "text/plain"], ["Set-Cookie", "a=b"],
                           ["Strict-Transport-Security", "max-age=0"], ["x-total", "7"],
                           ["transfer-encoding", "chunked"]]}),
        b"made",
    );
    let r = reply(&ok, "c-1");
    assert_eq!(r.status, 201);
    assert_eq!(r.body, b"made");
    let named = |name: &str| {
        r.headers
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
            .collect::<Vec<_>>()
    };
    assert_eq!(named("content-type"), ["text/plain"]);
    assert_eq!(named("x-total"), ["7"]);
    assert_eq!(named("set-cookie"), Vec::<&str>::new());
    assert_eq!(named("transfer-encoding"), Vec::<&str>::new());
    assert_eq!(named("strict-transport-security"), ["max-age=31536000"]);

    let refused = answer(
        json!({"outcome": "refused", "code": 7, "detail": "no"}),
        b"",
    );
    let r = reply(&refused, "c-1");
    assert_eq!(r.status, 409);
    assert_eq!(
        serde_json::from_slice::<Value>(&r.body).unwrap(),
        json!({"code": 7, "detail": "no"})
    );
    assert_eq!(
        reply(&answer(json!({"outcome": "expired"}), b""), "c-1").status,
        504
    );
    let unknown = answer(json!({"outcome": "unknown", "detail": "lost"}), b"");
    assert_eq!(reply(&unknown, "c-1").status, 502);

    // What isn't an answer, or would split the reply, is the gateway's 502.
    for bad in [
        b"x".to_vec(),
        answer(json!({"outcome": "answered"}), b"not framed"),
        answered(json!({"headers": []}), b""),
        answered(json!({"status": 101}), b""),
        answered(json!({"status": 70000}), b""),
        answered(
            json!({"status": 200, "headers": [["x", "a\r\nset-cookie: s=1"]]}),
            b"",
        ),
        answered(json!({"status": 200, "headers": [["x y", "a"]]}), b""),
        answer(json!({"outcome": "refused", "code": "taken"}), b""),
        answer(json!({"outcome": "other"}), b""),
        answer(json!(["answered"]), b""),
    ] {
        assert_eq!(reply(&bad, "c-1").status, 502, "{bad:?}");
    }
}
