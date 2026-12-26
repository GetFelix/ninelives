#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::*;

const BODY: u64 = 1 << 20;

fn parsed(text: &str) -> Result<Option<(Head, usize)>, Bad> {
    parse(text.as_bytes(), BODY)
}

#[test]
fn a_plain_request_is_read() {
    let text = "POST /api/receipts?draft=1 HTTP/1.1\r\nHost: Desk.example:443\r\n\
                Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
    let (head, taken) = parsed(text).unwrap().unwrap();
    assert_eq!(taken, text.len() - 2);
    assert_eq!(head.method, "POST");
    assert_eq!(head.path, "/api/receipts");
    assert_eq!(head.query.as_deref(), Some("draft=1"));
    assert_eq!(head.host, "desk.example");
    assert_eq!(head.length, 2);
    assert!(head.keep_alive);
    assert_eq!(head.header("content-type"), Some("application/json"));
    let close = "GET / HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n";
    assert!(!parsed(close).unwrap().unwrap().0.keep_alive);
    let old = "GET / HTTP/1.0\r\nHost: a.example\r\n\r\n";
    assert!(!parsed(old).unwrap().unwrap().0.keep_alive);
}

#[test]
fn a_head_still_arriving_waits() {
    assert_eq!(parsed("GET / HTTP/1.1\r\nHost: a.example\r\n"), Ok(None));
    let long = format!("GET / HTTP/1.1\r\nX: {}", "a".repeat(MAX_HEAD));
    assert_eq!(parsed(&long), Err(Bad::HeadTooLarge));
}

/// Anything two readers could read two ways is refused before a call is
/// made of it: request smuggling needs a second reading.
#[test]
fn what_is_unclear_is_refused() {
    let host = "Host: a.example\r\n";
    let cases = [
        (
            format!("POST / HTTP/1.1\r\n{host}Transfer-Encoding: chunked\r\n\r\n"),
            411,
        ),
        (
            format!("POST / HTTP/1.1\r\n{host}Content-Length: 2\r\nContent-Length: 2\r\n\r\n"),
            400,
        ),
        (
            format!("POST / HTTP/1.1\r\n{host}Content-Length: +2\r\n\r\n"),
            400,
        ),
        (
            format!("POST / HTTP/1.1\r\n{host}Content-Length: 2097152\r\n\r\n"),
            413,
        ),
        ("GET / HTTP/1.1\r\n\r\n".to_owned(), 400),
        (format!("GET / HTTP/1.1\r\n{host}{host}\r\n"), 400),
        (format!("GET / HTTP/1.1\r\n{host} folded\r\n\r\n"), 400),
        (format!("GET / HTTP/1.1\r\n{host}Bad Name: x\r\n\r\n"), 400),
        (format!("GET / HTTP/1.1\r\n{host}X: a\u{1}b\r\n\r\n"), 400),
        (format!("GET http://a.example/ HTTP/1.1\r\n{host}\r\n"), 400),
        (format!("GET /a b HTTP/1.1\r\n{host}\r\n"), 400),
        (format!("GET /#x HTTP/1.1\r\n{host}\r\n"), 400),
        (format!("GET / HTTP/2.0\r\n{host}\r\n"), 505),
        (format!("TRACE / HTTP/1.1\r\n{host}\r\n"), 501),
        (format!("CONNECT a:443 HTTP/1.1\r\n{host}\r\n"), 501),
        (
            format!("GET /{} HTTP/1.1\r\n{host}\r\n", "a".repeat(9000)),
            414,
        ),
        ("GET / HTTP/1.1\r\nHost: 10.0.0.1\r\n\r\n".to_owned(), 400),
    ];
    for (text, status) in cases {
        let found = parsed(&text);
        assert_eq!(
            found.map(|_| ()).map_err(Bad::status),
            Err(status),
            "{text:?}"
        );
    }
    let many: String = (0..=MAX_HEADERS).map(|i| format!("X-{i}: a\r\n")).collect();
    let text = format!("GET / HTTP/1.1\r\n{host}{many}\r\n");
    assert_eq!(parsed(&text).map(|_| ()), Err(Bad::HeadTooLarge));
}
