#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::*;

#[test]
fn content_length() {
    let full = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nETag: \"x\"\r\n\r\nhello";
    let r = parse(full, false, 10).unwrap().unwrap();
    assert_eq!((r.status, r.body.as_slice()), (200, &b"hello"[..]));
    assert_eq!(r.header("etag"), Some("\"x\""));
    // Every prefix is incomplete, not an error.
    for n in 0..full.len() {
        assert_eq!(parse(&full[..n], false, 10), Ok(None), "prefix {n}");
    }
    assert_eq!(parse(full, false, 4), Err(HttpError::BodyTooLong));
}

#[test]
fn chunked() {
    let full = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n1\r\n!\r\n0\r\nx-trailer: y\r\n\r\n";
    let r = parse(full, false, 10).unwrap().unwrap();
    assert_eq!(r.body, b"hello!");
    for n in 0..full.len() {
        assert_eq!(parse(&full[..n], false, 10), Ok(None), "prefix {n}");
    }
    let plain = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    assert_eq!(parse(plain, false, 10).unwrap().unwrap().body, b"");
    let long = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nb\r\n";
    assert_eq!(parse(long, false, 10), Err(HttpError::BodyTooLong));
    let bad = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloXX";
    assert_eq!(parse(bad, false, 10), Err(HttpError::Chunk));
    let bad_size = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n";
    assert_eq!(parse(bad_size, false, 10), Err(HttpError::Chunk));
}

#[test]
fn no_body() {
    let head = b"HTTP/1.1 200 OK\r\nContent-Length: 4194304\r\n\r\n";
    let r = parse(head, true, 0).unwrap().unwrap();
    assert_eq!((r.status, r.body.len()), (200, 0));
    let gone = b"HTTP/1.1 204 No Content\r\n\r\n";
    assert_eq!(parse(gone, false, 0).unwrap().unwrap().status, 204);
}

#[test]
fn continue_then_answer() {
    let both = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    assert_eq!(parse(both, false, 0).unwrap().unwrap().status, 200);
    assert_eq!(parse(&both[..30], false, 0), Ok(None));
    // A server that only ever says "continue" is stopped at the head limit.
    let endless = b"HTTP/1.1 100 \r\n\r\n".repeat(MAX_HEAD / 8);
    assert_eq!(parse(&endless, false, 0), Err(HttpError::HeadTooLong));
}

#[test]
fn refused_framing() {
    for head in [
        &b"HTTP/1.1 200 OK\r\n\r\nbody until close"[..],
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx",
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999999\r\n\r\n",
    ] {
        assert_eq!(parse(head, false, 100), Err(HttpError::Framing));
    }
}

#[test]
fn refused_heads() {
    for head in [
        &b"HTTP/2 200 OK\r\n\r\n"[..],
        b"HTTP/1.1 20 OK\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nno colon\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nbad name: x\r\n\r\n",
        b"\xff\r\n\r\n",
    ] {
        assert_eq!(parse(head, false, 100), Err(HttpError::Head), "{head:?}");
    }
    let huge = vec![b'a'; MAX_HEAD + 1];
    assert_eq!(parse(&huge, false, 0), Err(HttpError::HeadTooLong));
}

#[test]
fn error_status_with_body() {
    let full = b"HTTP/1.1 404 Not Found\r\nContent-Length: 37\r\n\r\n<Error><Code>NoSuchKey</Code></Error>";
    let r = parse(full, false, 100).unwrap().unwrap();
    assert_eq!(r.status, 404);
    assert_eq!(r.body.len(), 37);
}
