#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;

#[test]
fn an_https_url_reads_into_host_port_and_path() {
    assert_eq!(
        Url::parse("https://IdP.example/realms/x?a=b").unwrap(),
        Url {
            host: "idp.example".to_owned(),
            port: 443,
            path: "/realms/x?a=b".to_owned(),
        }
    );
    assert_eq!(
        Url::parse("https://idp.example:8443").unwrap(),
        Url {
            host: "idp.example".to_owned(),
            port: 8443,
            path: "/".to_owned(),
        }
    );
    assert_eq!(
        Url::parse("https://10.0.0.1?x").unwrap().path,
        "/?x".to_owned()
    );
    for bad in [
        "http://idp.example/",
        "https://",
        "https://user@idp.example/",
        "https://idp.example/#frag",
        "https://[::1]/",
        "https://idp.example:0/",
        "https://idp.example:99999/",
        "https://idp example/",
        "https://idp.example/\u{e9}",
        "ftp://idp.example",
    ] {
        assert!(Url::parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn percent_encoding_keeps_only_unreserved_characters() {
    assert_eq!(percent_encode("a-b_c.d~e"), "a-b_c.d~e");
    assert_eq!(
        percent_encode("http://127.0.0.1:5/cb"),
        "http%3A%2F%2F127.0.0.1%3A5%2Fcb"
    );
    assert_eq!(percent_encode("a b&c=d"), "a%20b%26c%3Dd");
    assert_eq!(percent_decode("a%20b+c%2F").as_deref(), Some("a b c/"));
    assert_eq!(percent_decode("%2").as_deref(), None);
    assert_eq!(percent_decode("%zz").as_deref(), None);
    assert_eq!(percent_decode("%ff").as_deref(), None);
    assert_eq!(
        form_encode(&[("grant_type", "authorization_code"), ("code", "a/b")]),
        "grant_type=authorization_code&code=a%2Fb"
    );
}

#[test]
fn an_answer_reads_by_length_chunks_or_to_its_end() {
    let (status, body) =
        parse_answer(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}trailing").unwrap();
    assert_eq!((status, body.as_slice()), (200, b"{}".as_slice()));
    let (status, body) = parse_answer(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\n{\"a\r\n4;x=y\r\n\":1}\r\n0\r\n\r\n",
    )
    .unwrap();
    assert_eq!((status, body.as_slice()), (200, b"{\"a\":1}".as_slice()));
    let (status, body) = parse_answer(b"HTTP/1.0 400 Bad\r\nX: y\r\n\r\n{\"error\":1}").unwrap();
    assert_eq!(
        (status, body.as_slice()),
        (400, b"{\"error\":1}".as_slice())
    );
    for bad in [
        b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n{}".as_slice(),
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n{}",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{}\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
        b"SMTP 200\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nno colon\r\n\r\n",
        b"HTTP/1.1 200 OK",
    ] {
        assert!(
            parse_answer(bad).is_err(),
            "{}",
            String::from_utf8_lossy(bad)
        );
    }
}
