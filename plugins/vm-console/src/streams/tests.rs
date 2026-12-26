#![allow(clippy::unwrap_used)]

use super::*;
use crate::session::{NAMESPACE, in_stream};

fn streams(host: &str) -> Streams {
    let settings = Settings {
        machine: "compute-1".to_owned(),
        brokers: Vec::new(),
        server_name: "felix.example".to_owned(),
        tenant: "t1".to_owned(),
        token_file: "/token.jwt".into(),
        ca_file: "/ca.pem".into(),
        identity: None,
        control_plane: (host.to_owned(), 8443),
        control_token_file: "/control.jwt".into(),
    };
    Streams::new(&settings, NAMESPACE)
}

#[test]
fn a_stream_is_asked_for_in_memory_and_in_the_consoles_namespace() {
    let ask = body(&in_stream("compute-1", "web-1"));
    let request = streams("cp.example").request("tok", &ask);
    let (head, sent) = request.split_once("\r\n\r\n").unwrap();
    assert_eq!(sent, ask);
    assert!(ask.contains(r#""stream":"plg.vm.console.compute-1.web-1.in","#));
    assert!(ask.contains(r#""durable":false"#));
    let lines: Vec<&str> = head.split("\r\n").collect();
    let length = format!("Content-Length: {}", ask.len());
    assert_eq!(
        lines,
        [
            "POST /v1/tenants/t1/namespaces/system-consoles/streams HTTP/1.1",
            "Host: cp.example:8443",
            "Authorization: Bearer tok",
            "Content-Type: application/json",
            length.as_str(),
            "Connection: close",
        ]
    );
    assert!(
        streams("::1")
            .request("tok", "")
            .contains("Host: [::1]:8443\r\n")
    );
}

#[test]
fn the_status_is_read_from_the_first_line_alone() {
    assert_eq!(status(b"HTTP/1.1 201 Created\r\nX: y\r\n\r\n{}"), Some(201));
    assert_eq!(status(b"HTTP/1.1 409"), Some(409));
    for bad in [
        &b""[..],
        b"SSH-2.0",
        b"HTTP/1.1 ",
        b"HTTP/1.1 2x1 \r\n",
        b"\xff",
    ] {
        assert_eq!(status(bad), None);
    }
}

#[test]
fn a_token_that_could_change_the_request_is_no_token() {
    let path = std::env::temp_dir().join(format!("nl-console-token-{}", std::process::id()));
    for (text, token) in [
        ("a.b-c_d\n", Some("a.b-c_d")),
        ("", None),
        (" \n", None),
        ("a\r\nX: y", None),
    ] {
        std::fs::write(&path, text).unwrap();
        assert_eq!(read_token(&path).ok().as_deref(), token);
    }
    std::fs::remove_file(&path).unwrap();
}
