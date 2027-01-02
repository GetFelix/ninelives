use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

use super::*;
use crate::controlplane::{CpConn, Https};

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src/controlplane/testdata")
        .join(name)
}

/// Starts a one-shot TLS 1.3 server on localhost that reads one full HTTP/1.1
/// request, responds with `answer`, and returns the raw request bytes.
fn serve_once(answer: &'static [u8]) -> (u16, thread::JoinHandle<Vec<u8>>) {
    let chain = CertificateDer::pem_file_iter(testdata("server.pem"))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_file(testdata("server.key")).unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let server = rustls::ServerConnection::new(config).unwrap();
        let mut tls = rustls::StreamOwned::new(server, tcp);
        let mut request = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = tls.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            request.extend_from_slice(&buf[..n]);
            if let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&request[..end]).to_string();
                let length: usize = head
                    .lines()
                    .find_map(|l| l.strip_prefix("Content-Length: "))
                    .unwrap_or("0")
                    .parse()
                    .unwrap();
                if request.len() >= end.saturating_add(4).saturating_add(length) {
                    break;
                }
            }
        }
        tls.write_all(answer).unwrap();
        tls.conn.send_close_notify();
        let _ = tls.flush();
        request
    });
    (port, handle)
}

fn token_file(tag: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("fx-stream-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("token");
    std::fs::write(&path, "stream-operator-token\n").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    path
}

fn cp_conn(port: u16, token: &Path) -> CpConn {
    CpConn {
        address: format!("localhost:{port}"),
        tenant: "cluster".to_owned(),
        token_file: Some(token.to_owned()),
        ca_file: testdata("ca.pem"),
        identity: None,
        timeout: Duration::from_secs(10),
    }
}

fn cp_env() -> impl Fn(&str) -> Option<String> {
    |var| match var {
        "FX_CONTROL_PLANE" => Some("cp.example:8443".to_owned()),
        "FX_TENANT" => Some("cluster".to_owned()),
        "FX_TOKEN_FILE" => Some("/tmp/tok".to_owned()),
        "FX_CA_FILE" => Some("/tmp/ca.pem".to_owned()),
        _ => None,
    }
}

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn valid_mount_prefixes_are_accepted() {
    for ok in [
        "sensors/",
        "plant/line-4/temp/",
        "sensors",
        "a",
        "building/floor_2/zone.a/",
        "café/temp/",
        &"a".repeat(MAX_MOUNT_PREFIX_BYTES),
    ] {
        assert_eq!(validate_mount_prefix(ok), Ok(()), "prefix: {ok:?}");
    }
}

#[test]
fn invalid_mount_prefixes_are_rejected_locally() {
    let too_long = "a".repeat(MAX_MOUNT_PREFIX_BYTES + 1);
    let cases = [
        ("", "empty"),
        (&too_long, "maximum"),
        ("$", "'$'"),
        ("$sys/", "'$'"),
        ("$SYS/broker/", "'$'"),
        ("$share/group/sensors/", "'$'"),
        ("sensors/+/temp", "wildcards"),
        ("+", "wildcards"),
        ("sensors/#", "wildcards"),
        ("#", "wildcards"),
        ("sensors/\0bad", "control"),
        ("sensors/\nbad", "control"),
        ("sensors/\rbad", "control"),
        ("sensors/\tbad", "control"),
        ("sensors/\x1b[31m", "control"),
        ("sensors/\x7f", "control"),
        ("sensors/\u{0085}", "control"),
    ];
    for (bad, expect) in cases {
        let err = validate_mount_prefix(bad).unwrap_err();
        assert!(
            err.contains(expect),
            "prefix {bad:?} error {err:?} did not mention {expect:?}"
        );
    }
}

#[test]
fn tip_is_emitted_only_when_prefix_omits_trailing_slash() {
    assert_eq!(mount_prefix_tip("sensors/"), None);
    let tip = mount_prefix_tip("sensors").unwrap();
    assert!(tip.contains("does not end in '/'"), "{tip}");
    assert!(tip.contains("\"sensors/\""), "{tip}");
}

#[test]
fn parse_handles_ls_mount_unmount_flags_and_errors() {
    let env = cp_env();
    let Command::Stream(cmd) = parse(&args(&["ls", "--json"]), &env).unwrap() else {
        panic!("expected Command::Stream");
    };
    assert_eq!(cmd.ask, Ask::Ls);
    assert_eq!(cmd.namespace, "default");
    assert!(cmd.json);

    let Command::Stream(cmd) = parse(
        &args(&["mount", "sensors.raw", "sensors/", "--namespace", "plant"]),
        &env,
    )
    .unwrap() else {
        panic!("expected Command::Stream");
    };
    assert_eq!(
        cmd.ask,
        Ask::Mount {
            stream: "sensors.raw".to_owned(),
            prefix: "sensors/".to_owned(),
        }
    );
    assert_eq!(cmd.namespace, "plant");
    assert!(!cmd.json);

    let Command::Stream(cmd) = parse(&args(&["unmount", "sensors.raw"]), &env).unwrap() else {
        panic!("expected Command::Stream");
    };
    assert_eq!(
        cmd.ask,
        Ask::Unmount {
            stream: "sensors.raw".to_owned(),
        }
    );

    assert_eq!(parse(&args(&["--help"]), &env).unwrap(), Command::Help);

    // Invalid prefixes fail before any connection is made.
    assert!(
        parse(&args(&["mount", "sensors.raw", "sensors/+"]), &env)
            .unwrap_err()
            .contains("wildcards")
    );
    assert!(
        parse(&args(&["mount", "sensors.raw", "$sys/"]), &env)
            .unwrap_err()
            .contains("'$'")
    );
    assert!(
        parse(&args(&["mount", "sensors.raw", ""]), &env)
            .unwrap_err()
            .contains("empty")
    );

    // Invalid stream names and namespaces are refused locally.
    assert!(
        parse(&args(&["mount", "/stream/sensors.raw", "sensors/"]), &env)
            .unwrap_err()
            .contains("without /stream/")
    );
    assert!(
        parse(&args(&["mount", "../evil", "sensors/"]), &env)
            .unwrap_err()
            .contains("invalid stream name")
    );
    assert!(
        parse(&args(&["ls", "--namespace", "../bad"]), &env)
            .unwrap_err()
            .contains("invalid --namespace")
    );

    // Missing control plane settings fail cleanly.
    assert!(
        parse(&args(&["ls"]), &|_| None)
            .unwrap_err()
            .contains("FX_CONTROL_PLANE")
    );
    // Unknown or duplicate flags fail cleanly.
    assert!(
        parse(&args(&["ls", "--bogus"]), &env)
            .unwrap_err()
            .contains("unknown flag")
    );
    assert!(
        parse(&args(&["ls", "--namespace", "a", "--namespace", "b"]), &env)
            .unwrap_err()
            .contains("given twice")
    );
}

#[test]
fn mock_https_ls_lists_streams_with_mounts_and_durability_summary() {
    let body = br#"[{"stream":"wl.cal.out","shards":2,"replication_factor":3,"durable":true,"consistency":"Quorum","delivery":"AtLeastOnce","mount":null},{"stream":"sensors.raw","shards":1,"replication_factor":3,"durable":true,"consistency":"Quorum","delivery":"AtLeastOnce","mount":"sensors/"},{"stream":"ephemeral.scratch","shards":1,"replication_factor":1,"durable":false,"consistency":"Leader"}]"#;
    let response = Box::leak(
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            std::str::from_utf8(body).unwrap()
        )
        .into_bytes()
        .into_boxed_slice(),
    );
    let (port, server) = serve_once(response);
    let token = token_file("ls-text");
    let conn = cp_conn(port, &token);
    let mut cp = Https::new(&conn).unwrap();
    let cmd = Given {
        ask: Ask::Ls,
        namespace: "default".to_owned(),
        json: false,
        control_plane: conn,
    };
    let out = run(&mut cp, &cmd).unwrap();
    let req = String::from_utf8(server.join().unwrap()).unwrap();
    assert!(
        req.starts_with("GET /v1/tenants/cluster/namespaces/default/streams HTTP/1.1\r\n"),
        "{req}"
    );
    assert!(req.contains("\r\nAuthorization: Bearer stream-operator-token\r\n"));

    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 4, "{out}");
    assert!(
        lines[0].contains("STREAM")
            && lines[0].contains("MOUNT")
            && lines[0].contains("DURABILITY")
    );
    // Sorted alphabetically: ephemeral.scratch, sensors.raw, wl.cal.out
    assert!(
        lines[1].starts_with("ephemeral.scratch") && lines[1].contains("in-memory (Leader)"),
        "{out}"
    );
    assert!(
        lines[2].starts_with("sensors.raw")
            && lines[2].contains("sensors/")
            && lines[2].contains("durable (Quorum)"),
        "{out}"
    );
    assert!(
        lines[3].starts_with("wl.cal.out") && lines[3].contains(" - ") && lines[3].contains("2"),
        "{out}"
    );

    // Also test wrapped {"items":[...]} + --json output.
    let wrapped = br#"{"items":[{"stream":"sensors.raw","shards":1,"replication_factor":3,"durable":true,"consistency":"Quorum","mount":"sensors/"}]}"#;
    let response = Box::leak(
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            wrapped.len(),
            std::str::from_utf8(wrapped).unwrap()
        )
        .into_bytes()
        .into_boxed_slice(),
    );
    let (port, server) = serve_once(response);
    let conn = cp_conn(port, &token);
    let mut cp = Https::new(&conn).unwrap();
    let cmd = Given {
        ask: Ask::Ls,
        namespace: "plant".to_owned(),
        json: true,
        control_plane: conn,
    };
    let out = run(&mut cp, &cmd).unwrap();
    let req = String::from_utf8(server.join().unwrap()).unwrap();
    assert!(
        req.starts_with("GET /v1/tenants/cluster/namespaces/plant/streams HTTP/1.1\r\n"),
        "{req}"
    );
    let parsed: Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(parsed["command"], "stream ls");
    assert_eq!(parsed["namespace"], "plant");
    assert_eq!(parsed["streams"][0]["stream"], "sensors.raw");
    assert_eq!(parsed["streams"][0]["mount"], "sensors/");
    assert_eq!(parsed["streams"][0]["shards"], 1);
    assert_eq!(parsed["streams"][0]["replication_factor"], 3);
    assert_eq!(parsed["streams"][0]["durable"], true);
}

#[test]
fn mock_https_mount_sends_patch_and_prints_tip_when_missing_slash() {
    let body = br#"{"stream":"sensors.raw","shards":1,"replication_factor":3,"durable":true,"consistency":"Quorum","mount":"sensors/"}"#;
    let response = Box::leak(
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            std::str::from_utf8(body).unwrap()
        )
        .into_bytes()
        .into_boxed_slice(),
    );
    let (port, server) = serve_once(response);
    let token = token_file("mount");
    let conn = cp_conn(port, &token);
    let mut cp = Https::new(&conn).unwrap();
    let cmd = Given {
        ask: Ask::Mount {
            stream: "sensors.raw".to_owned(),
            prefix: "sensors/".to_owned(),
        },
        namespace: "default".to_owned(),
        json: false,
        control_plane: conn,
    };
    let out = run(&mut cp, &cmd).unwrap();
    let req = String::from_utf8(server.join().unwrap()).unwrap();
    assert!(
        req.starts_with(
            "PATCH /v1/tenants/cluster/namespaces/default/streams/sensors.raw HTTP/1.1\r\n"
        ),
        "{req}"
    );
    let sent_body = req.rsplit("\r\n\r\n").next().unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(sent_body).unwrap(),
        json!({ "mount": "sensors/" })
    );
    assert!(
        out.contains("mounted MQTT topic prefix \"sensors/\" on stream sensors.raw"),
        "{out}"
    );
    assert!(!out.contains("tip:"), "{out}");

    // Without trailing slash: prints tip in text mode and includes "tip" in JSON mode.
    let body_noslash = br#"{"stream":"sensors.raw","shards":1,"replication_factor":3,"durable":true,"mount":"sensors"}"#;
    let response = Box::leak(
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body_noslash.len(),
            std::str::from_utf8(body_noslash).unwrap()
        )
        .into_bytes()
        .into_boxed_slice(),
    );
    let (port, server) = serve_once(response);
    let conn = cp_conn(port, &token);
    let mut cp = Https::new(&conn).unwrap();
    let cmd = Given {
        ask: Ask::Mount {
            stream: "sensors.raw".to_owned(),
            prefix: "sensors".to_owned(),
        },
        namespace: "default".to_owned(),
        json: false,
        control_plane: conn,
    };
    let out = run(&mut cp, &cmd).unwrap();
    server.join().unwrap();
    assert!(
        out.contains("tip: mount prefix \"sensors\" does not end in '/'"),
        "{out}"
    );

    let (port, server) = serve_once(response);
    let conn = cp_conn(port, &token);
    let mut cp = Https::new(&conn).unwrap();
    let cmd = Given {
        ask: Ask::Mount {
            stream: "sensors.raw".to_owned(),
            prefix: "sensors".to_owned(),
        },
        namespace: "default".to_owned(),
        json: true,
        control_plane: conn,
    };
    let out = run(&mut cp, &cmd).unwrap();
    server.join().unwrap();
    let parsed: Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(parsed["command"], "stream mount");
    assert_eq!(parsed["mount"], "sensors");
    assert!(
        parsed["tip"]
            .as_str()
            .unwrap()
            .contains("does not end in '/'")
    );
}

#[test]
fn mock_https_unmount_sends_null_mount_patch() {
    let body = br#"{"stream":"sensors.raw","shards":1,"replication_factor":3,"durable":true,"mount":null}"#;
    let response = Box::leak(
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            std::str::from_utf8(body).unwrap()
        )
        .into_bytes()
        .into_boxed_slice(),
    );
    let (port, server) = serve_once(response);
    let token = token_file("unmount");
    let conn = cp_conn(port, &token);
    let mut cp = Https::new(&conn).unwrap();
    let cmd = Given {
        ask: Ask::Unmount {
            stream: "sensors.raw".to_owned(),
        },
        namespace: "default".to_owned(),
        json: false,
        control_plane: conn,
    };
    let out = run(&mut cp, &cmd).unwrap();
    let req = String::from_utf8(server.join().unwrap()).unwrap();
    assert!(
        req.starts_with(
            "PATCH /v1/tenants/cluster/namespaces/default/streams/sensors.raw HTTP/1.1\r\n"
        ),
        "{req}"
    );
    let sent_body = req.rsplit("\r\n\r\n").next().unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(sent_body).unwrap(),
        json!({ "mount": null })
    );
    assert_eq!(
        out,
        "unmounted MQTT topic prefix from stream sensors.raw (namespace default)\n"
    );

    // JSON output for unmount.
    let (port, server) = serve_once(response);
    let conn = cp_conn(port, &token);
    let mut cp = Https::new(&conn).unwrap();
    let cmd = Given {
        ask: Ask::Unmount {
            stream: "sensors.raw".to_owned(),
        },
        namespace: "default".to_owned(),
        json: true,
        control_plane: conn,
    };
    let out = run(&mut cp, &cmd).unwrap();
    server.join().unwrap();
    let parsed: Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(parsed["command"], "stream unmount");
    assert_eq!(parsed["stream"], "sensors.raw");
    assert!(parsed["mount"].is_null());
}

#[test]
fn mock_https_409_overlap_conflict_is_surfaced_clearly() {
    let body = br#"{"error":"mount prefix 'sensors/line1/' overlaps existing mount 'sensors/' on stream 'sensors.raw'"}"#;
    let response = Box::leak(
        format!(
            "HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            std::str::from_utf8(body).unwrap()
        )
        .into_bytes()
        .into_boxed_slice(),
    );
    let (port, server) = serve_once(response);
    let token = token_file("conflict");
    let conn = cp_conn(port, &token);
    let mut cp = Https::new(&conn).unwrap();
    let cmd = Given {
        ask: Ask::Mount {
            stream: "sensors.line1".to_owned(),
            prefix: "sensors/line1/".to_owned(),
        },
        namespace: "default".to_owned(),
        json: false,
        control_plane: conn,
    };
    let err = run(&mut cp, &cmd).unwrap_err();
    server.join().unwrap();
    assert!(err.contains("mount conflict (409)"), "{err}");
    assert!(err.contains("sensors/line1/"), "{err}");
    assert!(err.contains("overlaps existing mount 'sensors/'"), "{err}");
    assert!(err.contains("fx stream ls --namespace default"), "{err}");
}

#[test]
fn mock_https_error_statuses_are_clear_and_escaped() {
    let token = token_file("errors");

    let (port, server) = serve_once(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
    let conn = cp_conn(port, &token);
    let mut cp = Https::new(&conn).unwrap();
    let err = cp
        .set_stream_mount("default", "missing", Some("sensors/"))
        .unwrap_err();
    server.join().unwrap();
    assert!(err.contains("not found") && err.contains("404"), "{err}");

    let (port, server) = serve_once(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
    let conn = cp_conn(port, &token);
    let mut cp = Https::new(&conn).unwrap();
    let err = cp.list_streams("default").unwrap_err();
    server.join().unwrap();
    assert!(
        err.contains("403") && err.contains("stream.manage"),
        "{err}"
    );

    let (port, server) = serve_once(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n");
    let conn = cp_conn(port, &token);
    let mut cp = Https::new(&conn).unwrap();
    let err = cp
        .set_stream_mount("default", "sensors.raw", None)
        .unwrap_err();
    server.join().unwrap();
    assert!(
        err.contains("401") && err.contains("fx cluster token"),
        "{err}"
    );

    // Terminal escape sequences in error responses are neutralized.
    let (port, server) =
        serve_once(b"HTTP/1.1 409 Conflict\r\nContent-Length: 14\r\n\r\nbad\x1b[2Joverlap");
    let conn = cp_conn(port, &token);
    let mut cp = Https::new(&conn).unwrap();
    let err = cp
        .set_stream_mount("default", "sensors.raw", Some("sensors/"))
        .unwrap_err();
    server.join().unwrap();
    assert!(err.contains("409") && !err.contains('\u{1b}'), "{err}");
}

struct FakeStreams {
    listed: Vec<StreamInfo>,
}

impl Streams for FakeStreams {
    fn list_streams(&mut self, _namespace: &str) -> Result<Vec<StreamInfo>, String> {
        Ok(self.listed.clone())
    }

    fn set_stream_mount(
        &mut self,
        _namespace: &str,
        stream: &str,
        mount: Option<&str>,
    ) -> Result<StreamInfo, String> {
        Ok(StreamInfo {
            stream: stream.to_owned(),
            shards: 1,
            replication_factor: 3,
            durable: true,
            consistency: Some("Quorum".to_owned()),
            delivery: Some("AtLeastOnce".to_owned()),
            mount: mount.map(str::to_owned),
        })
    }
}

#[test]
fn empty_stream_list_prints_helpful_message() {
    let mut cp = FakeStreams { listed: Vec::new() };
    let cmd = Given {
        ask: Ask::Ls,
        namespace: "sensors-ns".to_owned(),
        json: false,
        control_plane: CpConn {
            address: "cp.example:8443".to_owned(),
            tenant: "cluster".to_owned(),
            token_file: Some(PathBuf::from("/tmp/t")),
            ca_file: PathBuf::from("/tmp/ca.pem"),
            identity: None,
            timeout: Duration::from_secs(10),
        },
    };
    assert_eq!(
        run(&mut cp, &cmd).unwrap(),
        "no streams in namespace sensors-ns\n"
    );
}
