//! The S3 transport against a local TLS server: certificates made with
//! `openssl` for the test, so no key is kept in the repository.

#![cfg(all(feature = "host", target_os = "linux"))]
#![deny(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nl_vm_backup::http::Response;
use nl_vm_backup::https::{Tls, TransportError, send};
use nl_vm_backup::repo::{S3Store, Store as _, StoreError};
use nl_vm_backup::s3::{Credentials, Endpoint, Request};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};

struct Pki {
    dir: PathBuf,
}

impl Drop for Pki {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn openssl(dir: &Path, args: &[&str]) {
    let ok = Command::new("openssl")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("openssl, which this test needs")
        .status
        .success();
    assert!(ok, "openssl {args:?}");
}

/// A CA, a server certificate for localhost and 127.0.0.1 signed by it,
/// and an unrelated CA.
fn pki(name: &str) -> Pki {
    let dir =
        std::env::temp_dir().join(format!("nl-vm-backup-https-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let ec = [
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-nodes",
    ];
    for (ca, cn) in [("ca", "test CA"), ("other", "another CA")] {
        let key = format!("{ca}.key");
        let pem = format!("{ca}.pem");
        let subj = format!("/CN={cn}");
        let mut args = vec!["req", "-x509"];
        args.extend(ec);
        args.extend([
            "-keyout",
            &key,
            "-out",
            &pem,
            "-days",
            "2",
            "-subj",
            &subj,
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign",
        ]);
        openssl(&dir, &args);
    }
    let mut args = vec!["req"];
    args.extend(ec);
    args.extend([
        "-keyout",
        "server.key",
        "-out",
        "server.csr",
        "-subj",
        "/CN=localhost",
    ]);
    openssl(&dir, &args);
    std::fs::write(
        dir.join("ext.cnf"),
        "subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\n\
         extendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature\n",
    )
    .unwrap();
    openssl(
        &dir,
        &[
            "x509",
            "-req",
            "-in",
            "server.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-out",
            "server.pem",
            "-days",
            "2",
            "-extfile",
            "ext.cnf",
        ],
    );
    Pki { dir }
}

/// Serves one connection: reads a request head and its body, then writes
/// what `answer` makes of the request and closes.
fn serve(pki: &Pki, answer: impl FnOnce(&[u8]) -> Vec<u8> + Send + 'static) -> u16 {
    let mut answer = Some(answer);
    serve_many(pki, 1, move |req| answer.take().unwrap()(req))
}

/// Serves `count` connections in turn, one request each.
fn serve_many(
    pki: &Pki,
    count: usize,
    mut answer: impl FnMut(&[u8]) -> Vec<u8> + Send + 'static,
) -> u16 {
    accept(pki, count, move |s| exchange(s, &mut answer))
}

/// Accepts `count` connections in turn and hands each, with TLS on it, to
/// `with`.
fn accept(
    pki: &Pki,
    count: usize,
    mut with: impl FnMut(StreamOwned<ServerConnection, TcpStream>) + Send + 'static,
) -> u16 {
    let chain: Vec<CertificateDer<'static>> =
        CertificateDer::pem_file_iter(pki.dir.join("server.pem"))
            .unwrap()
            .map(Result::unwrap)
            .collect();
    let key = PrivateKeyDer::from_pem_file(pki.dir.join("server.key")).unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = Arc::new(config);
    std::thread::spawn(move || {
        for _ in 0..count {
            let (tcp, _) = listener.accept().unwrap();
            let conn = ServerConnection::new(Arc::clone(&config)).unwrap();
            with(StreamOwned::new(conn, tcp));
        }
    });
    port
}

fn exchange(
    mut s: StreamOwned<ServerConnection, TcpStream>,
    answer: &mut impl FnMut(&[u8]) -> Vec<u8>,
) {
    let mut got = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let Ok(n) = s.read(&mut buf) else { return };
        if n == 0 {
            return;
        }
        got.extend_from_slice(&buf[..n]);
        let Some(end) = got.windows(4).position(|w| w == b"\r\n\r\n") else {
            continue;
        };
        let head = String::from_utf8_lossy(&got[..end]).to_lowercase();
        let length = head
            .lines()
            .find_map(|l| l.strip_prefix("content-length: "))
            .map_or(0, |v| v.trim().parse::<usize>().unwrap());
        if got.len() >= end + 4 + length {
            break;
        }
    }
    let out = answer(&got);
    let _ = s.write_all(&out);
    let _ = s.flush();
    s.conn.send_close_notify();
    let _ = s.flush();
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(30)
}

fn endpoint(host: &str, port: u16) -> Endpoint {
    Endpoint {
        host: host.to_owned(),
        port: Some(port),
        region: "us-east-1".to_owned(),
        bucket: "backups".to_owned(),
    }
}

fn tls(pki: &Pki, ca: &str) -> Tls {
    Tls::from_pem(&std::fs::read(pki.dir.join(ca)).unwrap()).unwrap()
}

fn signed(mut r: Request, e: &Endpoint) -> Request {
    r.sign(e, &Credentials::new("AKIA", "secret"), 1_766_534_400)
        .unwrap();
    r
}

#[test]
fn put_then_chunked_get() {
    let pki = pki("put");
    let (tx, rx) = std::sync::mpsc::channel();
    let port = serve(&pki, move |req| {
        tx.send(req.to_vec()).unwrap();
        b"HTTP/1.1 200 OK\r\nETag: \"1\"\r\nContent-Length: 0\r\n\r\n".to_vec()
    });
    let e = endpoint("localhost", port);
    let body = vec![7u8; 100_000];
    let r: Response = send(
        &tls(&pki, "ca.pem"),
        &e,
        &signed(Request::put(&e, "nl/chunks/ab/ab", &body), &e),
        &body,
        0,
        soon(),
    )
    .unwrap();
    assert_eq!(r.status, 200);
    let seen = rx.recv().unwrap();
    let text = String::from_utf8_lossy(&seen[..200]);
    assert!(
        text.starts_with("PUT /backups/nl/chunks/ab/ab HTTP/1.1\r\n"),
        "{text}"
    );
    assert!(seen.ends_with(&body));

    let port = serve(&pki, |_| {
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"
            .to_vec()
    });
    let e = endpoint("127.0.0.1", port);
    let r = send(
        &tls(&pki, "ca.pem"),
        &e,
        &signed(Request::get(&e, "nl/config"), &e),
        &[],
        10,
        soon(),
    )
    .unwrap();
    assert_eq!(r.body, b"abcde");
}

#[test]
fn head_reads_no_body() {
    let pki = pki("head");
    let port = serve(&pki, |_| {
        b"HTTP/1.1 200 OK\r\nContent-Length: 4194304\r\n\r\n".to_vec()
    });
    let e = endpoint("localhost", port);
    let r = send(
        &tls(&pki, "ca.pem"),
        &e,
        &signed(Request::head(&e, "nl/x"), &e),
        &[],
        0,
        soon(),
    )
    .unwrap();
    assert_eq!((r.status, r.body.len()), (200, 0));
}

#[test]
fn another_ca_is_refused() {
    let pki = pki("other");
    let port = serve(&pki, |_| {
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()
    });
    let e = endpoint("localhost", port);
    match send(
        &tls(&pki, "other.pem"),
        &e,
        &signed(Request::get(&e, "k"), &e),
        &[],
        0,
        soon(),
    ) {
        Err(TransportError::Io(_)) => {}
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_cut_answer_is_not_a_shorter_one() {
    let pki = pki("cut");
    let port = serve(&pki, |_| {
        b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc".to_vec()
    });
    let e = endpoint("localhost", port);
    match send(
        &tls(&pki, "ca.pem"),
        &e,
        &signed(Request::get(&e, "k"), &e),
        &[],
        100,
        soon(),
    ) {
        Err(TransportError::Cut) => {}
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_body_over_the_limit_is_refused() {
    let pki = pki("long");
    let port = serve(&pki, |_| {
        b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nhello world".to_vec()
    });
    let e = endpoint("localhost", port);
    match send(
        &tls(&pki, "ca.pem"),
        &e,
        &signed(Request::get(&e, "k"), &e),
        &[],
        5,
        soon(),
    ) {
        Err(TransportError::Http(_)) => {}
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_pem_without_certificates_is_refused() {
    assert!(matches!(
        Tls::from_pem(b"nothing here"),
        Err(TransportError::Roots)
    ));
}

#[test]
fn a_slow_answer_ends_at_the_deadline() {
    let pki = pki("slow");
    let port = accept(&pki, 1, |mut s| {
        let mut buf = [0u8; 1024];
        let _ = s.read(&mut buf);
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n");
        // A byte at a time, each well inside the timeout of one read.
        while s.write_all(b"x").and_then(|()| s.flush()).is_ok() {
            std::thread::sleep(Duration::from_millis(50));
        }
    });
    let e = endpoint("localhost", port);
    let started = Instant::now();
    match send(
        &tls(&pki, "ca.pem"),
        &e,
        &signed(Request::get(&e, "k"), &e),
        &[],
        100_000,
        started + Duration::from_secs(1),
    ) {
        Err(TransportError::Io(_)) => {}
        other => panic!("{other:?}"),
    }
    assert!(started.elapsed() < Duration::from_secs(20));
}

#[test]
fn padded_chunks_are_cut_off() {
    let pki = pki("padded");
    let port = accept(&pki, 1, |mut s| {
        let mut buf = [0u8; 1024];
        let _ = s.read(&mut buf);
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
        // One byte of body in every 900: 10000 bytes would take 9 MB.
        let chunk = format!("1;{}\r\nx\r\n", "p".repeat(900)).repeat(16);
        while s.write_all(chunk.as_bytes()).is_ok() {}
    });
    let e = endpoint("localhost", port);
    match send(
        &tls(&pki, "ca.pem"),
        &e,
        &signed(Request::get(&e, "k"), &e),
        &[],
        10_000,
        soon(),
    ) {
        Err(TransportError::Http(_)) => {}
        other => panic!("{other:?}"),
    }
}

fn reply(status: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn store(pki: &Pki, port: u16) -> S3Store {
    S3Store {
        endpoint: endpoint("localhost", port),
        credentials: Credentials::new("AKIA", "secret"),
        tls: tls(pki, "ca.pem"),
        now: || 1_766_534_400,
    }
}

#[test]
fn store_maps_statuses() {
    let pki = pki("statuses");
    let answers = [
        reply("404 Not Found", "<Error><Code>NoSuchKey</Code></Error>"),
        reply("404 Not Found", ""),
        reply(
            "412 Precondition Failed",
            "<Error><Code>PreconditionFailed</Code></Error>",
        ),
        reply("204 No Content", ""),
        reply("403 Forbidden", "<Error><Code>AccessDenied</Code></Error>"),
    ];
    let mut queue = answers.into_iter();
    let port = serve_many(&pki, 5, move |_| queue.next().unwrap());
    let s = store(&pki, port);
    assert_eq!(s.get("nl/config", 10).unwrap(), None);
    assert!(!s.exists("nl/chunks/ab/ab").unwrap());
    assert!(!s.put_new("nl/config", b"x").unwrap());
    s.delete("nl/backups/vm/b").unwrap();
    match s.put("nl/x", b"x") {
        Err(StoreError::S3(e)) => assert_eq!(e.to_string(), "S3 answered 403 AccessDenied"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn store_lists_every_page() {
    let pki = pki("pages");
    let (tx, rx) = std::sync::mpsc::channel();
    let pages = [
        "<ListBucketResult><IsTruncated>true</IsTruncated><Contents><Key>nl/a</Key><LastModified>2026-12-23T00:00:00.000Z</LastModified></Contents><NextContinuationToken>t+1</NextContinuationToken></ListBucketResult>",
        "<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>nl/b</Key><LastModified>2026-12-23T00:00:01.000Z</LastModified></Contents></ListBucketResult>",
    ];
    let mut queue = pages.into_iter();
    let port = serve_many(&pki, 2, move |req| {
        tx.send(
            String::from_utf8_lossy(req)
                .lines()
                .next()
                .unwrap()
                .to_owned(),
        )
        .unwrap();
        let body = queue.next().unwrap();
        format!(
            "HTTP/1.1 200 OK\r\nDate: Wed, 23 Dec 2026 21:34:17 GMT\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    });
    let s = store(&pki, port);
    let listing = s.list("nl/").unwrap();
    let keys: Vec<&str> = listing.objects.iter().map(|o| o.key.as_str()).collect();
    assert_eq!(keys, ["nl/a", "nl/b"]);
    assert_eq!(listing.objects[1].modified, 1_797_984_001);
    assert_eq!(listing.now, Some(1_797_984_000 + 21 * 3600 + 34 * 60 + 17));
    let first = rx.recv().unwrap();
    let second = rx.recv().unwrap();
    assert!(!first.contains("continuation-token"), "{first}");
    assert!(second.contains("continuation-token=t%2B1&"), "{second}");
}

#[test]
fn store_refuses_a_repeated_token() {
    let pki = pki("loop");
    let page = "<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>same</NextContinuationToken></ListBucketResult>";
    let port = serve_many(&pki, 2, move |_| reply("200 OK", page));
    assert!(store(&pki, port).list("nl/").is_err());
}
