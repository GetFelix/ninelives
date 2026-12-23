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

/// Accepts one connection and hands it, with TLS on it, to `with`.
fn accept(
    pki: &Pki,
    with: impl FnOnce(StreamOwned<ServerConnection, TcpStream>) + Send + 'static,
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
    std::thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let conn = ServerConnection::new(Arc::new(config)).unwrap();
        with(StreamOwned::new(conn, tcp));
    });
    port
}

/// Serves one connection: reads a request head and its body, then writes
/// `answer` (or what `answer` makes of the request) and closes.
fn serve(pki: &Pki, answer: impl FnOnce(&[u8]) -> Vec<u8> + Send + 'static) -> u16 {
    accept(pki, move |mut s| {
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
    })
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
    let port = accept(&pki, |mut s| {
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
    let port = accept(&pki, |mut s| {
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
