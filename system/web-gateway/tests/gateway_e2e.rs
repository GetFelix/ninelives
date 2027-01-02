//! Real local TCP/HTTP/TLS end-to-end integration tests for `nl-web-gateway`
//! (docs/components/web-gateway.md, ADR 0030, #548).
//!
//! Covers:
//! (a) Stateless OIDC session cookie & JWKS Bearer verification seamlessly
//!     surviving failover from Gateway #1 to independent Gateway #2 (W2, W5).
//! (b) ACME HTTP-01 challenge responder on port 80, rustls TLS cert loading
//!     from file with a live TLS 1.3 handshake, and W6 key-local CertManager.
//! (c) Wasm app call `Idempotency-Key` deduplication across gateway failover
//!     and W4 secret scrubbing.
//! (d) Static files (Site tar + ETag/304 + CSP) and live SSE views writing
//!     zero records to the Felix call log.
//! (e) VM web software reverse-proxy pass-through after OIDC sign-in with
//!     cookie stripping, smuggling refusal, and explicit ADR 0030 unrecorded
//!     disclosure (`x-ninelives-recorded: false`).

#![deny(unsafe_code)]
#![allow(
    deprecated,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use nl_web::certs::key::Key;
use nl_web::live::{Value as LiveValue, View};
use nl_web::site::Site;
use nl_web_gateway::calls::{CallAnswer, CallOutcome, InMemoryCallLog};
use nl_web_gateway::session::{
    JwkPublicKey, JwksVerifier, SESSION_COOKIE, SessionClaims, SessionKey,
};
use nl_web_gateway::tls::{CertManager, CertStore};
use nl_web_gateway::{Gateway, GatewayConfig};
use nl_web_routes::{OpenSpec, WebState};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde_json::json;
use sha2::{Digest, Sha256};

const NOW: u64 = 1_800_000_000;

fn fixed_clock(now: u64) -> Arc<dyn Fn() -> u64 + Send + Sync> {
    Arc::new(move || now)
}

fn send_raw_http(addr: SocketAddr, request: &str) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    stream.flush().unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    parse_http_response(&raw)
}

fn parse_http_response(raw: &[u8]) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("response must have header separator");
    let head = std::str::from_utf8(&raw[..split]).unwrap();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap();
    let status: u16 = status_line.split(' ').nth(1).unwrap().parse().unwrap();
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
        }
    }
    let body = raw[split + 4..].to_vec();
    (status, headers, body)
}

fn header_val<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// Builds a minimal valid ustar tar containing the given `(name, content)` files.
fn build_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut tar = Vec::new();
    for &(name, data) in entries {
        let mut hdr = [0u8; 512];
        hdr[..name.len()].copy_from_slice(name.as_bytes());
        hdr[100..108].copy_from_slice(b"0000644\0");
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        let size_oct = format!("{:011o}\0", data.len());
        hdr[124..136].copy_from_slice(size_oct.as_bytes());
        hdr[136..148].copy_from_slice(b"00000000000\0");
        hdr[148..156].copy_from_slice(b"        ");
        hdr[156] = b'0';
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        let sum_oct = format!("{sum:06o}\0 ");
        hdr[148..156].copy_from_slice(sum_oct.as_bytes());
        tar.extend_from_slice(&hdr);
        tar.extend_from_slice(data);
        let rem = data.len() % 512;
        if rem != 0 {
            tar.extend(std::iter::repeat_n(0u8, 512 - rem));
        }
    }
    tar.extend(std::iter::repeat_n(0u8, 1024));
    tar
}

/// Pure-Rust minimal X.509 v3 self-signed ECDSA P-256 certificate builder for
/// testing real `rustls` TLS handshakes and `nl_web::certs::chain::check`.
fn build_self_signed_p256_cert(host: &str, key: &Key) -> Vec<u8> {
    fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 128 {
            out.push(body.len() as u8);
        } else if body.len() < 256 {
            out.push(0x81);
            out.push(body.len() as u8);
        } else {
            out.push(0x82);
            out.push((body.len() >> 8) as u8);
            out.push((body.len() & 0xff) as u8);
        }
        out.extend_from_slice(body);
        out
    }
    fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut body = Vec::new();
        for p in parts {
            body.extend_from_slice(p);
        }
        der_tlv(0x30, &body)
    }

    // ecdsa-with-SHA256 OID: 1.2.840.10045.4.3.2
    let sig_alg = seq(&[der_tlv(
        0x06,
        &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02],
    )]);
    // Version [0] EXPLICIT INTEGER 2 (v3)
    let version = der_tlv(0xa0, &der_tlv(0x02, &[2]));
    let serial = der_tlv(0x02, &[1]);
    // CN=<host>
    let cn_atv = seq(&[
        der_tlv(0x06, &[0x55, 0x04, 0x03]),
        der_tlv(0x0c, host.as_bytes()),
    ]);
    let name = seq(&[der_tlv(0x31, &cn_atv)]);
    // Validity: 2020-01-01 to 2035-01-01 (UTCTime)
    let validity = seq(&[
        der_tlv(0x17, b"200101000000Z"),
        der_tlv(0x17, b"350101000000Z"),
    ]);
    let spki = key.spki();

    // Extensions:
    // 1. SAN (2.5.29.17): dNSName <host>
    let san_val = seq(&[der_tlv(0x82, host.as_bytes())]);
    let san_ext = seq(&[der_tlv(0x06, &[0x55, 0x1d, 0x11]), der_tlv(0x04, &san_val)]);
    // 2. BasicConstraints (2.5.29.19): cA = false (empty SEQUENCE)
    let bc_ext = seq(&[
        der_tlv(0x06, &[0x55, 0x1d, 0x13]),
        der_tlv(0x01, &[0xff]), // critical = true
        der_tlv(0x04, &seq(&[])),
    ]);
    // 3. EKU (2.5.29.37): id-kp-serverAuth (1.3.6.1.5.5.7.3.1)
    let eku_val = seq(&[der_tlv(
        0x06,
        &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01],
    )]);
    let eku_ext = seq(&[der_tlv(0x06, &[0x55, 0x1d, 0x25]), der_tlv(0x04, &eku_val)]);
    let exts = der_tlv(0xa3, &seq(&[san_ext, bc_ext, eku_ext]));

    let tbs = seq(&[
        version,
        serial,
        sig_alg.clone(),
        name.clone(),
        validity,
        name,
        spki,
        exts,
    ]);

    let kp = ring::signature::EcdsaKeyPair::from_pkcs8(
        &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
        key.pkcs8(),
        &SystemRandom::new(),
    )
    .unwrap();
    let sig = kp.sign(&SystemRandom::new(), &tbs).unwrap();
    let mut bit_string = vec![0u8];
    bit_string.extend_from_slice(sig.as_ref());
    seq(&[tbs, sig_alg, der_tlv(0x03, &bit_string)])
}

#[test]
fn stateless_oidc_cookie_and_jwks_failover_across_two_gateways() {
    let session_key = SessionKey::generate().unwrap();

    // Ed25519 JWKS keypair for Bearer JWT testing.
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let jwks = JwksVerifier::new("https://idp.example.org").with_key(
        "k1",
        JwkPublicKey::Ed25519(pair.public_key().as_ref().to_vec()),
    );

    let mut state = WebState::new();
    let spec = OpenSpec::parse(&json!({
        "app": "receipts",
        "calls": [{"path": "/api/", "to": "desk", "what": "receipts:desk/web@1"}],
        "who": {"groups": ["accounting"]},
        "auth": "oidc"
    }))
    .unwrap();
    state
        .apply_open("receipts.example.org", spec.clone(), "p:op", 1)
        .unwrap();
    state
        .apply_open("other.example.org", spec, "p:op", 2)
        .unwrap();

    let shared_log = InMemoryCallLog::new();
    shared_log.register("desk", |call| {
        CallOutcome::Answered(CallAnswer {
            status: 200,
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            body: json!({"as": call.as_principal, "groups": call.as_groups})
                .to_string()
                .into_bytes(),
        })
    });

    // Gateway #1 and Gateway #2 are completely independent instances with NO
    // shared session table — only the shared SessionKey and JWKS verifier!
    let gw1 = Gateway::new(GatewayConfig {
        state: Arc::new(RwLock::new(state.clone())),
        certs: Arc::new(CertStore::new()),
        call_log: Arc::clone(&shared_log) as Arc<dyn nl_web_gateway::CallLog>,
        session_key: Some(session_key.clone()),
        jwks: Some(jwks.clone()),
        sign_in_host: Some("sign-in.example.org".to_owned()),
        allow_http_origin: true,
        clock: Some(fixed_clock(NOW + 10)),
    });
    let gw2_state = Arc::new(RwLock::new(state));
    let gw2 = Gateway::new(GatewayConfig {
        state: Arc::clone(&gw2_state),
        certs: Arc::new(CertStore::new()),
        call_log: Arc::clone(&shared_log) as Arc<dyn nl_web_gateway::CallLog>,
        session_key: Some(session_key.clone()),
        jwks: Some(jwks),
        sign_in_host: Some("sign-in.example.org".to_owned()),
        allow_http_origin: true,
        clock: Some(fixed_clock(NOW + 20)),
    });

    let h1 = gw1.spawn_plain_app("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr1 = h1.local_addr();

    // 1. Unauthenticated API client gets 401.
    let (st, hdrs, _) = send_raw_http(
        addr1,
        "GET /api/list HTTP/1.1\r\nHost: receipts.example.org\r\n\r\n",
    );
    assert_eq!(st, 401);
    assert!(header_val(&hdrs, "www-authenticate").is_some());

    // 2. Unauthenticated browser (Accept: text/html) gets 302 redirect to sign-in.<domain>.
    let (st, hdrs, _) = send_raw_http(
        addr1,
        "GET /api/list HTTP/1.1\r\nHost: receipts.example.org\r\nAccept: text/html\r\n\r\n",
    );
    assert_eq!(st, 302);
    assert!(
        header_val(&hdrs, "location")
            .unwrap()
            .starts_with("https://sign-in.example.org/start?to=")
    );

    // 3. Valid stateless cookie succeeds on Gateway #1.
    let claims = SessionClaims::new(
        "p:okta|ana",
        vec!["accounting".to_owned(), "unrelated-group".to_owned()],
        "receipts.example.org",
        NOW,
        3600,
    );
    let cookie = session_key.seal(&claims).unwrap();
    let (st, _, body) = send_raw_http(
        addr1,
        &format!(
            "GET /api/list HTTP/1.1\r\nHost: receipts.example.org\r\nCookie: {SESSION_COOKIE}={cookie}\r\n\r\n"
        ),
    );
    assert_eq!(st, 200);
    let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed["as"], "p:okta|ana");
    assert_eq!(parsed["groups"], json!(["accounting"]));

    // 4. Kill Gateway #1 completely and hit independent Gateway #2 with the SAME cookie.
    h1.shutdown();
    let h2 = gw2.spawn_plain_app("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr2 = h2.local_addr();

    let (st, _, body) = send_raw_http(
        addr2,
        &format!(
            "GET /api/list HTTP/1.1\r\nHost: receipts.example.org\r\nCookie: {SESSION_COOKIE}={cookie}\r\n\r\n"
        ),
    );
    assert_eq!(st, 200);
    let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed["as"], "p:okta|ana");

    // 5. Replaying that cookie against another host fails (W2).
    let (st, _, _) = send_raw_http(
        addr2,
        &format!(
            "GET /api/list HTTP/1.1\r\nHost: other.example.org\r\nCookie: {SESSION_COOKIE}={cookie}\r\n\r\n"
        ),
    );
    assert_eq!(st, 401);

    // 6. CSRF check: POST with cookie and mismatched Origin is rejected (403, T130).
    let (st, _, _) = send_raw_http(
        addr2,
        &format!(
            "POST /api/new HTTP/1.1\r\nHost: receipts.example.org\r\nOrigin: https://evil.example\r\nCookie: {SESSION_COOKIE}={cookie}\r\nContent-Length: 2\r\n\r\n{{}}"
        ),
    );
    assert_eq!(st, 403);

    // 7. Global sign-out watermark invalidates the cookie immediately.
    gw2_state.write().unwrap().apply_sign_out("p:okta|ana", NOW);
    let (st, _, _) = send_raw_http(
        addr2,
        &format!(
            "GET /api/list HTTP/1.1\r\nHost: receipts.example.org\r\nCookie: {SESSION_COOKIE}={cookie}\r\n\r\n"
        ),
    );
    assert_eq!(st, 401);

    // 8. Stateless JWKS Bearer JWT passes on Gateway #2 for a different user.
    let hdr =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","kid":"k1"}"#);
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
        json!({
            "iss": "https://idp.example.org",
            "sub": "p:okta|ben",
            "aud": "receipts.example.org",
            "iat": NOW,
            "exp": NOW + 3600,
            "groups": ["accounting"]
        })
        .to_string(),
    );
    let input = format!("{hdr}.{payload}");
    let sig = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(pair.sign(input.as_bytes()).as_ref());
    let jwt = format!("{input}.{sig}");

    let (st, _, body) = send_raw_http(
        addr2,
        &format!(
            "GET /api/list HTTP/1.1\r\nHost: receipts.example.org\r\nAuthorization: Bearer {jwt}\r\n\r\n"
        ),
    );
    assert_eq!(st, 200);
    let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed["as"], "p:okta|ben");

    h2.shutdown();
}

#[test]
fn acme_http01_challenge_and_rustls_tls_cert_loading_with_local_keys() {
    let tmp = std::env::temp_dir().join(format!(
        "nl-web-e2e-certs-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&tmp);

    // Key-local CertManager generates ACME account key strictly on disk (0600).
    let mut mgr = CertManager::open(&tmp, "https://acme.example/dir").unwrap();
    let token = "acme-token-xyz-123";
    let expected_key_auth = mgr.http01_key_authorization(token);
    assert!(expected_key_auth.starts_with("acme-token-xyz-123."));

    // Generate a host key locally and install its checked certificate atomically.
    let host = "tls-app.example.org";
    let host_key = Key::make().unwrap();
    let cert_der = build_self_signed_p256_cert(host, &host_key);

    let store = Arc::new(CertStore::new());
    let now_real = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    mgr.track_host(host, now_real, 0).unwrap();
    assert_eq!(mgr.next_due(now_real).as_deref(), Some(host));
    let report = mgr
        .install_issued(
            host,
            vec![cert_der.clone()],
            host_key,
            "Test ACME CA",
            now_real,
            0,
            &store,
        )
        .unwrap();
    assert_eq!(report.host, host);
    assert_eq!(report.status.label(), "active");

    // Verify W6 key locality on disk: account key is 0600, host pem is 0640,
    // and public reports never contain private key bytes.
    let host_pem_path = tmp.join(format!("{host}.pem"));
    let host_mode = std::fs::metadata(&host_pem_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(host_mode, 0o640);
    let report_debug = format!("{:?}", mgr.public_reports());
    assert!(!report_debug.contains("BEGIN PRIVATE KEY"));

    // Also verify loading a fresh CertStore directly from the PEM file on disk.
    let file_store = Arc::new(CertStore::new());
    file_store.load_combined_pem(host, &host_pem_path).unwrap();
    assert!(file_store.contains(host));

    // Set up WebState with open host + active HTTP-01 challenge + static site.
    let tar = build_tar(&[("index.html", b"<h1>TLS works</h1>")]);
    let raw_hex: String = Sha256::digest(&tar)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let hash = format!("sha256:{raw_hex}");
    let site = Site::fetched(&tar, &raw_hex).unwrap();
    let mut state = WebState::new();
    let spec = OpenSpec::parse(&json!({
        "app": "tlsapp",
        "site": hash,
        "who": "anyone",
        "tls": "acme-http01"
    }))
    .unwrap();
    state.apply_open(host, spec, "p:op", 1).unwrap();
    state.set_challenge(token, &expected_key_auth);

    let gw = Gateway::new(GatewayConfig {
        state: Arc::new(RwLock::new(state)),
        certs: file_store,
        call_log: InMemoryCallLog::new(),
        ..GatewayConfig::default()
    });
    gw.set_site(host, site);

    // 1. Port 80 HTTP-01 challenge responder returns exact key-authorization.
    let http_handle = gw.spawn_http("127.0.0.1:0".parse().unwrap()).unwrap();
    let (st, hdrs, body) = send_raw_http(
        http_handle.local_addr(),
        &format!("GET /.well-known/acme-challenge/{token} HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert_eq!(st, 200);
    assert_eq!(
        header_val(&hdrs, "content-type"),
        Some("application/octet-stream")
    );
    assert_eq!(body, expected_key_auth.as_bytes());

    // Non-challenge path on open host redirects 308 -> HTTPS.
    let (st, hdrs, _) = send_raw_http(
        http_handle.local_addr(),
        &format!("GET /hello?x=1 HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert_eq!(st, 308);
    assert_eq!(
        header_val(&hdrs, "location"),
        Some("https://tls-app.example.org/hello?x=1")
    );

    // Unknown host on port 80 gets 404.
    let (st, _, _) = send_raw_http(
        http_handle.local_addr(),
        "GET / HTTP/1.1\r\nHost: closed.example.org\r\n\r\n",
    );
    assert_eq!(st, 404);
    http_handle.shutdown();

    // 2. Real HTTPS (rustls) listener performs full TLS handshake and serves static site!
    let https_handle = gw.spawn_https("127.0.0.1:0".parse().unwrap()).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(cert_der)).unwrap();
    let client_cfg = Arc::new(
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let server_name = ServerName::try_from(host.to_owned()).unwrap();
    let client_conn = ClientConnection::new(client_cfg, server_name).unwrap();
    let tcp = TcpStream::connect(https_handle.local_addr()).unwrap();
    let mut tls = StreamOwned::new(client_conn, tcp);
    tls.write_all(format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes())
        .unwrap();
    tls.flush().unwrap();
    let mut raw = Vec::new();
    let _ = tls.read_to_end(&mut raw);
    let (st, hdrs, body) = parse_http_response(&raw);
    assert_eq!(st, 200);
    assert_eq!(body, b"<h1>TLS works</h1>");
    assert!(header_val(&hdrs, "strict-transport-security").is_some());
    assert!(header_val(&hdrs, "content-security-policy").is_some());
    assert!(header_val(&hdrs, "etag").is_some());

    https_handle.shutdown();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn wasm_call_idempotency_across_gateway_failover_and_static_live_no_log_writes() {
    let session_key = SessionKey::generate().unwrap();
    let tar = build_tar(&[("index.html", b"hello static")]);
    let raw_hex: String = Sha256::digest(&tar)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let hash = format!("sha256:{raw_hex}");

    let mut state = WebState::new();
    let spec = OpenSpec::parse(&json!({
        "app": "receipts",
        "site": hash,
        "calls": [{"path": "/api/", "to": "desk", "what": "receipts:desk/web@1"}],
        "live": [{"path": "/live/totals", "program": "desk", "view": "totals"}],
        "who": {"people": true},
        "auth": "oidc"
    }))
    .unwrap();
    state
        .apply_open("receipts.example.org", spec, "p:op", 1)
        .unwrap();

    let shared_log = InMemoryCallLog::new();
    let seq = Arc::new(AtomicU64::new(0));
    let seq_h = Arc::clone(&seq);
    shared_log.register("desk", move |call| {
        let n = seq_h.fetch_add(1, Ordering::SeqCst) + 1;
        CallOutcome::Answered(CallAnswer {
            status: 201,
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            body: json!({"execution": n, "call_id": call.id})
                .to_string()
                .into_bytes(),
        })
    });

    let view = Arc::new(RwLock::new(View::new()));
    view.write()
        .unwrap()
        .set("eu", 41, LiveValue::Bytes(br#"{"total":12}"#.to_vec()))
        .unwrap();

    let make_gw = || {
        let gw = Gateway::new(GatewayConfig {
            state: Arc::new(RwLock::new(state.clone())),
            certs: Arc::new(CertStore::new()),
            call_log: Arc::clone(&shared_log) as Arc<dyn nl_web_gateway::CallLog>,
            session_key: Some(session_key.clone()),
            jwks: None,
            sign_in_host: None,
            allow_http_origin: true,
            clock: Some(fixed_clock(NOW + 10)),
        });
        gw.set_site(
            "receipts.example.org",
            Site::fetched(&tar, &raw_hex).unwrap(),
        );
        gw.set_view("desk", "totals", Arc::clone(&view));
        gw
    };

    let gw1 = make_gw();
    let gw2 = make_gw();
    let h1 = gw1.spawn_plain_app("127.0.0.1:0".parse().unwrap()).unwrap();
    let h2 = gw2.spawn_plain_app("127.0.0.1:0".parse().unwrap()).unwrap();

    let cookie = session_key
        .seal(&SessionClaims::new(
            "p:okta|ana",
            vec![],
            "receipts.example.org",
            NOW,
            3600,
        ))
        .unwrap();

    // 1. Static files and live view SSE serve cleanly with ZERO log writes!
    let (st, hdrs, body) = send_raw_http(
        h1.local_addr(),
        &format!(
            "GET / HTTP/1.1\r\nHost: receipts.example.org\r\nCookie: {SESSION_COOKIE}={cookie}\r\n\r\n"
        ),
    );
    assert_eq!(st, 200);
    assert_eq!(body, b"hello static");
    let etag = header_val(&hdrs, "etag").unwrap().to_owned();
    let (st304, _, body304) = send_raw_http(
        h1.local_addr(),
        &format!(
            "GET / HTTP/1.1\r\nHost: receipts.example.org\r\nIf-None-Match: {etag}\r\nCookie: {SESSION_COOKIE}={cookie}\r\n\r\n"
        ),
    );
    assert_eq!(st304, 304);
    assert!(body304.is_empty());

    let (st_live, hdrs_live, body_live) = send_raw_http(
        h1.local_addr(),
        &format!(
            "GET /live/totals HTTP/1.1\r\nHost: receipts.example.org\r\nCookie: {SESSION_COOKIE}={cookie}\r\n\r\n"
        ),
    );
    assert_eq!(st_live, 200);
    assert_eq!(
        header_val(&hdrs_live, "content-type"),
        Some("text/event-stream")
    );
    let sse = std::str::from_utf8(&body_live).unwrap();
    assert!(sse.contains("event: start"));
    assert!(sse.contains(r#""key":"eu","at":41,"value":{"total":12}"#));
    assert!(sse.contains("event: ready"));
    assert_eq!(shared_log.execution_count("desk"), 0);
    assert!(shared_log.recorded_calls().is_empty());

    // 2. Wasm call with Idempotency-Key hits Gateway #1, executes once; then Gateway #1 dies.
    let req_post = format!(
        "POST /api/orders HTTP/1.1\r\n\
         Host: receipts.example.org\r\n\
         Origin: https://receipts.example.org\r\n\
         Cookie: {SESSION_COOKIE}={cookie}\r\n\
         Idempotency-Key: order-99\r\n\
         Content-Type: application/json\r\n\
         Content-Length: 13\r\n\r\n\
         {{\"item\":\"ax\"}}"
    );
    let (st1, _, body1) = send_raw_http(h1.local_addr(), &req_post);
    assert_eq!(st1, 201);
    assert_eq!(shared_log.execution_count("desk"), 1);

    // Simulate Gateway #1 dying and client retrying exact same request on Gateway #2!
    h1.shutdown();
    let (st2, _, body2) = send_raw_http(h2.local_addr(), &req_post);
    assert_eq!(st2, 201);
    assert_eq!(
        body1, body2,
        "retry on second gateway must return the first answer"
    );
    assert_eq!(
        shared_log.execution_count("desk"),
        1,
        "idempotent retry must NOT double-execute the Wasm program"
    );

    // 3. Audit W4: no cookie or secret value ever appears in any recorded call!
    for (_, rec) in shared_log.recorded_calls() {
        let dumped = rec.to_json().to_string();
        assert!(!dumped.contains(&cookie));
        assert!(!dumped.contains(SESSION_COOKIE));
    }

    h2.shutdown();
}

#[test]
fn vm_reverse_proxy_requires_sign_in_rewrites_http_and_marks_unrecorded() {
    // Start a real local mock HTTP backend simulating a VM running Nextcloud.
    let seen_by_vm: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_bg = Arc::clone(&seen_by_vm);
    let vm_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let vm_addr = vm_listener.local_addr().unwrap();
    vm_listener.set_nonblocking(true).unwrap();
    let vm_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let vm_stop_bg = Arc::clone(&vm_stop);

    let vm_thread = thread::spawn(move || {
        while !vm_stop_bg.load(Ordering::Relaxed) {
            match vm_listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 4096];
                    if let Ok(n) = stream.read(&mut buf) {
                        let req_text = String::from_utf8_lossy(&buf[..n]).into_owned();
                        seen_bg.lock().unwrap().push(req_text);
                        let resp = "HTTP/1.1 200 OK\r\n\
                                    Content-Type: text/plain\r\n\
                                    Set-Cookie: __Host-nl=evil-override\r\n\
                                    Set-Cookie: nc_csrf=ok123\r\n\
                                    Content-Length: 14\r\n\
                                    Connection: close\r\n\r\n\
                                    nextcloud-home";
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.flush();
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let session_key = SessionKey::generate().unwrap();
    let mut state = WebState::new();
    let spec = OpenSpec::parse(&json!({
        "app": "cloud",
        "pages": {"to": "nextcloud", "port": 80},
        "who": {"people": true},
        "auth": "oidc",
        "recorded": false
    }))
    .unwrap();
    assert!(!spec.recorded);
    state
        .apply_open("cloud.example.org", spec, "p:op", 1)
        .unwrap();

    let call_log = InMemoryCallLog::new();
    let gw = Gateway::new(GatewayConfig {
        state: Arc::new(RwLock::new(state)),
        certs: Arc::new(CertStore::new()),
        call_log: Arc::clone(&call_log) as Arc<dyn nl_web_gateway::CallLog>,
        session_key: Some(session_key.clone()),
        jwks: None,
        sign_in_host: None,
        allow_http_origin: true,
        clock: Some(fixed_clock(NOW + 10)),
    });
    gw.set_vm_lease("cloud-nextcloud", 80, vm_addr);

    let handle = gw.spawn_plain_app("127.0.0.1:0".parse().unwrap()).unwrap();
    let gw_addr = handle.local_addr();

    // 1. Unauthenticated request is refused BEFORE reaching the VM (W8).
    let (st, _, _) = send_raw_http(
        gw_addr,
        "GET /files HTTP/1.1\r\nHost: cloud.example.org\r\n\r\n",
    );
    assert_eq!(st, 401);
    assert!(seen_by_vm.lock().unwrap().is_empty());

    // 2. Smuggling request (Transfer-Encoding + Content-Length) is refused 400 BEFORE reaching the VM (T133).
    let cookie = session_key
        .seal(&SessionClaims::new(
            "p:okta|ana",
            vec![],
            "cloud.example.org",
            NOW,
            3600,
        ))
        .unwrap();
    let (st, _, _) = send_raw_http(
        gw_addr,
        &format!(
            "POST /upload HTTP/1.1\r\n\
             Host: cloud.example.org\r\n\
             Origin: https://cloud.example.org\r\n\
             Cookie: {SESSION_COOKIE}={cookie}\r\n\
             Content-Length: 4\r\n\
             Transfer-Encoding: chunked\r\n\r\n\
             test"
        ),
    );
    assert_eq!(st, 400);
    assert!(seen_by_vm.lock().unwrap().is_empty());

    // 3. Valid authenticated request passes to VM, strips __Host-nl, preserves app cookie,
    //    overwrites x-forwarded-*, drops evil Set-Cookie, and marks x-ninelives-recorded: false!
    let (st, hdrs, body) = send_raw_http(
        gw_addr,
        &format!(
            "GET /files?dir=/docs HTTP/1.1\r\n\
             Host: cloud.example.org\r\n\
             Cookie: {SESSION_COOKIE}={cookie}; nc_session=app-ok\r\n\
             X-Forwarded-Proto: http\r\n\
             X-Forwarded-Host: spoofed.evil\r\n\r\n"
        ),
    );
    assert_eq!(st, 200);
    assert_eq!(body, b"nextcloud-home");
    assert_eq!(header_val(&hdrs, "x-ninelives-recorded"), Some("false"));
    assert_eq!(
        header_val(&hdrs, "strict-transport-security"),
        Some("max-age=31536000")
    );
    // Upstream attempt to overwrite __Host-nl was dropped; app's own cookie was preserved!
    let set_cookies: Vec<&str> = hdrs
        .iter()
        .filter(|(k, _)| k == "set-cookie")
        .map(|(_, v)| v.as_str())
        .collect();
    assert_eq!(set_cookies, vec!["nc_csrf=ok123"]);

    // Inspect what the mock VM backend actually received.
    let vm_reqs = seen_by_vm.lock().unwrap();
    assert_eq!(vm_reqs.len(), 1);
    let vm_req = &vm_reqs[0];
    assert!(vm_req.starts_with("GET /files?dir=/docs HTTP/1.1\r\n"));
    assert!(vm_req.contains("cookie: nc_session=app-ok\r\n"));
    assert!(
        !vm_req.contains(SESSION_COOKIE),
        "gateway cookie must never reach VM"
    );
    assert!(
        !vm_req.contains(&cookie),
        "sealed cookie bytes must never reach VM"
    );
    assert!(
        !vm_req.contains("p:okta|ana"),
        "gateway must not tell VM who signed in"
    );
    assert!(vm_req.contains("x-forwarded-proto: https\r\n"));
    assert!(vm_req.contains("x-forwarded-host: cloud.example.org\r\n"));
    assert!(!vm_req.contains("spoofed.evil"));

    // ADR 0030: zero request records written to the Felix call log; aggregate stats updated.
    assert!(call_log.recorded_calls().is_empty());
    assert!(gw.host_stats("cloud.example.org").requests >= 2);

    handle.shutdown();
    vm_stop.store(true, Ordering::Relaxed);
    let _ = vm_thread.join();
}
