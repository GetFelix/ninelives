use std::net::TcpListener;
use std::path::Path;
use std::thread;

use super::*;

#[test]
fn principal_ids_are_felix_s() {
    // sha256("issuer.cluster.example|nl/worker-2/abab…ab/felixd")
    let sub = format!("nl/worker-2/{}/felixd", "ab".repeat(16));
    assert_eq!(
        principal_id("issuer.cluster.example", &sub),
        "fb1bdac068480f30a4f13a68a93dbd8f1495ea7ceaf9bf4eecdbd779ea5677e1"
    );
}

#[test]
fn answers_are_read_by_length_or_to_the_end() {
    let a = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 13\r\n\r\n{\"revoked\":2}trailing";
    assert_eq!(parse_answer(a).unwrap(), (200, b"{\"revoked\":2}".to_vec()));
    let a = b"HTTP/1.1 409 Conflict\r\n\r\nolder member";
    assert_eq!(parse_answer(a).unwrap(), (409, b"older member".to_vec()));
    assert!(parse_answer(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nshort").is_err());
    assert!(
        parse_answer(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
            .unwrap_err()
            .contains("chunked")
    );
    assert!(parse_answer(b"SSH-2.0-x\r\n\r\n").is_err());
    assert!(parse_answer(b"HTTP/1.1 200 OK").is_err());
}

#[test]
fn a_revoke_answer_means_what_felix_says() {
    assert_eq!(revoked(200, b"{\"revoked\":3}"), Ok(Revoked::Ended(3)));
    assert_eq!(revoked(409, b""), Ok(Revoked::Partly));
    assert!(revoked(200, b"{}").is_err());
    assert!(revoked(403, b"").unwrap_err().contains("tenant.manage"));
    let odd = revoked(500, b"bad\x1b[2J").unwrap_err();
    assert!(odd.contains("500") && !odd.contains('\u{1b}'));
}

fn testdata(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src/controlplane/testdata")
        .join(name)
}

/// One TLS connection on localhost: hands back the request it read and
/// answers with `answer`.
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
        // Read the head, then the body by its length.
        loop {
            let n = tls.read(&mut buf).unwrap();
            request.extend_from_slice(&buf[..n]);
            if let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&request[..end]).to_string();
                let length: usize = head
                    .lines()
                    .find_map(|l| l.strip_prefix("Content-Length: "))
                    .unwrap()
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

fn conn(port: u16, token_file: &Path) -> CpConn {
    CpConn {
        address: format!("localhost:{port}"),
        tenant: "cluster".to_owned(),
        token_file: token_file.to_owned(),
        ca_file: testdata("ca.pem"),
        identity: None,
        timeout: Duration::from_secs(10),
    }
}

fn token_file(dir: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("fx-cp-{dir}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("token");
    std::fs::write(&path, "operator-token\n").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    path
}

#[test]
fn an_address_nothing_listens_on_does_not_hide_the_next() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let live = listener.local_addr().unwrap();
    let gone = TcpListener::bind("127.0.0.1:0").unwrap();
    let dead = gone.local_addr().unwrap();
    drop(gone);
    let timeout = Duration::from_secs(10);
    let tcp = connect([dead, live], timeout).unwrap();
    assert_eq!(tcp.peer_addr().unwrap(), live);
    assert!(
        connect([dead], timeout)
            .unwrap_err()
            .starts_with("could not reach the control plane")
    );
    assert!(
        connect([], timeout)
            .unwrap_err()
            .contains("resolves to nothing")
    );
}

#[test]
fn a_revoke_is_one_post_with_the_bearer_token_over_verified_tls() {
    let (port, server) = serve_once(
        b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\n{\"revoked\":2}",
    );
    let token = token_file("post");
    let mut cp = Https::new(&conn(port, &token)).unwrap();
    assert_eq!(cp.revoke("abc123"), Ok(Revoked::Ended(2)));
    let request = String::from_utf8(server.join().unwrap()).unwrap();
    assert!(request.starts_with("POST /v1/tenants/cluster/refresh-tokens/revoke HTTP/1.1\r\n"));
    assert!(request.contains("\r\nAuthorization: Bearer operator-token\r\n"));
    assert!(request.ends_with("\r\n\r\n{\"principal_id\":\"abc123\"}"));
}

#[test]
fn a_control_plane_the_ca_did_not_sign_is_refused() {
    let (port, _server) = serve_once(b"HTTP/1.1 200 OK\r\n\r\n{\"revoked\":0}");
    let token = token_file("ca");
    let mut c = conn(port, &token);
    // The server's own certificate is not a CA.
    c.ca_file = testdata("server.pem");
    let mut cp = Https::new(&c).unwrap();
    assert!(cp.revoke("abc123").is_err());
}
