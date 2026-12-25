//! The connection against a real rustls server on loopback: one issuer that
//! passes, and one for each way a fake or broken issuer could present itself.
#![allow(clippy::arithmetic_side_effects)]

use std::net::TcpListener;
use std::thread::{self, JoinHandle};
use std::time::Instant;

use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ServerConfig, ServerConnection};

use super::*;
use crate::der::EKU_CLIENT;
use crate::testcert::{self, HOUR, NOW, Signer, Spec};

const NAME: &str = "issuer.cluster.example";

#[derive(Debug)]
struct FixedTime(u64);

impl TimeProvider for FixedTime {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::from_secs(self.0)))
    }
}

/// An issuer's root and a leaf under it.
struct Issuer {
    root: Signer,
    root_der: Vec<u8>,
    leaf: Signer,
    leaf_der: Vec<u8>,
}

impl Issuer {
    fn new() -> Self {
        let root = Signer::new("issuer root");
        let root_der = testcert::sign(&Spec::ca(&root.name, root.spki()), &root);
        let leaf = Signer::new("issuer");
        let leaf_der = testcert::sign(&Issuer::leaf_spec(&leaf), &root);
        Self {
            root,
            root_der,
            leaf,
            leaf_der,
        }
    }

    fn leaf_spec(leaf: &Signer) -> Spec {
        let mut spec = Spec::leaf(&leaf.name, leaf.spki(), &[EKU_SERVER]);
        spec.dns = Some(NAME.to_owned());
        spec
    }

    /// The leaf re-signed by the root after `edit`.
    fn with_leaf(mut self, edit: impl Fn(&mut Spec)) -> Self {
        let mut spec = Issuer::leaf_spec(&self.leaf);
        edit(&mut spec);
        self.leaf_der = testcert::sign(&spec, &self.root);
        self
    }

    fn pin(&self) -> [u8; 32] {
        Sha256::digest(self.root.spki()).into()
    }

    fn chain(&self) -> Vec<Vec<u8>> {
        vec![self.leaf_der.clone(), self.root_der.clone()]
    }
}

/// What the test server saw once the client went away.
#[derive(Debug)]
struct Saw {
    handshake: bool,
    exporter: Option<[u8; EXPORTER_LEN]>,
    /// Application bytes the client sent.
    app: Vec<u8>,
}

/// Presents one chain and key, unchecked, so a test can pair a leaf with
/// a key that is not its own.
#[derive(Debug)]
struct Fixed(Arc<CertifiedKey>);

impl ResolvesServerCert for Fixed {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

#[allow(deprecated)]
fn server_config(chain: Vec<Vec<u8>>, key: Vec<u8>) -> Arc<ServerConfig> {
    let provider = rustls::crypto::ring::default_provider();
    let chain = chain.into_iter().map(CertificateDer::from).collect();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key));
    let key = provider.key_provider.load_private_key(key).unwrap();
    Arc::new(
        ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(Fixed(Arc::new(CertifiedKey::new(chain, key))))),
    )
}

/// Serves one connection: the handshake, then `first` sent raw inside TLS,
/// then everything the client sends until it closes.
fn serve(listener: TcpListener, config: Arc<ServerConfig>, first: Vec<u8>) -> JoinHandle<Saw> {
    thread::spawn(move || {
        let (mut tcp, _) = listener.accept().unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut conn = ServerConnection::new(config).unwrap();
        let mut saw = Saw {
            handshake: false,
            exporter: None,
            app: Vec::new(),
        };
        while conn.is_handshaking() {
            if conn.complete_io(&mut tcp).is_err() {
                return saw;
            }
        }
        saw.handshake = true;
        saw.exporter = conn
            .export_keying_material([0u8; EXPORTER_LEN], EXPORTER_LABEL, Some(&[]))
            .ok();
        let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
        if tls.write_all(&first).and_then(|()| tls.flush()).is_err() {
            return saw;
        }
        let mut buf = [0u8; 4096];
        loop {
            match tls.read(&mut buf) {
                Ok(0) | Err(_) => return saw,
                Ok(n) => saw.app.extend_from_slice(&buf[..n]),
            }
        }
    })
}

fn hello() -> Message {
    Message::Hello {
        time: Duration::from_secs(NOW),
    }
}

/// A message's frame, for comparing: messages hold secrets and have no `==`.
fn bytes(message: &Message) -> Vec<u8> {
    message.encode().unwrap().to_vec()
}

fn client(issuer: &Issuer) -> Arc<ClientConfig> {
    Arc::new(client_config_at(NAME, issuer.pin(), Arc::new(FixedTime(NOW)), None).unwrap())
}

fn listen() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    (listener, address)
}

type Attempt = (Result<Session<TcpStream>, Stop>, JoinHandle<Saw>);

/// Connects a client that trusts `trusted` to a server presenting `chain`.
fn attempt(trusted: &Issuer, chain: Vec<Vec<u8>>, key: Vec<u8>) -> Attempt {
    let (listener, address) = listen();
    let server = serve(
        listener,
        server_config(chain, key),
        hello().encode().unwrap().to_vec(),
    );
    (connect(&[address], client(trusted), NAME), server)
}

/// The client refuses before the handshake ends, so before any byte of
/// its own.
fn refused(trusted: &Issuer, chain: Vec<Vec<u8>>, key: Vec<u8>) {
    let (result, server) = attempt(trusted, chain, key);
    assert_eq!(result.unwrap_err(), Stop::Retry);
    let saw = server.join().unwrap();
    assert!(!saw.handshake);
    assert!(saw.app.is_empty());
}

#[test]
fn a_good_issuer_is_reached_and_the_exporter_matches() {
    let issuer = Issuer::new();
    let (result, server) = attempt(&issuer, issuer.chain(), issuer.leaf.pkcs8());
    let mut session = result.unwrap();
    let exporter = session.exporter().unwrap();
    assert_eq!(session.issuer_root().unwrap(), issuer.root_der);
    assert_eq!(bytes(&session.receive().unwrap()), bytes(&hello()));
    let reply = Message::AwaitingApproval {
        fingerprint: [7; 32],
    };
    session.send(&reply).unwrap();
    drop(session);
    let saw = server.join().unwrap();
    assert_eq!(saw.exporter, Some(exporter));
    assert_eq!(saw.app, reply.encode().unwrap().to_vec());
}

#[test]
fn another_root_is_refused() {
    let issuer = Issuer::new();
    let other = Issuer::new();
    refused(&issuer, other.chain(), other.leaf.pkcs8());
    // The pinned root presented, but the leaf is under another one.
    refused(
        &issuer,
        vec![other.leaf_der.clone(), issuer.root_der.clone()],
        other.leaf.pkcs8(),
    );
}

#[test]
fn the_chain_is_exactly_leaf_and_root() {
    let issuer = Issuer::new();
    refused(&issuer, vec![issuer.leaf_der.clone()], issuer.leaf.pkcs8());
    let mut long = issuer.chain();
    long.push(issuer.root_der.clone());
    refused(&issuer, long, issuer.leaf.pkcs8());

    // A leaf under an intermediate under the pinned root.
    let inter = Signer::new("issuer intermediate");
    let inter_der = testcert::sign(&Spec::ca(&inter.name, inter.spki()), &issuer.root);
    let leaf_der = testcert::sign(&Issuer::leaf_spec(&issuer.leaf), &inter);
    refused(
        &issuer,
        vec![leaf_der, inter_der, issuer.root_der.clone()],
        issuer.leaf.pkcs8(),
    );
}

#[test]
fn the_root_must_be_a_self_signed_ca_valid_now() {
    let issuer = Issuer::new();
    let mut spec = Spec::ca(&issuer.root.name, issuer.root.spki());
    spec.ca = false;
    let not_ca = testcert::sign(&spec, &issuer.root);
    refused(
        &issuer,
        vec![issuer.leaf_der.clone(), not_ca],
        issuer.leaf.pkcs8(),
    );

    let mut spec = Spec::ca(&issuer.root.name, issuer.root.spki());
    spec.not_before = NOW - 10 * HOUR;
    spec.not_after = NOW - 1;
    let expired = testcert::sign(&spec, &issuer.root);
    refused(
        &issuer,
        vec![issuer.leaf_der.clone(), expired],
        issuer.leaf.pkcs8(),
    );

    // The pinned key, but signed by another.
    let forger = Signer::new(&issuer.root.name);
    let forged = testcert::sign(&Spec::ca(&issuer.root.name, issuer.root.spki()), &forger);
    refused(
        &issuer,
        vec![issuer.leaf_der.clone(), forged],
        issuer.leaf.pkcs8(),
    );
}

#[test]
fn the_leaf_must_name_the_issuer_serve_and_be_valid_now() {
    let edits: [fn(&mut Spec); 7] = [
        |s| s.dns = Some("other.cluster.example".to_owned()),
        |s| s.dns = None,
        |s| s.ekus = Some(vec![EKU_CLIENT]),
        |s| s.ekus = None,
        |s| s.ca = true,
        |s| s.not_after = NOW - 1,
        |s| s.not_before = NOW + 1,
    ];
    for (n, edit) in edits.into_iter().enumerate() {
        let issuer = Issuer::new().with_leaf(edit);
        let (result, server) = attempt(&issuer, issuer.chain(), issuer.leaf.pkcs8());
        assert_eq!(result.unwrap_err(), Stop::Retry, "edit {n}");
        assert!(server.join().unwrap().app.is_empty(), "edit {n}");
    }
    // A leaf that also acts as a client is fine.
    let issuer = Issuer::new().with_leaf(|s| s.ekus = Some(vec![EKU_SERVER, EKU_CLIENT]));
    let (result, server) = attempt(&issuer, issuer.chain(), issuer.leaf.pkcs8());
    drop(result.unwrap());
    server.join().unwrap();
}

#[test]
fn the_handshake_key_must_be_the_leaf_s() {
    let issuer = Issuer::new();
    refused(&issuer, issuer.chain(), Signer::new("thief").pkcs8());
}

#[test]
fn the_first_address_that_answers_is_used() {
    let issuer = Issuer::new();
    let (closed, dead) = listen();
    drop(closed);
    let (listener, address) = listen();
    let server = serve(
        listener,
        server_config(issuer.chain(), issuer.leaf.pkcs8()),
        hello().encode().unwrap().to_vec(),
    );
    let mut session = connect(&[dead, address], client(&issuer), NAME).unwrap();
    assert_eq!(bytes(&session.receive().unwrap()), bytes(&hello()));
    drop(session);
    server.join().unwrap();

    let (closed, dead) = listen();
    drop(closed);
    assert_eq!(
        connect(&[dead], client(&issuer), NAME).unwrap_err(),
        Stop::Retry
    );
    assert_eq!(
        connect(&[], client(&issuer), NAME).unwrap_err(),
        Stop::Retry
    );
}

#[test]
fn frames_that_do_not_read_break_the_protocol() {
    let issuer = Issuer::new();
    let cases: [(Vec<u8>, Stop); 4] = [
        // Longer than a frame may be.
        (vec![0, 1, 0, 1], Stop::Permanent(Reason::Protocol)),
        // A frame of length 0.
        (vec![0, 0, 0, 0], Stop::Permanent(Reason::Protocol)),
        // A frame that is not a message.
        (
            vec![0, 0, 0, 2, 0xff, 0xff],
            Stop::Permanent(Reason::Protocol),
        ),
        // A frame cut short: the read times out.
        (vec![0, 0, 0, 9, 0], Stop::Retry),
    ];
    for (first, want) in cases {
        let (listener, address) = listen();
        let server = serve(
            listener,
            server_config(issuer.chain(), issuer.leaf.pkcs8()),
            first.clone(),
        );
        let mut session = connect(&[address], client(&issuer), NAME).unwrap();
        session
            .stream
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        assert_eq!(session.receive().unwrap_err(), want, "{first:?}");
        drop(session);
        server.join().unwrap();
    }
}

#[test]
fn the_config_offers_only_a_fresh_tls_1_3_handshake() {
    let issuer = Issuer::new();
    let config = client(&issuer);
    assert!(!config.enable_early_data);
    assert!(
        config
            .crypto_provider()
            .cipher_suites
            .iter()
            .all(|s| s.version() == &rustls::version::TLS13)
    );
    assert!(client_config("Not A Name!", [0; 32]).is_err());
}

/// A subjectAltName iPAddress for an IPv4 address, as a whole GeneralName.
fn ip_san(ip: [u8; 4]) -> Vec<u8> {
    let mut name = vec![0x87, 4];
    name.extend_from_slice(&ip);
    name
}

/// A control plane at 127.0.0.1 whose API certificate chains to a cluster
/// root (felix-tokens.md, "One exchange"), and the client the helper uses.
fn control_plane(
    edit: impl Fn(&mut Spec),
) -> (
    Vec<u8>,
    Arc<ServerConfig>,
    CertificateDer<'static>,
    PrivateKeyDer<'static>,
) {
    let root = Signer::new("cluster root");
    let root_der = testcert::sign(&Spec::ca(&root.name, root.spki()), &root);
    let api = Signer::new("control plane");
    let mut spec = Spec::leaf(&api.name, api.spki(), &[EKU_SERVER]);
    spec.sans = vec![ip_san([127, 0, 0, 1])];
    edit(&mut spec);
    let api_der = testcert::sign(&spec, &root);
    let client = Signer::new("felixd");
    let client_der = testcert::sign(
        &Spec::leaf(&client.name, client.spki(), &[EKU_CLIENT]),
        &root,
    );
    (
        root_der.clone(),
        server_config(vec![api_der, root_der], api.pkcs8()),
        CertificateDer::from(client_der),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(client.pkcs8())),
    )
}

fn reach_control_plane(
    roots: &[Vec<u8>],
    server: Arc<ServerConfig>,
    client: (CertificateDer<'static>, PrivateKeyDer<'static>),
) -> bool {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let served = serve(listener, server, Vec::new());
    let config =
        control_plane_config_at(roots, vec![client.0], client.1, Arc::new(FixedTime(NOW))).unwrap();
    let ok = TcpStream::connect(address)
        .ok()
        .and_then(|tcp| handshake(tcp, Arc::new(config), "127.0.0.1").ok())
        .is_some();
    drop(served.join());
    ok
}

#[test]
fn the_control_plane_is_checked_against_the_cluster_roots_and_its_address() {
    let (root, server, cert, key) = control_plane(|_| {});
    assert!(reach_control_plane(
        std::slice::from_ref(&root),
        server,
        (cert.clone(), key.clone_key())
    ));
    // Another cluster's root.
    let (_, server, _, _) = control_plane(|_| {});
    assert!(!reach_control_plane(
        std::slice::from_ref(&root),
        server,
        (cert.clone(), key.clone_key())
    ));
    // A certificate for another address, or for a name only.
    let (root, server, cert, key) = control_plane(|s| s.sans = vec![ip_san([10, 0, 0, 11])]);
    assert!(!reach_control_plane(&[root], server, (cert, key)));
    let (root, server, cert, key) = control_plane(|s| {
        s.sans.clear();
        s.dns = Some("127.0.0.1".to_owned());
    });
    assert!(!reach_control_plane(&[root], server, (cert, key)));
    // Expired.
    let (root, server, cert, key) = control_plane(|s| s.not_after = NOW - HOUR);
    assert!(!reach_control_plane(&[root], server, (cert, key)));
}

#[test]
fn a_root_that_does_not_read_is_refused() {
    let (_, _, cert, key) = control_plane(|_| {});
    assert!(control_plane_config(&[vec![0x30, 0x00]], vec![cert], key).is_err());
}

/// A cluster root, an intermediate under it and a client leaf under that,
/// with the leaf's key: what a renewal presents.
fn client_chain() -> (Vec<u8>, Vec<u8>, Vec<u8>, Signer) {
    let root = Signer::new("cluster root");
    let root_der = testcert::sign(&Spec::ca(&root.name, root.spki()), &root);
    let intermediate = Signer::new("cluster intermediate");
    let intermediate_der =
        testcert::sign(&Spec::ca(&intermediate.name, intermediate.spki()), &root);
    let leaf = Signer::new("felixd");
    let leaf_der = testcert::sign(
        &Spec::leaf(&leaf.name, leaf.spki(), &[EKU_CLIENT]),
        &intermediate,
    );
    (root_der, intermediate_der, leaf_der, leaf)
}

/// Whether the issuer, trusting only `client_root` for client
/// certificates as nl-issuer does, takes the chain the client presents.
fn issuer_takes(client_root: &[u8], chain: Vec<Vec<u8>>, key: &Signer) -> bool {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let issuer = Issuer::new();
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(client_root.to_vec()))
        .unwrap();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .unwrap();
    let server_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(issuer.leaf.pkcs8()));
    let server = ServerConfig::builder_with_details(provider, Arc::new(FixedTime(NOW)))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            issuer
                .chain()
                .into_iter()
                .map(CertificateDer::from)
                .collect(),
            server_key,
        )
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let served = thread::spawn(move || {
        let (mut tcp, _) = listener.accept().unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut conn = ServerConnection::new(Arc::new(server)).unwrap();
        while conn.is_handshaking() {
            if conn.complete_io(&mut tcp).is_err() {
                return false;
            }
        }
        // The client's last flight, which carries its certificate, may
        // still be unread when the handshake looks done from here.
        let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
        let mut byte = [0u8; 1];
        tls.read(&mut byte).is_ok()
    });
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.pkcs8()));
    let chain = chain.into_iter().map(CertificateDer::from).collect();
    let config = client_config_at(
        NAME,
        issuer.pin(),
        Arc::new(FixedTime(NOW)),
        Some((chain, key)),
    )
    .unwrap();
    if let Ok(mut session) = TcpStream::connect(address)
        .map_err(|_| Stop::Retry)
        .and_then(|tcp| handshake(tcp, Arc::new(config), NAME))
    {
        let _ = session.send(&Message::Assert);
    }
    served.join().unwrap()
}

#[test]
fn a_renewal_presents_its_intermediate_since_the_issuer_trusts_only_roots() {
    let (root, intermediate, leaf, key) = client_chain();
    assert!(issuer_takes(&root, vec![leaf.clone(), intermediate], &key));
    assert!(!issuer_takes(&root, vec![leaf], &key));
}

#[test]
fn a_server_that_answers_a_byte_at_a_time_is_left() {
    let (listener, address) = listen();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        while stream.write_all(b"x").is_ok() {
            std::thread::sleep(Duration::from_millis(20));
        }
    });
    let started = Instant::now();
    let mut stream = Until::connect(&address, Duration::from_millis(400)).unwrap();
    let mut buf = [0u8; 1];
    let end = loop {
        if let Err(e) = stream.read(&mut buf) {
            break e;
        }
        assert!(started.elapsed() < Duration::from_secs(20));
    };
    // The socket's own timeout, or the check before the read.
    assert!(
        matches!(
            end.kind(),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
        ),
        "{end}"
    );
    assert!(started.elapsed() >= Duration::from_millis(400));
    assert!(stream.write(b"x").is_err());
    drop(stream);
    server.join().unwrap();
}
