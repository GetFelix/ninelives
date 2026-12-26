//! The issuer's port over loopback TLS, with the join's own client on the
//! other end.
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::SystemTime;

use ninelives_join::config::{JoinConfig, Roots, TokenSecret};
use ninelives_join::exchange::{Local, Outcome, exchange};
use ninelives_join::state::{Data, ISSUED, Reason, Role, Stop as JoinStop};
use ninelives_join::tls as join_tls;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::*;
use crate::testutil::{form_alone, machine_address};
use ninelives_join::wire::Refusal;
use ninelives_join::wire::admin::{Command as AdminCommand, Outcome as AdminOutcome};

use crate::cert::tests::{CaSpec, DAY, Key, NOW as NOW_S, TestCa, ca_cert, server_leaf};
use crate::entry::{Entry, OperatorChange};
use crate::join::RETRY;
use crate::operators::tests::Root;
use crate::serve::tests::{Lab, secret, token_id};
use crate::state::key_hash;

const NAME: &str = "issuer.lab.example";

/// `$DATA` in memory, for the join's side.
#[derive(Default)]
struct MemData(RefCell<BTreeMap<String, Vec<u8>>>);

impl Data for MemData {
    fn exists(&self, path: &str) -> io::Result<bool> {
        Ok(self.0.borrow().contains_key(path))
    }

    fn read(&self, path: &str, limit: usize) -> io::Result<Zeroizing<Vec<u8>>> {
        match self.0.borrow().get(path) {
            Some(b) if b.len() <= limit => Ok(Zeroizing::new(b.clone())),
            Some(_) => Err(io::Error::from(io::ErrorKind::FileTooLarge)),
            None => Err(io::Error::from(io::ErrorKind::NotFound)),
        }
    }

    fn write(&self, path: &str, bytes: &[u8], _mode: u32) -> io::Result<()> {
        self.0.borrow_mut().insert(path.into(), bytes.to_vec());
        Ok(())
    }

    fn remove(&self, path: &str) -> io::Result<()> {
        self.0.borrow_mut().remove(path);
        Ok(())
    }

    fn make_dir(&self, _path: &str, _mode: u32) -> io::Result<()> {
        Ok(())
    }

    fn remove_dir(&self, _path: &str) -> io::Result<()> {
        Ok(())
    }

    fn list(&self, _path: &str) -> io::Result<Vec<String>> {
        Ok(Vec::new())
    }

    fn sync(&self) -> io::Result<()> {
        Ok(())
    }
}

/// The issuer's TLS identity: its root's pin and `server.pem`'s settings.
/// TLS checks certificates against the real clock, so these are valid
/// now, whatever the registry's clock says.
fn identity(lab: &Lab) -> ([u8; 32], Arc<ServerConfig>) {
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let root_key = Key::new();
    let root_name = "issuer root";
    let root = ca_cert(&CaSpec {
        subject: root_name,
        key: &root_key,
        issuer: root_name,
        signer: &root_key,
        not_before: now - DAY,
        not_after: now + 365 * DAY,
        ski: Some(&[9; 20]),
        ca: true,
    });
    let server_key = Key::new();
    let leaf = server_leaf(
        root_name,
        &root_key,
        &server_key,
        NAME,
        now - DAY,
        now + DAY,
    );
    let config = server_config(
        vec![leaf.into(), root.into()],
        PrivateKeyDer::Pkcs8(server_key.pkcs8.clone().into()),
        &[lab.cluster_root.clone().into()],
    )
    .unwrap();
    (Sha256::digest(&root_key.spki).into(), Arc::new(config))
}

/// Serves `lab` on a loopback port.
fn serving(lab: &Lab, config: Arc<ServerConfig>) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let shared = lab.shared.clone();
    let log: Arc<Log> = Arc::new(|_, _| {});
    thread::spawn(move || run(shared, listener, config, log));
    addr
}

fn join_config(lab: &Lab, n: u8, s: [u8; 32], pin: [u8; 32]) -> Box<JoinConfig> {
    JoinConfig::new(
        token_id(n),
        TokenSecret::new(s),
        // Not dialled: the test connects to the loopback port itself.
        vec!["192.0.2.1:7443".parse().unwrap()],
        NAME.into(),
        Roots {
            issuer: pin,
            cluster: lab.roots.cluster,
            internal: lab.roots.internal,
            raft: lab.roots.raft,
            storage: lab.roots.storage,
            credentials: lab.roots.credentials,
            people: lab.people_root,
        },
    )
    .unwrap()
}

fn join(
    addr: SocketAddr,
    pin: [u8; 32],
    config: &JoinConfig,
    data: &MemData,
) -> Result<Outcome, JoinStop> {
    let client = Arc::new(join_tls::client_config(NAME, pin).unwrap());
    let mut session = join_tls::connect(&[addr], client, NAME)?;
    let now = || Duration::from_secs(NOW_S);
    let local = Local {
        join_env: &[
            "FELIXD_NODE_ID",
            "FELIX_BROKERS",
            "FELIX_CLIENT_ADVERTISE_ADDR",
            "FELIX_NODE_ADVERTISE_ADDR",
            "FELIX_NODE_ID",
        ],
        now: &now,
    };
    exchange(&mut session, data, config, &local, None)
}

#[test]
fn the_join_s_own_client_joins_over_tls() {
    let lab = Lab::new();
    lab.token(1, Role::Storage, "node-1");
    let (pin, config) = identity(&lab);
    let addr = serving(&lab, config);
    let data = MemData::default();
    let outcome = join(addr, pin, &join_config(&lab, 1, secret(1), pin), &data).unwrap();
    assert!(matches!(outcome, Outcome::Saved), "{outcome:?}");
    assert!(data.exists(ISSUED).unwrap());
    assert!(lab.joined("node-1"));
}

#[test]
fn a_wrong_secret_is_refused_for_good_over_tls() {
    let lab = Lab::new();
    lab.token(1, Role::Storage, "node-1");
    let (pin, config) = identity(&lab);
    let addr = serving(&lab, config);
    let data = MemData::default();
    let stop = join(addr, pin, &join_config(&lab, 1, secret(2), pin), &data).unwrap_err();
    assert_eq!(stop, JoinStop::Permanent(Reason::TokenRefused));
    assert!(!lab.joined("node-1"));
}

#[test]
fn an_unsynchronized_issuer_asks_the_join_to_retry() {
    let lab = Lab::new();
    lab.token(1, Role::Storage, "node-1");
    lab.clock.sync(false);
    let (pin, config) = identity(&lab);
    let addr = serving(&lab, config);
    let data = MemData::default();
    let outcome = join(addr, pin, &join_config(&lab, 1, secret(1), pin), &data).unwrap();
    assert!(matches!(outcome, Outcome::RetryAfter(d) if d == RETRY));
    assert!(!lab.joined("node-1"));
}

#[test]
fn a_quiet_client_is_given_up_on_at_the_deadline() {
    let lab = Lab::new();
    let (pin, config) = identity(&lab);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (sock, _) = listener.accept().unwrap();
        let mut link = accept(sock, config).unwrap();
        assert!(link.client_certificate().is_none());
        let started = Instant::now();
        let got = link.receive(Duration::from_millis(300));
        (got.map(|_| ()).map_err(|e| e.kind()), started.elapsed())
    });
    let client = Arc::new(join_tls::client_config(NAME, pin).unwrap());
    // Handshakes, then sends nothing.
    let session = join_tls::connect(&[addr], client, NAME).unwrap();
    let (got, took) = server.join().unwrap();
    assert_eq!(got, Err(io::ErrorKind::TimedOut));
    assert!(took >= Duration::from_millis(300) && took < Duration::from_secs(5));
    drop(session);
}

/// A lab whose registry lists ana and bo, signed by `root`, with their
/// self-signed certificates.
fn operators_lab() -> (Lab, TestCa, TestCa) {
    let root = Root::new();
    let lab = Lab::with_issuer_root(Some(root.hash()));
    let (ana, bo) = (TestCa::new("ana"), TestCa::new("bo"));
    let hash = |c: &TestCa| key_hash(ninelives_join::der::parse(&c.root).unwrap().spki);
    let list = root.list(
        1,
        NOW_S * 1000 + 30 * DAY * 1000,
        &[("ana", hash(&ana)), ("bo", hash(&bo))],
    );
    lab.shared
        .registry()
        .unwrap()
        .commit(&Entry::Operators {
            change: OperatorChange::List(list),
            operator: "ceremony".into(),
            time: NOW_S * 1000,
        })
        .unwrap();
    (lab, ana, bo)
}

/// One Admin over TLS as the holder of `cert` and `key`: the answer, or
/// the join's stop when the handshake or the read fails.
fn admin(
    addr: SocketAddr,
    pin: [u8; 32],
    cert: &[u8],
    key: &Key,
    command: AdminCommand,
) -> Result<Message, JoinStop> {
    let client = join_tls::client_config_as(
        NAME,
        pin,
        cert.to_vec().into(),
        PrivateKeyDer::Pkcs8(key.pkcs8.clone().into()),
    )
    .unwrap();
    let mut session = join_tls::connect(&[addr], Arc::new(client), NAME)?;
    session.send(&Message::Admin(command))?;
    session.receive()
}

fn remove(name: &str) -> AdminCommand {
    AdminCommand::RemoveOperator { name: name.into() }
}

#[test]
fn a_listed_operator_signs_in_with_a_self_signed_certificate() {
    let (lab, ana, bo) = operators_lab();
    let (pin, config) = identity(&lab);
    let addr = serving(&lab, config);
    let answer = admin(addr, pin, &ana.root, &ana.root_key, remove("bo")).unwrap();
    assert!(
        matches!(&answer, Message::AdminAnswer(a) if a.outcome == AdminOutcome::Done),
        "{answer:?}"
    );
    // bo is off the list: the handshake still passes, the Admin does not.
    let answer = admin(addr, pin, &bo.root, &bo.root_key, remove("ana")).unwrap();
    assert!(
        matches!(answer, Message::Refused(Refusal::TokenRefused)),
        "{answer:?}"
    );
}

#[test]
fn a_stranger_s_self_signed_certificate_is_refused_at_the_admin() {
    let (lab, _, _) = operators_lab();
    let (pin, config) = identity(&lab);
    let addr = serving(&lab, config);
    let dee = TestCa::new("dee");
    let answer = admin(addr, pin, &dee.root, &dee.root_key, remove("bo")).unwrap();
    assert!(
        matches!(answer, Message::Refused(Refusal::TokenRefused)),
        "{answer:?}"
    );
}

#[test]
fn a_certificate_its_own_key_did_not_sign_fails_the_handshake() {
    let (lab, ana, _) = operators_lab();
    let (pin, config) = identity(&lab);
    let addr = serving(&lab, config);
    // The same key and name, but a signature that is not over these bytes.
    let mut forged = ana.root.clone();
    let last = forged.len() - 1;
    forged[last] ^= 1;
    assert!(!self_signed_p256(&forged));
    assert!(admin(addr, pin, &forged, &ana.root_key, remove("bo")).is_err());
    assert!(
        lab.shared
            .registry()
            .unwrap()
            .state()
            .operators()
            .unwrap()
            .name(&key_hash(
                ninelives_join::der::parse(&ana.root).unwrap().spki
            ))
            .is_some()
    );
}

#[test]
fn only_a_lone_self_signed_p256_certificate_is_an_operator_s() {
    let ana = TestCa::new("ana");
    assert!(self_signed_p256(&ana.root));
    // An intermediate is signed by its root, not by itself.
    assert!(!self_signed_p256(&ana.intermediate));
    assert!(!self_signed_p256(b"junk"));
}

/// A root, an intermediate and a leaf with the dates given, as seconds
/// from the real clock: the client side of the verifier.
fn chain(intermediate_ends: i64, leaf_ends: i64) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let at = |d: i64| now.checked_add_signed(d).unwrap();
    let (root_key, inter_key, leaf_key) = (Key::new(), Key::new(), Key::new());
    let root = ca_cert(&CaSpec {
        subject: "cluster root",
        key: &root_key,
        issuer: "cluster root",
        signer: &root_key,
        not_before: now - 30 * DAY,
        not_after: now + 365 * DAY,
        ski: Some(&[1; 20]),
        ca: true,
    });
    let intermediate = ca_cert(&CaSpec {
        subject: "cluster intermediate",
        key: &inter_key,
        issuer: "cluster root",
        signer: &root_key,
        not_before: now - 30 * DAY,
        not_after: at(intermediate_ends),
        ski: Some(&[2; 20]),
        ca: true,
    });
    let leaf = ca_cert(&CaSpec {
        subject: "core-1",
        key: &leaf_key,
        issuer: "cluster intermediate",
        signer: &inter_key,
        not_before: now - 3 * DAY,
        not_after: at(leaf_ends),
        ski: None,
        ca: false,
    });
    (root, intermediate, leaf)
}

fn verify(root: &[u8], intermediate: &[u8], leaf: &[u8]) -> bool {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(root.to_vec().into()).unwrap();
    let inner = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
        .allow_unauthenticated()
        .build()
        .unwrap();
    let verifier = OperatorAware(inner);
    let now = UnixTime::since_unix_epoch(
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap(),
    );
    verifier
        .verify_client_cert(&leaf.to_vec().into(), &[intermediate.to_vec().into()], now)
        .is_ok()
}

#[test]
fn a_people_ca_certificate_fails_the_issuer_s_handshake() {
    // A person's or an operator's chain under the People root passes only
    // where that root is trusted. The issuer trusts the four CAs' roots
    // alone (install.rs, `client_roots`), so it fails here: Renew and every
    // other command on this port refuse it in the handshake (sign-in.md,
    // I7).
    let day = DAY as i64;
    let (people_root, intermediate, leaf) = chain(365 * day, day);
    assert!(verify(&people_root, &intermediate, &leaf));
    let (cluster_root, _, _) = chain(365 * day, day);
    assert!(!verify(&cluster_root, &intermediate, &leaf));
}

#[test]
fn an_expired_cluster_certificate_passes_the_handshake_if_it_chained_at_its_end() {
    let day = DAY as i64;
    let (root, intermediate, leaf) = chain(365 * day, day);
    assert!(verify(&root, &intermediate, &leaf));
    // Expired a day ago, under an intermediate still valid then: the
    // request decides, and only break-glass renewal takes it.
    let (root, intermediate, leaf) = chain(365 * day, -day);
    assert!(verify(&root, &intermediate, &leaf));
    // Its intermediate had run out before it did: it never chained then.
    let (root, intermediate, leaf) = chain(-2 * day, -day);
    assert!(!verify(&root, &intermediate, &leaf));
    // Under another root it fails however its dates fall.
    let (other, _, _) = chain(365 * day, day);
    let (_, intermediate, leaf) = chain(365 * day, -day);
    assert!(!verify(&other, &intermediate, &leaf));
}

/// swtpm's command port: raw commands, each answered whole.
struct Swtpm(std::net::TcpStream);

impl ninelives_join::tpm::command::Transport for Swtpm {
    fn exchange(&mut self, command: &[u8]) -> io::Result<Vec<u8>> {
        use std::io::{Read, Write};
        self.0.write_all(command)?;
        let mut header = [0u8; 10];
        self.0.read_exact(&mut header)?;
        let size = u32::from_be_bytes([header[2], header[3], header[4], header[5]]);
        let mut rest = vec![0u8; (size as usize).saturating_sub(10)];
        self.0.read_exact(&mut rest)?;
        let mut response = header.to_vec();
        response.extend_from_slice(&rest);
        Ok(response)
    }
}

/// The join's recorded firmware log: one EFI application, the SHA-256 of
/// `the UKI image`.
const LOG: &[u8] = include_bytes!("../../../../join/src/tpm/vectors/eventlog-one-app.bin");

/// A whole attested core join, both sides as they ship: the join's TPM
/// steps on swtpm and its TLS client, the issuer's Endorse, credential and
/// step 6's checks over TLS. Run against a fresh swtpm whose command port
/// `NINELIVES_SWTPM` names; the test sets PCR 4 from the log and PCR 11 as
/// a machine's would be.
#[test]
fn an_attested_core_join_over_tls_on_swtpm() {
    use ninelives_join::attest::Tpm;
    use ninelives_join::tpm::{command, eventlog};
    use ring::rand::{SecureRandom, SystemRandom};
    let Ok(port) = std::env::var("NINELIVES_SWTPM") else {
        return;
    };
    let connect = || Swtpm(std::net::TcpStream::connect(&port).unwrap());
    let mut tpm = connect();
    for digest in eventlog::pcr4_extends(LOG) {
        command::extend_pcr(&mut tpm, 4, &digest).unwrap();
    }
    command::extend_pcr(&mut tpm, 11, &[0x11; 32]).unwrap();
    let pcr11 = command::read_quoted_pcrs(&mut tpm).unwrap()[1];
    let ek = command::create_ek(&mut tpm).unwrap();
    command::flush(&mut tpm, ek.handle).unwrap();
    drop(tpm);

    let lab = Lab::new();
    {
        let mut registry = lab.shared.registry().unwrap();
        registry
            .commit(&Entry::TokenMade(crate::entry::TokenMade {
                token: token_id(1),
                secret_hash: Sha256::digest(secret(1)).into(),
                role: Role::Core,
                node: "core-1".into(),
                expiry: (NOW_S + 3600) * 1000,
                source: None,
                operator: "ana".into(),
                time: NOW_S * 1000,
                ek: Some(ek.public.pin()),
                address: Some(machine_address("core-1")),
            }))
            .unwrap();
        form_alone(&mut registry, Role::Core, "core-1");
        registry
            .commit(&Entry::ImageAllowed {
                uki: Sha256::digest(b"the UKI image").into(),
                kernel: None,
                pcr11,
                name: "ninelives-test".into(),
                operator: "ana".into(),
                time: NOW_S * 1000,
            })
            .unwrap();
    }
    let (pin, config) = identity(&lab);
    let addr = serving(&lab, config);
    let data = MemData::default();
    let rng = SystemRandom::new();
    let mut attester = Tpm::with(
        connect(),
        Box::new(move || {
            let mut n = [0u8; 16];
            rng.fill(&mut n).map_err(|_| JoinStop::Retry)?;
            Ok(n)
        }),
        Box::new(|| Ok(LOG.to_vec())),
    );
    let client = Arc::new(join_tls::client_config(NAME, pin).unwrap());
    let mut session = join_tls::connect(&[addr], client, NAME).unwrap();
    let now = || Duration::from_secs(NOW_S);
    let local = Local {
        join_env: &["FELIXD_NODE_ID", "FELIX_BROKERS", "FELIX_NODE_ID"],
        now: &now,
    };
    let config = join_config(&lab, 1, secret(1), pin);
    let outcome = exchange(&mut session, &data, &config, &local, Some(&mut attester));
    assert!(matches!(outcome, Ok(Outcome::Saved)), "{outcome:?}");
    let registry = lab.shared.registry().unwrap();
    let node = registry.state().node("core-1").unwrap();
    assert_eq!(node.attested.as_ref().unwrap().ek, ek.public.pin());
}
