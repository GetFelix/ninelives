//! `nl-people`'s port: Certify and the roster's Admin commands over a
//! scripted link, then one real Certify over loopback TLS with the join's
//! own client, as fx and the test ceremony send it.
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::AtomicU64;
use std::time::SystemTime;

use ninelives_join::tls as join_tls;
use ring::rand::SystemRandom;
use rustls_pki_types::PrivatePkcs8KeyDer;
use sha2::{Digest, Sha256};

use super::*;
use crate::cert::principal_id;
use crate::cert::tests::{CaSpec, DAY, Key, NOW, ca_cert, server_leaf};
use crate::install::tests::MemData;
use crate::people::cert::principal_of;
use crate::people::fixture::{Fixture, ISSUER, NOW_MS, operator_cert};

struct TestClock(AtomicU64);

impl Clock for TestClock {
    fn now(&self) -> Option<u64> {
        match self.0.load(Ordering::SeqCst) {
            0 => None,
            n => Some(n),
        }
    }
}

struct Script {
    peer: IpAddr,
    certificate: Option<Vec<u8>>,
    message: Option<Message>,
    sent: Vec<Message>,
}

impl Script {
    fn new(certificate: Option<Vec<u8>>, message: Message) -> Self {
        Self {
            peer: IpAddr::from([192, 0, 2, 7]),
            certificate,
            message: Some(message),
            sent: Vec::new(),
        }
    }
}

impl Link for Script {
    fn peer(&self) -> IpAddr {
        self.peer
    }

    fn client_certificate(&self) -> Option<&[u8]> {
        self.certificate.as_deref()
    }

    fn exporter(&self) -> [u8; 32] {
        [0; 32]
    }

    fn renew_exporter(&self) -> [u8; 32] {
        [0; 32]
    }

    fn send(&mut self, message: &Message) -> io::Result<()> {
        let frame = message.encode().unwrap();
        self.sent.push(Message::decode(&frame[4..]).unwrap());
        Ok(())
    }

    fn receive(&mut self, _limit: Duration) -> io::Result<Got> {
        self.message
            .take()
            .map(Got::Message)
            .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))
    }
}

struct Lab {
    f: Fixture,
    data: MemData,
    shared: Shared,
}

impl Lab {
    fn new() -> Self {
        let f = Fixture::new();
        let data = MemData::default();
        let shared = Shared::new(
            f.cluster(),
            f.roster(),
            f.ca(),
            Box::new(data.clone()),
            Box::new(TestClock(AtomicU64::new(NOW_MS))),
            Box::new(SystemRandom::new()),
        );
        Self { f, data, shared }
    }

    fn run(&self, certificate: Option<Vec<u8>>, message: Message) -> (Done, Vec<Message>) {
        let mut link = Script::new(certificate, message);
        let done = handle(&self.shared, &mut link).unwrap();
        (done, link.sent)
    }

    fn certify(&self, key: &Key) -> (Done, Vec<Message>) {
        self.run(Some(operator_cert(key)), Message::Certify)
    }

    fn admin(&self, key: &Key, command: Command) -> (Done, Vec<Message>) {
        self.run(Some(operator_cert(key)), Message::Admin(command))
    }
}

fn certified(sent: &[Message]) -> Vec<u8> {
    match sent {
        [Message::Certified { leaf, .. }] => leaf.clone(),
        other => panic!("not certified: {other:?}"),
    }
}

#[test]
fn a_listed_operator_s_certify_gets_a_certificate_for_their_key_and_principal() {
    let lab = Lab::new();
    let (done, sent) = lab.certify(&lab.f.ana);
    let leaf = certified(&sent);
    let want = principal_id(ISSUER, "op/ana");
    assert!(
        matches!(&done, Done::Certified { name, principal, not_after, .. }
        if name == "ana" && *principal == want && *not_after == NOW + 3600)
    );
    assert_eq!(principal_of(&leaf), Some(want));
    let c = ninelives_join::der::parse(&leaf).unwrap();
    assert_eq!(c.spki, lab.f.ana.spki.as_slice());
    match &sent[0] {
        Message::Certified {
            intermediate, time, ..
        } => {
            assert_eq!(intermediate, &lab.f.people.intermediate);
            assert_eq!(*time, Duration::from_millis(NOW_MS));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_removed_operator_gets_nothing_from_the_next_connection_on() {
    let lab = Lab::new();
    assert!(matches!(lab.certify(&lab.f.bo).0, Done::Certified { .. }));
    let (done, sent) = lab.admin(&lab.f.ana, Command::RemoveOperator { name: "bo".into() });
    assert_eq!(
        done,
        Done::Admin {
            operator: "ana".into(),
            command: 14,
            outcome: Outcome::Done
        }
    );
    assert!(matches!(&sent[..], [Message::AdminAnswer(a)] if a.outcome == Outcome::Done));
    // Written before it counted.
    assert!(lab.data.files().contains_key(install::ROSTER));
    let (done, sent) = lab.certify(&lab.f.bo);
    assert_eq!(done, Done::Refused(Why::NotListed));
    assert!(matches!(
        &sent[..],
        [Message::Refused(Refusal::TokenRefused)]
    ));
    // A removed operator cannot send Admin either.
    let (done, _) = lab.admin(&lab.f.bo, Command::RemoveOperator { name: "ana".into() });
    assert_eq!(done, Done::AdminRefused);
    // Removing oneself, or someone unlisted, is not done.
    let (done, _) = lab.admin(&lab.f.ana, Command::RemoveOperator { name: "ana".into() });
    assert!(matches!(
        done,
        Done::Admin {
            outcome: Outcome::Refused,
            ..
        }
    ));
    let (done, _) = lab.admin(&lab.f.ana, Command::RemoveOperator { name: "cy".into() });
    assert!(matches!(
        done,
        Done::Admin {
            outcome: Outcome::NotFound,
            ..
        }
    ));
}

#[test]
fn a_newer_list_replaces_the_roster_and_clears_its_removals() {
    let lab = Lab::new();
    lab.admin(&lab.f.ana, Command::RemoveOperator { name: "bo".into() });
    let (done, _) = lab.admin(
        &lab.f.ana,
        Command::Operators {
            list: lab.f.list(1),
        },
    );
    assert!(matches!(
        done,
        Done::Admin {
            outcome: Outcome::Refused,
            ..
        }
    ));
    let (done, _) = lab.admin(
        &lab.f.ana,
        Command::Operators {
            list: lab.f.list(2),
        },
    );
    assert!(matches!(
        done,
        Done::Admin {
            outcome: Outcome::Done,
            ..
        }
    ));
    assert!(matches!(lab.certify(&lab.f.bo).0, Done::Certified { .. }));
}

#[test]
fn an_unlisted_key_no_certificate_or_an_expired_list_gets_nothing() {
    let lab = Lab::new();
    let (done, sent) = lab.certify(&Key::new());
    assert_eq!(done, Done::Refused(Why::NotListed));
    assert!(matches!(
        &sent[..],
        [Message::Refused(Refusal::TokenRefused)]
    ));
    let (done, _) = lab.run(None, Message::Certify);
    assert_eq!(done, Done::Refused(Why::NoCertificate));
    let (done, _) = lab.admin(&Key::new(), Command::RemoveOperator { name: "bo".into() });
    assert_eq!(done, Done::AdminRefused);

    // A year on, the list has run out: no certificate, no removal, but the
    // next list is taken from a listed operator.
    let later = Lab::new();
    let year = NOW_MS + 366 * DAY * 1000;
    let shared = Shared::new(
        later.f.cluster(),
        later.f.roster(),
        later.f.ca(),
        Box::new(later.data.clone()),
        Box::new(TestClock(AtomicU64::new(year))),
        Box::new(SystemRandom::new()),
    );
    let run = |key: &Key, message: Message| {
        let mut link = Script::new(Some(operator_cert(key)), message);
        (handle(&shared, &mut link).unwrap(), link.sent)
    };
    assert_eq!(
        run(&later.f.ana, Message::Certify).0,
        Done::Refused(Why::ListExpired)
    );
    assert_eq!(
        run(
            &later.f.ana,
            Message::Admin(Command::RemoveOperator { name: "bo".into() })
        )
        .0,
        Done::AdminRefused
    );
    let next = later.f.root.list(2, year + 30 * DAY * 1000, &later.f.ops());
    let (done, _) = run(
        &later.f.ana,
        Message::Admin(Command::Operators { list: next }),
    );
    assert!(matches!(
        done,
        Done::Admin {
            outcome: Outcome::Done,
            ..
        }
    ));
    // The intermediate has run out by then: Certify waits for a new one.
    assert_eq!(run(&later.f.ana, Message::Certify).0, Done::Expired);
}

#[test]
fn other_messages_and_commands_are_bad_requests() {
    let lab = Lab::new();
    let (done, sent) = lab.run(Some(operator_cert(&lab.f.ana)), Message::Assert);
    assert_eq!(done, Done::BadRequest);
    assert!(matches!(&sent[..], [Message::Refused(Refusal::BadRequest)]));
    let (done, _) = lab.admin(
        &lab.f.ana,
        Command::RevokeNode {
            node: "worker-1".into(),
        },
    );
    assert_eq!(done, Done::BadRequest);
}

#[test]
fn thirty_an_hour_then_a_wait_and_failures_limit_the_source() {
    let lab = Lab::new();
    for _ in 0..certify::MAX_PER_HOUR {
        assert!(matches!(lab.certify(&lab.f.ana).0, Done::Certified { .. }));
    }
    let (done, sent) = lab.certify(&lab.f.ana);
    assert_eq!(done, Done::Refused(Why::Limit));
    assert!(matches!(&sent[..], [Message::Refused(Refusal::Retry(_))]));
    // A wait is no failure: bo is not held back.
    assert!(matches!(lab.certify(&lab.f.bo).0, Done::Certified { .. }));
    // Ten refusals from one source, and the eleventh connection waits.
    let lab = Lab::new();
    for _ in 0..crate::serve::MAX_FAILURES {
        assert_eq!(lab.certify(&Key::new()).0, Done::Refused(Why::NotListed));
    }
    assert_eq!(lab.certify(&lab.f.ana).0, Done::Limited);
}

#[test]
fn an_unsynchronized_clock_answers_retry() {
    let f = Fixture::new();
    let shared = Shared::new(
        f.cluster(),
        f.roster(),
        f.ca(),
        Box::new(MemData::default()),
        Box::new(TestClock(AtomicU64::new(0))),
        Box::new(SystemRandom::new()),
    );
    let mut link = Script::new(Some(operator_cert(&f.ana)), Message::Certify);
    assert_eq!(handle(&shared, &mut link).unwrap(), Done::Unsynchronized);
}

/// nl-people's server identity under an issuer root, at real time, as the
/// join's client checks it.
fn identity() -> ([u8; 32], Arc<ServerConfig>) {
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let root_key = Key::new();
    let root = ca_cert(&CaSpec {
        subject: "issuer root",
        key: &root_key,
        issuer: "issuer root",
        signer: &root_key,
        not_before: now - DAY,
        not_after: now + 365 * DAY,
        ski: Some(&[9; 20]),
        ca: true,
    });
    let server_key = Key::new();
    let leaf = server_leaf(
        "issuer root",
        &root_key,
        &server_key,
        &crate::people::server_name(ISSUER),
        now - DAY,
        now + DAY,
    );
    let config = server_config(
        vec![leaf.into(), root.into()],
        PrivateKeyDer::Pkcs8(server_key.pkcs8.clone().into()),
    )
    .unwrap();
    (Sha256::digest(&root_key.spki).into(), Arc::new(config))
}

fn serving(shared: Shared, config: Arc<ServerConfig>) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let log: Arc<Log> = Arc::new(|_, _| {});
    thread::spawn(move || run(Arc::new(shared), listener, config, log));
    addr
}

fn client(pin: [u8; 32], name: &str, key: Option<&Key>) -> Arc<rustls::ClientConfig> {
    Arc::new(match key {
        Some(key) => join_tls::client_config_as(
            name,
            pin,
            CertificateDer::from(operator_cert(key)),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.pkcs8.clone())),
        )
        .unwrap(),
        None => join_tls::client_config(name, pin).unwrap(),
    })
}

#[test]
fn certify_over_tls_with_the_join_s_own_client() {
    let f = Fixture::new();
    let (pin, config) = identity();
    let shared = Shared::new(
        f.cluster(),
        f.roster(),
        f.ca(),
        Box::new(MemData::default()),
        Box::new(TestClock(AtomicU64::new(NOW_MS))),
        Box::new(SystemRandom::new()),
    );
    let addr = serving(shared, config);
    let name = crate::people::server_name(ISSUER);
    let ask = |config: Arc<rustls::ClientConfig>, server_name: &str| {
        let mut session = join_tls::connect(&[addr], config, server_name).map_err(|_| ())?;
        session.send(&Message::Certify).map_err(|_| ())?;
        session.receive().map_err(|_| ())
    };
    match ask(client(pin, &name, Some(&f.ana)), &name).unwrap() {
        Message::Certified { leaf, .. } => {
            assert_eq!(principal_of(&leaf), Some(principal_id(ISSUER, "op/ana")));
        }
        other => panic!("{other:?}"),
    }
    // A stranger's key is refused after the handshake, with no certificate.
    assert!(matches!(
        ask(client(pin, &name, Some(&Key::new())), &name).unwrap(),
        Message::Refused(Refusal::TokenRefused)
    ));
    // No client certificate: refused too.
    assert!(matches!(
        ask(client(pin, &name, None), &name).unwrap(),
        Message::Refused(Refusal::TokenRefused)
    ));
    // A client that wants the issuer's own name does not take nl-people.
    assert!(ask(client(pin, ISSUER, Some(&f.ana)), ISSUER).is_err());
}
