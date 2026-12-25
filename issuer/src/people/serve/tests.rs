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
use crate::cert::tests::{CaSpec, DAY, Key, NOW, TestCa, ca_cert, server_leaf};
use crate::install::tests::MemData;
use crate::people::cert::principal_of;
use crate::people::fixture::{Device, Fixture, ISSUER, NOW_MS, TestIdp, operator_cert};
use ninelives_join::state::Data as _;
use ninelives_join::wire::admin::{Row, TrustIdp, TwoFactorRule};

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
            Idps::default(),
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
        Idps::default(),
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
        Idps::default(),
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
        Idps::default(),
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

// Person and the identity provider registry.

const TENANT: &str = "cluster";
const CLIENT: &str = "ninelives";
const SALT: [u8; 32] = [0x5a; 32];

fn trust_command(idp: &TestIdp) -> Command {
    Command::TrustIdp(Box::new(TrustIdp {
        tenant: TENANT.to_owned(),
        issuer: idp.issuer.clone(),
        client_id: CLIENT.to_owned(),
        jwks: idp.jwks(),
        max_lifetime: 3600,
        two_factor: TwoFactorRule::Amr(vec!["mfa".to_owned()]),
    }))
}

fn person_message(token: String, device: &Device) -> Message {
    Message::Person(Box::new(Person {
        tenant: TENANT.to_owned(),
        token,
        salt: SALT,
        csr: device.csr.clone(),
    }))
}

impl Lab {
    fn person(&self, token: String, device: &Device) -> (Done, Vec<Message>) {
        self.run(None, person_message(token, device))
    }

    fn trusted(idp: &TestIdp) -> Self {
        let lab = Lab::new();
        let (done, sent) = lab.admin(&lab.f.ana, trust_command(idp));
        assert!(matches!(
            done,
            Done::Admin {
                outcome: Outcome::Done,
                ..
            }
        ));
        assert!(matches!(&sent[..], [Message::AdminAnswer(a)] if a.outcome == Outcome::Done));
        lab
    }
}

fn not_certified(lab: &Lab, token: String, device: &Device) -> PersonRefusal {
    match lab.person(token, device) {
        (Done::NotCertified(why), sent) => {
            assert!(matches!(&sent[..], [Message::NotCertified(w)] if *w == why));
            why
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_person_with_a_good_token_from_a_trusted_idp_gets_twelve_hours_for_their_key() {
    let idp = TestIdp::new("https://idp.example", "k1");
    let lab = Lab::trusted(&idp);
    let device = Device::new();
    let (done, sent) = lab.person(idp.token(CLIENT, "alice-1", &SALT, &device), &device);
    let leaf = certified(&sent);
    let want = principal_id("https://idp.example", "alice-1");
    assert_eq!(principal_of(&leaf), Some(want.clone()));
    let c = ninelives_join::der::parse(&leaf).unwrap();
    assert_eq!(c.spki, device.spki.as_slice());
    assert_eq!(c.not_after, NOW + 12 * 3600);
    match done {
        Done::Person {
            principal,
            issuer,
            not_after,
            ..
        } => {
            assert_eq!(principal, want);
            assert_eq!(issuer, "https://idp.example");
            assert_eq!(not_after, NOW + 12 * 3600);
        }
        other => panic!("{other:?}"),
    }
    assert!(
        !Done::Person {
            principal: String::new(),
            issuer: String::new(),
            serial: String::new(),
            not_after: 0
        }
        .failed()
    );
    // The registry is on disk, and a restart reads it back.
    let saved = lab.data.read(install::IDPS, 1 << 20).unwrap();
    let back = Idps::read(&saved, ISSUER).unwrap();
    assert!(back.find(TENANT, "https://idp.example").is_some());
}

#[test]
fn each_refusal_of_a_person_names_its_reason_and_counts_against_the_source() {
    let idp = TestIdp::new("https://idp.example", "k1");
    let lab = Lab::trusted(&idp);
    let device = Device::new();

    // An IdP nobody trusted, for this tenant or at all.
    let stranger = TestIdp::new("https://other.example", "k1");
    assert_eq!(
        not_certified(&lab, stranger.token(CLIENT, "s", &SALT, &device), &device),
        PersonRefusal::Unregistered
    );
    let mut elsewhere = Script::new(
        None,
        Message::Person(Box::new(Person {
            tenant: "lab".to_owned(),
            token: idp.token(CLIENT, "s", &SALT, &device),
            salt: SALT,
            csr: device.csr.clone(),
        })),
    );
    assert_eq!(
        handle(&lab.shared, &mut elsewhere).unwrap(),
        Done::NotCertified(PersonRefusal::Unregistered)
    );
    // The wrong audience.
    assert_eq!(
        not_certified(&lab, idp.token("another-app", "s", &SALT, &device), &device),
        PersonRefusal::Audience
    );
    // Expired: signed an hour before nl-people's clock.
    assert_eq!(
        not_certified(
            &lab,
            idp.token_at(CLIENT, "s", &SALT, &device, NOW - 3600),
            &device
        ),
        PersonRefusal::Time
    );
    // A signature by another key under the same kid.
    let forger = TestIdp::new("https://idp.example", "k1");
    assert_eq!(
        not_certified(&lab, forger.token(CLIENT, "s", &SALT, &device), &device),
        PersonRefusal::Signature
    );
    // A kid the registry does not hold.
    let rotated = TestIdp::new("https://idp.example", "k2");
    assert_eq!(
        not_certified(&lab, rotated.token(CLIENT, "s", &SALT, &device), &device),
        PersonRefusal::Key
    );
    // A nonce for another key than the request's.
    let other = Device::new();
    assert_eq!(
        not_certified(&lab, idp.token(CLIENT, "s", &SALT, &other), &device),
        PersonRefusal::Nonce
    );
    // A token that does not read.
    assert_eq!(
        not_certified(&lab, "a.b.c".to_owned(), &device),
        PersonRefusal::Malformed
    );
    // The cluster issuer's own name, never certified on this path.
    let cluster = TestIdp::new(ISSUER, "k1");
    assert_eq!(
        not_certified(
            &lab,
            cluster.token(CLIENT, "op/ana", &SALT, &device),
            &device
        ),
        PersonRefusal::ClusterIssuer
    );
    // A request whose key is not the one it claims.
    let mut torn = device.csr.clone();
    let last = torn.len() - 1;
    torn[last] ^= 1;
    let mut bad_csr = Script::new(
        None,
        Message::Person(Box::new(Person {
            tenant: TENANT.to_owned(),
            token: idp.token(CLIENT, "s", &SALT, &device),
            salt: SALT,
            csr: torn,
        })),
    );
    assert_eq!(
        handle(&lab.shared, &mut bad_csr).unwrap(),
        Done::NotCertified(PersonRefusal::Csr)
    );
    assert!(Done::NotCertified(PersonRefusal::Key).failed());
    // Ten failures in the minute: the source waits, even with a good token.
    let mut limited = Script::new(
        None,
        person_message(idp.token(CLIENT, "s", &SALT, &device), &device),
    );
    assert_eq!(handle(&lab.shared, &mut limited).unwrap(), Done::Limited);
}

#[test]
fn after_untrust_a_person_is_refused_from_the_next_connection() {
    let idp = TestIdp::new("https://idp.example", "k1");
    let lab = Lab::trusted(&idp);
    let device = Device::new();
    let (_, sent) = lab.person(idp.token(CLIENT, "alice", &SALT, &device), &device);
    certified(&sent);
    let (done, sent) = lab.admin(
        &lab.f.bo,
        Command::Untrust {
            tenant: TENANT.to_owned(),
            issuer: idp.issuer.clone(),
        },
    );
    assert!(
        matches!(done, Done::Admin { ref operator, outcome: Outcome::Done, .. } if operator == "bo")
    );
    assert!(matches!(&sent[..], [Message::AdminAnswer(a)] if a.outcome == Outcome::Done));
    assert_eq!(
        not_certified(&lab, idp.token(CLIENT, "alice", &SALT, &device), &device),
        PersonRefusal::Unregistered
    );
    // Untrusted again: not found.
    let (_, sent) = lab.admin(
        &lab.f.ana,
        Command::Untrust {
            tenant: TENANT.to_owned(),
            issuer: idp.issuer.clone(),
        },
    );
    assert!(matches!(&sent[..], [Message::AdminAnswer(a)] if a.outcome == Outcome::NotFound));
}

#[test]
fn keys_replace_the_set_so_the_old_kid_is_refused_and_the_new_one_taken() {
    let idp = TestIdp::new("https://idp.example", "k1");
    let lab = Lab::trusted(&idp);
    let next = TestIdp::new("https://idp.example", "k2");
    let (_, sent) = lab.admin(
        &lab.f.ana,
        Command::IdpKeys {
            tenant: TENANT.to_owned(),
            issuer: idp.issuer.clone(),
            jwks: next.jwks(),
        },
    );
    assert!(matches!(&sent[..], [Message::AdminAnswer(a)] if a.outcome == Outcome::Done));
    let device = Device::new();
    assert_eq!(
        not_certified(&lab, idp.token(CLIENT, "a", &SALT, &device), &device),
        PersonRefusal::Key
    );
    let (_, sent) = lab.person(next.token(CLIENT, "a", &SALT, &device), &device);
    certified(&sent);
}

#[test]
fn only_a_listed_operator_changes_or_reads_the_registry() {
    let idp = TestIdp::new("https://idp.example", "k1");
    let lab = Lab::new();
    let commands = [
        trust_command(&idp),
        Command::IdpKeys {
            tenant: TENANT.to_owned(),
            issuer: idp.issuer.clone(),
            jwks: idp.jwks(),
        },
        Command::Untrust {
            tenant: TENANT.to_owned(),
            issuer: idp.issuer.clone(),
        },
        Command::Idps,
    ];
    let device = Device::new();
    for command in &commands {
        // A stranger's self-signed key, no certificate, and a person's
        // People certificate: refused, nothing written.
        let (done, sent) = lab.admin(&Key::new(), command.clone());
        assert_eq!(done, Done::AdminRefused);
        assert!(matches!(
            &sent[..],
            [Message::Refused(Refusal::TokenRefused)]
        ));
        let (done, _) = lab.run(None, Message::Admin(command.clone()));
        assert_eq!(done, Done::AdminRefused);
    }
    assert!(!lab.data.exists(install::IDPS).unwrap());
    // Now trusted by ana; a person's certificate still changes nothing.
    let lab = Lab::trusted(&idp);
    let (_, sent) = lab.person(idp.token(CLIENT, "a", &SALT, &device), &device);
    let leaf = certified(&sent);
    for command in &commands {
        let (done, _) = lab.run(Some(leaf.clone()), Message::Admin(command.clone()));
        assert_eq!(done, Done::AdminRefused, "{command:?}");
    }
    assert!(
        lab.shared
            .idps()
            .unwrap()
            .find(TENANT, &idp.issuer)
            .is_some()
    );
    // A removed operator: refused from the next connection.
    lab.admin(
        &lab.f.ana,
        Command::RemoveOperator {
            name: "bo".to_owned(),
        },
    );
    let (done, _) = lab.admin(&lab.f.bo, Command::Idps);
    assert_eq!(done, Done::AdminRefused);
}

#[test]
fn a_list_that_has_run_out_changes_no_identity_provider() {
    let idp = TestIdp::new("https://idp.example", "k1");
    let f = Fixture::new();
    let shared = Shared::new(
        f.cluster(),
        f.roster(),
        Idps::default(),
        f.ca(),
        Box::new(MemData::default()),
        Box::new(TestClock(AtomicU64::new(NOW_MS + 366 * DAY * 1000))),
        Box::new(SystemRandom::new()),
    );
    let mut link = Script::new(
        Some(operator_cert(&f.ana)),
        Message::Admin(trust_command(&idp)),
    );
    assert_eq!(handle(&shared, &mut link).unwrap(), Done::AdminRefused);
    assert!(matches!(
        &link.sent[..],
        [Message::Refused(Refusal::TokenRefused)]
    ));
}

#[test]
fn idps_lists_each_trusted_provider_with_its_keys() {
    let idp = TestIdp::new("https://idp.example", "k1");
    let lab = Lab::trusted(&idp);
    let (_, sent) = lab.admin(&lab.f.bo, Command::Idps);
    let [Message::AdminAnswer(answer)] = &sent[..] else {
        panic!("{sent:?}")
    };
    let rows = &answer.page.as_ref().unwrap().rows;
    let [Row::Idp(row)] = rows.as_slice() else {
        panic!("{rows:?}")
    };
    assert_eq!(row.tenant, TENANT);
    assert_eq!(row.issuer, idp.issuer);
    assert_eq!(row.client_id, CLIENT);
    assert_eq!(row.operator, "ana");
    assert_eq!(row.keys.len(), 1);
    assert_eq!(row.keys[0].1, "k1");
    // A repeat of the same Trust IdP is done and changes nothing.
    let before = lab.data.read(install::IDPS, 1 << 20).unwrap();
    let (_, sent) = lab.admin(&lab.f.bo, trust_command(&idp));
    assert!(matches!(&sent[..], [Message::AdminAnswer(a)] if a.outcome == Outcome::Done));
    assert_eq!(lab.data.read(install::IDPS, 1 << 20).unwrap(), before);
}

#[test]
fn thirty_people_certificates_an_hour_per_principal_then_a_wait() {
    let idp = TestIdp::new("https://idp.example", "k1");
    let lab = Lab::trusted(&idp);
    for _ in 0..30 {
        let device = Device::new();
        let (done, _) = lab.person(idp.token(CLIENT, "busy", &SALT, &device), &device);
        assert!(matches!(done, Done::Person { .. }));
    }
    let device = Device::new();
    let (done, sent) = lab.person(idp.token(CLIENT, "busy", &SALT, &device), &device);
    assert_eq!(done, Done::PersonLimited);
    assert!(!done.failed());
    assert!(matches!(&sent[..], [Message::Refused(Refusal::Retry(_))]));
    // Another person is not held back.
    let (done, _) = lab.person(idp.token(CLIENT, "calm", &SALT, &device), &device);
    assert!(matches!(done, Done::Person { .. }));
}

#[test]
fn a_person_s_certificate_never_passes_for_an_operator_s_at_nl_people() {
    let idp = TestIdp::new("https://idp.example", "k1");
    let lab = Lab::trusted(&idp);
    let device = Device::new();
    let (_, sent) = lab.person(idp.token(CLIENT, "a", &SALT, &device), &device);
    let leaf = certified(&sent);
    // Presented as Certify's client certificate: not an operator's.
    let (done, sent) = lab.run(Some(leaf.clone()), Message::Certify);
    assert_eq!(done, Done::Refused(Why::NotOperatorCertificate));
    assert!(matches!(
        &sent[..],
        [Message::Refused(Refusal::TokenRefused)]
    ));
    assert_eq!(
        certify::operator(&lab.f.roster(), ISSUER, Some(&leaf), NOW_MS),
        Err(Why::NotOperatorCertificate)
    );
}

/// A Person signed at the real time, with its leaf, intermediate and the
/// device's key, for the handshakes below.
fn real_person() -> (Fixture, Vec<u8>, Vec<u8>, Device) {
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let f = Fixture::new();
    let idp = TestIdp::new("https://idp.example", "k1");
    let shared = Shared::new(
        f.cluster(),
        f.roster(),
        Idps::default(),
        f.ca(),
        Box::new(MemData::default()),
        Box::new(TestClock(AtomicU64::new(now * 1000))),
        Box::new(SystemRandom::new()),
    );
    let mut trust = Script::new(
        Some(operator_cert(&f.ana)),
        Message::Admin(trust_command(&idp)),
    );
    handle(&shared, &mut trust).unwrap();
    let device = Device::new();
    let mut ask = Script::new(
        None,
        person_message(idp.token_at(CLIENT, "a", &SALT, &device, now), &device),
    );
    handle(&shared, &mut ask).unwrap();
    let [
        Message::Certified {
            leaf, intermediate, ..
        },
    ] = &ask.sent[..]
    else {
        panic!("{:?}", ask.sent)
    };
    (f, leaf.clone(), intermediate.clone(), device)
}

/// Whether a server with `config` completes a handshake and one exchange
/// with a client presenting `chain` and `key`.
fn handshakes(
    config: Arc<ServerConfig>,
    pin: [u8; 32],
    name: &str,
    chain: Vec<Vec<u8>>,
    key: &[u8],
) -> bool {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (sock, _) = listener.accept().unwrap();
        crate::serve::tls::accept(sock, config).map(|mut link| {
            let got = link.receive(Duration::from_secs(5));
            let _ = link.send(&Message::Refused(Refusal::BadRequest));
            got.is_ok()
        })
    });
    let client = Arc::new(
        join_tls::client_config_with_chain(
            name,
            pin,
            chain.into_iter().map(CertificateDer::from).collect(),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec())),
        )
        .unwrap(),
    );
    let talked = join_tls::connect(&[addr], client, name)
        .ok()
        .and_then(|mut s| {
            s.send(&Message::Assert)
                .ok()
                .and_then(|()| s.receive().ok())
        })
        .is_some();
    let served = server.join().unwrap().unwrap_or(false);
    talked && served
}

#[test]
fn a_person_s_certificate_completes_no_handshake_at_the_issuer_or_nl_people() {
    let (f, leaf, intermediate, device) = real_person();
    let (pin, people_config) = identity();
    let name = crate::people::server_name(ISSUER);
    // nl-people's port takes only a lone self-signed certificate.
    assert!(!handshakes(
        people_config.clone(),
        pin,
        &name,
        vec![leaf.clone(), intermediate.clone()],
        &device.pkcs8
    ));
    assert!(!handshakes(
        people_config,
        pin,
        &name,
        vec![leaf.clone()],
        &device.pkcs8
    ));
    // The issuer's port, 7443, trusts the cluster, internal, Raft and
    // storage roots for clients, never the People root (I7).
    let (pin, issuer_config) = issuer_identity(&[
        TestCa::new("cluster").root,
        TestCa::new("internal").root,
        TestCa::new("raft").root,
        TestCa::new("storage").root,
    ]);
    assert!(!handshakes(
        issuer_config,
        pin,
        ISSUER,
        vec![leaf.clone(), intermediate.clone()],
        &device.pkcs8
    ));
    // The same certificate does complete one where the People root is
    // trusted, as on the brokers' client listeners and the control plane:
    // the refusal above is the root's, not the certificate's.
    let (pin, trusting) = issuer_identity(std::slice::from_ref(&f.people.root));
    assert!(handshakes(
        trusting,
        pin,
        ISSUER,
        vec![leaf, intermediate],
        &device.pkcs8
    ));
}

/// The issuer's own server identity at the real time, trusting
/// `client_roots` for clients, as `nl-issuer` builds it.
fn issuer_identity(client_roots: &[Vec<u8>]) -> ([u8; 32], Arc<ServerConfig>) {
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
        ISSUER,
        now - DAY,
        now + DAY,
    );
    let roots: Vec<CertificateDer<'static>> = client_roots
        .iter()
        .map(|r| CertificateDer::from(r.clone()))
        .collect();
    let config = crate::serve::tls::server_config(
        vec![leaf.into(), root.into()],
        PrivateKeyDer::Pkcs8(server_key.pkcs8.clone().into()),
        &roots,
    )
    .unwrap();
    (Sha256::digest(&root_key.spki).into(), Arc::new(config))
}
