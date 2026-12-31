#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use std::cell::{Cell, RefCell};
use std::io;
use std::net::Ipv4Addr;
use std::rc::Rc;

use ninelives_join::answer::{self, Expected};
use ninelives_join::config;
use ninelives_join::der as join_der;
use ninelives_join::keys::KeySet;
use ring::rand::SystemRandom;

use super::*;
use crate::cert::tests::{NOW as NOW_S, World, serial_of};
use crate::entry::TokenMade;
use crate::log;
use crate::seed::SeedKey;
use crate::testutil::{CLUSTER, form_alone, machine_address, seed_key};

const NOW: u64 = NOW_S * 1000;
const MINUTE: u64 = 60_000;
const EXPORTER: [u8; 32] = [5; 32];
const PORT: u16 = 7000;
const JOIN_ENV: &[&str] = &[
    "FELIXD_CLAIMS",
    "FELIXD_NODE_ID",
    "FELIX_AUTH_TENANT",
    "FELIX_BROKERS",
    "FELIX_CLIENT_ADVERTISE_ADDR",
    "FELIX_NODE_ADVERTISE_ADDR",
    "FELIX_NODE_ID",
    "FELIX_RAFT_CLUSTER_ID",
    "FELIX_RAFT_INITIAL_CLUSTER_STATE",
    "FELIX_RAFT_NODE_ID",
    "FELIX_RAFT_PEERS",
    "FELIX_SERVER_NAME",
    "NINELIVES_BOOTSTRAP_LISTENER",
];

/// The registry's file in memory; appends fail while `fail` is set.
#[derive(Clone, Default)]
struct MemDisk {
    bytes: Rc<RefCell<Vec<u8>>>,
    fail: Rc<Cell<bool>>,
}

impl Disk for MemDisk {
    fn read_all(&mut self) -> io::Result<Vec<u8>> {
        Ok(self.bytes.borrow().clone())
    }

    fn truncate(&mut self, len: u64) -> io::Result<()> {
        self.bytes.borrow_mut().truncate(len as usize);
        Ok(())
    }

    fn append(&mut self, bytes: &[u8]) -> io::Result<()> {
        if self.fail.get() {
            return Err(io::Error::other("full"));
        }
        self.bytes.borrow_mut().extend_from_slice(bytes);
        Ok(())
    }

    fn keep(&mut self, _tail: &[u8]) -> io::Result<()> {
        Ok(())
    }
}

struct Lab {
    w: World,
    disk: MemDisk,
    reg: Registry<MemDisk>,
    policy: Policy,
    keys: Vec<SeedKey>,
    rng: SystemRandom,
    peer: IpAddr,
}

fn secret(n: u8) -> [u8; 32] {
    [n; 32]
}

fn token_id(n: u8) -> Id {
    [n; 16]
}

impl Lab {
    fn new(approval: bool) -> Self {
        Self::of(World::new(), approval)
    }

    fn of(w: World, approval: bool) -> Self {
        let disk = MemDisk::default();
        let reg = Registry::create(disk.clone(), w.start.clone()).unwrap();
        let policy = Policy::new(
            approval,
            PORT,
            vec![
                ("FELIX_AUTH_TENANT".into(), "cluster".into()),
                ("FELIX_RAFT_CLUSTER_ID".into(), CLUSTER.into()),
                ("FELIX_SERVER_NAME".into(), "broker.lab.example".into()),
            ],
        )
        .unwrap()
        .with_lease_keys(crate::testutil::lease_keys());
        Self {
            w,
            disk,
            reg,
            policy,
            keys: vec![seed_key(1), seed_key(2)],
            rng: SystemRandom::new(),
            peer: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
        }
    }

    fn joins(&mut self) -> Joins<'_, MemDisk> {
        Joins {
            registry: &mut self.reg,
            cas: &self.w.cas,
            policy: &self.policy,
            keys: &self.keys,
            rng: &self.rng,
        }
    }

    fn token_at(&mut self, n: u8, role: Role, node: &str, source: Option<Source>, time: u64) {
        self.reg
            .commit(&Entry::TokenMade(TokenMade {
                token: token_id(n),
                secret_hash: Sha256::digest(secret(n)).into(),
                role,
                node: node.into(),
                expiry: time + 15 * MINUTE,
                source,
                operator: "ana".into(),
                time,
                ek: None,
                address: (role != Role::Worker).then(|| machine_address(node)),
            }))
            .unwrap();
        form_alone(&mut self.reg, role, node);
    }

    fn token(&mut self, n: u8, role: Role, node: &str) {
        self.token_at(n, role, node, None, NOW);
    }

    /// A core token for `node` and nothing else: the registry stays
    /// unformed unless it was formed already.
    fn core_token_unformed(&mut self, n: u8, node: &str) {
        self.reg
            .commit(&Entry::TokenMade(TokenMade {
                token: token_id(n),
                secret_hash: Sha256::digest(secret(n)).into(),
                role: Role::Core,
                node: node.into(),
                expiry: NOW + 15 * MINUTE,
                source: None,
                operator: "ana".into(),
                time: NOW,
                ek: None,
                address: Some(machine_address(node)),
            }))
            .unwrap();
    }

    fn req(&self, now: u64) -> Request {
        Request {
            now,
            peer: self.peer,
            exporter: EXPORTER,
        }
    }

    fn join(&mut self, n: u8, secret: [u8; 32], now: u64) -> Answer {
        let req = self.req(now);
        self.joins().join(&token_id(n), &secret, &req, 1).unwrap()
    }

    fn challenge(&mut self, n: u8, now: u64) -> Challenged {
        match self.join(n, secret(n), now) {
            Answer::Challenge(ch, _) => ch,
            Answer::Close(m, note) => panic!("closed: {m:?} {note:?}"),
        }
    }

    fn submit(&mut self, ch: &Challenged, entries: &[ProofEntry], now: u64) -> (Message, Note) {
        let req = self.req(now);
        self.joins().proof(ch, entries, None, &req).unwrap()
    }

    fn prove(&mut self, ch: &Challenged, keys: &KeySet, now: u64) -> (Message, Note) {
        self.submit(ch, &proofs(ch, keys, &EXPORTER), now)
    }

    /// A whole join for token `n`, with these keys.
    fn redeem(&mut self, n: u8, keys: &KeySet) -> (Message, Note) {
        let ch = self.challenge(n, NOW);
        self.prove(&ch, keys, NOW + 1000)
    }

    fn alerts(&self) -> Vec<AlertKind> {
        log::read(&self.disk.bytes.borrow())
            .unwrap()
            .entries
            .into_iter()
            .filter_map(|(e, _)| match e {
                Entry::Alert { kind, .. } => Some(kind),
                _ => None,
            })
            .collect()
    }

    /// Checks an Issued answer the way the joining machine will.
    fn check(&self, issued: &Issued, keys: &KeySet) {
        self.check_at(issued, keys, NOW);
    }

    /// The same, with the machine's clock at `now`.
    fn check_at(&self, issued: &Issued, keys: &KeySet, now: u64) {
        let roots = config::Roots {
            issuer: [1; 32],
            cluster: self.w.start.roots.cluster,
            internal: self.w.start.roots.internal,
            raft: self.w.start.roots.raft,
            storage: self.w.start.roots.storage,
            credentials: self.w.start.roots.credentials,
            people: self.w.start.people_root,
        };
        let expected = Expected {
            roots: &roots,
            keys,
            join_env: JOIN_ENV,
            own_env: 0,
            now: Duration::from_millis(now),
        };
        answer::check(issued, &expected).unwrap();
    }
}

fn proofs(ch: &Challenged, keys: &KeySet, exporter: &[u8; 32]) -> Vec<ProofEntry> {
    keys.keys()
        .iter()
        .map(|k| ProofEntry {
            kind: k.kind(),
            spki: k.spki(),
            signature: keys.sign(k, exporter, &ch.nonce, &ch.token).unwrap(),
        })
        .collect()
}

fn keys(role: Role) -> KeySet {
    KeySet::generate(kinds_for(role)).unwrap()
}

fn issued(answer: (Message, Note)) -> Issued {
    match answer {
        (Message::Issued(i), Note::Issued | Note::Redelivered) => *i,
        other => panic!("not issued: {other:?}"),
    }
}

fn refusal(answer: (Message, Note)) -> (Refusal, Why) {
    match answer {
        (Message::Refused(r), Note::Refused(why)) => (r, why),
        other => panic!("not refused: {other:?}"),
    }
}

fn closed(answer: Answer) -> (Refusal, Why) {
    match answer {
        Answer::Close(m, n) => refusal((m, n)),
        Answer::Challenge(..) => panic!("challenged"),
    }
}

fn challenged(answer: &Answer) -> bool {
    matches!(answer, Answer::Challenge(..))
}

fn env<'a>(issued: &'a Issued, name: &str) -> Option<&'a str> {
    issued
        .env
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

/// A storage machine joined as `store-1`, so workers have a broker to
/// list. Its keys, for tests that need one the registry has seen.
fn with_storage(lab: &mut Lab) -> KeySet {
    lab.token(1, Role::Storage, "store-1");
    let k = keys(Role::Storage);
    issued(lab.redeem(1, &k));
    k
}

#[test]
fn the_challenge_names_the_role_s_kinds() {
    let mut lab = Lab::new(false);
    lab.token(1, Role::Storage, "store-1");
    let Answer::Challenge(
        ch,
        Message::Challenge {
            nonce,
            time,
            kinds,
            attest: _,
        },
    ) = lab.join(1, secret(1), NOW)
    else {
        panic!("no challenge")
    };
    assert_eq!(kinds, kinds_for(Role::Storage));
    assert_eq!(time, Duration::from_millis(NOW));
    assert_eq!(ch.nonce, nonce);
    assert_ne!(nonce, lab.challenge(1, NOW).nonce);
}

#[test]
fn a_storage_join_lists_itself_and_records_what_it_signs() {
    let mut lab = Lab::new(true);
    lab.token(1, Role::Storage, "store-1");
    let k = keys(Role::Storage);
    let i = issued(lab.redeem(1, &k));
    lab.check(&i, &k);
    assert_eq!(i.node_id, "store-1");
    assert_eq!(i.role, Role::Storage);
    let own = socket_address(machine_address("store-1"), 7000);
    assert_eq!(env(&i, "FELIX_BROKERS"), Some(own.as_str()));
    assert_eq!(env(&i, "FELIXD_NODE_ID"), Some("store-1"));
    assert_eq!(env(&i, "FELIX_SERVER_NAME"), Some("broker.lab.example"));

    let node = lab.reg.state().node("store-1").unwrap();
    assert_eq!(node.incarnation, i.incarnation);
    for c in &i.certs {
        let recorded = node.certs[&c.kind];
        assert_eq!(serial_of(&c.leaf), recorded.serial);
        assert_eq!(
            join_der::parse(&c.leaf).unwrap().not_after * 1000,
            recorded.not_after
        );
    }
    assert!(lab.reg.state().token(&token_id(1)).unwrap().joined);
}

#[test]
fn every_role_s_answer_passes_the_join_s_checks() {
    let mut lab = Lab::new(false);
    with_storage(&mut lab);
    for (n, role) in [(2, Role::Core), (3, Role::Worker), (4, Role::Storage)] {
        lab.token(n, role, &format!("node-{n}"));
        let k = keys(role);
        let i = issued(lab.redeem(n, &k));
        lab.check(&i, &k);
    }
}

#[test]
fn issued_carries_the_lease_keys_to_a_machine_with_a_broker_only() {
    for (n, role) in [(1, Role::Storage), (9, Role::Worker)] {
        let mut lab = Lab::new(false);
        if role == Role::Worker {
            with_storage(&mut lab);
        }
        lab.token(n, role, "node-9");
        let i = issued(lab.redeem(n, &keys(role)));
        let want = (role != Role::Worker).then(crate::testutil::lease_keys);
        assert_eq!(i.lease_keys, want, "{role:?}");
    }
    // An issuer that was given none admits no broker.
    let mut lab = Lab::new(false);
    lab.policy = Policy::new(false, PORT, Vec::new()).unwrap();
    lab.token(1, Role::Storage, "node-9");
    assert_eq!(
        refusal(lab.redeem(1, &keys(Role::Storage))),
        (Refusal::Retry(RETRY), Why::NoLeaseKeys)
    );
}

#[test]
fn issued_carries_the_people_root_and_an_older_issuer_s_carries_none() {
    let mut lab = Lab::new(false);
    with_storage(&mut lab);
    lab.token(3, Role::Worker, "node-3");
    let k = keys(Role::Worker);
    let i = issued(lab.redeem(3, &k));
    assert_eq!(i.people_root.as_ref(), Some(&lab.w.people.root));
    lab.check(&i, &k);

    // Provisioned before the People root: Start pins none and the CAs
    // carry none, so Issued has none and its config no pin.
    let mut w = World::new();
    w.start.people_root = None;
    w.cas = Cas::new(
        w.cluster.ca_key(),
        w.internal.ca_key(),
        w.raft.ca_key(),
        w.storage.ca_key(),
        w.credentials.ca_key(),
    );
    let mut lab = Lab::of(w, false);
    with_storage(&mut lab);
    lab.token(3, Role::Worker, "node-3");
    let i = issued(lab.redeem(3, &k));
    assert_eq!(i.people_root, None);
    lab.check(&i, &k);
}

#[test]
fn every_machine_lists_the_active_storage_brokers_and_no_core_one() {
    let mut lab = Lab::new(false);
    lab.token(9, Role::Core, "core-1");
    issued(lab.redeem(9, &keys(Role::Core)));
    with_storage(&mut lab);
    lab.token(2, Role::Storage, "store-2");
    issued(lab.redeem(2, &keys(Role::Storage)));
    lab.token(3, Role::Worker, "work-1");
    let i = issued(lab.redeem(3, &keys(Role::Worker)));
    // Each storage broker at the fixed address its token gave it, in node
    // id order: a node id is no address a client can reach.
    let both = format!(
        "{},{}",
        socket_address(machine_address("store-1"), 7000),
        socket_address(machine_address("store-2"), 7000)
    );
    assert_eq!(env(&i, "FELIX_BROKERS"), Some(both.as_str()));
    lab.token(4, Role::Core, "core-2");
    let i = issued(lab.redeem(4, &keys(Role::Core)));
    assert_eq!(env(&i, "FELIX_BROKERS"), Some(both.as_str()));
}

#[test]
fn a_worker_waits_for_a_storage_broker_and_a_core_never_does() {
    let mut lab = Lab::new(false);
    lab.token(3, Role::Worker, "work-1");
    let k = keys(Role::Worker);
    assert_eq!(
        refusal(lab.redeem(3, &k)),
        (Refusal::Retry(RETRY), Why::NoBrokers)
    );
    assert!(lab.reg.state().node("work-1").is_none());

    lab.token(2, Role::Core, "core-1");
    let i = issued(lab.redeem(2, &keys(Role::Core)));
    assert_eq!(env(&i, "FELIX_BROKERS"), Some(""));

    with_storage(&mut lab);
    issued(lab.redeem(3, &k));
}

#[test]
fn a_core_join_waits_for_approval_of_exactly_its_keys() {
    let mut lab = Lab::new(true);
    lab.token(1, Role::Core, "core-1");
    let k = keys(Role::Core);
    let awaiting = (
        Message::AwaitingApproval {
            fingerprint: k.fingerprint(),
        },
        Note::Awaiting,
    );
    assert_eq!(format!("{:?}", lab.redeem(1, &k)), format!("{awaiting:?}"));
    assert!(lab.reg.state().token(&token_id(1)).unwrap().held.is_some());
    // The retry proves the same keys and still waits.
    assert_eq!(lab.redeem(1, &k).1, Note::Awaiting);

    lab.reg
        .commit(&Entry::Approved {
            token: token_id(1),
            fingerprint: crate::state::shown_fingerprint(&k.fingerprint()),
            operator: "ana".into(),
            time: NOW,
        })
        .unwrap();
    let i = issued(lab.redeem(1, &k));
    lab.check(&i, &k);
    assert!(lab.reg.state().token(&token_id(1)).unwrap().joined);
}

#[test]
fn a_second_key_set_blocks_a_held_core_token() {
    let mut lab = Lab::new(true);
    lab.token(1, Role::Core, "core-1");
    assert_eq!(lab.redeem(1, &keys(Role::Core)).1, Note::Awaiting);
    assert_eq!(
        refusal(lab.redeem(1, &keys(Role::Core))),
        (Refusal::TokenRefused, Why::Blocked)
    );
    assert!(lab.reg.state().token(&token_id(1)).unwrap().blocked);
    assert_eq!(lab.alerts(), [AlertKind::TokenBlocked]);
    assert_eq!(closed(lab.join(1, secret(1), NOW)).1, Why::Blocked);
}

#[test]
fn a_development_issuer_signs_a_core_join_at_once() {
    let mut lab = Lab::new(false);
    lab.token(1, Role::Core, "core-1");
    let k = keys(Role::Core);
    let i = issued(lab.redeem(1, &k));
    lab.check(&i, &k);
    assert!(lab.reg.state().token(&token_id(1)).unwrap().held.is_none());
}

#[test]
fn a_wrong_secret_is_refused_and_alerted() {
    let mut lab = Lab::new(false);
    lab.token(1, Role::Storage, "store-1");
    assert_eq!(
        closed(lab.join(1, secret(2), NOW)),
        (Refusal::TokenRefused, Why::WrongSecret)
    );
    assert_eq!(lab.alerts(), [AlertKind::WrongSecret]);
}

#[test]
fn tokens_that_are_not_good_are_refused_at_the_join() {
    let mut lab = Lab::new(false);
    assert_eq!(closed(lab.join(1, secret(1), NOW)).1, Why::UnknownToken);

    lab.token(1, Role::Storage, "store-1");
    assert_eq!(
        closed(lab.join(1, secret(1), NOW + 15 * MINUTE)),
        (Refusal::TokenRefused, Why::Expired)
    );

    lab.reg
        .commit(&Entry::TokenRevoked {
            token: token_id(1),
            operator: "ana".into(),
            time: NOW,
        })
        .unwrap();
    assert_eq!(closed(lab.join(1, secret(1), NOW)).1, Why::Revoked);
    assert!(lab.alerts().is_empty());
}

#[test]
fn a_token_is_taken_only_from_its_source_range() {
    let mut lab = Lab::new(false);
    let v4 = |a: [u8; 4], len| Some(Source::V4(a, len));
    lab.token_at(1, Role::Storage, "store-1", v4([10, 0, 0, 0], 24), NOW);
    lab.token_at(2, Role::Storage, "store-2", v4([10, 0, 1, 0], 24), NOW);
    let mut v6 = [0u8; 16];
    v6[0] = 0xfd;
    lab.token_at(3, Role::Storage, "store-3", Some(Source::V6(v6, 8)), NOW);
    assert!(challenged(&lab.join(1, secret(1), NOW)));
    assert_eq!(closed(lab.join(2, secret(2), NOW)).1, Why::Source);
    assert_eq!(closed(lab.join(3, secret(3), NOW)).1, Why::Source);
    // An IPv4 peer seen through an IPv6 socket is still itself.
    lab.peer = "::ffff:10.0.0.9".parse().unwrap();
    assert!(challenged(&lab.join(1, secret(1), NOW)));
    lab.peer = "fd00::1".parse().unwrap();
    assert!(challenged(&lab.join(3, secret(3), NOW)));
    assert_eq!(closed(lab.join(1, secret(1), NOW)).1, Why::Source);
}

#[test]
fn prefixes_match_on_whole_and_partial_bytes() {
    assert!(in_prefix(&[10, 0, 0, 0], &[10, 9, 9, 9], 8));
    assert!(in_prefix(&[10, 0, 0, 0], &[11, 9, 9, 9], 0));
    assert!(in_prefix(&[10, 128, 0, 0], &[10, 191, 0, 1], 10));
    assert!(!in_prefix(&[10, 128, 0, 0], &[10, 64, 0, 1], 10));
    assert!(in_prefix(&[10, 0, 0, 7], &[10, 0, 0, 7], 32));
    assert!(!in_prefix(&[10, 0, 0, 7], &[10, 0, 0, 6], 32));
}

#[test]
fn a_node_with_an_active_incarnation_cannot_join_again() {
    let mut lab = Lab::new(false);
    with_storage(&mut lab);
    lab.token(2, Role::Storage, "store-1");
    assert_eq!(closed(lab.join(2, secret(2), NOW)).1, Why::NodeActive);
    // Once its certificates have all run out, it may.
    let later = NOW + 25 * 3600 * 1000;
    lab.token_at(3, Role::Storage, "store-1", None, later);
    assert!(challenged(&lab.join(3, secret(3), later)));
}

#[test]
fn a_revoked_node_never_joins_again() {
    let mut lab = Lab::new(false);
    lab.token(1, Role::Storage, "store-1");
    lab.token(2, Role::Storage, "store-1");
    issued(lab.redeem(1, &keys(Role::Storage)));
    lab.reg
        .commit(&Entry::NodeRevoked {
            node: "store-1".into(),
            operator: "ana".into(),
            time: NOW,
        })
        .unwrap();
    assert_eq!(closed(lab.join(2, secret(2), NOW)).1, Why::NodeRevoked);
}

#[test]
fn a_lost_answer_is_delivered_again_with_the_same_certificates() {
    let mut lab = Lab::new(false);
    lab.token(1, Role::Storage, "store-1");
    let k = keys(Role::Storage);
    let first = issued(lab.redeem(1, &k));
    let last = lab.reg.last();

    let ch = lab.challenge(1, NOW + 5 * MINUTE);
    let (m, note) = lab.prove(&ch, &k, NOW + 5 * MINUTE + 1000);
    assert_eq!(note, Note::Redelivered);
    let again = issued((m, note));
    lab.check_at(&again, &k, NOW + 5 * MINUTE);
    assert_eq!(lab.reg.last(), last, "a re-delivery writes nothing");
    assert_eq!(again.incarnation, first.incarnation);
    for (a, b) in first.certs.iter().zip(&again.certs) {
        let (pa, pb) = (
            join_der::parse(&a.leaf).unwrap(),
            join_der::parse(&b.leaf).unwrap(),
        );
        assert_eq!(pa.tbs, pb.tbs, "the same certificate, signed again");
    }
}

#[test]
fn a_used_token_with_other_keys_is_refused_and_alerted() {
    let mut lab = Lab::new(false);
    lab.token(1, Role::Storage, "store-1");
    issued(lab.redeem(1, &keys(Role::Storage)));
    assert_eq!(
        refusal(lab.redeem(1, &keys(Role::Storage))),
        (Refusal::TokenRefused, Why::Reused)
    );
    assert_eq!(lab.alerts(), [AlertKind::TokenReuse]);
}

#[test]
fn a_used_token_past_its_expiry_is_alerted() {
    let mut lab = Lab::new(false);
    lab.token(1, Role::Storage, "store-1");
    issued(lab.redeem(1, &keys(Role::Storage)));
    assert_eq!(
        closed(lab.join(1, secret(1), NOW + 15 * MINUTE)).1,
        Why::Reused
    );
    assert_eq!(lab.alerts(), [AlertKind::TokenReuse]);
}

#[test]
fn proofs_that_do_not_hold_are_refused_and_write_nothing() {
    let mut lab = Lab::new(false);
    let storage = with_storage(&mut lab);
    lab.token(2, Role::Worker, "work-1");
    let k = keys(Role::Worker);
    let last = lab.reg.last();

    let ch = lab.challenge(2, NOW);
    assert_eq!(
        refusal(lab.prove(&ch, &k, NOW + PROOF_WINDOW + 1)),
        (Refusal::Retry(RETRY), Why::Late)
    );

    let ch = lab.challenge(2, NOW);
    let other_connection = proofs(&ch, &k, &[6; 32]);
    assert_eq!(
        refusal(lab.submit(&ch, &other_connection, NOW)).1,
        Why::BadProof
    );

    let ch = lab.challenge(2, NOW);
    assert_eq!(
        refusal(lab.prove(&ch, &keys(Role::Storage), NOW)),
        (Refusal::BadRequest, Why::Kinds)
    );

    // The storage machine's felixd key, which the registry has seen.
    let seen = &storage.keys()[0];
    assert_eq!(seen.kind(), Kind::FelixdClient);
    let ch = lab.challenge(2, NOW);
    let mut reused = proofs(&ch, &k, &EXPORTER);
    reused[0] = ProofEntry {
        kind: Kind::FelixdClient,
        spki: seen.spki(),
        signature: storage.sign(seen, &EXPORTER, &ch.nonce, &ch.token).unwrap(),
    };
    assert_eq!(refusal(lab.submit(&ch, &reused, NOW)).1, Why::KeySeen);

    assert_eq!(lab.reg.last(), last);
    issued(lab.redeem(2, &k));
}

#[test]
fn two_kinds_with_one_key_are_refused() {
    let mut lab = Lab::new(false);
    lab.token(1, Role::Storage, "store-1");
    let k = keys(Role::Storage);
    let ch = lab.challenge(1, NOW);
    let mut entries = proofs(&ch, &k, &EXPORTER);
    entries[1].spki = entries[0].spki;
    assert_eq!(refusal(lab.submit(&ch, &entries, NOW)).1, Why::SameKey);
}

#[test]
fn a_full_disk_is_a_retry_and_nothing_is_signed() {
    let mut lab = Lab::new(false);
    lab.token(1, Role::Storage, "store-1");
    let k = keys(Role::Storage);
    let ch = lab.challenge(1, NOW);
    lab.disk.fail.set(true);
    assert_eq!(
        refusal(lab.prove(&ch, &k, NOW)),
        (Refusal::Retry(RETRY), Why::Disk)
    );
    assert!(lab.reg.state().node("store-1").is_none());
    lab.disk.fail.set(false);
    issued(lab.prove(&ch, &k, NOW));
}

#[test]
fn a_token_revoked_between_the_join_and_the_proof_is_refused() {
    let mut lab = Lab::new(false);
    lab.token(1, Role::Storage, "store-1");
    let ch = lab.challenge(1, NOW);
    lab.reg
        .commit(&Entry::TokenRevoked {
            token: token_id(1),
            operator: "ana".into(),
            time: NOW,
        })
        .unwrap();
    assert_eq!(
        refusal(lab.prove(&ch, &keys(Role::Storage), NOW)).1,
        Why::Revoked
    );
}

#[test]
fn the_policy_keeps_the_names_the_issuer_sets_itself() {
    let env = |pairs: &[(&str, &str)]| {
        pairs
            .iter()
            .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
            .collect::<Vec<_>>()
    };
    assert!(Policy::new(true, PORT, env(&[("A", "1"), ("B", "2")])).is_ok());
    assert_eq!(
        Policy::new(true, PORT, env(&[("B", "1"), ("A", "2")])),
        Err(PolicyError::Order)
    );
    for bad in [
        "FELIXD_CLAIMS",
        "FELIXD_NODE_ID",
        "FELIX_BROKERS",
        "FELIX_NODE_ID",
        "FELIX_RAFT_NODE_ID",
        "FELIX_RAFT_PEERS",
        "FELIX_RAFT_INITIAL_CLUSTER_STATE",
        "FELIX_BOOTSTRAP_TOKEN",
        "NINELIVES_ISSUERS",
        "NINELIVES_ISSUER_NAME",
        "NINELIVES_ATTESTED",
        "lower",
        "LD-X",
    ] {
        assert_eq!(
            Policy::new(true, PORT, env(&[(bad, "x")])),
            Err(PolicyError::Env(bad.into()))
        );
    }
    assert!(Policy::new(true, PORT, env(&[("A", "tab\there")])).is_err());
    // The cluster id must fit the Raft certificate's URI.
    let p = Policy::new(true, PORT, env(&[("FELIX_RAFT_CLUSTER_ID", "prod-1")])).unwrap();
    assert_eq!(p.cluster_id(), Some("prod-1"));
    assert_eq!(
        Policy::new(true, PORT, Vec::new()).unwrap().cluster_id(),
        None
    );
    for bad in ["", "a:b", "a b"] {
        assert_eq!(
            Policy::new(true, PORT, env(&[("FELIX_RAFT_CLUSTER_ID", bad)])),
            Err(PolicyError::Env("FELIX_RAFT_CLUSTER_ID".into()))
        );
    }
    // The bootstrap listener's choice is `on` or `off`.
    for good in ["on", "off"] {
        let p = Policy::new(true, PORT, env(&[("NINELIVES_BOOTSTRAP_LISTENER", good)]));
        assert!(p.is_ok(), "{good}");
    }
    for bad in ["", "On", "true", "off "] {
        assert_eq!(
            Policy::new(true, PORT, env(&[("NINELIVES_BOOTSTRAP_LISTENER", bad)])),
            Err(PolicyError::Env("NINELIVES_BOOTSTRAP_LISTENER".into())),
            "{bad:?}"
        );
    }
    // Room is left for the nine values the issuer adds.
    let many: Vec<(String, String)> = (0..23).map(|n| (format!("A{n:02}"), "x".into())).collect();
    assert!(Policy::new(true, PORT, many.clone()).is_ok());
    let more: Vec<(String, String)> = (0..24).map(|n| (format!("A{n:02}"), "x".into())).collect();
    assert_eq!(Policy::new(true, PORT, more), Err(PolicyError::Order));
}

/// 0018 (#72): core machines get `FELIXD_CLAIMS=system` by default (`deny`)
/// and `FELIXD_CLAIMS=all` when `core_workloads = allow`, while storage and
/// worker machines never receive `FELIXD_CLAIMS`.
#[test]
fn core_workloads_sets_felixd_claims_for_core_machines_only() {
    assert_eq!(CoreWorkloads::default(), CoreWorkloads::Deny);
    assert_eq!(CoreWorkloads::from_name("deny"), Some(CoreWorkloads::Deny));
    assert_eq!(
        CoreWorkloads::from_name("allow"),
        Some(CoreWorkloads::Allow)
    );
    for bad in ["", "DENY", "ALLOW", "true", "system", "all"] {
        assert_eq!(CoreWorkloads::from_name(bad), None, "{bad:?}");
    }

    // Default (`deny`): core gets FELIXD_CLAIMS=system; storage & worker get none.
    let mut lab = Lab::new(false);
    assert_eq!(lab.policy.core_workloads(), CoreWorkloads::Deny);
    with_storage(&mut lab);
    lab.token(2, Role::Core, "core-1");
    let kc = keys(Role::Core);
    let ic = issued(lab.redeem(2, &kc));
    lab.check(&ic, &kc);
    assert_eq!(env(&ic, "FELIXD_CLAIMS"), Some("system"));

    lab.token(3, Role::Storage, "storage-2");
    let ks = keys(Role::Storage);
    let is = issued(lab.redeem(3, &ks));
    lab.check(&is, &ks);
    assert_eq!(env(&is, "FELIXD_CLAIMS"), None);

    lab.token(4, Role::Worker, "worker-1");
    let kw = keys(Role::Worker);
    let iw = issued(lab.redeem(4, &kw));
    lab.check(&iw, &kw);
    assert_eq!(env(&iw, "FELIXD_CLAIMS"), None);

    // Explicit `allow`: core gets FELIXD_CLAIMS=all; storage & worker stay unaffected.
    let mut lab = Lab::new(false);
    lab.policy = lab.policy.with_core_workloads(CoreWorkloads::Allow);
    assert_eq!(lab.policy.core_workloads(), CoreWorkloads::Allow);
    with_storage(&mut lab);
    lab.token(2, Role::Core, "core-1");
    let kc = keys(Role::Core);
    let ic = issued(lab.redeem(2, &kc));
    lab.check(&ic, &kc);
    assert_eq!(env(&ic, "FELIXD_CLAIMS"), Some("all"));

    lab.token(3, Role::Storage, "storage-2");
    let ks = keys(Role::Storage);
    let is = issued(lab.redeem(3, &ks));
    lab.check(&is, &ks);
    assert_eq!(env(&is, "FELIXD_CLAIMS"), None);

    lab.token(4, Role::Worker, "worker-1");
    let kw = keys(Role::Worker);
    let iw = issued(lab.redeem(4, &kw));
    lab.check(&iw, &kw);
    assert_eq!(env(&iw, "FELIXD_CLAIMS"), None);
}

/// The bootstrap listener's choice goes to every machine as the config
/// gives it, like any other value, and not at all where it has none: the
/// join writes `on` then.
#[test]
fn every_machine_gets_the_bootstrap_listener_choice_the_config_made() {
    let mut lab = Lab::new(false);
    lab.token(1, Role::Core, "core-1");
    let i = issued(lab.redeem(1, &keys(Role::Core)));
    assert_eq!(env(&i, "NINELIVES_BOOTSTRAP_LISTENER"), None);
    let mut lab = Lab::new(false);
    let mut values = lab.policy.env().to_vec();
    values.push(("NINELIVES_BOOTSTRAP_LISTENER".into(), "off".into()));
    lab.policy = Policy::new(false, PORT, values)
        .unwrap()
        .with_lease_keys(crate::testutil::lease_keys());
    lab.token(1, Role::Core, "core-1");
    let k = keys(Role::Core);
    let i = issued(lab.redeem(1, &k));
    lab.check(&i, &k);
    assert_eq!(env(&i, "NINELIVES_BOOTSTRAP_LISTENER"), Some("off"));
    assert_eq!(
        i.env
            .iter()
            .filter(|(n, _)| n == "NINELIVES_BOOTSTRAP_LISTENER")
            .count(),
        1
    );
}

/// The Raft certificate's and the API certificate's names.
fn names_of(issued: &Issued, kind: Kind) -> Vec<join_der::San<'_>> {
    let cert = issued.certs.iter().find(|c| c.kind == kind).unwrap();
    join_der::sans(&join_der::parse(&cert.leaf).unwrap()).unwrap()
}

/// Forms the registry with three founders, each with a core token, and
/// a storage broker so non-core machines can join.
fn three_founders(lab: &mut Lab) {
    with_storage(lab);
    for (n, node) in [(11, "core-a"), (12, "core-b"), (13, "core-c")] {
        lab.core_token_unformed(n, node);
    }
    lab.reg
        .commit(&crate::testutil::formed(&["core-a", "core-b", "core-c"]))
        .unwrap();
}

fn peer(member: u64, node: &str) -> String {
    ninelives_join::answer::raft_peer(member, machine_address(node))
}

#[test]
fn founders_get_the_same_peer_list_new_and_the_seed() {
    let mut lab = Lab::new(false);
    three_founders(&mut lab);
    let peers = [peer(1, "core-a"), peer(2, "core-b"), peer(3, "core-c")].join(",");
    let expected_seed = crate::seed::build(&crate::seed::Inputs {
        display_name: CLUSTER,
        tenant: "cluster",
        issuer: "issuer.lab.example",
        audience: "cp.lab.example",
        keys: &lab.keys,
        founders: lab.reg.state().formed().unwrap(),
    })
    .unwrap();
    for (n, node, member) in [
        (12, "core-b", "2"),
        (11, "core-a", "1"),
        (13, "core-c", "3"),
    ] {
        let k = keys(Role::Core);
        let i = issued(lab.redeem(n, &k));
        lab.check(&i, &k);
        assert_eq!(env(&i, "FELIX_RAFT_NODE_ID"), Some(member));
        assert_eq!(env(&i, "FELIX_RAFT_PEERS"), Some(peers.as_str()));
        assert_eq!(env(&i, "FELIX_RAFT_INITIAL_CLUSTER_STATE"), Some("new"));
        assert_eq!(env(&i, "FELIX_NODE_ID"), Some(node));
        assert_eq!(env(&i, "FELIX_RAFT_CLUSTER_ID"), Some(CLUSTER));
        assert_eq!(i.seed.as_deref(), Some(expected_seed.as_slice()));
        let address = machine_address(node);
        let uri = format!("felix:principal:raft-member:{CLUSTER}:{member}");
        assert_eq!(
            names_of(&i, Kind::ControlPlaneRaft),
            [
                join_der::San::Dns(node.as_bytes()),
                join_der::San::Uri(uri.as_bytes()),
                join_der::San::Ip(address),
            ]
        );
        assert_eq!(
            names_of(&i, Kind::ControlPlaneApi),
            [
                join_der::San::Dns(b"cp.lab.example"),
                join_der::San::Dns(node.as_bytes()),
                join_der::San::Ip(address),
            ]
        );
    }
}

#[test]
fn a_later_core_node_gets_the_next_number_existing_and_no_seed() {
    let mut lab = Lab::new(false);
    three_founders(&mut lab);
    for n in [11, 12] {
        issued(lab.redeem(n, &keys(Role::Core)));
    }
    // core-c's token is revoked before it joins: the node is still a
    // founder and not revoked, so a later member's list keeps it.
    lab.reg
        .commit(&Entry::TokenRevoked {
            token: token_id(13),
            operator: "ana".into(),
            time: NOW,
        })
        .unwrap();
    lab.core_token_unformed(14, "core-d");
    let k = keys(Role::Core);
    let i = issued(lab.redeem(14, &k));
    lab.check(&i, &k);
    assert_eq!(env(&i, "FELIX_RAFT_NODE_ID"), Some("4"));
    assert_eq!(
        env(&i, "FELIX_RAFT_INITIAL_CLUSTER_STATE"),
        Some("existing")
    );
    assert_eq!(i.seed, None);
    let all = [
        peer(1, "core-a"),
        peer(2, "core-b"),
        peer(3, "core-c"),
        peer(4, "core-d"),
    ];
    assert_eq!(env(&i, "FELIX_RAFT_PEERS"), Some(all.join(",").as_str()));
    assert_eq!(lab.reg.state().member("core-d"), Some(4));
    // A revoked member drops out of a later member's list, and its number
    // is not given again.
    lab.reg
        .commit(&Entry::NodeRevoked {
            node: "core-b".into(),
            operator: "ana".into(),
            time: NOW,
        })
        .unwrap();
    lab.core_token_unformed(15, "core-e");
    let i = issued(lab.redeem(15, &keys(Role::Core)));
    assert_eq!(env(&i, "FELIX_RAFT_NODE_ID"), Some("5"));
    let without_b = [
        peer(1, "core-a"),
        peer(3, "core-c"),
        peer(4, "core-d"),
        peer(5, "core-e"),
    ];
    assert_eq!(
        env(&i, "FELIX_RAFT_PEERS"),
        Some(without_b.join(",").as_str())
    );
}

#[test]
fn only_a_broker_s_role_gets_its_node_id_and_only_core_raft_values() {
    let mut lab = Lab::new(false);
    three_founders(&mut lab);
    lab.token(2, Role::Storage, "store-2");
    let storage = issued(lab.redeem(2, &keys(Role::Storage)));
    assert_eq!(env(&storage, "FELIX_NODE_ID"), Some("store-2"));
    lab.token(3, Role::Worker, "work-1");
    let worker = issued(lab.redeem(3, &keys(Role::Worker)));
    assert_eq!(env(&worker, "FELIX_NODE_ID"), None);
    for i in [&storage, &worker] {
        for name in [
            "FELIX_RAFT_NODE_ID",
            "FELIX_RAFT_PEERS",
            "FELIX_RAFT_INITIAL_CLUSTER_STATE",
        ] {
            assert_eq!(env(i, name), None);
        }
        assert_eq!(i.seed, None);
    }
}

/// A broker's own address (formation.md): a storage machine's broker is
/// advertised to peers and clients at its token's address, and its broker
/// certificates name it; a core machine's to peers only, at its member
/// address; a worker runs no broker.
#[test]
fn a_broker_is_advertised_at_its_machine_s_fixed_address() {
    let mut lab = Lab::new(false);
    three_founders(&mut lab);
    lab.token(2, Role::Storage, "store-2");
    let storage = issued(lab.redeem(2, &keys(Role::Storage)));
    let at = machine_address("store-2");
    let socket = |port| ninelives_join::answer::socket_address(at, port);
    assert_eq!(
        env(&storage, "FELIX_NODE_ADVERTISE_ADDR"),
        Some(socket(5001).as_str())
    );
    assert_eq!(
        env(&storage, "FELIX_CLIENT_ADVERTISE_ADDR"),
        Some(socket(PORT).as_str())
    );
    let ip = join_der::San::Ip(at);
    assert!(names_of(&storage, Kind::BrokerTls).contains(&ip));
    assert!(names_of(&storage, Kind::BrokerInternal).contains(&ip));
    assert!(!names_of(&storage, Kind::FelixdClient).contains(&ip));

    let core = issued(lab.redeem(11, &keys(Role::Core)));
    let member = machine_address("core-a");
    assert_eq!(
        env(&core, "FELIX_NODE_ADVERTISE_ADDR"),
        Some(ninelives_join::answer::socket_address(member, 5001).as_str())
    );
    assert_eq!(env(&core, "FELIX_CLIENT_ADVERTISE_ADDR"), None);
    let ip = join_der::San::Ip(member);
    assert!(names_of(&core, Kind::BrokerInternal).contains(&ip));
    assert!(!names_of(&core, Kind::BrokerTls).contains(&ip));

    lab.token(3, Role::Worker, "work-1");
    let worker = issued(lab.redeem(3, &keys(Role::Worker)));
    for name in ["FELIX_NODE_ADVERTISE_ADDR", "FELIX_CLIENT_ADVERTISE_ADDR"] {
        assert_eq!(env(&worker, name), None);
    }

    // A storage token made before storage machines had addresses: refused,
    // as a core token without one is, and the token stays open.
    lab.reg
        .commit(&Entry::TokenMade(TokenMade {
            token: token_id(30),
            secret_hash: Sha256::digest(secret(30)).into(),
            role: Role::Storage,
            node: "store-old".into(),
            expiry: NOW + 15 * MINUTE,
            source: None,
            operator: "ana".into(),
            time: NOW,
            ek: None,
            address: None,
        }))
        .unwrap();
    assert_eq!(
        refusal(lab.redeem(30, &keys(Role::Storage))),
        (Refusal::TokenRefused, Why::NoAddress)
    );
    assert!(lab.reg.state().node("store-old").is_none());
}

#[test]
fn a_core_join_needs_the_cluster_id_and_an_address() {
    // No cluster id in the config: retry until an operator adds it.
    let mut lab = Lab::new(false);
    lab.policy = Policy::new(false, PORT, Vec::new())
        .unwrap()
        .with_lease_keys(crate::testutil::lease_keys());
    three_founders(&mut lab);
    assert_eq!(
        refusal(lab.redeem(11, &keys(Role::Core))),
        (Refusal::Retry(RETRY), Why::NoClusterId)
    );
    assert!(!lab.reg.state().token(&token_id(11)).unwrap().joined);
    // A token made before core addresses, for a node joining after Form.
    let mut lab = Lab::new(false);
    three_founders(&mut lab);
    lab.reg
        .commit(&Entry::TokenMade(TokenMade {
            token: token_id(20),
            secret_hash: Sha256::digest(secret(20)).into(),
            role: Role::Core,
            node: "core-old".into(),
            expiry: NOW + 15 * MINUTE,
            source: None,
            operator: "ana".into(),
            time: NOW,
            ek: None,
            address: None,
        }))
        .unwrap();
    assert_eq!(
        refusal(lab.redeem(20, &keys(Role::Core))),
        (Refusal::TokenRefused, Why::NoAddress)
    );
    // A later node at a founder's address.
    lab.reg
        .commit(&Entry::TokenMade(TokenMade {
            token: token_id(21),
            secret_hash: Sha256::digest(secret(21)).into(),
            role: Role::Core,
            node: "core-dup".into(),
            expiry: NOW + 15 * MINUTE,
            source: None,
            operator: "ana".into(),
            time: NOW,
            ek: None,
            address: Some(machine_address("core-a")),
        }))
        .unwrap();
    assert_eq!(
        refusal(lab.redeem(21, &keys(Role::Core))),
        (Refusal::TokenRefused, Why::PeerList)
    );
    assert_eq!(lab.reg.state().member("core-dup"), None);
}

#[test]
fn a_redelivered_answer_carries_the_same_raft_values_and_seed() {
    let mut lab = Lab::new(false);
    three_founders(&mut lab);
    let k = keys(Role::Core);
    let first = issued(lab.redeem(11, &k));
    let (message, note) = lab.redeem(11, &k);
    assert_eq!(note, Note::Redelivered);
    let again = issued((message, note));
    assert_eq!(again.env, first.env);
    assert_eq!(again.seed, first.seed);
    assert_eq!(
        names_of(&again, Kind::ControlPlaneRaft),
        names_of(&first, Kind::ControlPlaneRaft)
    );
}

#[test]
fn a_core_join_waits_for_form_as_for_approval() {
    let mut lab = Lab::new(true);
    lab.core_token_unformed(1, "core-1");
    lab.core_token_unformed(2, "core-2");
    lab.token(3, Role::Storage, "store-1");
    let k = keys(Role::Core);
    // Held, so the operator can approve it before or after Form.
    assert_eq!(lab.redeem(1, &k).1, Note::Awaiting);
    assert!(lab.reg.state().token(&token_id(1)).unwrap().held.is_some());
    lab.reg
        .commit(&Entry::Approved {
            token: token_id(1),
            fingerprint: crate::state::shown_fingerprint(&k.fingerprint()),
            operator: "ana".into(),
            time: NOW,
        })
        .unwrap();
    // Approved, and still waiting for Form.
    let (message, note) = lab.redeem(1, &k);
    assert_eq!(note, Note::Awaiting);
    assert!(
        matches!(message, Message::AwaitingApproval { fingerprint } if fingerprint == k.fingerprint())
    );
    assert!(!lab.reg.state().token(&token_id(1)).unwrap().joined);
    // A storage join does not wait for it.
    let s = keys(Role::Storage);
    let i = issued(lab.redeem(3, &s));
    lab.check(&i, &s);
    lab.reg
        .commit(&crate::testutil::formed(&["core-1"]))
        .unwrap();
    let i = issued(lab.redeem(1, &k));
    lab.check(&i, &k);
    assert_eq!(lab.reg.state().member("core-1"), Some(1));
}

#[test]
fn a_development_issuer_has_a_core_join_retry_until_form() {
    let mut lab = Lab::new(false);
    lab.core_token_unformed(1, "core-1");
    let k = keys(Role::Core);
    assert_eq!(
        refusal(lab.redeem(1, &k)),
        (Refusal::Retry(RETRY), Why::NotFormed)
    );
    let token = lab.reg.state().token(&token_id(1)).unwrap();
    assert!(token.held.is_none() && !token.joined);
    lab.reg
        .commit(&crate::testutil::formed(&["core-1"]))
        .unwrap();
    let i = issued(lab.redeem(1, &k));
    lab.check(&i, &k);
    // A core node joined after Form gets the next number.
    lab.core_token_unformed(2, "core-2");
    let k2 = keys(Role::Core);
    issued(lab.redeem(2, &k2));
    assert_eq!(lab.reg.state().member("core-2"), Some(2));
}
