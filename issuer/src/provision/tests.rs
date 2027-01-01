//! Provisioning: the request and answer layouts, the block, and the
//! answer's check against the request and the keys made for it.
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use ring::rand::SystemRandom;

use super::*;
use crate::cert::tests::{CaSpec, DAY, Key, NOW, ca_cert, server_leaf};
use crate::operators::tests::Root;

const NAME: &str = "issuer.lab.example";

/// The ceremony's side: the four roots, and the request it writes.
pub(crate) struct Ceremony {
    pub(crate) issuer: Root,
    cluster: Key,
    internal: Key,
    raft: Key,
    storage: Key,
    credentials: Key,
    people: Key,
    pub(crate) request: Request,
}

fn root_cert(name: &str, key: &Key) -> Vec<u8> {
    ca_cert(&CaSpec {
        subject: name,
        key,
        issuer: name,
        signer: key,
        not_before: NOW - 30 * DAY,
        not_after: NOW + 3650 * DAY,
        ski: Some(&[1; 20]),
        ca: true,
    })
}

/// A public key alone, as the block hands it to the ceremony.
fn public(spki: &[u8]) -> Key {
    Key {
        pkcs8: Vec::new(),
        spki: spki.to_vec(),
    }
}

impl Ceremony {
    pub(crate) fn new() -> Self {
        let issuer = Root::new();
        let (cluster, internal, raft) = (Key::new(), Key::new(), Key::new());
        let storage = Key::new();
        let credentials = Key::new();
        let people = Key::new();
        let request = Request {
            issuer: NAME.into(),
            broker: "broker.lab.example".into(),
            control_plane: "cp.lab.example".into(),
            roots: Roots {
                issuer: issuer.hash(),
                cluster: cluster.fingerprint(),
                internal: internal.fingerprint(),
                raft: raft.fingerprint(),
                storage: storage.fingerprint(),
                credentials: credentials.fingerprint(),
            },
            code: [0xc0; 16],
            broker_port: 7000,
            development: false,
            env: vec![("FELIX_TENANT".into(), "lab".into())],
            addresses: vec![
                "10.0.0.2:7443".parse().unwrap(),
                "[fd00::2]:7443".parse().unwrap(),
            ],
            people_root: people.fingerprint(),
            leaf_lifetime: None,
            core_workloads: CoreWorkloads::Deny,
        };
        Self {
            issuer,
            cluster,
            internal,
            raft,
            storage,
            credentials,
            people,
            request,
        }
    }

    fn intermediate(
        &self,
        label: &str,
        root: &Key,
        key: &[u8],
        not_after: u64,
    ) -> (Vec<u8>, Vec<u8>) {
        let root_name = format!("{label} root");
        let cert = ca_cert(&CaSpec {
            subject: &format!("{label} intermediate"),
            key: &public(key),
            issuer: &root_name,
            signer: root,
            not_before: NOW - DAY,
            not_after,
            ski: Some(&[2; 20]),
            ca: true,
        });
        (cert, root_cert(&root_name, root))
    }

    /// What the ceremony signs for `block`.
    pub(crate) fn answer(&self, block: &Block) -> Answer {
        let issuer_key = self.issuer.cert_key();
        let year = NOW + 365 * DAY;
        Answer {
            code: block.code,
            server: server_leaf(
                "issuer root",
                &issuer_key,
                &public(&block.server),
                NAME,
                NOW - DAY,
                year,
            ),
            issuer_root: root_cert("issuer root", &issuer_key),
            cluster: self.intermediate("cluster", &self.cluster, &block.cluster, year),
            internal: self.intermediate("internal", &self.internal, &block.internal, year),
            raft: self.intermediate("raft", &self.raft, &block.raft, year),
            storage: self.intermediate("storage", &self.storage, &block.storage, year),
            credentials: self.intermediate(
                "credentials",
                &self.credentials,
                &block.credentials,
                year,
            ),
            operators: self
                .issuer
                .list(1, (NOW + 300 * DAY) * 1000, &[("ana", [5; 32])]),
            people_root: root_cert("people root", &self.people),
        }
    }
}

fn made() -> Made {
    Made::generate(&SystemRandom::new()).unwrap()
}

#[test]
fn a_request_reads_back_as_written() {
    let c = Ceremony::new();
    let partition = c.request.write().unwrap();
    assert_eq!(partition.len(), PARTITION_SIZE);
    assert_eq!(&partition[..8], b"NLISSU01");
    assert_eq!(Request::read(&partition).unwrap(), c.request);
    // The answer's magic is not the request's.
    assert_eq!(Answer::read(&partition), Err(ProvisionError::Layout));
}

/// renew.md, slice 5: a development issuer may sign shorter leaves, for a
/// test of renewal; a production one may not, and neither goes below ten
/// minutes or past a day.
#[test]
fn only_a_development_request_shortens_its_leaves() {
    let mut dev = Ceremony::new().request;
    dev.development = true;
    dev.leaf_lifetime = Some(900);
    let partition = dev.write().unwrap();
    assert_eq!(Request::read(&partition).unwrap(), dev);
    let mut production = dev.clone();
    production.development = false;
    assert_eq!(
        production.write(),
        Err(ProvisionError::Field(tag::LEAF_LIFETIME))
    );
    for seconds in [0, 599, 86_401] {
        let mut bad = dev.clone();
        bad.leaf_lifetime = Some(seconds);
        assert_eq!(bad.write(), Err(ProvisionError::Field(tag::LEAF_LIFETIME)));
    }
}

/// 0018 (#72): `core_workloads` defaults to `deny`, round-trips `allow`,
/// accepts an explicit `0` byte as `deny`, and refuses unknown values.
#[test]
fn core_workloads_defaults_to_deny_and_refuses_unknown_values() {
    let base = Ceremony::new().request;
    assert_eq!(base.core_workloads, CoreWorkloads::Deny);
    let deny_part = base.write().unwrap();
    assert_eq!(
        Request::read(&deny_part).unwrap().core_workloads,
        CoreWorkloads::Deny
    );

    let mut allow = base.clone();
    allow.core_workloads = CoreWorkloads::Allow;
    let allow_part = allow.write().unwrap();
    assert_eq!(Request::read(&allow_part).unwrap(), allow);

    // An explicit 0 byte for tag::CORE_WORKLOADS reads back as Deny.
    let mut body = unframe(REQUEST_MAGIC, &deny_part, MAX_REQUEST)
        .unwrap()
        .to_vec();
    records::push(&mut body, tag::CORE_WORKLOADS, &[0]).unwrap();
    let explicit_deny = frame(REQUEST_MAGIC, &body, MAX_REQUEST).unwrap();
    assert_eq!(
        Request::read(&explicit_deny).unwrap().core_workloads,
        CoreWorkloads::Deny
    );

    // An unknown byte or wrong length is refused (never means `allow`).
    for bad_bytes in [&[2u8][..], b"a", &[], &[1, 0]] {
        let mut body = unframe(REQUEST_MAGIC, &deny_part, MAX_REQUEST)
            .unwrap()
            .to_vec();
        records::push(&mut body, tag::CORE_WORKLOADS, bad_bytes).unwrap();
        let bad = frame(REQUEST_MAGIC, &body, MAX_REQUEST).unwrap();
        assert_eq!(
            Request::read(&bad),
            Err(ProvisionError::Field(tag::CORE_WORKLOADS)),
            "{bad_bytes:?}"
        );
    }
}

#[test]
fn a_damaged_partition_is_refused_as_a_whole() {
    let c = Ceremony::new();
    let good = c.request.write().unwrap();
    // A byte of the body, the digest, the padding, the version, the flags.
    let body = u32::from_be_bytes(good[12..16].try_into().unwrap()) as usize;
    for at in [20, 16 + body + 3, PARTITION_SIZE - 1, 9, 11] {
        let mut bad = good.clone();
        bad[at] ^= 1;
        assert_eq!(Request::read(&bad), Err(ProvisionError::Layout), "{at}");
    }
    assert_eq!(
        Request::read(&good[..PARTITION_SIZE - 1]),
        Err(ProvisionError::Layout)
    );
}

#[test]
fn a_request_field_out_of_its_rules_is_refused() {
    let base = Ceremony::new().request;
    let mut bad = base.clone();
    bad.issuer = "Not A Name".into();
    assert_eq!(bad.write(), Err(ProvisionError::Field(tag::ISSUER)));
    let mut bad = base.clone();
    bad.broker_port = 0;
    assert_eq!(bad.write(), Err(ProvisionError::Field(tag::BROKER_PORT)));
    // The join's own variables are the issuer's to set.
    let mut bad = base.clone();
    bad.env = vec![("FELIXD_NODE_ID".into(), "x".into())];
    assert_eq!(bad.write(), Err(ProvisionError::Field(tag::ENV)));
    let mut bad = base.clone();
    bad.env = vec![("B".into(), "1".into()), ("A".into(), "2".into())];
    assert_eq!(bad.write(), Err(ProvisionError::Field(tag::ENV)));
    // As a join config holds them: one to four, usable, none twice.
    for addresses in [
        vec![],
        vec!["10.0.0.2:0".parse().unwrap()],
        vec!["10.0.0.2:7443".parse().unwrap(); 2],
        (1..=5)
            .map(|i| format!("10.0.0.{i}:7443").parse().unwrap())
            .collect(),
    ] {
        let mut bad = base.clone();
        bad.addresses = addresses;
        assert_eq!(bad.write(), Err(ProvisionError::Field(tag::ADDRESS)));
    }
}

#[test]
fn the_block_shows_every_public_key_and_a_fingerprint() {
    let m = made();
    let code = [7; 16];
    let block = m.block(&code).unwrap();
    assert_eq!(block, m.block(&code).unwrap());
    let text = block.text();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines[0], BLOCK_HEADER);
    assert!(lines[1..lines.len() - 1].iter().all(|l| l.len() <= 64));
    assert_eq!(
        *lines.last().unwrap(),
        format!("fingerprint {}", block.fingerprint())
    );
    // Eight groups of four hex digits.
    assert_eq!(block.fingerprint().len(), 8 * 4 + 7);
    // Another code, or another key, is another fingerprint.
    assert_ne!(
        block.fingerprint(),
        m.block(&[8; 16]).unwrap().fingerprint()
    );
    assert_ne!(
        block.fingerprint(),
        made().block(&code).unwrap().fingerprint()
    );
}

#[test]
fn an_answer_for_the_made_keys_checks_and_reads_back() {
    let c = Ceremony::new();
    let m = made();
    let answer = c.answer(&m.block(&c.request.code).unwrap());
    let partition = answer.write().unwrap();
    assert_eq!(&partition[..8], b"NLISSA01");
    let read = Answer::read(&partition).unwrap();
    assert_eq!(read, answer);
    let checked = read.check(&c.request, &m, NOW).unwrap();
    assert_eq!(checked.operators.contents.sequence, 1);
    assert_eq!(checked.cas.cluster.root(), answer.cluster.1.as_slice());
}

#[test]
fn an_answer_for_another_request_or_other_keys_is_refused() {
    let c = Ceremony::new();
    let m = made();
    let mut answer = c.answer(&m.block(&c.request.code).unwrap());
    answer.code = [1; 16];
    assert!(matches!(
        answer.check(&c.request, &m, NOW),
        Err(ProvisionError::Code)
    ));
    // Signed for keys this issuer did not make.
    let answer = c.answer(&made().block(&c.request.code).unwrap());
    assert!(matches!(
        answer.check(&c.request, &m, NOW),
        Err(ProvisionError::Certificate(answer_tag::SERVER))
    ));
}

#[test]
fn an_answer_under_a_root_the_request_does_not_pin_is_refused() {
    let c = Ceremony::new();
    let m = made();
    let block = m.block(&c.request.code).unwrap();
    let year = NOW + 365 * DAY;
    let mut answer = c.answer(&block);
    answer.cluster = c.intermediate("cluster", &Key::new(), &block.cluster, year);
    assert!(matches!(
        answer.check(&c.request, &m, NOW),
        Err(ProvisionError::Certificate(answer_tag::CLUSTER_ROOT))
    ));
    // The cluster intermediate signed for the internal CA's key.
    let mut answer = c.answer(&block);
    answer.cluster = c.intermediate("cluster", &c.cluster, &block.internal, year);
    assert!(matches!(
        answer.check(&c.request, &m, NOW),
        Err(ProvisionError::Certificate(
            answer_tag::CLUSTER_INTERMEDIATE
        ))
    ));
    // Another issuer root signs the server leaf and the list.
    let other = Ceremony::new();
    let mut answer = other.answer(&block);
    answer.code = c.request.code;
    assert!(matches!(
        answer.check(&c.request, &m, NOW),
        Err(ProvisionError::Certificate(answer_tag::ISSUER_ROOT))
    ));
}

#[test]
fn the_people_root_is_pinned_by_the_request_and_carried_alone_by_the_answer() {
    let c = Ceremony::new();
    let m = made();
    let block = m.block(&c.request.code).unwrap();
    // The request's tag 14 reads back, and Start keeps it.
    let read = Request::read(&c.request.write().unwrap()).unwrap();
    assert_eq!(read.people_root, c.people.fingerprint());
    assert_eq!(
        read.start(NOW, [0; SPKI_LEN]).people_root,
        Some(c.people.fingerprint())
    );
    // The answer's tag 13 reads back.
    let answer = c.answer(&block);
    let partition = answer.write().unwrap();
    assert_eq!(
        Answer::read(&partition).unwrap().people_root,
        answer.people_root
    );
    // Another key than the pin, a certificate that is not a CA, or the
    // cluster root in its place.
    let mut bad = c.answer(&block);
    bad.people_root = root_cert("people root", &Key::new());
    assert!(matches!(
        bad.check(&c.request, &m, NOW),
        Err(ProvisionError::Certificate(answer_tag::PEOPLE_ROOT))
    ));
    let mut bad = c.answer(&block);
    bad.people_root = bad.cluster.1.clone();
    assert!(matches!(
        bad.check(&c.request, &m, NOW),
        Err(ProvisionError::Certificate(answer_tag::PEOPLE_ROOT))
    ));
    let mut bad = c.answer(&block);
    bad.people_root = bad.cluster.0.clone();
    assert!(matches!(
        bad.check(&c.request, &m, NOW),
        Err(ProvisionError::Certificate(answer_tag::PEOPLE_ROOT))
    ));
}

#[test]
fn a_request_or_answer_without_the_people_root_is_refused() {
    let c = Ceremony::new();
    let strip = |partition: &[u8], magic: [u8; 8], max: usize, tag: u16| -> Vec<u8> {
        let body = unframe(magic, partition, max).unwrap();
        let mut out = Vec::new();
        for r in ninelives_join::records::split(body, 20, &[11, 12]).unwrap() {
            if r.tag != tag {
                ninelives_join::records::push(&mut out, r.tag, r.content).unwrap();
            }
        }
        frame(magic, &out, max).unwrap()
    };
    let request = strip(
        &c.request.write().unwrap(),
        REQUEST_MAGIC,
        MAX_REQUEST,
        tag::PEOPLE_ROOT,
    );
    assert_eq!(
        Request::read(&request),
        Err(ProvisionError::Field(tag::PEOPLE_ROOT))
    );
    let answer = c.answer(&made().block(&c.request.code).unwrap());
    let answer = strip(
        &answer.write().unwrap(),
        ANSWER_MAGIC,
        MAX_ANSWER,
        answer_tag::PEOPLE_ROOT,
    );
    assert_eq!(
        Answer::read(&answer),
        Err(ProvisionError::Field(answer_tag::PEOPLE_ROOT))
    );
}

#[test]
fn an_intermediate_past_a_year_or_not_valid_now_is_refused() {
    let c = Ceremony::new();
    let m = made();
    let block = m.block(&c.request.code).unwrap();
    for not_after in [NOW + 500 * DAY, NOW - 1] {
        let mut answer = c.answer(&block);
        answer.raft = c.intermediate("raft", &c.raft, &block.raft, not_after);
        assert!(
            matches!(
                answer.check(&c.request, &m, NOW),
                Err(ProvisionError::Certificate(answer_tag::RAFT_INTERMEDIATE))
            ),
            "{not_after}"
        );
    }
}

#[test]
fn the_operator_list_must_be_this_cluster_s_and_unexpired() {
    let c = Ceremony::new();
    let m = made();
    let block = m.block(&c.request.code).unwrap();
    let mut answer = c.answer(&block);
    answer.operators = Root::new().list(1, (NOW + DAY) * 1000, &[("ana", [5; 32])]);
    assert!(matches!(
        answer.check(&c.request, &m, NOW),
        Err(ProvisionError::Operators(ListError::WrongRoot))
    ));
    let mut answer = c.answer(&block);
    answer.operators = c.issuer.list(1, NOW * 1000, &[("ana", [5; 32])]);
    assert!(matches!(
        answer.check(&c.request, &m, NOW),
        Err(ProvisionError::Operators(_))
    ));
}
