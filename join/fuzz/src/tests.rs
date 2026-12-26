//! The seeds through the same checks, and proof that the checks can fail.

use std::fs;
use std::path::PathBuf;

use ninelives_join::config::{JoinConfig, Roots, TokenSecret, encode_unpadded};
use ninelives_join::keys::{SIGNATURE_LEN, SPKI_LEN, SPKI_PREFIX};
use ninelives_join::leasekeys::LeaseKeys;
use ninelives_join::state::Role;
use ninelives_join::wire::admin::{
    Answer, Ca, Command, IntermediateStep, LogPage, Outcome, Page, Row, Source, Table, TokenState,
};
use ninelives_join::wire::{Fetch, Issued, IssuedCert, Kind, Message, ProofEntry, Refusal};
use std::time::Duration;

use super::*;

fn seeds(target: &str) -> Vec<(String, Vec<u8>)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("seeds")
        .join(target);
    let mut out: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            (
                e.file_name().into_string().unwrap(),
                fs::read(e.path()).unwrap(),
            )
        })
        .collect();
    out.sort();
    assert!(!out.is_empty(), "no seeds for {target}");
    out
}

fn spki(fill: u8) -> [u8; SPKI_LEN] {
    let mut out = [fill; SPKI_LEN];
    out[..SPKI_PREFIX.len()].copy_from_slice(&SPKI_PREFIX);
    out
}

/// One config with everything in it. A seed is its body.
fn config_seed() -> Vec<u8> {
    let config = JoinConfig::new(
        [0x11; 16],
        TokenSecret::new([0x22; 32]),
        vec![
            "192.0.2.10:7443".parse().unwrap(),
            "[2001:db8::a]:7443".parse().unwrap(),
        ],
        "issuer.example.net".to_owned(),
        Roots {
            issuer: [0x55; 32],
            cluster: [0x66; 32],
            internal: [0x77; 32],
            raft: [0x88; 32],
            storage: [0x99; 32],
            credentials: [0xbb; 32],
            people: Some([0xaa; 32]),
        },
    )
    .unwrap();
    let sealed = encode_unpadded(&config).unwrap();
    sealed[16..sealed.len() - 32].to_vec()
}

/// A message of every type, and the Admin commands and answers with the most
/// structure. A seed is a frame's body.
fn frame_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let time = Duration::from_millis(1_765_756_800_123);
    let cert = |kind| IssuedCert {
        kind,
        leaf: vec![0x30, 0x01, 0x02],
        intermediate: vec![0x30, 0x02, 0x03, 0x04],
    };
    let admin = Message::Admin;
    let answer = |config, page| {
        Message::AdminAnswer(Answer {
            outcome: Outcome::Done,
            config,
            page,
            log: None,
        })
    };
    let page = |rows: Vec<Row>| {
        let next = rows.last().map(Row::key);
        answer(None, Some(Page { rows, next }))
    };
    let node = || "storage-1".to_owned();
    [
        ("hello", Message::Hello { time }),
        (
            "join",
            Message::Join {
                token_id: [0x11; 16],
                secret: TokenSecret::new([0x22; 32]),
                version: 1,
            },
        ),
        (
            "challenge",
            Message::Challenge {
                nonce: [0x33; 32],
                time,
                kinds: vec![Kind::FelixdClient, Kind::BrokerTls],
                attest: false,
            },
        ),
        (
            "proof",
            Message::Proof {
                entries: vec![ProofEntry {
                    kind: Kind::FelixdClient,
                    spki: spki(4),
                    signature: [5; SIGNATURE_LEN],
                }],
                attested: None,
            },
        ),
        (
            "issued",
            Message::Issued(Box::new(Issued {
                node_id: node(),
                role: Role::Storage,
                incarnation: [6; 16],
                time,
                cluster_root: vec![0x30, 0],
                internal_root: vec![0x30, 1],
                raft_root: vec![0x30, 2],
                storage_root: vec![0x30, 3],
                credentials_root: vec![0x30, 4],
                certs: vec![cert(Kind::FelixdClient), cert(Kind::BrokerTls)],
                env: vec![
                    ("FELIX_BROKERS".to_owned(), "192.0.2.1:9000".to_owned()),
                    ("FELIX_NODE_ID".to_owned(), node()),
                ],
                seed: None,
                people_root: Some(vec![0x30, 4]),
                lease_keys: LeaseKeys::new(&[7; 32]),
            })),
        ),
        (
            "awaiting-approval",
            Message::AwaitingApproval {
                fingerprint: [7; 32],
            },
        ),
        (
            "refused-retry",
            Message::Refused(Refusal::Retry(Duration::from_secs(60))),
        ),
        ("refused", Message::Refused(Refusal::TokenRefused)),
        (
            "renew",
            Message::Renew {
                entries: vec![ninelives_join::wire::RenewEntry {
                    kind: Kind::ControlPlaneApi,
                    serial: [8; 16],
                    current_spki: spki(9),
                    spki: spki(10),
                    new_signature: [11; SIGNATURE_LEN],
                    current_signature: [12; SIGNATURE_LEN],
                }],
                tpm_signature: None,
            },
        ),
        (
            "renewed",
            Message::Renewed {
                certs: vec![cert(Kind::ControlPlaneApi), cert(Kind::ControlPlaneRaft)],
                time,
            },
        ),
        ("assert", Message::Assert),
        (
            "assertion",
            Message::Assertion {
                jwt: "e30.e30.c2ln".to_owned(),
                time,
            },
        ),
        ("fetch", Message::Fetch(Fetch::RaftToken)),
        (
            "fetched",
            Message::Fetched {
                ciphertext: vec![13; 48],
            },
        ),
        (
            "admin-make-token",
            admin(Command::MakeToken {
                role: Role::Core,
                node: node(),
                lifetime: Some(15),
                source: Some(Source::V4([192, 0, 2, 0], 24)),
                ek: None,
                address: None,
            }),
        ),
        (
            "admin-store-raft-token",
            admin(Command::StoreRaftToken {
                node: node(),
                ciphertext: vec![14; 48],
            }),
        ),
        (
            "admin-list",
            admin(Command::List {
                table: Table::Nodes,
                after: Some(b"core-1".to_vec()),
            }),
        ),
        (
            "admin-intermediate",
            admin(Command::Intermediate {
                ca: Ca::Internal,
                step: IntermediateStep::Prepare {
                    certificate: vec![0x30, 0],
                },
            }),
        ),
        (
            "admin-remove-operator",
            admin(Command::RemoveOperator {
                name: "operator".to_owned(),
            }),
        ),
        (
            "admin-log",
            admin(Command::Log {
                after: Some(41),
                max: 100,
            }),
        ),
        (
            "answer-log",
            Message::AdminAnswer(Answer {
                log: Some(LogPage {
                    head: vec![18; 40],
                    records: vec![vec![19; 24], vec![20; 8]],
                }),
                ..Answer::bare(Outcome::Done)
            }),
        ),
        (
            "answer-tokens",
            page(vec![Row::Token {
                token: [15; 16],
                role: Role::Worker,
                node: node(),
                expiry: 1_765_756_800_000,
                state: TokenState::Open,
            }]),
        ),
        (
            "answer-nodes",
            page(vec![Row::Node {
                node: node(),
                role: Role::Storage,
                incarnation: [16; 16],
                not_after: 1_765_843_200_000,
                revoked: false,
            }]),
        ),
        (
            "answer-intermediates",
            page(vec![Row::Intermediate {
                ca: Ca::Raft,
                fingerprint: [17; 32],
                not_after: 1_765_843_200_000,
            }]),
        ),
        (
            "answer-alerts",
            page(vec![Row::Alert {
                entry: [18; 32],
                code: 1,
                subject: vec![19; 16],
                time: 1_765_756_800_000,
            }]),
        ),
        (
            "answer-keys",
            page(vec![Row::Key {
                key: [20; 16],
                spki: spki(21),
                active: true,
            }]),
        ),
        (
            "answer-next-key",
            page(vec![Row::NextKey {
                ca: Ca::Cluster,
                spki: spki(22),
            }]),
        ),
    ]
    .into_iter()
    .map(|(name, m)| (name, m.encode().unwrap()[4..].to_vec()))
    .collect()
}

/// Writes the config and frame seeds. Run by hand when a format changes
/// (join/README.md, "Fuzzing").
#[test]
#[ignore = "writes the seeds"]
fn write_seeds() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("seeds");
    fs::write(dir.join("config/full"), config_seed()).unwrap();
    for (name, body) in frame_seeds() {
        fs::write(dir.join("frame").join(name), body).unwrap();
    }
}

/// A seed the parser refuses would leave the fuzzer at the front door.
#[test]
fn every_seed_is_accepted_and_holds() {
    for (name, body) in seeds("config") {
        assert!(config::check(&body), "{name}");
    }
    for (name, body) in seeds("frame") {
        assert!(frame::check(&body), "{name}");
    }
    for (name, body) in seeds("trustset") {
        assert!(trustset::check(&body), "{name}");
    }
    for (name, der) in seeds("cert") {
        let all = cert::Accepted {
            join: true,
            webpki: true,
            x509_cert: true,
        };
        assert_eq!(cert::check(&der), all, "{name}");
    }
    for (name, body) in seeds("tpm") {
        assert!(tpm::check(&body).any(), "{name}");
    }
}

#[test]
fn the_seeds_are_what_write_seeds_writes() {
    assert_eq!(seeds("config"), [("full".to_owned(), config_seed())]);
    let mut written: Vec<_> = frame_seeds()
        .into_iter()
        .map(|(name, body)| (name.to_owned(), body))
        .collect();
    written.sort();
    assert_eq!(seeds("frame"), written);
}

/// Every single-byte change and truncation of every seed: a small, fixed
/// stand-in for the fuzzer where there is none.
#[test]
fn damaged_seeds_hold() {
    fn damage(body: &[u8], values: &[u8], mut check: impl FnMut(&[u8])) {
        for cut in 0..body.len() {
            check(&body[..cut]);
        }
        let mut changed = body.to_vec();
        for i in 0..body.len() {
            for &v in values {
                changed[i] = v;
                check(&changed);
                changed[i] = body[i] ^ v;
                check(&changed);
            }
            changed[i] = body[i];
        }
    }
    for (_, body) in seeds("config") {
        damage(&body, &[0, 1, 0xff], |b| {
            config::check(b);
        });
    }
    for (_, body) in seeds("frame") {
        damage(&body, &[0, 1, 2, 0x7f, 0x80, 0xff], |b| {
            frame::check(b);
        });
    }
    for (_, der) in seeds("cert") {
        damage(&der, &[0, 1, 2, 0x30, 0x7f, 0x80, 0xff], |b| {
            cert::check(b);
        });
    }
    for (_, body) in seeds("tpm") {
        damage(&body, &[0, 1, 2, 0x10, 0x7f, 0x80, 0xff], |b| {
            let _ = tpm::check(b);
        });
    }
}

#[test]
fn a_length_is_a_claim_until_the_bytes_arrive() {
    // The most a frame may claim, with nothing behind it.
    frame::check(&65_536u32.to_be_bytes());
    frame::check(&65_537u32.to_be_bytes());
    frame::check(&[0xff; 4]);
}

/// The densest bodies: the bounds on memory hold with nothing to spare on
/// the wire.
#[test]
fn the_memory_bounds_hold_at_their_worst() {
    // Empty records of the tags that may repeat.
    let config: Vec<u8> = [0, 3, 0, 0].repeat(1024);
    assert!(!config::check(&config));
    for tag in [2, 9, 10] {
        let body: Vec<u8> = [0, tag, 0, 0].repeat(16_384);
        assert!(!frame::check(&body));
    }
}

/// An Issued that is good up to a repeatable tag, then holds that tag's
/// smallest record many times over. The decoder must stop at its limit, not
/// read them all and count after.
#[test]
fn repeated_records_after_a_good_start_are_not_piled_up() {
    let record = |tag: u8, content: &[u8]| {
        let length = u16::try_from(content.len()).unwrap().to_be_bytes();
        [&[0, tag], &length[..], content].concat()
    };
    let cert = record(9, &[1, 0, 1, 0x30, 0x30]);
    let start = [
        record(1, &[5]),
        record(2, b"a"),
        record(3, &[1]),
        record(4, &[6; 16]),
        record(5, &[0; 8]),
        record(6, &[0x30]),
        record(7, &[0x30]),
        record(8, &[0x30]),
    ]
    .concat();
    let storage = record(11, &[0x30]);
    let credentials = record(14, &[0x30]);
    let good = [&start[..], &cert, &storage, &credentials].concat();
    assert!(frame::check(&good));
    // Around where a list doubles, which is when it holds the most.
    for count in [127, 257, 4097] {
        let env = record(10, b"=").repeat(count);
        assert!(!frame::check(&[&start[..], &cert, &env].concat()));
        assert!(!frame::check(&[&start[..], &cert.repeat(count)].concat()));
    }
}

#[test]
fn peak_counts_what_was_held_at_once() {
    let (_, held) = peak(|| {
        drop(vec![1u8; 1000]);
        drop(vec![0u8; 3000]);
        let mut grown = vec![2u8; 100];
        grown.extend_from_slice(&[3; 400]);
        grown.len()
    });
    assert!((3000..4000).contains(&held), "{held}");
}

#[test]
fn a_trust_set_that_is_not_canonical_is_refused() {
    let (_, body) = seeds("trustset").into_iter().next().unwrap();
    // A trailing byte, a truncated record, and a third root for one CA.
    let mut longer = body.clone();
    longer.push(0);
    assert!(!trustset::check(&longer));
    assert!(!trustset::check(&body[..body.len() - 1]));
    let mut extra = body.clone();
    let at = extra.len() - 4 - SPKI_LEN;
    let third = [0, 7, 0, 5, 0x30, 3, 2, 1, 9];
    extra.splice(at..at, third.iter().copied());
    let more = [0, 7, 0, 5, 0x30, 3, 2, 1, 8];
    extra.splice(at..at, more.iter().copied());
    assert!(!trustset::check(&extra));
}

/// A CA may list only two roots, so a set of many small ones is refused
/// without copying them: parsing holds little more than the list of records.
#[test]
fn a_trust_set_of_many_small_roots_stays_in_its_bound() {
    let (_, body) = seeds("trustset").into_iter().next().unwrap();
    // The first of tag 5's records, found by walking the body.
    let mut at = 0;
    while body[at..at + 2] != [0, 5] {
        at += 4 + usize::from(u16::from_be_bytes([body[at + 2], body[at + 3]]));
    }
    for count in [1, 165, 1000, 4000] {
        for root in [&[0, 5, 0, 0][..], &[0, 5, 0, 1, 9]] {
            let mut many = body.clone();
            many.splice(at..at, root.repeat(count));
            assert!(!trustset::check(&many), "{count}");
        }
    }
}
