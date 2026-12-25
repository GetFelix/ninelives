//! Admin and AdminAnswer: the hand-written layout, round trips, and every
//! rule the layout fixes.
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::super::{Message, MessageError, read_frame};
use super::*;

fn commands() -> Vec<Command> {
    vec![
        Command::MakeToken {
            role: Role::Worker,
            node: "worker-3".to_owned(),
            lifetime: None,
            source: None,
            ek: None,
            address: None,
        },
        Command::MakeToken {
            role: Role::Core,
            node: "core-1".to_owned(),
            lifetime: Some(MAX_LIFETIME_MINUTES),
            source: Some(Source::V4([10, 1, 0, 0], 16)),
            ek: None,
            address: None,
        },
        Command::MakeToken {
            role: Role::Storage,
            node: "s".to_owned(),
            lifetime: Some(1),
            source: Some(Source::V6(
                [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                32,
            )),
            ek: None,
            address: None,
        },
        Command::MakeToken {
            role: Role::Core,
            node: "core-2".to_owned(),
            lifetime: None,
            source: None,
            ek: Some([0xe4; 32]),
            address: None,
        },
        Command::MakeToken {
            role: Role::Core,
            node: "core-3".to_owned(),
            lifetime: None,
            source: None,
            ek: Some([0xe5; 32]),
            address: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 13))),
        },
        Command::MakeToken {
            role: Role::Core,
            node: "core-4".to_owned(),
            lifetime: Some(60),
            source: None,
            ek: None,
            address: Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 14))),
        },
        Command::Form {
            nodes: vec!["core-1".to_owned()],
        },
        Command::Form {
            nodes: vec![
                "core-b".to_owned(),
                "core-a".to_owned(),
                "core-c".to_owned(),
            ],
        },
        Command::Form {
            nodes: (1..=5).map(|i| format!("core-{i}")).collect(),
        },
        Command::AllowImage {
            uki: [0x71; 32],
            kernel: Some([0x73; 32]),
            pcr11: [0x72; 32],
            name: "ninelives-0.3.0-x86_64".to_owned(),
        },
        Command::AllowImage {
            uki: [0x74; 32],
            kernel: None,
            pcr11: [0x72; 32],
            name: "ninelives-0.3.0-aarch64".to_owned(),
        },
        Command::RemoveImage { uki: [0x71; 32] },
        Command::List {
            table: Table::Images,
            after: Some(vec![0x71; 32]),
        },
        Command::RevokeToken { token: [0x11; 16] },
        Command::Approve {
            token: [0x22; 16],
            fingerprint: [0x33; 16],
        },
        Command::RevokeNode {
            node: "node-7".to_owned(),
        },
        Command::RefuseSerial { serial: [0x44; 16] },
        Command::StoreRaftToken {
            node: "core-2".to_owned(),
            ciphertext: vec![0x55; crate::wire::MAX_CIPHERTEXT],
        },
        Command::List {
            table: Table::Tokens,
            after: None,
        },
        Command::List {
            table: Table::Nodes,
            after: Some(vec![b'n'; MAX_CURSOR]),
        },
        Command::List {
            table: Table::Intermediates,
            after: Some(vec![1]),
        },
        Command::ExportKeys,
        Command::ActivateKey { key: [0x4b; 16] },
        Command::Alerts { after: None },
        Command::Alerts {
            after: Some([0x5a; 32]),
        },
        Command::Intermediate {
            ca: Ca::Cluster,
            step: IntermediateStep::Key,
        },
        Command::Intermediate {
            ca: Ca::Internal,
            step: IntermediateStep::Prepare {
                certificate: vec![0x30; MAX_INTERMEDIATE],
            },
        },
        Command::Intermediate {
            ca: Ca::Raft,
            step: IntermediateStep::Activate,
        },
        Command::Intermediate {
            ca: Ca::Raft,
            step: IntermediateStep::Retire,
        },
        Command::BreakGlass {
            authorization: vec![0x67; MAX_BREAK_GLASS],
        },
        Command::Operators {
            list: vec![0x66; MAX_OPERATOR_LIST],
        },
        Command::RemoveOperator {
            name: "ana@example".to_owned(),
        },
        Command::Log {
            after: None,
            max: 1,
        },
        Command::Log {
            after: Some(u64::MAX),
            max: MAX_LOG_ENTRIES,
        },
    ]
}

fn answers() -> Vec<Answer> {
    vec![
        Answer {
            outcome: Outcome::Done,
            config: None,
            page: Some(Page {
                rows: vec![
                    Row::Image {
                        uki: [1; 32],
                        kernel: Some([5; 32]),
                        pcr11: [2; 32],
                        name: "a".repeat(MAX_IMAGE_NAME),
                    },
                    Row::Image {
                        uki: [3; 32],
                        kernel: None,
                        pcr11: [4; 32],
                        name: "ninelives-0.3.0".to_owned(),
                    },
                ],
                next: Some(vec![3; 32]),
            }),
            log: None,
        },
        Answer {
            log: Some(LogPage {
                head: vec![1; MAX_LOG_HEAD],
                records: vec![vec![2; 300], vec![3; 1]],
            }),
            ..Answer::bare(Outcome::Done)
        },
        // Nothing after the cursor: the head alone.
        Answer {
            log: Some(LogPage {
                head: vec![1; 10],
                records: Vec::new(),
            }),
            ..Answer::bare(Outcome::Done)
        },
        Answer::bare(Outcome::Done),
        Answer::bare(Outcome::Refused),
        Answer::bare(Outcome::NotFound),
        Answer {
            outcome: Outcome::Done,
            config: Some(config(MAX_TOKEN_CONFIG)),
            page: None,
            log: None,
        },
        page(Page::default()),
        page(Page {
            rows: vec![
                token_row(1, TokenState::Open),
                token_row(2, TokenState::Blocked),
            ],
            next: Some(vec![2; 16]),
        }),
        page(Page {
            rows: vec![node_row("core-1", false), node_row("worker-9", true)],
            next: None,
        }),
        page(Page {
            rows: Ca::ALL
                .into_iter()
                .map(|ca| Row::Intermediate {
                    ca,
                    fingerprint: [ca.code(); 32],
                    not_after: 1_900_000_000_000,
                })
                .collect(),
            next: Some(vec![4]),
        }),
        page(Page {
            rows: vec![next_key_row(Ca::Internal)],
            next: None,
        }),
        page(Page {
            rows: vec![
                alert_row(1, b"node-1"),
                alert_row(2, &[0; MAX_ALERT_SUBJECT]),
            ],
            next: Some(vec![2; 32]),
        }),
    ]
}

fn key_row(n: u8, active: bool) -> Row {
    let mut spki = [n; SPKI_LEN];
    spki[..SPKI_PREFIX.len()].copy_from_slice(&SPKI_PREFIX);
    Row::Key {
        key: [n; 16],
        spki,
        active,
    }
}

fn next_key_row(ca: Ca) -> Row {
    let mut spki = [ca.code(); SPKI_LEN];
    spki[..SPKI_PREFIX.len()].copy_from_slice(&SPKI_PREFIX);
    Row::NextKey { ca, spki }
}

fn alert_row(n: u8, subject: &[u8]) -> Row {
    Row::Alert {
        entry: [n; 32],
        code: n,
        subject: subject.to_vec(),
        time: 1_800_000_000_000,
    }
}

fn page(page: Page) -> Answer {
    Answer {
        outcome: Outcome::Done,
        config: None,
        page: Some(page),
        log: None,
    }
}

fn token_row(n: u8, state: TokenState) -> Row {
    Row::Token {
        token: [n; 16],
        role: Role::Core,
        node: "core-1".to_owned(),
        expiry: 1_800_000_000_000,
        state,
    }
}

fn node_row(node: &str, revoked: bool) -> Row {
    Row::Node {
        node: node.to_owned(),
        role: Role::Worker,
        incarnation: [9; 16],
        not_after: 1_800_000_000_000,
        revoked,
    }
}

fn config(len: usize) -> TokenConfig {
    TokenConfig::new(Zeroizing::new(vec![0x77; len])).unwrap()
}

fn round_trip(m: &Message) -> Message {
    let frame = m.encode().unwrap();
    let mut reader = frame.as_slice();
    let read = read_frame(&mut reader).unwrap();
    assert!(reader.is_empty());
    Message::decode(&read).unwrap()
}

fn body(m: &Message) -> Vec<u8> {
    m.encode().unwrap()[4..].to_vec()
}

/// Records as tag and content.
type Fields<'a> = &'a [(u16, &'a [u8])];

fn records(list: Fields<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    for (tag, content) in list {
        records::push(&mut out, *tag, content).unwrap();
    }
    out
}

fn err(body: &[u8]) -> MessageError {
    Message::decode(body).unwrap_err()
}

#[test]
fn every_command_round_trips_through_a_frame() {
    for c in commands() {
        match round_trip(&Message::Admin(c.clone())) {
            Message::Admin(back) => assert_eq!(back, c),
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn every_answer_round_trips_through_a_frame() {
    for a in answers() {
        match round_trip(&Message::AdminAnswer(a.clone())) {
            Message::AdminAnswer(back) => assert_eq!(back, a),
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn make_token_matches_the_hand_written_layout() {
    let frame = Message::Admin(Command::MakeToken {
        role: Role::Core,
        node: "c1".to_owned(),
        lifetime: Some(60),
        source: Some(Source::V4([192, 168, 1, 0], 24)),
        ek: None,
        address: None,
    })
    .encode()
    .unwrap();
    let expected: &[u8] = &[
        0, 0, 0, 36, // frame length
        0, 1, 0, 1, 14, // type: Admin
        0, 2, 0, 1, 1, // command: Make token
        0, 3, 0, 1, 1, // role: core
        0, 4, 0, 2, b'c', b'1', // node id
        0, 5, 0, 1, 60, // lifetime in minutes
        0, 6, 0, 6, 4, 192, 168, 1, 0, 24, // source: IPv4 192.168.1.0/24
    ];
    assert_eq!(frame.as_slice(), expected);
}

#[test]
fn an_answer_matches_the_hand_written_layout() {
    let frame = Message::AdminAnswer(Answer::bare(Outcome::NotFound))
        .encode()
        .unwrap();
    let expected: &[u8] = &[
        0, 0, 0, 10, // frame length
        0, 1, 0, 1, 15, // type: AdminAnswer
        0, 2, 0, 1, 3, // outcome: not found
    ];
    assert_eq!(frame.as_slice(), expected);
}

#[test]
fn the_largest_answer_and_command_fit_in_a_frame() {
    let answer = Message::AdminAnswer(Answer {
        outcome: Outcome::Done,
        config: Some(config(MAX_TOKEN_CONFIG)),
        page: None,
        log: None,
    });
    let list = Message::Admin(Command::Operators {
        list: vec![1; MAX_OPERATOR_LIST],
    });
    let longest = "n".repeat(crate::wire::MAX_NODE_ID);
    let rows = (0..MAX_LIST_ROWS)
        .map(|i| Row::Token {
            token: [i as u8; 16],
            role: Role::Storage,
            node: longest.clone(),
            expiry: u64::MAX,
            state: TokenState::Held,
        })
        .collect::<Vec<_>>();
    let next = rows.last().map(Row::key);
    let full = Message::AdminAnswer(page(Page { rows, next }));
    let rows = (0..MAX_LIST_ROWS)
        .map(|i| alert_row(i as u8 + 1, &[0xee; MAX_ALERT_SUBJECT]))
        .collect::<Vec<_>>();
    let next = rows.last().map(Row::key);
    let alerts = Message::AdminAnswer(page(Page { rows, next }));
    // Type and outcome, the rows of 125 bytes each, then the cursor.
    assert_eq!(body(&alerts).len(), 10 + 4 + 125 * MAX_LIST_ROWS + 4 + 32);
    for m in [answer, list, full, alerts] {
        assert!(m.encode().unwrap().len() - 4 <= crate::wire::MAX_FRAME);
    }
}

#[test]
fn a_token_config_is_not_printed() {
    let text = format!(
        "{:?}",
        Message::AdminAnswer(Answer {
            outcome: Outcome::Done,
            config: Some(config(3)),
            page: None,
            log: None,
        })
    );
    assert!(text.contains("TokenConfig(3 bytes)"), "{text}");
    assert!(!text.contains("119"), "{text}");
    assert!(TokenConfig::new(Zeroizing::new(Vec::new())).is_err());
    assert!(TokenConfig::new(Zeroizing::new(vec![0; MAX_TOKEN_CONFIG + 1])).is_err());
}

#[test]
fn an_unknown_command_or_outcome_is_refused() {
    for code in [0u8, 23, 255] {
        let body = records(&[(1, &[14]), (2, &[code]), (3, &[0; 16])]);
        assert!(
            matches!(err(&body), MessageError::BadCommand(c) if c == code),
            "{code}"
        );
    }
    for code in [0u8, 4, 255] {
        let body = records(&[(1, &[15]), (2, &[code])]);
        assert!(
            matches!(err(&body), MessageError::BadOutcome(c) if c == code),
            "{code}"
        );
    }
}

#[test]
fn a_command_takes_only_its_own_arguments() {
    // Revoke token with an Approve's fingerprint, and Remove operator with
    // a Make token's lifetime.
    let body = records(&[(1, &[14]), (2, &[2]), (3, &[0; 16]), (4, &[0; 32])]);
    assert!(matches!(
        err(&body),
        MessageError::UnexpectedTag {
            message: 14,
            tag: 4
        }
    ));
    let body = records(&[(1, &[14]), (2, &[14]), (3, b"ana"), (5, &[15])]);
    assert!(matches!(
        err(&body),
        MessageError::UnexpectedTag {
            message: 14,
            tag: 5
        }
    ));
    // Tag 7 belongs to no Admin command.
    let body = records(&[(1, &[14]), (2, &[2]), (3, &[0; 16]), (7, &[0])]);
    assert!(matches!(
        err(&body),
        MessageError::UnexpectedTag {
            message: 14,
            tag: 7
        }
    ));
}

#[test]
fn a_command_without_its_arguments_is_refused() {
    let cases: &[(Fields<'_>, u16)] = &[
        (&[(1, &[14]), (2, &[1]), (4, b"n")], 3),
        (&[(1, &[14]), (2, &[1]), (3, &[1])], 4),
        (&[(1, &[14]), (2, &[3]), (3, &[0; 16])], 4),
        (&[(1, &[14]), (2, &[6]), (3, b"n")], 4),
        (&[(1, &[14]), (2, &[13])], 3),
        (&[(1, &[14])], 2),
        (&[(1, &[15])], 2),
    ];
    for (list, tag) in cases {
        assert!(
            matches!(err(&records(list)), MessageError::Missing(t) if t == *tag),
            "{list:?}"
        );
    }
}

#[test]
fn every_length_is_exact() {
    let cases: &[Fields<'_>] = &[
        &[(1, &[14]), (2, &[2]), (3, &[0; 15])],
        &[(1, &[14]), (2, &[2]), (3, &[0; 17])],
        &[(1, &[14]), (2, &[3]), (3, &[0; 16]), (4, &[0; 31])],
        &[(1, &[14]), (2, &[5]), (3, &[0; 8])],
        &[(1, &[14]), (2, &[1, 1]), (3, &[1]), (4, b"n")],
        &[(1, &[14]), (2, &[1]), (3, &[1, 1]), (4, b"n")],
        &[(1, &[14]), (2, &[1]), (3, &[1]), (4, b"n"), (5, &[15, 0])],
        &[(1, &[15]), (2, &[1, 1])],
    ];
    for list in cases {
        assert!(
            matches!(err(&records(list)), MessageError::WrongLength { .. }),
            "{list:?}"
        );
    }
}

#[test]
fn a_lifetime_is_one_to_sixty_minutes() {
    for minutes in [0u8, 61, 255] {
        let body = records(&[(1, &[14]), (2, &[1]), (3, &[3]), (4, b"w"), (5, &[minutes])]);
        assert!(matches!(err(&body), MessageError::BadLifetime(m) if m == minutes));
        let encoded = Message::Admin(Command::MakeToken {
            role: Role::Worker,
            node: "w".to_owned(),
            lifetime: Some(minutes),
            source: None,
            ek: None,
            address: None,
        })
        .encode();
        assert!(matches!(encoded, Err(MessageError::BadLifetime(_))));
    }
}

#[test]
fn a_source_is_a_prefix_of_its_family() {
    let good: &[&[u8]] = &[
        &[4, 0, 0, 0, 0, 0],
        &[4, 10, 0, 0, 1, 32],
        &[
            6, 0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 32,
        ],
    ];
    for content in good {
        let source = Source::decode(content).unwrap();
        assert_eq!(source.encode(), content.to_vec());
    }
    let bad: &[&[u8]] = &[
        &[],
        &[4],
        &[4, 10, 0, 0, 1, 31], // a host bit
        &[4, 10, 0, 0, 0, 33], // past 32
        &[4, 10, 0, 0, 24],    // short address
        &[5, 10, 0, 0, 0, 8],  // no family 5
        &[6, 10, 0, 0, 0, 8],  // IPv6 with 4 bytes
        &[6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 129],
    ];
    for content in bad {
        assert!(Source::decode(content).is_none(), "{content:?}");
        let body = records(&[(1, &[14]), (2, &[1]), (3, &[3]), (4, b"w"), (6, content)]);
        assert!(matches!(err(&body), MessageError::BadSource), "{content:?}");
    }
    let encoded = Message::Admin(Command::MakeToken {
        role: Role::Worker,
        node: "w".to_owned(),
        lifetime: None,
        source: Some(Source::V4([10, 0, 0, 1], 8)),
        ek: None,
        address: None,
    })
    .encode();
    assert!(matches!(encoded, Err(MessageError::BadSource)));
}

#[test]
fn node_ids_and_operator_names_are_checked_both_ways() {
    for node in ["", "Upper", "-lead", "a_b", &"x".repeat(64)] {
        let body = records(&[(1, &[14]), (2, &[4]), (3, node.as_bytes())]);
        assert!(matches!(err(&body), MessageError::BadNodeId), "{node:?}");
        let encoded = Message::Admin(Command::RevokeNode {
            node: node.to_owned(),
        })
        .encode();
        assert!(matches!(encoded, Err(MessageError::BadNodeId)), "{node:?}");
    }
    let body = records(&[(1, &[14]), (2, &[4]), (3, &[0xff])]);
    assert!(matches!(err(&body), MessageError::BadNodeId));
    for name in ["", "a b", "tab\t", &"o".repeat(65), "é"] {
        let body = records(&[(1, &[14]), (2, &[14]), (3, name.as_bytes())]);
        assert!(matches!(err(&body), MessageError::BadOperator), "{name:?}");
        let encoded = Message::Admin(Command::RemoveOperator {
            name: name.to_owned(),
        })
        .encode();
        assert!(
            matches!(encoded, Err(MessageError::BadOperator)),
            "{name:?}"
        );
    }
}

#[test]
fn ciphertexts_and_lists_have_bounds() {
    for len in [0, crate::wire::MAX_CIPHERTEXT + 1] {
        let ciphertext = vec![1; len];
        let body = records(&[(1, &[14]), (2, &[6]), (3, b"c"), (4, &ciphertext)]);
        assert!(matches!(
            err(&body),
            MessageError::WrongLength { tag: 4, .. }
        ));
    }
    for len in [0, MAX_OPERATOR_LIST + 1] {
        let list = vec![1; len];
        let body = records(&[(1, &[14]), (2, &[13]), (3, &list)]);
        assert!(matches!(
            err(&body),
            MessageError::WrongLength { tag: 3, .. }
        ));
        let encoded = Message::Admin(Command::Operators { list }).encode();
        assert!(matches!(encoded, Err(MessageError::Unencodable)));
    }
    for len in [0, MAX_BREAK_GLASS + 1] {
        let authorization = vec![1; len];
        let body = records(&[(1, &[14]), (2, &[12]), (3, &authorization)]);
        assert!(matches!(
            err(&body),
            MessageError::WrongLength { tag: 3, .. }
        ));
        let encoded = Message::Admin(Command::BreakGlass { authorization }).encode();
        assert!(matches!(encoded, Err(MessageError::Unencodable)));
    }
    let config = vec![1; MAX_TOKEN_CONFIG + 1];
    let body = records(&[(1, &[15]), (2, &[1]), (3, &config)]);
    assert!(matches!(
        err(&body),
        MessageError::WrongLength { tag: 3, .. }
    ));
    let body = records(&[(1, &[15]), (2, &[1]), (3, &[])]);
    assert!(matches!(
        err(&body),
        MessageError::WrongLength { tag: 3, .. }
    ));
}

#[test]
fn only_a_done_answer_carries_a_config() {
    for code in [2u8, 3] {
        let body = records(&[(1, &[15]), (2, &[code]), (3, &[1, 2, 3])]);
        assert!(matches!(
            err(&body),
            MessageError::UnexpectedTag {
                message: 15,
                tag: 3
            }
        ));
    }
    let refused = Message::AdminAnswer(Answer {
        outcome: Outcome::Refused,
        config: Some(config(4)),
        page: None,
        log: None,
    })
    .encode();
    assert!(matches!(refused, Err(MessageError::Unencodable)));
    let body = records(&[(1, &[15]), (2, &[1]), (8, &[1])]);
    assert!(matches!(
        err(&body),
        MessageError::UnexpectedTag {
            message: 15,
            tag: 8
        }
    ));
}

#[test]
fn a_page_matches_the_hand_written_layout() {
    let frame = Message::AdminAnswer(page(Page {
        rows: vec![Row::Intermediate {
            ca: Ca::Raft,
            fingerprint: [0xab; 32],
            not_after: 0x0102_0304_0506_0708,
        }],
        next: Some(vec![3]),
    }))
    .encode()
    .unwrap();
    let mut expected: Vec<u8> = vec![
        0, 0, 0, 76, // frame length
        0, 1, 0, 1, 15, // type: AdminAnswer
        0, 2, 0, 1, 1, // outcome: done
        0, 4, 0, 57, // rows
        0, 3, 0, 53, // one intermediate row
        0, 1, 0, 1, 3, // CA: Raft
        0, 2, 0, 32, // fingerprint
    ];
    expected.extend_from_slice(&[0xab; 32]);
    expected.extend_from_slice(&[0, 3, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8]); // notAfter
    expected.extend_from_slice(&[0, 5, 0, 1, 3]); // next: after the Raft CA
    assert_eq!(frame.as_slice(), expected.as_slice());
    let list = Message::Admin(Command::List {
        table: Table::Nodes,
        after: Some(b"c1".to_vec()),
    })
    .encode()
    .unwrap();
    let expected: &[u8] = &[
        0, 0, 0, 21, // frame length
        0, 1, 0, 1, 14, // type: Admin
        0, 2, 0, 1, 7, // command: List
        0, 3, 0, 1, 2, // table: nodes
        0, 4, 0, 2, b'c', b'1', // after node c1
    ];
    assert_eq!(list.as_slice(), expected);
}

#[test]
fn a_page_holds_one_table_and_its_cursor_is_its_last_key() {
    let mixed = Page {
        rows: vec![token_row(1, TokenState::Open), node_row("core-1", false)],
        next: None,
    };
    let stray = Page {
        rows: vec![token_row(1, TokenState::Open)],
        next: Some(vec![9; 16]),
    };
    let too_many = Page {
        rows: vec![token_row(1, TokenState::Open); MAX_LIST_ROWS + 1],
        next: None,
    };
    for p in [mixed, stray, too_many] {
        assert!(matches!(
            Message::AdminAnswer(page(p)).encode(),
            Err(MessageError::Unencodable)
        ));
    }
    // The same, read: a node row after a token row, and a cursor that is
    // not the last row's key.
    let token = token_row(1, TokenState::Open).encode().unwrap();
    let node = node_row("core-1", false).encode().unwrap();
    let mut rows = Vec::new();
    records::push(&mut rows, 1, &token).unwrap();
    records::push(&mut rows, 2, &node).unwrap();
    let body = records(&[(1, &[15]), (2, &[1]), (4, &rows)]);
    assert_eq!(err(&body), MessageError::BadRow);
    let mut rows = Vec::new();
    records::push(&mut rows, 1, &token).unwrap();
    let body = records(&[(1, &[15]), (2, &[1]), (4, &rows), (5, &[9; 16])]);
    assert_eq!(err(&body), MessageError::BadRow);
    // A cursor with no rows, and a page on any outcome but done.
    let body = records(&[(1, &[15]), (2, &[1]), (5, &[1])]);
    assert_eq!(err(&body), MessageError::Missing(4));
    let body = records(&[(1, &[15]), (2, &[2]), (4, &[])]);
    assert!(matches!(
        err(&body),
        MessageError::UnexpectedTag {
            message: 15,
            tag: 4
        }
    ));
}

#[test]
fn a_row_reads_only_as_its_table_defines_it() {
    let row = |fields: Fields<'_>| {
        let mut rows = Vec::new();
        records::push(&mut rows, 2, &records(fields)).unwrap();
        err(&records(&[(1, &[15]), (2, &[1]), (4, &rows)]))
    };
    let at = 1_800_000_000_000u64.to_be_bytes();
    let good: Vec<(u16, &[u8])> = vec![
        (1, b"core-1"),
        (2, &[1]),
        (3, &[9; 16]),
        (4, &at),
        (5, &[0]),
    ];
    // Each field wrong in turn, then one missing.
    for (i, bad) in [&b"Core-1"[..], &[0x7f], &[9; 15], &[0; 7], &[2]]
        .into_iter()
        .enumerate()
    {
        let mut fields = good.clone();
        fields[i].1 = bad;
        assert_eq!(row(&fields), MessageError::BadRow, "field {}", i + 1);
    }
    assert_eq!(row(&good[..4]), MessageError::BadRow);
    // A table that is not one, in a List or a page.
    let body = records(&[(1, &[14]), (2, &[7]), (3, &[5])]);
    assert_eq!(err(&body), MessageError::BadRow);
    let mut rows = Vec::new();
    records::push(&mut rows, 4, &records(&good)).unwrap();
    let body = records(&[(1, &[15]), (2, &[1]), (4, &rows)]);
    assert_eq!(err(&body), MessageError::BadRow);
}

#[test]
fn a_list_cursor_is_one_to_sixty_three_bytes() {
    let too_long = Message::Admin(Command::List {
        table: Table::Tokens,
        after: Some(vec![1; MAX_CURSOR + 1]),
    });
    assert!(matches!(too_long.encode(), Err(MessageError::Unencodable)));
    let body = records(&[(1, &[14]), (2, &[7]), (3, &[1]), (4, &[])]);
    assert!(matches!(
        err(&body),
        MessageError::WrongLength { tag: 4, length: 0 }
    ));
}

#[test]
fn a_decoded_body_encodes_to_the_same_bytes() {
    for c in commands() {
        let m = Message::Admin(c);
        let b = body(&m);
        assert_eq!(body(&Message::decode(&b).unwrap()), b);
    }
}

#[test]
fn the_token_config_bound_matches_the_config_layout() {
    // The config's header is 16 bytes and its digest 32; a whole config
    // with the largest body is exactly MAX_TOKEN_CONFIG before padding.
    assert_eq!(MAX_TOKEN_CONFIG, 16 + crate::config::MAX_BODY + 32);
}

#[test]
fn alerts_match_the_hand_written_layout() {
    let frame = Message::Admin(Command::Alerts {
        after: Some([7; 32]),
    })
    .encode()
    .unwrap();
    let mut expected: Vec<u8> = vec![
        0, 0, 0, 46, // frame length
        0, 1, 0, 1, 14, // type: Admin
        0, 2, 0, 1, 8, // command: Alerts
        0, 3, 0, 32, // after this entry
    ];
    expected.extend_from_slice(&[7; 32]);
    assert_eq!(frame.as_slice(), expected.as_slice());
    let row = alert_row(9, b"c1").encode().unwrap();
    let mut expected: Vec<u8> = vec![0, 1, 0, 32];
    expected.extend_from_slice(&[9; 32]);
    expected.extend_from_slice(&[0, 2, 0, 1, 9]); // code
    expected.extend_from_slice(&[0, 3, 0, 2, b'c', b'1']); // subject
    expected.extend_from_slice(&[0, 4, 0, 8]);
    expected.extend_from_slice(&1_800_000_000_000u64.to_be_bytes());
    assert_eq!(row, expected);
}

#[test]
fn an_alert_row_has_a_code_and_a_subject() {
    for bad in [
        alert_row(0, b"x"),
        alert_row(1, b""),
        alert_row(1, &[1; MAX_ALERT_SUBJECT + 1]),
    ] {
        assert!(matches!(
            Message::AdminAnswer(page(Page {
                rows: vec![bad],
                next: None,
            }))
            .encode(),
            Err(MessageError::Unencodable)
        ));
    }
    let at = 1u64.to_be_bytes();
    let read = |code: &[u8], subject: &[u8]| {
        let mut rows = Vec::new();
        let row = records(&[(1, &[1; 32]), (2, code), (3, subject), (4, &at)]);
        records::push(&mut rows, 4, &row).unwrap();
        Message::decode(&records(&[(1, &[15]), (2, &[1]), (4, &rows)]))
    };
    assert!(read(&[3], b"x").is_ok());
    assert_eq!(read(&[0], b"x").unwrap_err(), MessageError::BadRow);
    assert_eq!(read(&[3], b"").unwrap_err(), MessageError::BadRow);
    assert_eq!(read(&[3, 3], b"x").unwrap_err(), MessageError::BadRow);
    // A cursor is a whole entry hash.
    let body = records(&[(1, &[14]), (2, &[8]), (3, &[1; 31])]);
    assert!(matches!(
        err(&body),
        MessageError::WrongLength { tag: 3, length: 31 }
    ));
}

#[test]
fn the_key_commands_match_the_hand_written_layout() {
    let export = Message::Admin(Command::ExportKeys).encode().unwrap();
    let expected: &[u8] = &[
        0, 0, 0, 10, // frame length
        0, 1, 0, 1, 14, // type: Admin
        0, 2, 0, 1, 9, // command: Export keys
    ];
    assert_eq!(export.as_slice(), expected);
    let activate = Message::Admin(Command::ActivateKey { key: [3; 16] })
        .encode()
        .unwrap();
    let mut expected: Vec<u8> = vec![
        0, 0, 0, 30, // frame length
        0, 1, 0, 1, 14, // type: Admin
        0, 2, 0, 1, 10, // command: Activate key
        0, 3, 0, 16, // the key id
    ];
    expected.extend_from_slice(&[3; 16]);
    assert_eq!(activate.as_slice(), expected.as_slice());
    // Export keys takes no argument.
    let body = records(&[(1, &[14]), (2, &[9]), (3, &[1])]);
    assert!(matches!(
        err(&body),
        MessageError::UnexpectedTag {
            message: 14,
            tag: 3
        }
    ));
}

#[test]
fn a_key_row_holds_a_p256_key() {
    let Row::Key { mut spki, .. } = key_row(1, true) else {
        panic!("not a key");
    };
    spki[0] ^= 1;
    let bad = Row::Key {
        key: [1; 16],
        spki,
        active: true,
    };
    assert!(matches!(
        Message::AdminAnswer(page(Page {
            rows: vec![bad],
            next: None,
        }))
        .encode(),
        Err(MessageError::BadKey)
    ));
    let read = |spki: &[u8], active: &[u8]| {
        let mut rows = Vec::new();
        let row = records(&[(1, &[1; 16]), (2, spki), (3, active)]);
        records::push(&mut rows, 5, &row).unwrap();
        Message::decode(&records(&[(1, &[15]), (2, &[1]), (4, &rows)]))
    };
    let Row::Key { spki: good, .. } = key_row(1, true) else {
        panic!("not a key");
    };
    assert!(read(&good, &[1]).is_ok());
    assert_eq!(read(&spki, &[1]).unwrap_err(), MessageError::BadRow);
    assert_eq!(read(&good[..90], &[1]).unwrap_err(), MessageError::BadRow);
    assert_eq!(read(&good, &[2]).unwrap_err(), MessageError::BadRow);
}

#[test]
fn intermediate_matches_the_hand_written_layout() {
    let activate = Message::Admin(Command::Intermediate {
        ca: Ca::Internal,
        step: IntermediateStep::Activate,
    })
    .encode()
    .unwrap();
    let expected: &[u8] = &[
        0, 0, 0, 20, // frame length
        0, 1, 0, 1, 14, // type: Admin
        0, 2, 0, 1, 11, // command: Intermediate
        0, 3, 0, 1, 2, // the CA: internal
        0, 4, 0, 1, 3, // the step: activate
    ];
    assert_eq!(activate.as_slice(), expected);
    let prepare = body(&Message::Admin(Command::Intermediate {
        ca: Ca::Cluster,
        step: IntermediateStep::Prepare {
            certificate: vec![0x30, 0x82],
        },
    }));
    assert_eq!(
        prepare,
        records(&[
            (1, &[14]),
            (2, &[11]),
            (3, &[1]),
            (4, &[2]),
            (5, &[0x30, 0x82])
        ])
    );
}

#[test]
fn an_intermediate_step_takes_a_certificate_only_to_prepare() {
    let cmd = |ca: u8, step: u8, cert: Option<&[u8]>| {
        let mut list: Vec<(u16, &[u8])> = vec![(1, &[14]), (2, &[11])];
        let (ca, step) = ([ca], [step]);
        list.push((3, &ca));
        list.push((4, &step));
        if let Some(cert) = cert {
            list.push((5, cert));
        }
        Message::decode(&records(&list))
    };
    assert!(cmd(1, 1, None).is_ok());
    assert!(cmd(3, 2, Some(&[1; MAX_INTERMEDIATE])).is_ok());
    assert_eq!(cmd(1, 2, None).unwrap_err(), MessageError::Missing(5));
    for step in [1, 3, 4] {
        assert_eq!(
            cmd(1, step, Some(&[1])).unwrap_err(),
            MessageError::UnexpectedTag {
                message: 14,
                tag: 5
            }
        );
    }
    assert_eq!(cmd(0, 1, None).unwrap_err(), MessageError::BadCa(0));
    assert_eq!(cmd(5, 1, None).unwrap_err(), MessageError::BadCa(5));
    assert_eq!(cmd(1, 0, None).unwrap_err(), MessageError::BadStep(0));
    assert_eq!(cmd(1, 5, None).unwrap_err(), MessageError::BadStep(5));
    assert!(matches!(
        cmd(1, 2, Some(&[1; MAX_INTERMEDIATE + 1])).unwrap_err(),
        MessageError::WrongLength { tag: 5, .. }
    ));
    for certificate in [Vec::new(), vec![1; MAX_INTERMEDIATE + 1]] {
        assert!(matches!(
            Message::Admin(Command::Intermediate {
                ca: Ca::Raft,
                step: IntermediateStep::Prepare { certificate },
            })
            .encode(),
            Err(MessageError::Unencodable)
        ));
    }
    // A certificate is printed by its length.
    let text = format!(
        "{:?}",
        Command::Intermediate {
            ca: Ca::Raft,
            step: IntermediateStep::Prepare {
                certificate: vec![0x99; 7],
            },
        }
    );
    assert!(text.contains("certificate_len: 7"), "{text}");
}

#[test]
fn a_next_key_row_holds_a_ca_and_a_p256_key() {
    let read = |ca: &[u8], spki: &[u8]| {
        let mut rows = Vec::new();
        let row = records(&[(1, ca), (2, spki)]);
        records::push(&mut rows, 6, &row).unwrap();
        Message::decode(&records(&[(1, &[15]), (2, &[1]), (4, &rows)]))
    };
    let Row::NextKey { spki, .. } = next_key_row(Ca::Raft) else {
        panic!("not a next key");
    };
    assert!(read(&[3], &spki).is_ok());
    assert_eq!(read(&[5], &spki).unwrap_err(), MessageError::BadRow);
    let mut bad = spki;
    bad[0] ^= 1;
    assert_eq!(read(&[3], &bad).unwrap_err(), MessageError::BadRow);
    assert_eq!(read(&[3], &spki[..90]).unwrap_err(), MessageError::BadRow);
    assert!(matches!(
        Message::AdminAnswer(page(Page {
            rows: vec![Row::NextKey {
                ca: Ca::Raft,
                spki: bad
            }],
            next: None,
        }))
        .encode(),
        Err(MessageError::BadKey)
    ));
    assert_eq!(next_key_row(Ca::Raft).key(), vec![3]);
}

#[test]
fn an_image_s_name_is_visible_ascii_and_its_pin_and_hashes_are_32_bytes() {
    for name in ["", "with space", "caf\u{e9}"] {
        let m = Message::Admin(Command::AllowImage {
            uki: [1; 32],
            kernel: None,
            pcr11: [2; 32],
            name: name.to_owned(),
        });
        assert!(m.encode().is_err(), "{name:?}");
    }
    let long = Message::Admin(Command::AllowImage {
        uki: [1; 32],
        kernel: None,
        pcr11: [2; 32],
        name: "a".repeat(MAX_IMAGE_NAME + 1),
    });
    assert!(long.encode().is_err());
    // Short hashes and pins, and a Make token's EK pin on another command.
    let body = records(&[
        (1, &[14]),
        (2, &[16]),
        (3, &[1; 31]),
        (4, &[2; 32]),
        (5, b"x"),
    ]);
    assert!(matches!(
        err(&body),
        MessageError::WrongLength { tag: 3, .. }
    ));
    let body = records(&[
        (1, &[14]),
        (2, &[1]),
        (3, &[1]),
        (4, b"core-1"),
        (7, &[9; 31]),
    ]);
    assert!(matches!(
        err(&body),
        MessageError::WrongLength { tag: 7, .. }
    ));
    let body = records(&[(1, &[14]), (2, &[4]), (3, b"node-1"), (7, &[9; 32])]);
    assert!(matches!(
        err(&body),
        MessageError::UnexpectedTag { tag: 7, .. }
    ));
    // An image row is kind 7; a page holding one as kind 4 is not an alert.
    let mut rows = Vec::new();
    records::push(
        &mut rows,
        4,
        &records(&[(1, &[1; 32]), (2, &[2; 32]), (3, b"x")]),
    )
    .unwrap();
    assert_eq!(
        err(&records(&[(1, &[15]), (2, &[1]), (4, &rows)])),
        MessageError::BadRow
    );
}

#[test]
fn a_log_is_bounded_on_both_sides() {
    // Asking for none, or more than a page.
    for max in [0, MAX_LOG_ENTRIES + 1] {
        assert_eq!(
            Message::Admin(Command::Log { after: None, max }).encode(),
            Err(MessageError::Unencodable)
        );
    }
    let page = |head: Vec<u8>, records: Vec<Vec<u8>>| Answer {
        log: Some(LogPage { head, records }),
        ..Answer::bare(Outcome::Done)
    };
    for bad in [
        page(Vec::new(), vec![vec![1]]),
        page(vec![1; MAX_LOG_HEAD + 1], vec![vec![1]]),
        page(vec![1], vec![Vec::new()]),
        page(vec![1], vec![vec![1]; usize::from(MAX_LOG_ENTRIES) + 1]),
        page(vec![1], vec![vec![1; 30_000], vec![1; 30_000]]),
        Answer {
            log: Some(LogPage {
                head: vec![1],
                records: Vec::new(),
            }),
            ..Answer::bare(Outcome::Refused)
        },
    ] {
        assert_eq!(
            Message::AdminAnswer(bad).encode(),
            Err(MessageError::Unencodable)
        );
    }
    // The fullest page fits in a frame.
    let full = page(vec![1; MAX_LOG_HEAD], vec![vec![7; MAX_LOG_BYTES - 4]]);
    assert!(Message::AdminAnswer(full).encode().unwrap().len() <= crate::wire::MAX_FRAME);
}

#[test]
fn a_log_answers_records_only_with_its_head() {
    let mut list = Vec::new();
    crate::records::push(&mut list, 1, &[8]).unwrap();
    let body = records(&[(1, &[15]), (2, &[1]), (7, &list)]);
    assert_eq!(err(&body), MessageError::Missing(6));
    // No records is tag 7 left out, never an empty one.
    let body = records(&[(1, &[15]), (2, &[1]), (6, &[1]), (7, &[])]);
    assert_eq!(err(&body), MessageError::WrongLength { tag: 7, length: 0 });
    // A Refused answer carries neither.
    let body = records(&[(1, &[15]), (2, &[2]), (6, &[1])]);
    assert!(matches!(
        err(&body),
        MessageError::UnexpectedTag {
            message: 15,
            tag: 6
        }
    ));
}

#[test]
fn make_token_with_an_address_matches_the_hand_written_layout() {
    let frame = Message::Admin(Command::MakeToken {
        role: Role::Core,
        node: "c1".to_owned(),
        lifetime: None,
        source: None,
        ek: None,
        address: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 11))),
    })
    .encode()
    .unwrap();
    let expected: &[u8] = &[
        0, 0, 0, 29, // frame length
        0, 1, 0, 1, 14, // type: Admin
        0, 2, 0, 1, 1, // command: Make token
        0, 3, 0, 1, 1, // role: core
        0, 4, 0, 2, b'c', b'1', // node id
        0, 8, 0, 4, 10, 0, 0, 11, // address: 10.0.0.11
    ];
    assert_eq!(frame.as_slice(), expected);
    let v6 = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
    let frame = Message::Admin(Command::MakeToken {
        role: Role::Core,
        node: "c1".to_owned(),
        lifetime: None,
        source: None,
        ek: None,
        address: Some(IpAddr::V6(v6)),
    })
    .encode()
    .unwrap();
    assert_eq!(&frame[frame.len() - 20..frame.len() - 16], &[0, 8, 0, 16]);
    assert_eq!(&frame[frame.len() - 16..], &v6.octets());
}

#[test]
fn an_address_is_four_or_sixteen_bytes_and_only_make_token_s() {
    for len in [0usize, 1, 3, 5, 15, 17, 32] {
        let address = vec![7u8; len];
        let body = records(&[(1, &[14]), (2, &[1]), (3, &[1]), (4, b"c"), (8, &address)]);
        assert!(matches!(err(&body), MessageError::BadAddress), "{len}");
    }
    for (bytes, address) in [
        (&[10u8, 0, 0, 1][..], IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
        (&[0u8; 16][..], IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
    ] {
        assert_eq!(address_from_bytes(bytes), Some(address));
        assert_eq!(address_bytes(address), bytes.to_vec());
    }
    // Tag 8 is Make token's alone.
    let body = records(&[(1, &[14]), (2, &[4]), (3, b"c"), (8, &[10, 0, 0, 1])]);
    assert!(matches!(
        err(&body),
        MessageError::UnexpectedTag {
            message: 14,
            tag: 8
        }
    ));
    // And no Admin message takes a tag past it.
    let body = records(&[(1, &[14]), (2, &[1]), (3, &[1]), (4, b"c"), (9, &[0])]);
    assert!(matches!(
        err(&body),
        MessageError::UnexpectedTag {
            message: 14,
            tag: 9
        }
    ));
}

#[test]
fn form_matches_the_hand_written_layout() {
    let frame = Message::Admin(Command::Form {
        nodes: vec!["c".to_owned(), "a".to_owned(), "b".to_owned()],
    })
    .encode()
    .unwrap();
    let expected: &[u8] = &[
        0, 0, 0, 29, // frame length
        0, 1, 0, 1, 14, // type: Admin
        0, 2, 0, 1, 18, // command: Form
        0, 3, 0, 15, // the founding set
        0, 1, 0, 1, b'c', // member 1
        0, 2, 0, 1, b'a', // member 2
        0, 3, 0, 1, b'b', // member 3
    ];
    assert_eq!(frame.as_slice(), expected);
}

fn founders(nodes: &[&[u8]]) -> Vec<u8> {
    let list: Vec<(u16, &[u8])> = (1u16..).zip(nodes.iter().copied()).collect();
    records(&list)
}

#[test]
fn a_founding_set_is_one_three_or_five_distinct_node_ids() {
    let ids: Vec<String> = (1..=6).map(|i| format!("core-{i}")).collect();
    for n in [0usize, 2, 4, 6] {
        let nodes: Vec<String> = ids.iter().take(n).cloned().collect();
        assert!(!valid_founders(&nodes), "{n}");
        let encoded = Message::Admin(Command::Form {
            nodes: nodes.clone(),
        })
        .encode();
        assert!(matches!(encoded, Err(MessageError::BadFounders)), "{n}");
        let bytes: Vec<&[u8]> = nodes.iter().map(String::as_bytes).collect();
        let list = founders(&bytes);
        let body = records(&[(1, &[14]), (2, &[18]), (3, &list)]);
        assert!(matches!(err(&body), MessageError::BadFounders), "{n}");
    }
    // A node named twice.
    let nodes = vec!["a".to_owned(), "b".to_owned(), "a".to_owned()];
    assert!(!valid_founders(&nodes));
    assert!(matches!(
        Message::Admin(Command::Form { nodes }).encode(),
        Err(MessageError::BadFounders)
    ));
    let body = records(&[(1, &[14]), (2, &[18]), (3, &founders(&[b"a", b"b", b"a"]))]);
    assert!(matches!(err(&body), MessageError::BadFounders));
    // A node id that is not one.
    for bad in [&b""[..], b"Core", b"-a", &[0xff]] {
        let body = records(&[(1, &[14]), (2, &[18]), (3, &founders(&[b"a", bad, b"c"]))]);
        assert!(matches!(err(&body), MessageError::BadNodeId), "{bad:?}");
    }
    assert!(matches!(
        Message::Admin(Command::Form {
            nodes: vec!["UP".to_owned()]
        })
        .encode(),
        Err(MessageError::BadFounders)
    ));
}

#[test]
fn a_founding_set_s_records_are_numbered_from_one_in_order() {
    let cases: &[Fields<'_>] = &[
        &[(2, b"a")],                       // starts past 1
        &[(1, b"a"), (3, b"b"), (4, b"c")], // a gap
        &[(1, b"a"), (1, b"b"), (2, b"c")], // a repeat
        &[(1, b"a"), (2, b"b"), (6, b"c")], // past 5
        &[(1, b"a"), (2, b"b"), (3, b"c"), (0, b"d")],
    ];
    for list in cases {
        let body = records(&[(1, &[14]), (2, &[18]), (3, &records(list))]);
        assert!(matches!(err(&body), MessageError::BadFounders), "{list:?}");
    }
    // Truncated records inside.
    let body = records(&[(1, &[14]), (2, &[18]), (3, &[0, 1, 0, 5, b'a'])]);
    assert!(matches!(err(&body), MessageError::BadFounders));
    // Form takes its list and nothing else.
    let body = records(&[(1, &[14]), (2, &[18])]);
    assert!(matches!(err(&body), MessageError::Missing(3)));
    let body = records(&[(1, &[14]), (2, &[18]), (3, &founders(&[b"a"])), (4, &[1])]);
    assert!(matches!(
        err(&body),
        MessageError::UnexpectedTag {
            message: 14,
            tag: 4
        }
    ));
}

fn trust(two_factor: TwoFactorRule) -> Command {
    Command::TrustIdp(Box::new(TrustIdp {
        tenant: "cluster".to_owned(),
        issuer: "https://idp.example".to_owned(),
        client_id: "ninelives".to_owned(),
        jwks: r#"{"keys":[{"kty":"EC","kid":"a"}]}"#.to_owned(),
        max_lifetime: 3600,
        two_factor,
    }))
}

fn idp_row(n: u8) -> Row {
    Row::Idp(Box::new(IdpRow {
        tenant: format!("t{n}"),
        issuer: format!("https://idp{n}.example/realms/x"),
        client_id: "ninelives".to_owned(),
        max_lifetime: 3600,
        two_factor: TwoFactorRule::Acr(vec!["gold".to_owned(), "silver".to_owned()]),
        keys: vec![([n; 32], "k1".to_owned()), ([n + 1; 32], "k2".to_owned())],
        operator: "ana".to_owned(),
        time: 1_800_000_000_000,
    }))
}

#[test]
fn the_identity_provider_commands_round_trip() {
    let all = [
        trust(TwoFactorRule::Amr(vec!["mfa".to_owned()])),
        trust(TwoFactorRule::Acr(vec![
            "a".to_owned();
            MAX_TWO_FACTOR_VALUES
        ])),
        trust(TwoFactorRule::EnforcedByIdp),
        Command::IdpKeys {
            tenant: "cluster".to_owned(),
            issuer: "https://idp.example".to_owned(),
            jwks: format!("{{\n\t\"keys\": [] {}}}", " ".repeat(100)),
        },
        Command::Untrust {
            tenant: "a.b-c_d".to_owned(),
            issuer: "https://idp.example".to_owned(),
        },
        Command::Idps,
    ];
    for c in all {
        match round_trip(&Message::Admin(c.clone())) {
            Message::Admin(back) => assert_eq!(back, c),
            other => panic!("{other:?}"),
        }
    }
    for a in [
        page(Page {
            rows: (1..=3).map(idp_row).collect(),
            next: None,
        }),
        page(Page {
            rows: vec![idp_row(9)],
            next: None,
        }),
    ] {
        match round_trip(&Message::AdminAnswer(a.clone())) {
            Message::AdminAnswer(back) => assert_eq!(back, a),
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn trust_idp_matches_the_hand_written_layout() {
    let rule = records(&[(1, &[1]), (2, b"mfa")]);
    let jwks = br#"{"keys":[{"kty":"EC","kid":"a"}]}"#;
    assert_eq!(
        body(&Message::Admin(trust(TwoFactorRule::Amr(vec![
            "mfa".to_owned()
        ])))),
        records(&[
            (1, &[14]),
            (2, &[19]),
            (3, b"cluster"),
            (4, b"https://idp.example"),
            (5, b"ninelives"),
            (6, jwks),
            (7, &3600u32.to_be_bytes()),
            (8, &rule),
        ])
    );
    assert_eq!(
        body(&Message::Admin(Command::Untrust {
            tenant: "t".to_owned(),
            issuer: "https://i.example".to_owned(),
        })),
        records(&[(1, &[14]), (2, &[21]), (3, b"t"), (4, b"https://i.example")])
    );
    assert_eq!(
        body(&Message::Admin(Command::Idps)),
        records(&[(1, &[14]), (2, &[22])])
    );
}

#[test]
fn an_identity_provider_s_fields_are_bounded_both_ways() {
    let bad_trust = |f: &dyn Fn(&mut TrustIdp)| {
        let Command::TrustIdp(mut t) = trust(TwoFactorRule::EnforcedByIdp) else {
            panic!()
        };
        f(&mut t);
        Message::Admin(Command::TrustIdp(t)).encode().unwrap_err()
    };
    assert_eq!(
        bad_trust(&|t| t.tenant = ".hidden".to_owned()),
        MessageError::BadTenant
    );
    assert_eq!(
        bad_trust(&|t| t.tenant = "t/u".to_owned()),
        MessageError::BadTenant
    );
    for issuer in [
        "http://idp.example".to_owned(),
        "https://".to_owned(),
        "https://idp.example/a b".to_owned(),
        "https://idp.example/#frag".to_owned(),
        "https://idp.example/\"x\"".to_owned(),
        format!("https://{}", "a".repeat(MAX_IDP_ISSUER)),
    ] {
        assert_eq!(
            bad_trust(&|t| t.issuer = issuer.clone()),
            MessageError::BadIdp
        );
    }
    assert_eq!(
        bad_trust(&|t| t.client_id = String::new()),
        MessageError::BadIdp
    );
    assert_eq!(
        bad_trust(&|t| t.jwks = "\u{1}".to_owned()),
        MessageError::BadIdp
    );
    assert_eq!(
        bad_trust(&|t| t.jwks = " ".repeat(MAX_JWKS + 1)),
        MessageError::BadIdp
    );
    assert_eq!(bad_trust(&|t| t.max_lifetime = 0), MessageError::BadIdp);
    assert_eq!(
        bad_trust(&|t| t.max_lifetime = MAX_IDP_LIFETIME + 1),
        MessageError::BadIdp
    );
    assert_eq!(
        bad_trust(&|t| t.two_factor = TwoFactorRule::Amr(Vec::new())),
        MessageError::BadIdp
    );
    assert_eq!(
        bad_trust(
            &|t| t.two_factor = TwoFactorRule::Amr(vec!["x".to_owned(); MAX_TWO_FACTOR_VALUES + 1])
        ),
        MessageError::BadIdp
    );
    assert_eq!(
        bad_trust(&|t| t.two_factor = TwoFactorRule::Acr(vec!["a b".to_owned()])),
        MessageError::BadIdp
    );

    // The reader holds the same bounds.
    let rule = records(&[(1, &[3])]);
    let good = |lifetime: &[u8], rule: &[u8]| {
        records(&[
            (1, &[14]),
            (2, &[19]),
            (3, b"cluster"),
            (4, b"https://idp.example"),
            (5, b"c"),
            (6, b"{}"),
            (7, lifetime),
            (8, rule),
        ])
    };
    assert!(Message::decode(&good(&1u32.to_be_bytes(), &rule)).is_ok());
    assert_eq!(err(&good(&0u32.to_be_bytes(), &rule)), MessageError::BadIdp);
    assert!(matches!(
        err(&good(&[1], &rule)),
        MessageError::WrongLength { tag: 7, .. }
    ));
    // Enforced by the IdP takes no values; amr and acr need one.
    for rule in [
        records(&[(1, &[3]), (2, b"mfa")]),
        records(&[(1, &[1])]),
        records(&[(1, &[4]), (2, b"mfa")]),
        records(&[(2, b"mfa")]),
        Vec::new(),
    ] {
        assert_eq!(
            err(&good(&3600u32.to_be_bytes(), &rule)),
            MessageError::BadIdp
        );
    }
    // Keys takes no client id; Untrust no key set; IdPs nothing.
    assert!(matches!(
        err(&records(&[
            (1, &[14]),
            (2, &[20]),
            (3, b"t"),
            (4, b"https://i.example"),
            (5, b"c"),
            (6, b"{}"),
        ])),
        MessageError::UnexpectedTag { tag: 5, .. }
    ));
    assert!(matches!(
        err(&records(&[
            (1, &[14]),
            (2, &[21]),
            (3, b"t"),
            (4, b"https://i.example"),
            (6, b"{}"),
        ])),
        MessageError::UnexpectedTag { tag: 6, .. }
    ));
    assert!(matches!(
        err(&records(&[(1, &[14]), (2, &[22]), (3, b"t")])),
        MessageError::UnexpectedTag { tag: 3, .. }
    ));
    assert_eq!(
        err(&records(&[(1, &[14]), (2, &[21]), (3, b"t")])),
        MessageError::Missing(4)
    );
}

#[test]
fn an_idp_row_reads_only_whole() {
    let Row::Idp(row) = idp_row(1) else { panic!() };
    let mut bad = (*row).clone();
    bad.keys.clear();
    assert!(
        Message::AdminAnswer(page(Page {
            rows: vec![Row::Idp(Box::new(bad))],
            next: None,
        }))
        .encode()
        .is_err()
    );
    let mut bad = (*row).clone();
    bad.operator = "has space".to_owned();
    assert!(
        Message::AdminAnswer(page(Page {
            rows: vec![Row::Idp(Box::new(bad))],
            next: None,
        }))
        .encode()
        .is_err()
    );
    // A row with a field missing does not read.
    let mut content = Vec::new();
    encode_idp_row(&mut content, &row).unwrap();
    let cut = &content[..content.len() - 12];
    let rows = records(&[(8, cut)]);
    assert_eq!(
        err(&records(&[(1, &[15]), (2, &[1]), (4, &rows)])),
        MessageError::BadRow
    );
    // A thumbprint without a kid does not either.
    let mut keys = Vec::new();
    records::push(&mut keys, 1, &[7; 32]).unwrap();
    assert_eq!(decode_idp_row(&content), Ok(Row::Idp(row.clone())));
    let mut fields = records::split(&content, 8, &[]).unwrap();
    fields[5].content = &keys;
    let mut rebuilt = Vec::new();
    for f in &fields {
        records::push(&mut rebuilt, f.tag, f.content).unwrap();
    }
    assert_eq!(decode_idp_row(&rebuilt), Err(MessageError::BadRow));
}

#[test]
fn every_identity_provider_fits_in_one_answer() {
    let rows = (0..MAX_IDPS)
        .map(|i| {
            Row::Idp(Box::new(IdpRow {
                tenant: "t".repeat(crate::wire::MAX_TENANT),
                issuer: format!("https://{}", "i".repeat(MAX_IDP_ISSUER - 8)),
                client_id: "c".repeat(MAX_CLIENT_ID),
                max_lifetime: MAX_IDP_LIFETIME,
                two_factor: TwoFactorRule::Amr(vec![
                    "m".repeat(MAX_TWO_FACTOR_VALUE);
                    MAX_TWO_FACTOR_VALUES
                ]),
                keys: vec![([i as u8; 32], "k".repeat(MAX_KID)); MAX_IDP_KEYS],
                operator: "o".repeat(MAX_OPERATOR_NAME),
                time: u64::MAX,
            }))
        })
        .collect();
    let m = Message::AdminAnswer(page(Page { rows, next: None }));
    assert!(m.encode().unwrap().len() - 4 <= crate::wire::MAX_FRAME);
    assert!(matches!(round_trip(&m), Message::AdminAnswer(_)));
}
