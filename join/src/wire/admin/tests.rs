//! Admin and AdminAnswer: the hand-written layout, round trips, and every
//! rule the layout fixes.
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use super::super::{Message, MessageError, read_frame};
use super::*;

fn commands() -> Vec<Command> {
    vec![
        Command::MakeToken {
            role: Role::Worker,
            node: "worker-3".to_owned(),
            lifetime: None,
            source: None,
        },
        Command::MakeToken {
            role: Role::Core,
            node: "core-1".to_owned(),
            lifetime: Some(MAX_LIFETIME_MINUTES),
            source: Some(Source::V4([10, 1, 0, 0], 16)),
        },
        Command::MakeToken {
            role: Role::Storage,
            node: "s".to_owned(),
            lifetime: Some(1),
            source: Some(Source::V6(
                [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                32,
            )),
        },
        Command::RevokeToken { token: [0x11; 16] },
        Command::Approve {
            token: [0x22; 16],
            fingerprint: [0x33; 32],
        },
        Command::RevokeNode {
            node: "node-7".to_owned(),
        },
        Command::RefuseSerial { serial: [0x44; 16] },
        Command::StoreRaftToken {
            node: "core-2".to_owned(),
            ciphertext: vec![0x55; crate::wire::MAX_CIPHERTEXT],
        },
        Command::Operators {
            list: vec![0x66; MAX_OPERATOR_LIST],
        },
        Command::RemoveOperator {
            name: "ana@example".to_owned(),
        },
    ]
}

fn answers() -> Vec<Answer> {
    vec![
        Answer::bare(Outcome::Done),
        Answer::bare(Outcome::Refused),
        Answer::bare(Outcome::NotFound),
        Answer {
            outcome: Outcome::Done,
            config: Some(config(MAX_TOKEN_CONFIG)),
        },
    ]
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
    });
    let list = Message::Admin(Command::Operators {
        list: vec![1; MAX_OPERATOR_LIST],
    });
    for m in [answer, list] {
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
        })
    );
    assert!(text.contains("TokenConfig(3 bytes)"), "{text}");
    assert!(!text.contains("119"), "{text}");
    assert!(TokenConfig::new(Zeroizing::new(Vec::new())).is_err());
    assert!(TokenConfig::new(Zeroizing::new(vec![0; MAX_TOKEN_CONFIG + 1])).is_err());
}

#[test]
fn an_unknown_command_or_outcome_is_refused() {
    for code in [0u8, 7, 8, 9, 10, 11, 12, 15, 255] {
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
    })
    .encode();
    assert!(matches!(refused, Err(MessageError::Unencodable)));
    let body = records(&[(1, &[15]), (2, &[1]), (4, &[1])]);
    assert!(matches!(
        err(&body),
        MessageError::UnexpectedTag {
            message: 15,
            tag: 4
        }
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
