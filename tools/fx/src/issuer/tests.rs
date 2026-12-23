//! `fx issuer` against a scripted issuer.
#![allow(clippy::indexing_slicing, clippy::unwrap_used)]

use std::collections::VecDeque;

use ninelives_join::state::Role;
use ninelives_join::wire::admin::Page;

use super::*;

/// Answers each command with the next answer, and keeps what it was asked.
struct Script {
    answers: VecDeque<Result<Answer, String>>,
    asked: Vec<Command>,
}

impl Script {
    fn new(answers: Vec<Result<Answer, String>>) -> Script {
        Script {
            answers: answers.into(),
            asked: Vec::new(),
        }
    }
}

impl Link for Script {
    fn ask(&mut self, command: &Command) -> Result<Answer, String> {
        self.asked.push(command.clone());
        self.answers.pop_front().unwrap()
    }
}

fn page(rows: Vec<Row>, next: Option<&[u8]>) -> Result<Answer, String> {
    Ok(Answer {
        outcome: Outcome::Done,
        config: None,
        page: Some(Page {
            rows,
            next: next.map(<[u8]>::to_vec),
        }),
        log: None,
    })
}

fn node(id: &str) -> Row {
    Row::Node {
        node: id.to_owned(),
        role: Role::Worker,
        incarnation: [0xab; 16],
        not_after: 1_766_448_000_000,
        revoked: id == "node-2",
    }
}

#[test]
fn list_reads_every_page_with_the_last_key_as_the_cursor() {
    let mut s = Script::new(vec![
        page(vec![node("node-1"), node("node-2")], Some(b"node-2")),
        page(vec![node("node-3")], None),
    ]);
    let got = run(&mut s, &Ask::List(Table::Nodes)).unwrap();
    assert_eq!(got.rows.len(), 3);
    assert!(!got.cut);
    assert_eq!(
        s.asked,
        [
            Command::List {
                table: Table::Nodes,
                after: None
            },
            Command::List {
                table: Table::Nodes,
                after: Some(b"node-2".to_vec())
            },
        ]
    );
    let text = text(&Ask::List(Table::Nodes), &got);
    assert_eq!(
        text.lines().nth(1).unwrap(),
        "node node-2 worker incarnation abababababababababababababababab \
         certificates until 2025-12-23T00:00:00.000000Z revoked"
    );
}

#[test]
fn a_page_of_another_table_or_a_cursor_that_goes_back_is_a_protocol_error() {
    let token = Row::Token {
        token: [1; 16],
        role: Role::Core,
        node: "node-1".to_owned(),
        expiry: 0,
        state: TokenState::Open,
    };
    let mut s = Script::new(vec![page(vec![token], None)]);
    assert!(matches!(
        run(&mut s, &Ask::List(Table::Nodes)),
        Err(Fail::Error(_))
    ));
    let mut s = Script::new(vec![
        page(vec![node("node-5")], Some(b"node-5")),
        page(vec![node("node-1")], Some(b"node-1")),
    ]);
    assert!(matches!(
        run(&mut s, &Ask::List(Table::Nodes)),
        Err(Fail::Error(_))
    ));
}

#[test]
fn list_stops_after_its_page_bound() {
    let answers = (0..MAX_PAGES)
        .map(|n| {
            let key = format!("node-{n:06}");
            page(vec![node(&key)], Some(key.as_bytes()))
        })
        .collect();
    let mut s = Script::new(answers);
    let got = run(&mut s, &Ask::List(Table::Nodes)).unwrap();
    assert!(got.cut);
    assert_eq!(got.rows.len(), MAX_PAGES);
    assert!(text(&Ask::List(Table::Nodes), &got).contains("the table has more rows"));
    assert!(json_of(&Ask::List(Table::Nodes), &got).contains("\"complete\":false"));
}

#[test]
fn refused_and_not_found_are_answers_and_a_failed_link_is_an_error() {
    let mut s = Script::new(vec![Ok(Answer::bare(Outcome::NotFound))]);
    let ask = Ask::Alerts {
        after: Some([7; 32]),
    };
    assert_eq!(run(&mut s, &ask), Err(Fail::Answered(Outcome::NotFound)));
    assert!(answered(&ask, Outcome::NotFound).contains("right cluster"));
    assert_eq!(
        s.asked,
        [Command::Alerts {
            after: Some([7; 32])
        }]
    );
    let mut s = Script::new(vec![Ok(Answer::bare(Outcome::Refused))]);
    assert_eq!(
        run(&mut s, &Ask::Keys { jwks: false }),
        Err(Fail::Answered(Outcome::Refused))
    );
    let mut s = Script::new(vec![Err("down".to_owned())]);
    assert_eq!(
        run(&mut s, &Ask::List(Table::Tokens)),
        Err(Fail::Error("down".to_owned()))
    );
}

#[test]
fn an_alert_s_subject_is_escaped_and_its_hash_is_the_next_cursor() {
    let alert = Row::Alert {
        entry: [0x5c; 32],
        code: 3,
        subject: b"node-9\x1b[31m\n".to_vec(),
        time: 1_766_448_000_000,
    };
    let mut s = Script::new(vec![page(vec![alert], None)]);
    let ask = Ask::Alerts { after: None };
    let got = run(&mut s, &ask).unwrap();
    let text = text(&ask, &got);
    assert!(text.contains("node-9\\x1b[31m\\x0a"), "{text}");
    assert!(text.is_ascii() && !text.contains('\u{1b}'));
    assert!(text.ends_with(&format!("next: --after {}\n", "5c".repeat(32))));
    let j: Value = serde_json::from_str(&json_of(&ask, &got)).unwrap();
    assert_eq!(j["next"], "5c".repeat(32));
    assert_eq!(j["rows"][0]["subject"], "node-9\\x1b[31m\\x0a");
}

#[test]
fn keys_print_their_kids_and_a_jwk_set_felix_reads() {
    // The P-256 generator, as a SubjectPublicKeyInfo.
    let x: [u8; 32] = [
        0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40,
        0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98,
        0xc2, 0x96,
    ];
    let y: [u8; 32] = [
        0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e,
        0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf,
        0x51, 0xf5,
    ];
    let mut spki = [0u8; SPKI_LEN];
    spki[..26].copy_from_slice(&SPKI_PREFIX);
    spki[26] = 4;
    spki[27..59].copy_from_slice(&x);
    spki[59..].copy_from_slice(&y);
    let rows = vec![
        Row::Key {
            key: [0xfb; 16],
            spki,
            active: true,
        },
        Row::Key {
            key: [0; 16],
            spki,
            active: false,
        },
    ];
    let mut s = Script::new(vec![page(rows, None)]);
    let ask = Ask::Keys { jwks: true };
    let got = run(&mut s, &ask).unwrap();
    assert_eq!(s.asked, [Command::ExportKeys]);
    let set: Value = serde_json::from_str(&text(&ask, &got)).unwrap();
    let first = &set["keys"][0];
    assert_eq!(first["kty"], "EC");
    assert_eq!(first["crv"], "P-256");
    assert_eq!(first["x"], "axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY");
    assert_eq!(first["y"], "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU");
    assert_eq!(first["kid"], "-_v7-_v7-_v7-_v7-_v7-w");
    assert_eq!(set["keys"][1]["kid"], "AAAAAAAAAAAAAAAAAAAAAA");
    let plain = text(&Ask::Keys { jwks: false }, &got);
    assert!(plain.starts_with("key -_v7-_v7-_v7-_v7-_v7-w active spki sha256 "));
}

#[test]
fn a_key_set_that_is_empty_or_holds_a_bad_key_is_a_protocol_error() {
    // The prefix of a P-256 key, then no uncompressed point.
    let mut spki = [0u8; SPKI_LEN];
    spki[..26].copy_from_slice(&SPKI_PREFIX);
    let bad = Row::Key {
        key: [1; 16],
        spki,
        active: true,
    };
    for rows in [vec![], vec![bad], vec![node("node-1")]] {
        let mut s = Script::new(vec![page(rows, None)]);
        assert!(matches!(
            run(&mut s, &Ask::Keys { jwks: true }),
            Err(Fail::Error(_))
        ));
    }
    let mut s = Script::new(vec![Ok(Answer::bare(Outcome::Done))]);
    assert!(matches!(
        run(&mut s, &Ask::Keys { jwks: true }),
        Err(Fail::Error(_))
    ));
}

#[test]
fn base64url_matches_rfc_4648_s_vectors() {
    for (input, want) in [
        ("", ""),
        ("f", "Zg"),
        ("fo", "Zm8"),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg"),
        ("fooba", "Zm9vYmE"),
        ("foobar", "Zm9vYmFy"),
    ] {
        assert_eq!(base64url(input.as_bytes()), want);
    }
    assert_eq!(base64url(&[0xfb, 0xff]), "-_8");
}

#[test]
fn the_operator_s_files_are_checked_before_anything_is_dialled() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("fx-issuer-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cert = dir.join("op.pem");
    let key = dir.join("op.key");
    std::fs::write(&cert, b"not pem").unwrap();
    std::fs::write(&key, b"not pem").unwrap();
    let conn = IssuerConn {
        addresses: vec!["127.0.0.1:1".to_owned()],
        name: "issuer.example".to_owned(),
        root: [0; 32],
        cert_file: cert.clone(),
        key_file: key.clone(),
    };
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
    let error = Tls::new(&conn).err().unwrap();
    assert!(error.contains("chmod 600"), "{error}");
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let error = Tls::new(&conn).err().unwrap();
    assert!(error.contains("CERTIFICATE in PEM"), "{error}");
    let _ = std::fs::remove_dir_all(&dir);
}
