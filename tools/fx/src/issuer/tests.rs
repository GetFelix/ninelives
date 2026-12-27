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
        people: vec!["127.0.0.1:7444".to_owned()],
    };
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
    let error = Tls::new(&conn).err().unwrap();
    assert!(error.contains("chmod 600"), "{error}");
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let error = Tls::new(&conn).err().unwrap();
    assert!(error.contains("CERTIFICATE in PEM"), "{error}");
    let _ = std::fs::remove_dir_all(&dir);
}

fn done() -> Result<Answer, String> {
    Ok(Answer::bare(Outcome::Done))
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("fx-issuer-w-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The config the issuer would answer Make token with.
fn token_config(token: [u8; 16]) -> TokenConfig {
    use ninelives_join::config::{JoinConfig, Roots, TokenSecret, encode_unpadded};
    let config = JoinConfig::new(
        token,
        TokenSecret::new([9; 32]),
        vec!["10.0.0.9:7443".parse().unwrap()],
        "issuer.example".to_owned(),
        Roots {
            issuer: [1; 32],
            cluster: [2; 32],
            internal: [3; 32],
            raft: [4; 32],
            storage: [5; 32],
            credentials: [6; 32],
            people: None,
        },
    )
    .unwrap();
    TokenConfig::new(encode_unpadded(&config).unwrap()).unwrap()
}

fn make(out: PathBuf) -> Ask {
    Ask::MakeToken {
        role: Role::Storage,
        node: "node-7".to_owned(),
        lifetime: Some(30),
        source: Some(Source::V4([10, 0, 4, 0], 24)),
        address: None,
        out,
    }
}

#[test]
fn revocations_send_their_command_once_and_say_what_they_did() {
    let mut s = Script::new(vec![done()]);
    let ask = Ask::RevokeNode("node-7".to_owned());
    let got = run(&mut s, &ask).unwrap();
    assert_eq!(
        s.asked,
        [Command::RevokeNode {
            node: "node-7".to_owned()
        }]
    );
    assert_eq!(text(&ask, &got), "revoked node node-7\n");
    let mut s = Script::new(vec![Ok(Answer::bare(Outcome::NotFound))]);
    let ask = Ask::RevokeToken([0xaa; 16]);
    assert_eq!(run(&mut s, &ask), Err(Fail::Answered(Outcome::NotFound)));
    assert_eq!(
        answered(&ask, Outcome::NotFound),
        format!("the issuer has no token {}", "aa".repeat(16))
    );
    // A failed link is not tried again.
    let mut s = Script::new(vec![Err("gone".to_owned())]);
    assert!(run(&mut s, &Ask::RevokeNode("node-7".to_owned())).is_err());
    assert_eq!(s.asked.len(), 1);
}

#[test]
fn approve_sends_the_console_fingerprint_once() {
    let fingerprint = [0x12; 16];
    let ask = Ask::Approve {
        token: [0xaa; 16],
        fingerprint,
    };
    let mut s = Script::new(vec![done()]);
    let got = run(&mut s, &ask).unwrap();
    assert_eq!(
        s.asked,
        [Command::Approve {
            token: [0xaa; 16],
            fingerprint
        }]
    );
    assert_eq!(
        text(&ask, &got),
        format!(
            "approved token {}; the machine's join finishes on its next retry\n",
            "aa".repeat(16)
        )
    );
    let mut s = Script::new(vec![Ok(Answer::bare(Outcome::Refused))]);
    assert_eq!(run(&mut s, &ask), Err(Fail::Answered(Outcome::Refused)));
    assert!(answered(&ask, Outcome::Refused).contains("Check the fingerprint"));
    assert_eq!(
        answered(&ask, Outcome::NotFound),
        format!("the issuer has no token {}", "aa".repeat(16))
    );
    let mut s = Script::new(vec![Err("gone".to_owned())]);
    assert!(run(&mut s, &ask).is_err());
    assert_eq!(s.asked.len(), 1);
}

#[test]
fn approve_is_previewed_in_the_consoles_own_form() {
    let conn = IssuerConn {
        addresses: vec!["10.0.0.9:7443".to_owned()],
        name: "issuer.example".to_owned(),
        root: [0; 32],
        cert_file: PathBuf::from("/home/ana/op.pem"),
        key_file: PathBuf::from("/home/ana/op.key"),
        people: vec!["10.0.0.9:7444".to_owned()],
    };
    let ask = Ask::Approve {
        token: [0xaa; 16],
        fingerprint: [
            0xab, 0x12, 0xcd, 0x34, 0x00, 0x01, 0xfe, 0xdc, 0x9a, 0x0b, 0x77, 0x66, 0x01, 0x02,
            0x0f, 0xf0,
        ],
    };
    let shown = preview(&ask, &conn);
    assert!(
        shown.contains("console shows ab12 cd34 0001 fedc 9a0b 7766 0102 0ff0:"),
        "{shown}"
    );
    assert!(shown.contains("Nothing was sent."));
}

#[test]
fn a_write_is_previewed_with_where_and_as_whom() {
    let conn = IssuerConn {
        addresses: vec!["10.0.0.9:7443".to_owned()],
        name: "issuer.example".to_owned(),
        root: [0; 32],
        cert_file: PathBuf::from("/home/ana/op.pem"),
        key_file: PathBuf::from("/home/ana/op.key"),
        people: vec!["10.0.0.9:7444".to_owned()],
    };
    let text = preview(&make(PathBuf::from("/tmp/node-7.cfg")), &conn);
    assert_eq!(
        text,
        "would ask the issuer issuer.example (10.0.0.9:7443) to make a storage token for \
         node node-7, good for 30 minutes, redeemable only from 10.0.4.0/24, and write its \
         config to /tmp/node-7.cfg, as the operator in /home/ana/op.pem.\n\
         Nothing was sent. Run it again with --yes to send it.\n"
    );
    let core = Ask::MakeToken {
        role: Role::Core,
        node: "core-1".to_owned(),
        lifetime: None,
        source: None,
        address: Some("10.0.0.11".parse().unwrap()),
        out: PathBuf::from("c.cfg"),
    };
    assert!(
        preview(&core, &conn)
            .contains("good for 60 minutes, for the machine at 10.0.0.11, and write")
    );
    let form = Ask::Form(vec![
        "core-b".to_owned(),
        "core-a".to_owned(),
        "core-c".to_owned(),
    ]);
    assert_eq!(
        preview(&form, &conn),
        "would ask the issuer issuer.example (10.0.0.9:7443) to form the cluster's Raft group \
         from 3 core nodes, once and for good: member 1 core-b, member 2 core-a, member 3 \
         core-c. Their joins then finish once approved, as the operator in /home/ana/op.pem.\n\
         Nothing was sent. Run it again with --yes to send it.\n"
    );
}

#[test]
fn a_core_token_sends_its_address() {
    let dir = scratch("core");
    let out = dir.join("core-1.cfg");
    let mut s = Script::new(vec![Ok(Answer {
        outcome: Outcome::Done,
        config: Some(token_config([0x3d; 16])),
        page: None,
        log: None,
    })]);
    let address: IpAddr = "fd00::11".parse().unwrap();
    let ask = Ask::MakeToken {
        role: Role::Core,
        node: "core-1".to_owned(),
        lifetime: None,
        source: None,
        address: Some(address),
        out: out.clone(),
    };
    run(&mut s, &ask).unwrap();
    assert_eq!(
        s.asked,
        [Command::MakeToken {
            role: Role::Core,
            node: "core-1".to_owned(),
            lifetime: None,
            source: None,
            ek: None,
            address: Some(address),
        }]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn form_sends_its_nodes_in_order_once_and_says_what_it_did() {
    let nodes = vec![
        "core-2".to_owned(),
        "core-1".to_owned(),
        "core-3".to_owned(),
    ];
    let ask = Ask::Form(nodes.clone());
    assert!(ask.writes());
    let mut s = Script::new(vec![done()]);
    let got = run(&mut s, &ask).unwrap();
    assert_eq!(s.asked, [Command::Form { nodes }]);
    assert_eq!(
        text(&ask, &got),
        "formed the cluster: member 1 core-2, member 2 core-1, member 3 core-3\n"
    );
    let mut s = Script::new(vec![Ok(Answer::bare(Outcome::Refused))]);
    assert_eq!(run(&mut s, &ask), Err(Fail::Answered(Outcome::Refused)));
    assert!(answered(&ask, Outcome::Refused).contains("formed already"));
    // A failed link is not retried: the issuer may have formed it.
    let mut s = Script::new(vec![Err("gone".to_owned())]);
    assert!(matches!(run(&mut s, &ask), Err(Fail::Error(_))));
    assert_eq!(s.asked.len(), 1);
}

#[test]
fn make_token_writes_the_padded_config_to_a_new_private_file() {
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("make");
    let out = dir.join("node-7.cfg");
    let mut s = Script::new(vec![Ok(Answer {
        outcome: Outcome::Done,
        config: Some(token_config([0x3c; 16])),
        page: None,
        log: None,
    })]);
    let ask = make(out.clone());
    let got = run(&mut s, &ask).unwrap();
    assert_eq!(
        s.asked,
        [Command::MakeToken {
            role: Role::Storage,
            node: "node-7".to_owned(),
            lifetime: Some(30),
            source: Some(Source::V4([10, 0, 4, 0], 24)),
            ek: None,
            address: None,
        }]
    );
    let bytes = std::fs::read(&out).unwrap();
    assert_eq!(bytes.len(), ninelives_join::config::PARTITION_SIZE);
    let mode = std::fs::metadata(&out).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let said = text(&ask, &got);
    assert!(said.starts_with(&format!(
        "made storage token {} for node node-7",
        "3c".repeat(16)
    )));
    // The secret is never printed.
    assert!(!said.contains(&"09".repeat(32)));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn make_token_sends_nothing_over_a_file_and_leaves_none_when_it_fails() {
    let dir = scratch("fail");
    let taken = dir.join("taken.cfg");
    std::fs::write(&taken, b"keep me").unwrap();
    let mut s = Script::new(vec![]);
    assert!(matches!(
        run(&mut s, &make(taken.clone())),
        Err(Fail::Error(_))
    ));
    assert!(s.asked.is_empty(), "nothing is sent");
    assert_eq!(std::fs::read(&taken).unwrap(), b"keep me");

    let out = dir.join("new.cfg");
    let mut s = Script::new(vec![Ok(Answer::bare(Outcome::Refused))]);
    assert_eq!(
        run(&mut s, &make(out.clone())),
        Err(Fail::Answered(Outcome::Refused))
    );
    assert!(!out.exists());
    let mut s = Script::new(vec![Err("gone".to_owned())]);
    let Err(Fail::Error(error)) = run(&mut s, &make(out.clone())) else {
        panic!()
    };
    assert!(error.contains("may have been made"), "{error}");
    assert!(!out.exists());
    // Done without a config breaks the protocol.
    let mut s = Script::new(vec![done()]);
    assert!(matches!(
        run(&mut s, &make(out.clone())),
        Err(Fail::Error(_))
    ));
    assert!(!out.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn fx_writes_the_fingerprint_as_the_join_shows_it() {
    let full: [u8; 32] = std::array::from_fn(|i| u8::try_from(i * 7 % 256).unwrap());
    let shown = ninelives_join::keys::show_fingerprint(&full);
    let first: [u8; 16] = *full.first_chunk::<16>().unwrap();
    assert_eq!(super::groups(&first), shown);
}

#[test]
fn list_images_shows_each_with_its_kernel_where_it_has_one() {
    let image = |uki: u8, kernel: Option<u8>, name: &str| Row::Image {
        uki: [uki; 32],
        kernel: kernel.map(|k| [k; 32]),
        pcr11: [0xbb; 32],
        name: name.to_owned(),
    };
    let mut s = Script::new(vec![page(
        vec![
            image(1, Some(2), "ninelives-0.3.0"),
            image(3, None, "plain"),
        ],
        None,
    )]);
    let ask = Ask::List(Table::Images);
    let got = run(&mut s, &ask).unwrap();
    let text = text(&ask, &got);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        lines[0],
        format!(
            "image ninelives-0.3.0 uki {} kernel {} pcr11 {}",
            "01".repeat(32),
            "02".repeat(32),
            "bb".repeat(32)
        )
    );
    assert_eq!(
        lines[1],
        format!(
            "image plain uki {} pcr11 {}",
            "03".repeat(32),
            "bb".repeat(32)
        )
    );
    let json = row_json(&got.rows[1]);
    assert_eq!(json["kernel"], serde_json::Value::Null);
    assert_eq!(json["name"], "plain");
    // Another table's rows in an images page are refused.
    let mut s = Script::new(vec![page(vec![node("node-1")], None)]);
    assert!(matches!(run(&mut s, &ask), Err(Fail::Error(_))));
}

#[test]
fn an_assert_answer_is_the_assertion_or_why_not() {
    use ninelives_join::wire::Refusal;
    let jwt = "aa.bb.cc".to_owned();
    let got = asserted(Message::Assertion {
        jwt: jwt.clone(),
        time: std::time::Duration::ZERO,
    })
    .unwrap();
    assert_eq!(got.as_slice(), jwt.as_bytes());
    let wait = asserted(Message::Refused(Refusal::Retry(
        std::time::Duration::from_secs(90),
    )))
    .unwrap_err();
    assert!(wait.contains("90 s") && wait.contains("24"), "{wait}");
    let refused = asserted(Message::Refused(Refusal::TokenRefused)).unwrap_err();
    assert!(refused.contains("removed"), "{refused}");
    assert!(asserted(Message::Assert).is_err());
}

#[test]
fn removing_an_operator_is_one_admin_command_with_yes() {
    let ask = Ask::RemoveOperator("bo".to_owned());
    assert!(ask.writes());
    let mut link = Script::new(vec![Ok(Answer::bare(Outcome::Done))]);
    let got = run(&mut link, &ask).unwrap();
    assert_eq!(
        link.asked,
        [Command::RemoveOperator {
            name: "bo".to_owned()
        }]
    );
    assert_eq!(
        got.done.as_deref(),
        Some("removed operator bo from the issuer's list")
    );
    assert!(answered(&ask, Outcome::Refused).contains("themselves"));
    assert!(answered(&ask, Outcome::NotFound).contains("no operator bo"));
}

/// `fx issuer list env`: each value every machine gets, and a line that
/// says what the cluster chose for the bootstrap listener after formation:
/// the config's value, or `on` where it has none.
#[test]
fn the_env_table_shows_the_bootstrap_listener_choice() {
    let env = |name: &str, value: &str| Row::Env {
        name: name.to_owned(),
        value: value.to_owned(),
    };
    let ask = Ask::List(Table::Env);
    let mut s = Script::new(vec![page(
        vec![
            env("FELIX_AUTH_TENANT", "lab"),
            env("NINELIVES_BOOTSTRAP_LISTENER", "off"),
        ],
        None,
    )]);
    let got = run(&mut s, &ask).unwrap();
    assert_eq!(
        text(&ask, &got),
        "env FELIX_AUTH_TENANT=lab\nenv NINELIVES_BOOTSTRAP_LISTENER=off\n\
         bootstrap listener after formation: off\n"
    );
    let json: serde_json::Value = serde_json::from_str(&json_of(&ask, &got)).unwrap();
    assert_eq!(json["bootstrap_listener"], "off");
    assert_eq!(json["rows"][0]["name"], "FELIX_AUTH_TENANT");
    assert_eq!(json["rows"][0]["value"], "lab");
    assert_eq!(json["complete"], true);
    // Absent is on; an empty table says so too.
    let mut s = Script::new(vec![page(vec![env("FELIX_AUTH_TENANT", "lab")], None)]);
    let got = run(&mut s, &ask).unwrap();
    assert!(
        text(&ask, &got).ends_with("bootstrap listener after formation: on\n"),
        "{}",
        text(&ask, &got)
    );
    let mut s = Script::new(vec![page(Vec::new(), None)]);
    let got = run(&mut s, &ask).unwrap();
    assert_eq!(
        text(&ask, &got),
        "none\nbootstrap listener after formation: on\n"
    );
    // Other tables print no such line.
    let mut s = Script::new(vec![page(vec![node("node-1")], None)]);
    let nodes = Ask::List(Table::Nodes);
    let got = run(&mut s, &nodes).unwrap();
    assert!(!text(&nodes, &got).contains("bootstrap listener"));
    // Another table's rows in an env page are refused.
    let mut s = Script::new(vec![page(vec![node("node-1")], None)]);
    assert!(matches!(run(&mut s, &ask), Err(Fail::Error(_))));
}
