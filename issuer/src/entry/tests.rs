use super::*;
use crate::testutil::{self, NOW, id, spki};

fn every_entry() -> Vec<Entry> {
    let mut made = match testutil::token_made(1, Role::Worker, "w1") {
        Entry::TokenMade(t) => t,
        _ => panic!(),
    };
    made.source = Some(Source::V6(
        [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        32,
    ));
    let mut logged = match testutil::start() {
        Entry::Start(s) => s,
        _ => panic!(),
    };
    logged.log_key = Some(spki(9));
    let mut people = logged.clone();
    people.people_root = Some([0x42; 32]);
    vec![
        testutil::start(),
        // A registry provisioned with a log key names it in Start.
        Entry::Start(logged),
        // And with the People root, its fingerprint too.
        Entry::Start(people),
        Entry::TokenMade(made),
        testutil::token_made(2, Role::Core, "c1"),
        Entry::TokenRevoked {
            token: id(1),
            operator: "ana@lab.example".into(),
            time: NOW,
        },
        testutil::held(2, Role::Core, 10),
        Entry::Blocked {
            token: id(2),
            time: NOW,
        },
        Entry::Approved {
            token: id(2),
            fingerprint: [5; 16],
            operator: "ana".into(),
            time: NOW,
        },
        testutil::joined(2, Role::Core, "c1", 100, 10),
        Entry::Renewed(Renewed {
            node: "c1".into(),
            certs: vec![RenewedCert {
                kind: Kind::FelixdClient,
                old: id(100),
                new: id(200),
                key: [6; 32],
                not_after: NOW,
            }],
            time: NOW,
        }),
        Entry::NodeRevoked {
            node: "c1".into(),
            operator: "ana".into(),
            time: NOW,
        },
        Entry::SerialRefused {
            serial: id(100),
            operator: "ana".into(),
            time: NOW,
        },
        Entry::RaftToken {
            node: "c1".into(),
            incarnation: id(7),
            ciphertext: vec![9; 200],
            operator: "ana".into(),
            time: NOW,
        },
        Entry::Operators {
            change: OperatorChange::List(vec![3; 300]),
            operator: "ceremony".into(),
            time: NOW,
        },
        Entry::Operators {
            change: OperatorChange::Removed("bo".into()),
            operator: "ana".into(),
            time: NOW,
        },
        Entry::KeyActive {
            key: id(8),
            operator: "ana".into(),
            time: NOW,
        },
        Entry::Intermediate {
            ca: Ca::Internal,
            certificate: vec![0x30; 500],
            stage: Stage::Active,
            operator: "ana".into(),
            time: NOW,
        },
        Entry::BreakGlass {
            authorization: vec![4; 300],
            operator: "ana".into(),
            time: NOW,
        },
        Entry::Alert {
            kind: AlertKind::RegistryTorn,
            subject: testutil::alert_subject().to_vec(),
            time: NOW,
        },
        Entry::TokenMade(TokenMade {
            ek: Some([0xe4; 32]),
            ..match testutil::token_made(3, Role::Core, "c3") {
                Entry::TokenMade(t) => t,
                _ => panic!(),
            }
        }),
        Entry::ImageAllowed {
            uki: [0x71; 32],
            kernel: Some([0x73; 32]),
            pcr11: [0x72; 32],
            name: "ninelives-0.3.0-x86_64".into(),
            operator: "ana".into(),
            time: NOW,
        },
        Entry::ImageRemoved {
            uki: [0x71; 32],
            operator: "ana".into(),
            time: NOW,
        },
        Entry::AttestationFailed {
            token: id(3),
            check: 6,
            time: NOW,
        },
        match testutil::held(3, Role::Core, 30) {
            Entry::Held {
                token, keys, time, ..
            } => Entry::Held {
                token,
                keys,
                time,
                cluster_key: Some(ninelives_join::tpm::command::cluster_key_template()),
            },
            _ => panic!(),
        },
        match testutil::joined(3, Role::Core, "c3", 30, 30) {
            Entry::Joined(j) => Entry::Joined(Joined {
                attested: Some(AttestedJoin {
                    ek: [0xe4; 32],
                    cluster_key: ninelives_join::tpm::command::cluster_key_template(),
                }),
                ..j
            }),
            _ => panic!(),
        },
        // formation.md: a core token's address, IPv4 and IPv6, and the
        // founding set.
        testutil::token_made(5, Role::Core, "c5"),
        match testutil::token_made(6, Role::Core, "c6") {
            Entry::TokenMade(t) => Entry::TokenMade(TokenMade {
                address: Some(IpAddr::V6(std::net::Ipv6Addr::new(
                    0x2001, 0xdb8, 0, 0, 0, 0, 0, 6,
                ))),
                ..t
            }),
            _ => panic!(),
        },
        testutil::formed(&["c1"]),
        testutil::formed(&["c5", "c1", "c6"]),
        testutil::formed(&["a", "b", "c", "d", "e"]),
    ]
}

#[test]
fn attested_fields_come_whole_or_not_at_all() {
    let Entry::Joined(j) = testutil::joined(3, Role::Core, "c3", 30, 30) else {
        panic!()
    };
    let plain = Entry::Joined(j).encode().unwrap();
    let mut half = plain.clone();
    ninelives_join::records::push(&mut half, 8, &[0xe4; 32]).unwrap();
    assert_eq!(Entry::decode(&half), Err(EntryError::Field(9)));
    let mut bad_key = half.clone();
    ninelives_join::records::push(&mut bad_key, 9, &[1; 40]).unwrap();
    assert_eq!(Entry::decode(&bad_key), Err(EntryError::Field(9)));
    // A check past 6 is not one.
    let mut b = Vec::new();
    for (tag, c) in [
        (1u16, &[19u8][..]),
        (2, &[3; 16]),
        (3, &[7]),
        (4, &NOW.to_be_bytes()),
    ] {
        ninelives_join::records::push(&mut b, tag, c).unwrap();
    }
    assert_eq!(Entry::decode(&b), Err(EntryError::Field(3)));
}

#[test]
fn only_a_core_token_holds_an_ek_pin_and_an_image_s_name_is_visible_ascii() {
    let Entry::TokenMade(mut t) = testutil::token_made(4, Role::Storage, "s4") else {
        panic!()
    };
    t.ek = Some([1; 32]);
    let mut body = Entry::TokenMade(TokenMade {
        ek: None,
        address: None,
        ..t.clone()
    })
    .encode()
    .unwrap();
    ninelives_join::records::push(&mut body, 10, &[1; 32]).unwrap();
    assert_eq!(Entry::decode(&body), Err(EntryError::Field(10)));
    let image = |name: &[u8]| {
        let mut b = Vec::new();
        for (tag, c) in [
            (1u16, &[17u8][..]),
            (2, &[1; 32]),
            (3, &[2; 32]),
            (4, name),
            (5, b"ana"),
            (6, &NOW.to_be_bytes()),
        ] {
            ninelives_join::records::push(&mut b, tag, c).unwrap();
        }
        Entry::decode(&b)
    };
    assert!(image(b"ninelives-0.3.0").is_ok());
    assert_eq!(image(b"with space"), Err(EntryError::Field(4)));
    assert_eq!(image(&[b'a'; 65]), Err(EntryError::Field(4)));
}

#[test]
fn every_entry_reads_back_as_written() {
    for entry in every_entry() {
        let body = entry.encode().unwrap();
        assert_eq!(Entry::decode(&body).unwrap(), entry);
        assert_eq!(body[..5], [0, 1, 0, 1, entry.type_code()]);
    }
}

#[test]
fn record_sizes_are_the_designs() {
    // issuer.md, "The registry": a held key is its kind and SPKI, a joined
    // certificate its kind, serial, key hash and notAfter, a renewed one adds
    // the old serial.
    assert_eq!(HELD_KEY_LEN, 92);
    assert_eq!(JOINED_CERT_LEN, 57);
    assert_eq!(RENEWED_CERT_LEN, 73);
}

#[test]
fn alert_codes_and_names_are_one_to_one() {
    for a in AlertKind::ALL {
        assert_eq!(AlertKind::from_code(a.code()), Some(a));
    }
    assert_eq!(AlertKind::from_code(0), None);
    assert_eq!(AlertKind::from_code(13), None);
    let names: Vec<&str> = AlertKind::ALL.iter().map(|a| a.name()).collect();
    assert_eq!(
        names,
        [
            "token-reuse",
            "wrong-secret",
            "token-blocked",
            "serial-superseded",
            "serial-refused",
            "assertions",
            "intermediate-expiry",
            "operators-expiry",
            "registry-torn",
            "break-glass",
            "attestation",
            "ek-mismatch",
        ]
    );
}

fn body(records: &[(u16, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (tag, content) in records {
        records::push(&mut out, *tag, content).unwrap();
    }
    out
}

fn blocked_body(extra: &[(u16, &[u8])]) -> Vec<u8> {
    let token = id(1);
    let time = NOW.to_be_bytes();
    let mut all: Vec<(u16, &[u8])> = vec![(1, &[5]), (2, &token), (3, &time)];
    all.extend_from_slice(extra);
    body(&all)
}

#[test]
fn fields_are_held_to_their_types_rules() {
    assert!(Entry::decode(&blocked_body(&[])).is_ok());
    // A tag past Blocked's last.
    assert_eq!(
        Entry::decode(&blocked_body(&[(4, b"x")])),
        Err(EntryError::Field(4))
    );
    // A missing field.
    assert_eq!(
        Entry::decode(&body(&[(1, &[5]), (2, &id(1))])),
        Err(EntryError::Field(3))
    );
    // A repeatable tag repeated where this type does not allow it.
    let t = NOW.to_be_bytes();
    assert_eq!(
        Entry::decode(&body(&[(1, &[5]), (2, &id(1)), (3, &t), (3, &t)])),
        Err(EntryError::Field(3))
    );
    // A wrong length.
    assert_eq!(
        Entry::decode(&body(&[(1, &[5]), (2, &[1; 15]), (3, &t)])),
        Err(EntryError::Field(2))
    );
}

#[test]
fn types_this_version_does_not_read_are_refused() {
    for ty in [0u8, 21, 255] {
        assert_eq!(
            Entry::decode(&body(&[(1, &[ty])])),
            Err(EntryError::Type),
            "{ty}"
        );
    }
    assert_eq!(Entry::decode(&body(&[(1, &[5, 0])])), Err(EntryError::Type));
    assert_eq!(Entry::decode(&body(&[(2, &[5])])), Err(EntryError::Type));
    assert_eq!(Entry::decode(&[]), Err(EntryError::Type));
}

#[test]
fn repeated_kinds_must_strictly_increase() {
    let Entry::Joined(mut j) = testutil::joined(1, Role::Storage, "s1", 1, 1) else {
        panic!()
    };
    j.certs.swap(0, 1);
    assert_eq!(Entry::Joined(j.clone()).encode(), Err(EntryError::Field(6)));
    j.certs.swap(0, 1);
    let dup = j.certs[0];
    j.certs.insert(1, dup);
    assert_eq!(Entry::Joined(j).encode(), Err(EntryError::Field(6)));
}

#[test]
fn invalid_values_are_refused_on_write_as_on_read() {
    let Entry::TokenMade(good) = testutil::token_made(1, Role::Worker, "w1") else {
        panic!()
    };
    let cases: Vec<(TokenMade, u16)> = vec![
        (
            TokenMade {
                node: "Bad".into(),
                ..good.clone()
            },
            5,
        ),
        (
            TokenMade {
                operator: "has space".into(),
                ..good.clone()
            },
            8,
        ),
        (
            TokenMade {
                operator: String::new(),
                ..good.clone()
            },
            8,
        ),
        (
            TokenMade {
                expiry: good.time,
                ..good.clone()
            },
            6,
        ),
        (
            TokenMade {
                expiry: good.time + MAX_TOKEN_LIFETIME + 1,
                ..good.clone()
            },
            6,
        ),
        (
            TokenMade {
                source: Some(Source::V4([10, 0, 0, 1], 24)),
                ..good.clone()
            },
            7,
        ),
        (
            TokenMade {
                source: Some(Source::V4([10, 0, 0, 0], 33)),
                ..good.clone()
            },
            7,
        ),
    ];
    for (made, tag) in cases {
        assert_eq!(Entry::TokenMade(made).encode(), Err(EntryError::Field(tag)));
    }
    assert!(
        Entry::TokenMade(TokenMade {
            expiry: good.time + MAX_TOKEN_LIFETIME,
            source: Some(Source::V4([10, 0, 0, 0], 24)),
            ..good
        })
        .encode()
        .is_ok()
    );
}

#[test]
fn serials_are_positive_sixteen_byte_integers() {
    assert!(valid_serial(&id(1)));
    assert!(!valid_serial(&[0; 16]));
    let mut high = id(1);
    high[0] = 0x80;
    assert!(!valid_serial(&high));
    assert_eq!(
        Entry::SerialRefused {
            serial: high,
            operator: "ana".into(),
            time: NOW,
        }
        .encode(),
        Err(EntryError::Field(2))
    );
}

#[test]
fn a_held_key_must_be_a_p256_spki() {
    let Entry::Held {
        token,
        mut keys,
        time,
        cluster_key: _,
    } = testutil::held(1, Role::Worker, 1)
    else {
        panic!()
    };
    keys[0].spki = [0; SPKI_LEN];
    assert_eq!(
        Entry::Held {
            token,
            keys,
            time,
            cluster_key: None
        }
        .encode(),
        Err(EntryError::Field(3))
    );
    assert!(spki(3).starts_with(&SPKI_PREFIX));
}

#[test]
fn names_follow_their_rules() {
    assert!(valid_dns_name("issuer.lab.example"));
    assert!(!valid_dns_name("issuer..example"));
    assert!(!valid_dns_name("Issuer.example"));
    assert!(!valid_dns_name(""));
    assert!(!valid_dns_name(&"a.".repeat(127)));
    assert!(valid_operator("ana.b-c_d@lab.example"));
    assert!(!valid_operator(&"a".repeat(65)));
    assert!(!valid_operator("Ana"));
}

#[test]
fn source_ranges_have_no_host_bits() {
    assert!(valid_source(Source::V4([0, 0, 0, 0], 0)));
    assert!(valid_source(Source::V4([192, 168, 1, 128], 25)));
    assert!(!valid_source(Source::V4([192, 168, 1, 129], 25)));
    assert!(valid_source(Source::V4([192, 168, 1, 129], 32)));
    let mut a = [0u8; 16];
    a[15] = 1;
    assert!(valid_source(Source::V6(a, 128)));
    assert!(!valid_source(Source::V6(a, 127)));
}

#[test]
fn an_alert_subject_is_one_to_sixty_four_bytes() {
    for (len, ok) in [(0, false), (1, true), (64, true), (65, false)] {
        let e = Entry::Alert {
            kind: AlertKind::WrongSecret,
            subject: vec![1; len],
            time: NOW,
        };
        assert_eq!(e.encode().is_ok(), ok, "{len}");
    }
}

#[test]
fn a_raft_token_is_one_to_the_wire_s_most_bytes() {
    let token = |len: usize| Entry::RaftToken {
        node: "c1".into(),
        incarnation: id(7),
        ciphertext: vec![1; len],
        operator: "ana".into(),
        time: NOW,
    };
    for len in [1, wire::MAX_CIPHERTEXT] {
        let entry = token(len);
        assert_eq!(Entry::decode(&entry.encode().unwrap()).unwrap(), entry);
    }
    for len in [0, wire::MAX_CIPHERTEXT + 1] {
        assert_eq!(token(len).encode(), Err(EntryError::Field(4)), "{len}");
    }
    let short = body(&[
        (1, &[11]),
        (2, b"c1"),
        (3, &[7; 15]),
        (4, &[1]),
        (5, b"ana"),
        (6, &NOW.to_be_bytes()),
    ]);
    assert_eq!(Entry::decode(&short), Err(EntryError::Field(3)));
}

#[test]
fn an_operators_entry_is_a_list_or_a_removal() {
    let list = |len: usize| Entry::Operators {
        change: OperatorChange::List(vec![1; len]),
        operator: "ana".into(),
        time: NOW,
    };
    for len in [1, MAX_OPERATOR_LIST] {
        let entry = list(len);
        assert_eq!(Entry::decode(&entry.encode().unwrap()).unwrap(), entry);
    }
    for len in [0, MAX_OPERATOR_LIST + 1] {
        assert_eq!(list(len).encode(), Err(EntryError::Field(2)), "{len}");
    }
    let removed = |name: &str| Entry::Operators {
        change: OperatorChange::Removed(name.into()),
        operator: "ana".into(),
        time: NOW,
    };
    assert_eq!(removed("Bo").encode(), Err(EntryError::Field(3)));
    assert_eq!(removed("").encode(), Err(EntryError::Field(3)));
    let t = NOW.to_be_bytes();
    // Both a list and a name, or neither.
    let both = body(&[(1, &[12]), (2, &[1]), (3, b"bo"), (4, b"ana"), (5, &t)]);
    assert_eq!(Entry::decode(&both), Err(EntryError::Field(2)));
    let neither = body(&[(1, &[12]), (4, b"ana"), (5, &t)]);
    assert_eq!(Entry::decode(&neither), Err(EntryError::Field(2)));
    let past = body(&[(1, &[12]), (3, b"bo"), (4, b"ana"), (5, &t), (6, &[0])]);
    assert_eq!(Entry::decode(&past), Err(EntryError::Field(6)));
}

#[test]
fn a_break_glass_authorization_is_1_to_its_wire_limit() {
    let t = NOW.to_be_bytes();
    for len in [0, ninelives_join::wire::admin::MAX_BREAK_GLASS + 1] {
        let a = vec![4; len];
        assert_eq!(
            Entry::decode(&body(&[(1, &[15]), (2, &a), (3, b"ana"), (4, &t)])),
            Err(EntryError::Field(2))
        );
    }
}

#[test]
fn an_intermediate_entry_names_a_ca_a_certificate_and_a_stage() {
    let t = NOW.to_be_bytes();
    let read = |ca: &[u8], cert: &[u8], stage: &[u8]| {
        Entry::decode(&body(&[
            (1, &[14]),
            (2, ca),
            (3, cert),
            (4, stage),
            (5, b"ana"),
            (6, &t),
        ]))
    };
    assert!(read(&[1], &[0x30], &[1]).is_ok());
    assert!(read(&[3], &[0x30; MAX_INTERMEDIATE], &[3]).is_ok());
    assert_eq!(read(&[0], &[0x30], &[1]), Err(EntryError::Field(2)));
    assert!(read(&[5], &[0x30], &[1]).is_ok());
    assert_eq!(read(&[6], &[0x30], &[1]), Err(EntryError::Field(2)));
    assert_eq!(read(&[1], &[], &[1]), Err(EntryError::Field(3)));
    assert_eq!(
        read(&[1], &[0x30; MAX_INTERMEDIATE + 1], &[1]),
        Err(EntryError::Field(3))
    );
    assert_eq!(read(&[1], &[0x30], &[0]), Err(EntryError::Field(4)));
    assert_eq!(read(&[1], &[0x30], &[4]), Err(EntryError::Field(4)));
}

#[test]
fn a_token_made_before_addresses_still_reads() {
    // The layout TokenMade had before tag 11: a core token without one.
    let Entry::TokenMade(t) = testutil::token_made(7, Role::Core, "c7") else {
        panic!()
    };
    let old = Entry::TokenMade(TokenMade {
        address: None,
        ..t.clone()
    });
    let bytes = old.encode().unwrap();
    assert!(!bytes.windows(4).any(|w| w == [0, 11, 0, 4]));
    assert_eq!(Entry::decode(&bytes).unwrap(), old);
    // With one, tag 11 is its bytes, last.
    let bytes = Entry::TokenMade(t.clone()).encode().unwrap();
    let address = testutil::machine_address("c7");
    let IpAddr::V4(v4) = address else { panic!() };
    assert_eq!(bytes[bytes.len() - 8..bytes.len() - 4], [0, 11, 0, 4]);
    assert_eq!(bytes[bytes.len() - 4..], v4.octets());
}

#[test]
fn a_worker_s_token_holds_no_address_and_others_four_or_sixteen_bytes() {
    let Entry::TokenMade(t) = testutil::token_made(8, Role::Worker, "w8") else {
        panic!()
    };
    let mut body = Entry::TokenMade(t.clone()).encode().unwrap();
    ninelives_join::records::push(&mut body, 11, &[10, 0, 0, 8]).unwrap();
    assert_eq!(Entry::decode(&body), Err(EntryError::Field(11)));
    let worker = Entry::TokenMade(TokenMade {
        address: Some(testutil::machine_address("w8")),
        ..t
    });
    assert_eq!(worker.encode(), Err(EntryError::Field(11)));
    let Entry::TokenMade(core) = testutil::token_made(8, Role::Core, "c8") else {
        panic!()
    };
    let plain = Entry::TokenMade(TokenMade {
        address: None,
        ..core
    })
    .encode()
    .unwrap();
    for len in [0usize, 3, 5, 15, 17] {
        let mut b = plain.clone();
        ninelives_join::records::push(&mut b, 11, &vec![1; len]).unwrap();
        assert_eq!(Entry::decode(&b), Err(EntryError::Field(11)), "{len}");
    }
    // A storage token reads with its address, and without one, as one made
    // before storage machines had addresses.
    let Entry::TokenMade(storage) = testutil::token_made(9, Role::Storage, "s9") else {
        panic!()
    };
    assert!(storage.address.is_some());
    for t in [
        storage.clone(),
        TokenMade {
            address: None,
            ..storage
        },
    ] {
        let entry = Entry::TokenMade(t);
        assert_eq!(Entry::decode(&entry.encode().unwrap()).unwrap(), entry);
    }
}

fn founder_record(member: u64, address: &[u8], node: &[u8]) -> Vec<u8> {
    let mut out = member.to_be_bytes().to_vec();
    out.push(address.len() as u8);
    out.extend_from_slice(address);
    out.extend_from_slice(node);
    out
}

fn formed_body(members: &[Vec<u8>]) -> Vec<u8> {
    let mut all: Vec<(u16, &[u8])> = vec![(1, &[20])];
    for m in members {
        all.push((2, m));
    }
    let time = NOW.to_be_bytes();
    all.push((3, b"ana"));
    all.push((4, &time));
    body(&all)
}

#[test]
fn formed_matches_the_hand_written_layout() {
    let entry = Entry::Formed {
        members: vec![Founder {
            node: "c1".into(),
            member: 1,
            address: IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 11)),
        }],
        operator: "ana".into(),
        time: NOW,
    };
    assert_eq!(
        entry.encode().unwrap(),
        formed_body(&[founder_record(1, &[10, 0, 0, 11], b"c1")])
    );
}

#[test]
fn a_founding_set_is_one_three_or_five_numbered_in_order() {
    let m = |n: u64, node: &[u8]| founder_record(n, &[10, 0, 0, n as u8], node);
    assert!(Entry::decode(&formed_body(&[m(1, b"a")])).is_ok());
    assert!(Entry::decode(&formed_body(&[m(1, b"a"), m(2, b"b"), m(3, b"c")])).is_ok());
    let bad: Vec<Vec<Vec<u8>>> = vec![
        vec![],
        vec![m(1, b"a"), m(2, b"b")],
        vec![m(1, b"a"), m(2, b"b"), m(3, b"c"), m(4, b"d")],
        vec![m(2, b"a")],
        vec![m(1, b"a"), m(3, b"b"), m(2, b"c")],
        vec![m(0, b"a")],
        vec![m(1, b"a"), m(2, b"b"), m(3, b"a")],
        vec![m(1, b"Up")],
        vec![m(1, b"")],
        vec![founder_record(1, &[1, 2, 3], b"a")],
        vec![founder_record(1, &[], b"a")],
        vec![vec![0, 0, 0, 0, 0, 0, 0, 1]],
        vec![vec![0, 0, 1]],
    ];
    for members in bad {
        assert_eq!(
            Entry::decode(&formed_body(&members)),
            Err(EntryError::Field(2)),
            "{members:?}"
        );
    }
    // A Formed written with a wrong set is refused on write too.
    let wrong = Entry::Formed {
        members: vec![Founder {
            node: "a".into(),
            member: 2,
            address: testutil::machine_address("a"),
        }],
        operator: "ana".into(),
        time: NOW,
    };
    assert_eq!(wrong.encode(), Err(EntryError::Field(2)));
    // The operator and the time are required.
    let one = m(1, b"a");
    assert_eq!(
        Entry::decode(&body(&[(1, &[20]), (2, &one), (4, &NOW.to_be_bytes())])),
        Err(EntryError::Field(3))
    );
    assert_eq!(
        Entry::decode(&body(&[(1, &[20]), (2, &one), (3, b"ana")])),
        Err(EntryError::Field(4))
    );
    assert_eq!(
        Entry::decode(&body(&[(1, &[20]), (2, &one), (3, b"ana"), (3, b"bo")])),
        Err(EntryError::Field(3))
    );
}
