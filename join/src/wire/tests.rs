//! Frames and messages: the hand-written layout, round trips, every rule,
//! and damage that must be refused or read back as exactly what it says.
#![allow(clippy::arithmetic_side_effects)]

use super::*;

fn secret() -> TokenSecret {
    TokenSecret::new([0x22; 32])
}

fn samples() -> Vec<Message> {
    vec![
        Message::Hello {
            time: Duration::from_millis(1_765_779_200_123),
        },
        Message::Join {
            token_id: [0x11; 16],
            secret: secret(),
            version: 1,
        },
        Message::Challenge {
            nonce: [0x33; 32],
            time: Duration::from_millis(1_765_779_201_000),
            kinds: vec![Kind::FelixdClient],
            attest: false,
        },
        Message::Challenge {
            nonce: [0x44; 32],
            time: Duration::ZERO,
            kinds: Kind::ALL.to_vec(),
            attest: false,
        },
        Message::AwaitingApproval {
            fingerprint: [0x55; 32],
        },
        Message::Refused(Refusal::Retry(Duration::from_secs(30))),
        Message::Refused(Refusal::Retry(Duration::from_secs(MAX_RETRY_DELAY.into()))),
        Message::Refused(Refusal::TokenRefused),
        Message::Refused(Refusal::BadRequest),
        Message::Issued(Box::new(issued())),
        Message::Renew {
            entries: vec![
                renew_entry(Kind::BrokerTls, 1),
                renew_entry(Kind::BrokerInternal, 2),
            ],
            tpm_signature: None,
        },
        Message::Renew {
            entries: vec![renew_entry(Kind::FelixdClient, 3)],
            tpm_signature: Some(vec![0x5c; MAX_TPM_SIGNATURE]),
        },
        Message::Renewed {
            certs: issued().certs,
            time: Duration::from_millis(1_765_779_203_000),
        },
        Message::Assert,
        Message::Assertion {
            jwt: "eyJhbGciOiJFUzI1NiJ9.e30.c2ln".to_owned(),
            time: Duration::from_millis(1_765_779_204_000),
        },
        Message::Fetch(Fetch::RaftToken),
        Message::Fetched {
            ciphertext: vec![0x77; 200],
        },
        Message::Certify,
        Message::Person(Box::new(Person {
            tenant: "cluster".to_owned(),
            token: "eyJhbGciOiJFUzI1NiJ9.e30.c2ln".to_owned(),
            salt: [0x5a; PERSON_SALT_LEN],
            csr: vec![0x30; 200],
        })),
        Message::NotCertified(PersonRefusal::Key),
        Message::Certified {
            leaf: vec![0x30; 300],
            intermediate: vec![0x31; MAX_CERT],
            time: Duration::from_millis(1_765_779_205_000),
        },
        Message::Join {
            version: ATTESTED_VERSION,
            token_id: [0x12; 16],
            secret: TokenSecret::new([0x23; 32]),
        },
        Message::Challenge {
            nonce: [0x34; 32],
            time: Duration::from_millis(1_765_779_200_000),
            kinds: crate::answer::kinds_for(Role::Core).to_vec(),
            attest: true,
        },
        Message::Endorse {
            ek: vec![1; 122],
            ak: vec![2; 90],
            ek_certificate: Some(vec![3; 900]),
        },
        Message::Endorse {
            ek: vec![1; 122],
            ak: vec![2; 1],
            ek_certificate: None,
        },
        Message::Activate {
            credential: vec![4; 68],
            secret: vec![5; 68],
        },
        Message::Proof {
            entries: crate::answer::kinds_for(Role::Core)
                .iter()
                .map(|k| entry(*k, 7))
                .collect(),
            attested: Some(Box::new(Attested {
                secret: [6; 32],
                quote: vec![7; 145],
                quote_signature: vec![8; 72],
                pcrs: [[9; 32], [10; 32], [11; 32], [12; 32]],
                event_log: vec![13; 300],
                cluster_key: vec![14; 88],
                certify: vec![15; 145],
                certify_signature: vec![16; 72],
            })),
        },
    ]
}

fn issued() -> Issued {
    Issued {
        node_id: "node-7".to_owned(),
        role: Role::Storage,
        incarnation: [0x66; 16],
        time: Duration::from_millis(1_765_779_202_000),
        cluster_root: vec![0x30, 1, 2],
        internal_root: vec![0x30, 3],
        raft_root: vec![0x30],
        storage_root: vec![0x30, 5],
        credentials_root: vec![0x30, 9],
        certs: vec![
            IssuedCert {
                kind: Kind::FelixdClient,
                leaf: vec![0x30, 0xaa],
                intermediate: vec![0x30, 0xbb, 0xbc],
            },
            IssuedCert {
                kind: Kind::BrokerInternal,
                leaf: vec![0x30, 0xcc, 0xcd, 0xce],
                intermediate: vec![0x30],
            },
        ],
        env: vec![
            ("FELIXD_NODE_ID".to_owned(), "node-7".to_owned()),
            ("FELIX_BROKERS".to_owned(), "a=b, c".to_owned()),
        ],
        seed: None,
        people_root: Some(vec![0x30, 7, 7]),
    }
}

/// The frame's body, without the length.
fn body(m: &Message) -> Vec<u8> {
    let frame = m.encode().unwrap();
    let length = u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize;
    assert_eq!(length, frame.len() - 4);
    frame[4..].to_vec()
}

fn err(body: &[u8]) -> MessageError {
    Message::decode(body).unwrap_err()
}

fn records(list: &[(u16, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (tag, content) in list {
        records::push(&mut out, *tag, content).unwrap();
    }
    out
}

#[test]
fn hello_matches_the_hand_written_layout() {
    let frame = Message::Hello {
        time: Duration::from_millis(0x0102_0304_0506_0708),
    }
    .encode()
    .unwrap();
    let expected: &[u8] = &[
        0, 0, 0, 23, // frame length
        0, 1, 0, 1, 1, // type: Hello
        0, 2, 0, 2, 0, 1, // version 1
        0, 3, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8, // time in milliseconds
    ];
    assert_eq!(frame.as_slice(), expected);
}

#[test]
fn every_message_round_trips_through_a_frame() {
    for m in samples() {
        let frame = m.encode().unwrap();
        let mut reader = frame.as_slice();
        let read = read_frame(&mut reader).unwrap();
        assert!(reader.is_empty());
        let back = Message::decode(&read).unwrap();
        assert_eq!(back.encode().unwrap().as_slice(), frame.as_slice(), "{m:?}");
    }
}

#[test]
fn a_join_does_not_print_its_secret() {
    let text = format!(
        "{:?}",
        Message::Join {
            token_id: [0; 16],
            secret: TokenSecret::new([0xab; 32]),
            version: 1,
        }
    );
    assert!(
        !text.contains("171") && !text.to_lowercase().contains("ab, "),
        "{text}"
    );
}

#[test]
fn damage_is_refused_or_read_as_exactly_what_it_says() {
    // One spelling per message: whatever a changed body decodes to must
    // encode back to that same body, so nothing is read loosely.
    for m in samples() {
        let good = body(&m);
        let mut variants = Vec::new();
        for i in 0..good.len() {
            for x in [0x01u8, 0x80, 0xff] {
                let mut b = good.clone();
                b[i] ^= x;
                variants.push(b);
            }
            variants.push(good[..i].to_vec());
        }
        let mut longer = good.clone();
        longer.push(0);
        variants.push(longer);
        for b in variants {
            if let Ok(read) = Message::decode(&b) {
                let again = body(&read);
                assert_eq!(again, b, "{m:?} misread as {read:?}");
            }
        }
    }
}

#[test]
fn random_bodies_never_panic() {
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for _ in 0..20_000 {
        let n = (next() % 96) as usize;
        let mut b: Vec<u8> = (0..n).map(|_| next() as u8).collect();
        // Half of them start like a real message, to get past the header.
        if next() % 2 == 0 && b.len() > 6 {
            b[..5].copy_from_slice(&[0, 1, 0, 1, (next() % 8) as u8]);
            b[5] = 0;
        }
        if let Ok(m) = Message::decode(&b) {
            assert_eq!(body(&m), b);
        }
    }
}

#[test]
fn the_type_comes_first_and_must_be_known() {
    assert_eq!(err(&[]), MessageError::NoType);
    assert_eq!(err(&records(&[(2, &[0, 1])])), MessageError::NoType);
    assert_eq!(
        err(&records(&[(1, &[1, 1])])),
        MessageError::WrongLength { tag: 1, length: 2 }
    );
    for ty in [0u8, 22, 255] {
        assert_eq!(err(&records(&[(1, &[ty])])), MessageError::UnknownType(ty));
    }
    assert_eq!(err(&records(&[(1, &[5])])), MessageError::Missing(2));
    assert_eq!(
        err(&records(&[(1, &[1]), (15, &[])])),
        MessageError::Record(RecordError::UnknownTag(15))
    );
    assert_eq!(
        err(&records(&[(1, &[1]), (5, &[])])),
        MessageError::UnexpectedTag { message: 1, tag: 5 }
    );
}

#[test]
fn each_message_takes_only_its_own_tags_at_their_lengths() {
    let t: &[u8] = &[0; 8];
    let v: &[u8] = &[0, 1];
    assert_eq!(
        err(&records(&[(1, &[1]), (2, v), (3, t), (4, &[1])])),
        MessageError::UnexpectedTag { message: 1, tag: 4 }
    );
    assert_eq!(
        err(&records(&[(1, &[6]), (2, &[0; 32]), (3, &[])])),
        MessageError::UnexpectedTag { message: 6, tag: 3 }
    );
    assert_eq!(
        err(&records(&[(1, &[1]), (2, v)])),
        MessageError::Missing(3)
    );
    assert_eq!(
        err(&records(&[(1, &[1]), (2, v), (3, &[0; 7])])),
        MessageError::WrongLength { tag: 3, length: 7 }
    );
    assert_eq!(
        err(&records(&[(1, &[1]), (2, &[0, 2]), (3, t)])),
        MessageError::BadVersion(2)
    );
    assert_eq!(
        Message::decode(&records(&[
            (1, &[2]),
            (2, &[0, 0]),
            (3, &[0; 16]),
            (4, &[0; 32])
        ]))
        .unwrap_err(),
        MessageError::BadVersion(0)
    );
    assert_eq!(
        Message::decode(&records(&[(1, &[2]), (2, v), (3, &[0; 16]), (4, &[0; 31])])).unwrap_err(),
        MessageError::WrongLength { tag: 4, length: 31 }
    );
}

#[test]
fn kinds_are_known_increasing_and_not_empty() {
    let challenge = |kinds: &[u8]| {
        Message::decode(&records(&[
            (1, &[3]),
            (2, &[0; 32]),
            (3, &[0; 8]),
            (4, kinds),
        ]))
    };
    assert!(challenge(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14]).is_ok());
    assert!(challenge(&[2, 5]).is_ok());
    assert_eq!(
        challenge(&[]).unwrap_err(),
        MessageError::WrongLength { tag: 4, length: 0 }
    );
    assert_eq!(
        challenge(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 14]).unwrap_err(),
        MessageError::WrongLength { tag: 4, length: 15 }
    );
    assert_eq!(
        challenge(&[2, 1]).unwrap_err(),
        MessageError::KindsOutOfOrder
    );
    assert_eq!(
        challenge(&[2, 2]).unwrap_err(),
        MessageError::KindsOutOfOrder
    );
    assert_eq!(challenge(&[0]).unwrap_err(), MessageError::BadKind(0));
    assert_eq!(challenge(&[1, 15]).unwrap_err(), MessageError::BadKind(15));
    assert!(matches!(
        Message::Challenge {
            nonce: [0; 32],
            time: Duration::ZERO,
            kinds: vec![],
            attest: false,
        }
        .encode(),
        Err(MessageError::Unencodable)
    ));
    assert!(matches!(
        Message::Challenge {
            nonce: [0; 32],
            time: Duration::ZERO,
            kinds: vec![Kind::BrokerTls, Kind::FelixdClient],
            attest: false,
        }
        .encode(),
        Err(MessageError::KindsOutOfOrder)
    ));
    for k in Kind::ALL {
        assert_eq!(Kind::from_wire(k.wire()), Some(k));
    }
}

#[test]
fn refusals_carry_a_delay_only_to_retry() {
    let refused = |list: &[(u16, &[u8])]| {
        let mut all = vec![(1u16, &[7u8][..])];
        all.extend_from_slice(list);
        Message::decode(&records(&all))
    };
    assert_eq!(refused(&[(2, &[1])]).unwrap_err(), MessageError::Missing(3));
    assert_eq!(
        refused(&[(2, &[1]), (3, &0u32.to_be_bytes())]).unwrap_err(),
        MessageError::BadDelay(0)
    );
    assert_eq!(
        refused(&[(2, &[1]), (3, &3601u32.to_be_bytes())]).unwrap_err(),
        MessageError::BadDelay(3601)
    );
    assert_eq!(
        refused(&[(2, &[2]), (3, &5u32.to_be_bytes())]).unwrap_err(),
        MessageError::DelayWithoutRetry
    );
    assert_eq!(refused(&[(2, &[4])]).unwrap_err(), MessageError::BadCode(4));
    assert_eq!(refused(&[]).unwrap_err(), MessageError::Missing(2));
    for d in [
        Duration::ZERO,
        Duration::from_millis(1500),
        Duration::from_secs(3601),
    ] {
        assert!(matches!(
            Message::Refused(Refusal::Retry(d)).encode(),
            Err(MessageError::Unencodable)
        ));
    }
}

/// Gives its bytes a few at a time, with interruptions, to exercise short
/// reads.
struct Trickle<'a> {
    data: &'a [u8],
    calls: usize,
}

impl Read for Trickle<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.calls += 1;
        if self.calls.is_multiple_of(3) {
            return Err(io::Error::from(io::ErrorKind::Interrupted));
        }
        let n = buf.len().min(self.data.len()).min(3);
        buf[..n].copy_from_slice(&self.data[..n]);
        self.data = &self.data[n..];
        Ok(n)
    }
}

#[test]
fn frames_are_read_whole_and_no_further() {
    let mut two = Message::Refused(Refusal::BadRequest)
        .encode()
        .unwrap()
        .to_vec();
    two.extend_from_slice(&[0, 0, 0, 9, 1]);
    let mut r = Trickle {
        data: &two,
        calls: 0,
    };
    let first = read_frame(&mut r).unwrap();
    assert!(matches!(
        Message::decode(&first),
        Ok(Message::Refused(Refusal::BadRequest))
    ));
    assert_eq!(r.data, [0, 0, 0, 9, 1]);
    assert!(matches!(read_frame(&mut r), Err(FrameError::Truncated)));
}

#[test]
fn bad_frames_are_refused() {
    let read = |bytes: &[u8]| read_frame(&mut &bytes[..]);
    assert!(matches!(read(&[]), Err(FrameError::Closed)));
    assert!(matches!(read(&[0, 0]), Err(FrameError::Truncated)));
    assert!(matches!(read(&[0, 0, 0, 0]), Err(FrameError::Empty)));
    assert!(matches!(
        read(&[0, 1, 0, 1]),
        Err(FrameError::TooLong(65537))
    ));
    assert!(matches!(
        read(&[0xff, 0xff, 0xff, 0xff]),
        Err(FrameError::TooLong(u32::MAX))
    ));
    let mut max = vec![0, 1, 0, 0];
    max.resize(4 + MAX_FRAME, 7);
    assert_eq!(read(&max).unwrap().len(), MAX_FRAME);
    max.pop();
    assert!(matches!(read(&max), Err(FrameError::Truncated)));

    struct Broken;
    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::from(io::ErrorKind::ConnectionReset))
        }
    }
    assert!(matches!(read_frame(&mut Broken), Err(FrameError::Io(_))));
}

fn entry(kind: Kind, fill: u8) -> ProofEntry {
    let mut spki = [fill; SPKI_LEN];
    spki.get_mut(..SPKI_PREFIX.len())
        .unwrap()
        .copy_from_slice(&SPKI_PREFIX);
    ProofEntry {
        kind,
        spki,
        signature: [fill ^ 0xff; SIGNATURE_LEN],
    }
}

fn proof_content(entries: &[ProofEntry]) -> Vec<u8> {
    let mut c = Vec::new();
    for e in entries {
        c.push(e.kind.wire());
        c.extend_from_slice(&e.spki);
        c.extend_from_slice(&e.signature);
    }
    c
}

#[test]
fn a_proof_carries_one_entry_per_kind() {
    let entries = vec![
        entry(Kind::BrokerTls, 1),
        entry(Kind::BrokerInternal, 2),
        entry(Kind::ControlPlaneRaft, 3),
    ];
    let frame = Message::Proof {
        entries: entries.clone(),
        attested: None,
    }
    .encode()
    .unwrap();
    let body = frame.get(4..).unwrap();
    assert_eq!(
        body,
        records(&[(1, &[4]), (2, &proof_content(&entries))]).as_slice()
    );
    let Message::Proof {
        entries: back,
        attested: _,
    } = Message::decode(body).unwrap()
    else {
        panic!()
    };
    assert_eq!(back, entries);
}

#[test]
fn a_proof_with_bad_entries_is_refused_both_ways() {
    let a = entry(Kind::BrokerTls, 1);
    let b = entry(Kind::BrokerInternal, 2);
    for bad in [vec![], vec![b, a], vec![a, a]] {
        assert!(
            Message::Proof {
                entries: bad.clone(),
                attested: None,
            }
            .encode()
            .is_err()
        );
        let body = records(&[(1, &[4]), (2, &proof_content(&bad))]);
        assert!(Message::decode(&body).is_err());
    }
    let mut not_p256 = a;
    *not_p256.spki.get_mut(20).unwrap() ^= 1;
    assert_eq!(
        Message::Proof {
            entries: vec![not_p256],
            attested: None,
        }
        .encode()
        .unwrap_err(),
        MessageError::BadKey
    );
    let body = records(&[(1, &[4]), (2, &proof_content(&[not_p256]))]);
    assert_eq!(err(&body), MessageError::BadKey);
    // An unknown kind, a short entry, more entries than kinds.
    let mut unknown = proof_content(&[a]);
    *unknown.first_mut().unwrap() = 15;
    assert_eq!(
        err(&records(&[(1, &[4]), (2, &unknown)])),
        MessageError::BadKind(15)
    );
    let mut short = proof_content(&[a]);
    short.pop();
    assert!(matches!(
        err(&records(&[(1, &[4]), (2, &short)])),
        MessageError::WrongLength { tag: 2, .. }
    ));
    let many: Vec<u8> = (0..=Kind::ALL.len())
        .flat_map(|_| proof_content(&[a]))
        .collect();
    assert!(matches!(
        err(&records(&[(1, &[4]), (2, &many)])),
        MessageError::WrongLength { tag: 2, .. }
    ));
    assert_eq!(err(&records(&[(1, &[4])])), MessageError::Missing(2));
}

#[test]
fn a_proof_for_every_kind_fits_a_frame() {
    let entries: Vec<_> = Kind::ALL.iter().map(|&k| entry(k, 7)).collect();
    let frame = Message::Proof {
        entries,
        attested: None,
    }
    .encode()
    .unwrap();
    // Fourteen entries of 156 bytes, with the frame's headers.
    assert!(frame.len() < 2250);
}

fn issued_body(i: &Issued) -> Vec<u8> {
    body(&Message::Issued(Box::new(i.clone())))
}

fn decode_issued_ok(b: &[u8]) -> Issued {
    match Message::decode(b).unwrap() {
        Message::Issued(i) => *i,
        other => panic!("{other:?}"),
    }
}

#[test]
fn issued_matches_the_hand_written_layout() {
    let i = issued();
    let mut cert1 = vec![1, 0, 2, 0x30, 0xaa];
    cert1.extend_from_slice(&[0x30, 0xbb, 0xbc]);
    let mut cert3 = vec![3, 0, 4, 0x30, 0xcc, 0xcd, 0xce];
    cert3.push(0x30);
    let expected = records(&[
        (1, &[5]),
        (2, b"node-7"),
        (3, &[2]),
        (4, &[0x66; 16]),
        (5, &1_765_779_202_000u64.to_be_bytes()),
        (6, &[0x30, 1, 2]),
        (7, &[0x30, 3]),
        (8, &[0x30]),
        (9, &cert1),
        (9, &cert3),
        (10, b"FELIXD_NODE_ID=node-7"),
        (10, b"FELIX_BROKERS=a=b, c"),
        (11, &[0x30, 5]),
        (13, &[0x30, 7, 7]),
        (14, &[0x30, 9]),
    ]);
    assert_eq!(issued_body(&i), expected);
    assert_eq!(decode_issued_ok(&expected), i);
}

#[test]
fn issued_s_people_root_is_optional_and_a_certificate_s_length() {
    // An issuer provisioned before it sends none: tag 13 is absent.
    let mut i = issued();
    i.people_root = None;
    let b = issued_body(&i);
    assert_eq!(decode_issued_ok(&b), i);
    // With a seed, it comes after it, and before the credentials root.
    let mut i = issued();
    i.seed = Some(b"{}".to_vec());
    let b = issued_body(&i);
    assert_eq!(decode_issued_ok(&b), i);
    assert!(b.ends_with(&[0, 13, 0, 3, 0x30, 7, 7, 0, 14, 0, 2, 0x30, 9]));
    // Empty or too long is refused both ways.
    for bad in [Vec::new(), vec![0x30; MAX_CERT + 1]] {
        let mut i = issued();
        i.people_root = Some(bad.clone());
        assert_eq!(
            Message::Issued(Box::new(i)).encode().unwrap_err(),
            MessageError::BadCert
        );
    }
    let mut b = issued_body(&issued());
    let tail = b.len() - 13;
    b.truncate(tail);
    b.extend_from_slice(&[0, 13, 0, 0]);
    assert_eq!(err(&b), MessageError::WrongLength { tag: 13, length: 0 });
    // Twice, or before the storage root, is not Issued.
    let mut b = issued_body(&issued());
    b.truncate(b.len() - 6);
    b.extend_from_slice(&[0, 13, 0, 1, 0x30, 0, 14, 0, 2, 0x30, 9]);
    assert!(Message::decode(&b).is_err());
    let expected = records(&[
        (1, &[5]),
        (2, b"node-7"),
        (3, &[2]),
        (4, &[0x66; 16]),
        (5, &1_765_779_202_000u64.to_be_bytes()),
        (6, &[0x30, 1, 2]),
        (7, &[0x30, 3]),
        (8, &[0x30]),
        (9, &[1, 0, 1, 0x30, 0x30]),
        (13, &[0x30, 7, 7]),
        (11, &[0x30, 5]),
        (14, &[0x30, 9]),
    ]);
    assert!(Message::decode(&expected).is_err());
}

#[test]
fn issued_roles_are_the_init_s() {
    for (role, code) in [(Role::Core, 1u8), (Role::Storage, 2), (Role::Worker, 3)] {
        let mut i = issued();
        i.role = role;
        let b = issued_body(&i);
        assert!(b.windows(5).any(|w| w == [0, 3, 0, 1, code]));
        assert_eq!(decode_issued_ok(&b).role, role);
    }
    let mut b = issued_body(&issued());
    let at = b.windows(5).position(|w| w == [0, 3, 0, 1, 2]).unwrap();
    b[at + 4] = 4;
    assert_eq!(err(&b), MessageError::BadRole(4));
}

#[test]
fn node_ids_are_one_lowercase_label() {
    for good in ["a", "node-7", "0", &"x".repeat(63)] {
        assert!(valid_node_id(good), "{good}");
    }
    for bad in ["", "-a", "a-", "Node", "a.b", "a_b", "a b", &"x".repeat(64)] {
        assert!(!valid_node_id(bad), "{bad}");
        let mut i = issued();
        i.node_id = bad.to_owned();
        assert_eq!(
            Message::Issued(Box::new(i)).encode().unwrap_err(),
            MessageError::BadNodeId
        );
    }
}

#[test]
fn issued_env_is_named_ordered_and_printable() {
    for env in [
        vec![("lower", "x")],
        vec![("_X", "x")],
        vec![("9X", "x")],
        vec![("A-B", "x")],
        vec![("", "x")],
        vec![("A", "tab\tnot"), ("A", "x")],
        vec![("B", "x"), ("A", "x")],
        vec![("A", "\u{7f}")],
    ] {
        let mut i = issued();
        i.env = env
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect();
        assert_eq!(
            Message::Issued(Box::new(i)).encode().unwrap_err(),
            MessageError::BadEnv,
            "{env:?}"
        );
    }
    let mut i = issued();
    i.env = vec![("A".to_owned(), "x".repeat(MAX_ENV_VALUE + 1))];
    assert!(Message::Issued(Box::new(i)).encode().is_err());
    let mut i = issued();
    i.env = (0..=MAX_ENV)
        .map(|n| (format!("A{n:03}"), String::new()))
        .collect();
    assert!(Message::Issued(Box::new(i)).encode().is_err());
    // No env at all reads; the answer's checks want FELIXD_NODE_ID.
    let mut i = issued();
    i.env.clear();
    assert_eq!(decode_issued_ok(&issued_body(&i)), i);
    // A line with no `=`.
    let mut i = issued();
    i.env = vec![("FELIXD_NODE_ID".to_owned(), "node-7".to_owned())];
    let mut b = issued_body(&i);
    let at = b.windows(1).rposition(|w| w == b"=").unwrap();
    b[at] = b'_';
    assert_eq!(err(&b), MessageError::BadEnv);
}

#[test]
fn issued_certificates_split_and_are_bounded() {
    let mut i = issued();
    i.certs.clear();
    assert!(Message::Issued(Box::new(i)).encode().is_err());
    let mut i = issued();
    i.certs.swap(0, 1);
    assert_eq!(
        Message::Issued(Box::new(i)).encode().unwrap_err(),
        MessageError::KindsOutOfOrder
    );
    let mut i = issued();
    i.certs[0].leaf = vec![0; MAX_CERT + 1];
    assert_eq!(
        Message::Issued(Box::new(i)).encode().unwrap_err(),
        MessageError::BadCert
    );
    let mut i = issued();
    i.certs[0].intermediate.clear();
    assert!(Message::Issued(Box::new(i)).encode().is_err());
    let mut i = issued();
    i.raft_root.clear();
    assert!(Message::Issued(Box::new(i)).encode().is_err());
    let mut i = issued();
    i.storage_root.clear();
    assert!(Message::Issued(Box::new(i)).encode().is_err());

    // A leaf length past the record, or leaving no intermediate.
    for bad in [
        &[1u8, 0, 9, 0x30][..],
        &[1, 0, 1, 0x30][..],
        &[1, 0][..],
        &[][..],
    ] {
        let b = records(&[
            (1, &[5]),
            (2, b"n"),
            (3, &[3]),
            (4, &[0; 16]),
            (5, &[0; 8]),
            (6, &[0x30]),
            (7, &[0x30]),
            (8, &[0x30]),
            (9, bad),
        ]);
        assert_eq!(err(&b), MessageError::BadCert, "{bad:?}");
    }
}

#[test]
fn issued_needs_every_single_field_once() {
    let mut lean = issued();
    lean.people_root = None;
    let good = issued_body(&lean);
    let recs = records::split(&good, 14, &[9, 10]).unwrap();
    for tag in (2..=9u16).chain([11, 14]) {
        let kept: Vec<(u16, &[u8])> = recs
            .iter()
            .filter(|r| r.tag != tag)
            .map(|r| (r.tag, r.content))
            .collect();
        assert_eq!(err(&records(&kept)), MessageError::Missing(tag), "{tag}");
    }
    for tag in (2..=8u16).chain([11, 14]) {
        let mut doubled: Vec<(u16, &[u8])> = Vec::new();
        for r in &recs {
            doubled.push((r.tag, r.content));
            if r.tag == tag {
                doubled.push((r.tag, r.content));
            }
        }
        assert_eq!(
            err(&records(&doubled)),
            MessageError::Record(RecordError::Duplicate(tag)),
            "{tag}"
        );
    }
}

#[test]
fn issued_carries_a_seed_as_tag_12_of_printable_ascii() {
    let mut i = issued();
    i.people_root = None;
    i.seed = Some(br#"{"display_name":"lab"}"#.to_vec());
    let b = issued_body(&i);
    let recs = records::split(&b, 14, &[9, 10]).unwrap();
    let seed = recs.iter().find(|r| r.tag == 12).unwrap();
    assert_eq!(seed.content, br#"{"display_name":"lab"}"#);
    assert_eq!(decode_issued_ok(&b), i);
    // The longest, then one past it, empty, and a byte that is not
    // printable, on both sides.
    i.seed = Some(vec![b'x'; MAX_SEED]);
    assert_eq!(decode_issued_ok(&issued_body(&i)), i);
    // Pushed before the credentials root, and without the People root.
    let mut lean = issued();
    lean.people_root = None;
    let with_seed = |seed: &[u8]| {
        let mut body = issued_body(&lean);
        let tail = body.split_off(body.len() - 6);
        records::push(&mut body, 12, seed).unwrap();
        [body, tail].concat()
    };
    for bad in [
        vec![b'x'; MAX_SEED + 1],
        Vec::new(),
        b"a\nb".to_vec(),
        vec![b'{', 0x80],
    ] {
        let mut i = issued();
        i.seed = Some(bad.clone());
        assert_eq!(
            Message::Issued(Box::new(i)).encode().unwrap_err(),
            MessageError::BadSeed
        );
        assert_eq!(err(&with_seed(&bad)), MessageError::BadSeed);
    }
    // Tag 12 is no other message's.
    assert!(matches!(
        err(&records(&[(1, &[6]), (2, &[1; 32]), (12, b"x")])),
        MessageError::UnexpectedTag { tag: 12, .. }
    ));
}

fn renew_entry(kind: Kind, fill: u8) -> RenewEntry {
    let proof = entry(kind, fill);
    let current = entry(kind, fill.wrapping_add(0x20));
    RenewEntry {
        kind,
        serial: [fill.wrapping_add(0x40); 16],
        current_spki: current.spki,
        spki: proof.spki,
        new_signature: proof.signature,
        current_signature: [fill.wrapping_add(0x80); SIGNATURE_LEN],
    }
}

/// Renew's tag 2 and tag 3, written out by hand.
fn renew_contents(entries: &[RenewEntry]) -> (Vec<u8>, Vec<u8>) {
    let mut content = Vec::new();
    let mut signatures = Vec::new();
    for e in entries {
        content.push(e.kind.wire());
        content.extend_from_slice(&e.serial);
        content.extend_from_slice(&e.current_spki);
        content.extend_from_slice(&e.spki);
        content.extend_from_slice(&e.new_signature);
        signatures.extend_from_slice(&e.current_signature);
    }
    (content, signatures)
}

fn renew_body(entries: &[RenewEntry]) -> Vec<u8> {
    let (content, signatures) = renew_contents(entries);
    records(&[(1, &[8]), (2, &content), (3, &signatures)])
}

#[test]
fn renew_matches_the_hand_written_layout() {
    let entries = vec![
        renew_entry(Kind::BrokerTls, 1),
        renew_entry(Kind::BrokerInternal, 2),
        renew_entry(Kind::BrokerControlPlaneClient, 3),
    ];
    let m = Message::Renew {
        entries: entries.clone(),
        tpm_signature: None,
    };
    assert_eq!(body(&m), renew_body(&entries));
    let (content, signatures) = renew_contents(&entries);
    assert_eq!(content.len(), 3 * 263);
    assert_eq!(signatures.len(), 3 * 64);
    let Message::Renew {
        entries: back,
        tpm_signature: None,
    } = Message::decode(&renew_body(&entries)).unwrap()
    else {
        panic!()
    };
    assert_eq!(back, entries);
}

#[test]
fn a_renew_names_one_to_three_kinds_in_order_with_a_signature_each() {
    let a = renew_entry(Kind::BrokerTls, 1);
    let b = renew_entry(Kind::BrokerInternal, 2);
    let c = renew_entry(Kind::BrokerControlPlaneClient, 3);
    let d = renew_entry(Kind::ControlPlaneApi, 4);
    for bad in [vec![], vec![b, a], vec![a, a], vec![a, b, c, d]] {
        assert!(
            Message::Renew {
                entries: bad.clone(),
                tpm_signature: None,
            }
            .encode()
            .is_err(),
            "{bad:?}"
        );
        assert!(Message::decode(&renew_body(&bad)).is_err(), "{bad:?}");
    }
    // A signature short, one missing, one too many.
    let (content, signatures) = renew_contents(&[a, b]);
    for sigs in [
        signatures.get(..signatures.len() - 1).unwrap().to_vec(),
        signatures.get(..64).unwrap().to_vec(),
        [signatures.as_slice(), &[0; 64]].concat(),
    ] {
        assert!(matches!(
            err(&records(&[(1, &[8]), (2, &content), (3, &sigs)])),
            MessageError::WrongLength { tag: 3, .. }
        ));
    }
    assert_eq!(
        err(&records(&[(1, &[8]), (2, &content)])),
        MessageError::Missing(3)
    );
    // An entry short; a key that is not P-256; an unknown kind.
    let mut short = content.clone();
    short.pop();
    assert!(matches!(
        err(&records(&[(1, &[8]), (2, &short), (3, &signatures)])),
        MessageError::WrongLength { tag: 2, .. }
    ));
    let mut not_p256 = a;
    *not_p256.spki.get_mut(20).unwrap() ^= 1;
    assert_eq!(
        Message::Renew {
            entries: vec![not_p256],
            tpm_signature: None,
        }
        .encode()
        .unwrap_err(),
        MessageError::BadKey
    );
    assert_eq!(err(&renew_body(&[not_p256])), MessageError::BadKey);
    // The current key is checked the same way.
    let mut not_p256 = a;
    *not_p256.current_spki.get_mut(20).unwrap() ^= 1;
    assert_eq!(
        Message::Renew {
            entries: vec![not_p256],
            tpm_signature: None,
        }
        .encode()
        .unwrap_err(),
        MessageError::BadKey
    );
    assert_eq!(err(&renew_body(&[not_p256])), MessageError::BadKey);
    let (mut unknown, sig) = renew_contents(&[a]);
    *unknown.first_mut().unwrap() = 15;
    assert_eq!(
        err(&records(&[(1, &[8]), (2, &unknown), (3, &sig)])),
        MessageError::BadKind(15)
    );
}

#[test]
fn renewed_carries_each_kind_s_certificates_as_issued_does() {
    let certs = issued().certs;
    let m = Message::Renewed {
        certs: certs.clone(),
        time: Duration::from_millis(0x0102_0304_0506_0708),
    };
    let one = |c: &IssuedCert| {
        let mut v = vec![c.kind.wire()];
        v.extend_from_slice(&u16::try_from(c.leaf.len()).unwrap().to_be_bytes());
        v.extend_from_slice(&c.leaf);
        v.extend_from_slice(&c.intermediate);
        v
    };
    let expected = records(&[
        (1, &[9]),
        (2, &one(&certs[0])),
        (2, &one(&certs[1])),
        (3, &[1, 2, 3, 4, 5, 6, 7, 8]),
    ]);
    assert_eq!(body(&m), expected);
    // None, four, out of order, no time.
    let cert = |kind| IssuedCert {
        kind,
        leaf: vec![0x30],
        intermediate: vec![0x30],
    };
    let four: Vec<_> = Kind::ALL.iter().take(4).map(|&k| cert(k)).collect();
    let backwards = vec![cert(Kind::BrokerInternal), cert(Kind::BrokerTls)];
    for bad in [vec![], four.clone(), backwards.clone()] {
        assert!(
            Message::Renewed {
                certs: bad,
                time: Duration::ZERO
            }
            .encode()
            .is_err()
        );
    }
    let t: &[u8] = &[0; 8];
    assert_eq!(
        err(&records(&[(1, &[9]), (3, t)])),
        MessageError::Missing(2)
    );
    let four_records: Vec<Vec<u8>> = four.iter().map(one).collect();
    let mut list: Vec<(u16, &[u8])> = vec![(1, &[9])];
    list.extend(four_records.iter().map(|r| (2, r.as_slice())));
    list.push((3, t));
    assert_eq!(err(&records(&list)), MessageError::TooManyKinds);
    let back: Vec<Vec<u8>> = backwards.iter().map(one).collect();
    assert_eq!(
        err(&records(&[(1, &[9]), (2, &back[0]), (2, &back[1]), (3, t)])),
        MessageError::KindsOutOfOrder
    );
    assert_eq!(
        err(&records(&[(1, &[9]), (2, &one(&certs[0]))])),
        MessageError::Missing(3)
    );
}

#[test]
fn only_renewed_repeats_its_tag_2() {
    let t: &[u8] = &[0; 8];
    let v: &[u8] = &[0, 1];
    assert_eq!(
        err(&records(&[(1, &[1]), (2, v), (2, v), (3, t)])),
        MessageError::Record(RecordError::Duplicate(2))
    );
    assert_eq!(
        err(&records(&[(1, &[12]), (2, &[1]), (2, &[1])])),
        MessageError::Record(RecordError::Duplicate(2))
    );
    let (content, signatures) = renew_contents(&[renew_entry(Kind::BrokerTls, 1)]);
    assert_eq!(
        err(&records(&[
            (1, &[8]),
            (2, &content),
            (2, &content),
            (3, &signatures)
        ])),
        MessageError::Record(RecordError::Duplicate(2))
    );
}

#[test]
fn assert_and_fetch_take_only_their_own_fields() {
    assert_eq!(body(&Message::Assert), records(&[(1, &[10])]));
    assert_eq!(
        err(&records(&[(1, &[10]), (2, &[1])])),
        MessageError::UnexpectedTag {
            message: 10,
            tag: 2
        }
    );
    assert_eq!(
        body(&Message::Fetch(Fetch::RaftToken)),
        records(&[(1, &[12]), (2, &[1])])
    );
    for other in [0u8, 2, 255] {
        assert_eq!(
            err(&records(&[(1, &[12]), (2, &[other])])),
            MessageError::BadFetch(other)
        );
    }
    assert_eq!(
        err(&records(&[(1, &[12]), (2, &[1, 1])])),
        MessageError::WrongLength { tag: 2, length: 2 }
    );
    assert_eq!(err(&records(&[(1, &[12])])), MessageError::Missing(2));
}

#[test]
fn an_assertion_is_visible_ascii_within_its_bound() {
    let t: &[u8] = &[0; 8];
    let longest = "a".repeat(MAX_JWT);
    let m = Message::Assertion {
        jwt: longest.clone(),
        time: Duration::ZERO,
    };
    assert_eq!(
        body(&m),
        records(&[(1, &[11]), (2, longest.as_bytes()), (3, t)])
    );
    for bad in [
        String::new(),
        "a".repeat(MAX_JWT + 1),
        "a b".to_owned(),
        "a\nb".to_owned(),
        "é".to_owned(),
    ] {
        assert_eq!(
            Message::Assertion {
                jwt: bad.clone(),
                time: Duration::ZERO
            }
            .encode()
            .unwrap_err(),
            MessageError::BadJwt
        );
        assert_eq!(
            err(&records(&[(1, &[11]), (2, bad.as_bytes()), (3, t)])),
            MessageError::BadJwt,
            "{bad:?}"
        );
    }
    assert_eq!(
        err(&records(&[(1, &[11]), (2, b"a.b.c")])),
        MessageError::Missing(3)
    );
}

#[test]
fn fetched_holds_one_to_4096_bytes() {
    for n in [1, MAX_CIPHERTEXT] {
        let m = Message::Fetched {
            ciphertext: vec![9; n],
        };
        assert_eq!(body(&m), records(&[(1, &[13]), (2, &vec![9; n])]));
    }
    for n in [0, MAX_CIPHERTEXT + 1] {
        assert_eq!(
            Message::Fetched {
                ciphertext: vec![9; n]
            }
            .encode()
            .unwrap_err(),
            MessageError::Unencodable
        );
        assert_eq!(
            err(&records(&[(1, &[13]), (2, &vec![9; n])])),
            MessageError::WrongLength { tag: 2, length: n }
        );
    }
}

/// The largest attested Proof's parts.
fn attested() -> Attested {
    Attested {
        secret: [6; 32],
        quote: vec![7; MAX_TPM_ATTEST],
        quote_signature: vec![8; MAX_TPM_SIGNATURE],
        pcrs: [[9; 32], [10; 32], [11; 32], [12; 32]],
        event_log: vec![13; MAX_EVENT_LOG],
        cluster_key: vec![14; MAX_TPM_PUBLIC],
        certify: vec![15; MAX_TPM_ATTEST],
        certify_signature: vec![16; MAX_TPM_SIGNATURE],
    }
}

#[test]
fn the_largest_attested_proof_fits_a_frame() {
    let m = Message::Proof {
        entries: Kind::ALL.iter().map(|k| entry(*k, 1)).collect(),
        attested: Some(Box::new(attested())),
    };
    assert!(m.encode().unwrap().len() <= MAX_FRAME);
}

#[test]
fn version_2_fields_are_all_or_nothing_and_bounded() {
    // A Join version other than 1 or 2.
    let body = records(&[(1, &[2]), (2, &[0, 3]), (3, &[0; 16]), (4, &[0; 32])]);
    assert_eq!(err(&body), MessageError::BadVersion(3));
    // attest is the byte 1 and nothing else.
    let body = records(&[(1, &[3]), (2, &[0; 32]), (3, &[0; 8]), (4, &[1]), (5, &[2])]);
    assert!(matches!(
        err(&body),
        MessageError::WrongLength { tag: 5, .. }
    ));
    // A Proof with some of tags 3 to 10 and not the others.
    let content = proof_content(&[entry(Kind::FelixdClient, 1)]);
    let body = records(&[(1, &[4]), (2, &content), (3, &[0; 32])]);
    assert_eq!(err(&body), MessageError::Missing(4));
    // An event log over its bound is not encoded.
    let mut long = attested();
    long.event_log = vec![0; MAX_EVENT_LOG + 1];
    let m = Message::Proof {
        entries: vec![entry(Kind::FelixdClient, 1)],
        attested: Some(Box::new(long)),
    };
    assert_eq!(m.encode().unwrap_err(), MessageError::Unencodable);
    // An Endorse without its AK, an Activate without its secret.
    assert_eq!(
        err(&records(&[(1, &[16]), (2, &[1])])),
        MessageError::Missing(3)
    );
    assert_eq!(
        err(&records(&[(1, &[17]), (2, &[1])])),
        MessageError::Missing(3)
    );
    // An empty EK.
    assert!(matches!(
        err(&records(&[(1, &[16]), (2, &[]), (3, &[1])])),
        MessageError::WrongLength { tag: 2, .. }
    ));
}

#[test]
fn only_issued_repeats_tags_9_and_10() {
    let content = proof_content(&[entry(Kind::FelixdClient, 1)]);
    let mut body = records(&[(1, &[4]), (2, &content)]);
    for tag in 3..=10u16 {
        let len = match tag {
            3 => 32,
            6 => 128,
            _ => 4,
        };
        records::push(&mut body, tag, &vec![1; len]).unwrap();
    }
    records::push(&mut body, 10, &[1; 4]).unwrap();
    assert!(matches!(err(&body), MessageError::Record(_)));
}

#[test]
fn a_renew_s_tpm_signature_is_tag_4_of_1_to_256_bytes() {
    let entries = [renew_entry(Kind::FelixdClient, 1)];
    let (content, signatures) = renew_contents(&entries);
    for len in [1, MAX_TPM_SIGNATURE] {
        let m = Message::Renew {
            entries: entries.to_vec(),
            tpm_signature: Some(vec![3; len]),
        };
        let Message::Renew {
            entries: back,
            tpm_signature: Some(sig),
        } = Message::decode(&body(&m)).unwrap()
        else {
            panic!()
        };
        assert_eq!((back.as_slice(), sig), (&entries[..], vec![3; len]));
    }
    for len in [0, MAX_TPM_SIGNATURE + 1] {
        assert!(
            Message::Renew {
                entries: entries.to_vec(),
                tpm_signature: Some(vec![3; len]),
            }
            .encode()
            .is_err()
        );
        let sig = vec![3; len];
        assert!(matches!(
            err(&records(&[
                (1, &[8]),
                (2, &content),
                (3, &signatures),
                (4, &sig)
            ])),
            MessageError::WrongLength { tag: 4, .. }
        ));
    }
    // Tag 5 is no Renew's.
    assert!(matches!(
        err(&records(&[
            (1, &[8]),
            (2, &content),
            (3, &signatures),
            (5, &[1])
        ])),
        MessageError::UnexpectedTag { tag: 5, .. }
    ));
}

#[test]
fn certify_has_no_fields_and_certified_its_three() {
    assert_eq!(body(&Message::Certify), records(&[(1, &[18])]));
    assert_eq!(
        err(&records(&[(1, &[18]), (2, &[0x30])])),
        MessageError::UnexpectedTag {
            message: 18,
            tag: 2
        }
    );
    let time = 1_765_779_205_000u64.to_be_bytes();
    let good = |leaf: &[u8], intermediate: &[u8]| {
        records(&[(1, &[19]), (2, leaf), (3, intermediate), (4, &time)])
    };
    assert_eq!(
        body(&Message::Certified {
            leaf: vec![0x30, 1],
            intermediate: vec![0x30, 2],
            time: Duration::from_millis(1_765_779_205_000),
        }),
        good(&[0x30, 1], &[0x30, 2])
    );
    assert_eq!(
        err(&good(&[], &[0x30])),
        MessageError::WrongLength { tag: 2, length: 0 }
    );
    assert_eq!(
        err(&good(&[0x30], &vec![0x30; MAX_CERT + 1])),
        MessageError::WrongLength {
            tag: 3,
            length: MAX_CERT + 1
        }
    );
    assert_eq!(
        err(&records(&[(1, &[19]), (2, &[0x30]), (4, &time)])),
        MessageError::Missing(3)
    );
    assert!(
        Message::Certified {
            leaf: Vec::new(),
            intermediate: vec![0x30],
            time: Duration::ZERO,
        }
        .encode()
        .is_err()
    );
}

#[test]
fn person_matches_the_hand_written_layout_and_its_bounds() {
    let person = |tenant: &str, token: &[u8], csr: &[u8]| {
        records(&[
            (1, &[20]),
            (2, tenant.as_bytes()),
            (3, token),
            (4, &[0x5a; PERSON_SALT_LEN]),
            (5, csr),
        ])
    };
    assert_eq!(
        body(&Message::Person(Box::new(Person {
            tenant: "cluster".to_owned(),
            token: "a.b.c".to_owned(),
            salt: [0x5a; PERSON_SALT_LEN],
            csr: vec![0x30, 0],
        }))),
        person("cluster", b"a.b.c", &[0x30, 0])
    );
    assert!(matches!(
        Message::decode(&person("cluster", &vec![b'a'; MAX_ID_TOKEN], &[0x30])).unwrap(),
        Message::Person(p) if p.token.len() == MAX_ID_TOKEN
    ));
    assert_eq!(
        err(&person("cluster", &vec![b'a'; MAX_ID_TOKEN + 1], &[0x30])),
        MessageError::WrongLength {
            tag: 3,
            length: MAX_ID_TOKEN + 1
        }
    );
    assert!(matches!(
        err(&person("cluster", b"a b", &[0x30])),
        MessageError::WrongLength { tag: 3, .. }
    ));
    assert_eq!(err(&person("../x", b"a", &[0x30])), MessageError::BadTenant);
    assert_eq!(err(&person("", b"a", &[0x30])), MessageError::BadTenant);
    assert!(matches!(
        err(&person("t", b"a", &vec![0x30; MAX_CSR + 1])),
        MessageError::WrongLength { tag: 5, .. }
    ));
    assert!(matches!(
        err(&records(&[
            (1, &[20]),
            (2, b"t"),
            (3, b"a"),
            (4, &[1; 31]),
            (5, &[0x30])
        ])),
        MessageError::WrongLength { tag: 4, length: 31 }
    ));
    assert_eq!(
        err(&records(&[(1, &[20]), (2, b"t"), (3, b"a"), (4, &[1; 32])])),
        MessageError::Missing(5)
    );
    // The token is never printed.
    let shown = format!(
        "{:?}",
        Person {
            tenant: "t".to_owned(),
            token: "secret.token.here".to_owned(),
            salt: [0; PERSON_SALT_LEN],
            csr: vec![1],
        }
    );
    assert!(!shown.contains("secret"));
}

#[test]
fn not_certified_carries_one_known_reason() {
    for reason in PersonRefusal::ALL {
        assert_eq!(
            body(&Message::NotCertified(reason)),
            records(&[(1, &[21]), (2, &[reason.code()])])
        );
        assert_eq!(PersonRefusal::from_code(reason.code()), Some(reason));
    }
    assert_eq!(
        err(&records(&[(1, &[21]), (2, &[0])])),
        MessageError::BadReason(0)
    );
    assert_eq!(
        err(&records(&[(1, &[21]), (2, &[13])])),
        MessageError::BadReason(13)
    );
    assert!(matches!(
        err(&records(&[(1, &[21]), (2, &[1, 2])])),
        MessageError::WrongLength { tag: 2, .. }
    ));
}
