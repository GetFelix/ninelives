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
        },
        Message::Challenge {
            nonce: [0x33; 32],
            time: Duration::from_millis(1_765_779_201_000),
            kinds: vec![Kind::FelixdClient],
        },
        Message::Challenge {
            nonce: [0x44; 32],
            time: Duration::ZERO,
            kinds: Kind::ALL.to_vec(),
        },
        Message::AwaitingApproval {
            fingerprint: [0x55; 32],
        },
        Message::Refused(Refusal::Retry(Duration::from_secs(30))),
        Message::Refused(Refusal::Retry(Duration::from_secs(MAX_RETRY_DELAY.into()))),
        Message::Refused(Refusal::TokenRefused),
        Message::Refused(Refusal::BadRequest),
    ]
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
    for ty in [0u8, 8, 255] {
        assert_eq!(err(&records(&[(1, &[ty])])), MessageError::UnknownType(ty));
    }
    assert_eq!(err(&records(&[(1, &[5])])), MessageError::NotBuilt(5));
    assert_eq!(
        err(&records(&[(1, &[1]), (5, &[])])),
        MessageError::Record(RecordError::UnknownTag(5))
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
    assert!(challenge(&[1, 2, 3, 4, 5, 6]).is_ok());
    assert!(challenge(&[2, 5]).is_ok());
    assert_eq!(
        challenge(&[]).unwrap_err(),
        MessageError::WrongLength { tag: 4, length: 0 }
    );
    assert_eq!(
        challenge(&[1, 2, 3, 4, 5, 6, 6]).unwrap_err(),
        MessageError::WrongLength { tag: 4, length: 7 }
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
    assert_eq!(challenge(&[1, 7]).unwrap_err(), MessageError::BadKind(7));
    assert!(matches!(
        Message::Challenge {
            nonce: [0; 32],
            time: Duration::ZERO,
            kinds: vec![],
        }
        .encode(),
        Err(MessageError::Unencodable)
    ));
    assert!(matches!(
        Message::Challenge {
            nonce: [0; 32],
            time: Duration::ZERO,
            kinds: vec![Kind::BrokerTls, Kind::FelixdClient],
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
    }
    .encode()
    .unwrap();
    let body = frame.get(4..).unwrap();
    assert_eq!(
        body,
        records(&[(1, &[4]), (2, &proof_content(&entries))]).as_slice()
    );
    let Message::Proof { entries: back } = Message::decode(body).unwrap() else {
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
                entries: bad.clone()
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
            entries: vec![not_p256]
        }
        .encode()
        .unwrap_err(),
        MessageError::BadKey
    );
    let body = records(&[(1, &[4]), (2, &proof_content(&[not_p256]))]);
    assert_eq!(err(&body), MessageError::BadKey);
    // An unknown kind, a short entry, seven entries.
    let mut unknown = proof_content(&[a]);
    *unknown.first_mut().unwrap() = 9;
    assert_eq!(
        err(&records(&[(1, &[4]), (2, &unknown)])),
        MessageError::BadKind(9)
    );
    let mut short = proof_content(&[a]);
    short.pop();
    assert!(matches!(
        err(&records(&[(1, &[4]), (2, &short)])),
        MessageError::WrongLength { tag: 2, .. }
    ));
    let seven: Vec<u8> = (0..7).flat_map(|_| proof_content(&[a])).collect();
    assert!(matches!(
        err(&records(&[(1, &[4]), (2, &seven)])),
        MessageError::WrongLength { tag: 2, .. }
    ));
    assert_eq!(err(&records(&[(1, &[4])])), MessageError::Missing(2));
}

#[test]
fn a_proof_for_every_kind_fits_a_frame() {
    let entries: Vec<_> = Kind::ALL.iter().map(|&k| entry(k, 7)).collect();
    let frame = Message::Proof { entries }.encode().unwrap();
    assert!(frame.len() < 1024);
}
