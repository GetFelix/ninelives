#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;

const LEN: u64 = 1 << 30;

fn round(frame: Frame) {
    let bytes = frame.encode();
    let length = if matches!(frame, Frame::Hello { .. }) {
        None
    } else {
        Some(LEN)
    };
    assert_eq!(Frame::decode(&bytes, length), Ok((frame, bytes.len())));
}

#[test]
fn frames_round_trip() {
    round(Frame::Hello {
        volume: "v1f-d0".into(),
        copy: "c0".into(),
        epoch: 7,
        session: 2,
    });
    round(Frame::Write {
        offset: 4096,
        data: vec![7; 4096],
    });
    round(Frame::Write {
        offset: LEN - 1,
        data: vec![1],
    });
    round(Frame::Zero {
        offset: LEN - u64::from(MAX_WRITE),
        length: u64::from(MAX_WRITE),
    });
    round(Frame::Flush);
    round(Frame::Hash {
        first: 3,
        count: MAX_HASH_REGIONS,
    });
    for answer in [
        Answer::Done,
        Answer::Failed,
        Answer::Fenced {
            epoch: 9,
            session: 1,
        },
        Answer::Digests(vec![[1; DIGEST], [2; DIGEST]]),
    ] {
        let bytes = answer.encode();
        assert_eq!(Answer::decode(&bytes), Ok((answer, bytes.len())));
    }
}

#[test]
fn a_partial_frame_asks_for_more_and_two_frames_split() {
    let mut bytes = Frame::Flush.encode();
    bytes.extend(
        Frame::Zero {
            offset: 0,
            length: 1,
        }
        .encode(),
    );
    let (first, used) = Frame::decode(&bytes, Some(LEN)).unwrap();
    assert_eq!(first, Frame::Flush);
    let (second, _) = Frame::decode(&bytes[used..], Some(LEN)).unwrap();
    assert_eq!(
        second,
        Frame::Zero {
            offset: 0,
            length: 1
        }
    );
    let write = Frame::Write {
        offset: 0,
        data: vec![0; 100],
    }
    .encode();
    assert_eq!(Frame::decode(&write[..50], Some(LEN)), Err(Bad::Short));
    assert_eq!(Frame::decode(&write[..3], Some(LEN)), Err(Bad::Short));
}

#[test]
fn limits_are_checked_from_the_header_alone() {
    // A header that claims a body past the kind's limit is refused before
    // the body arrives, so the reader never buffers it.
    let mut header = vec![2u8];
    header.extend_from_slice(&(8 + MAX_WRITE + 1).to_be_bytes());
    assert_eq!(
        Frame::decode(&header, Some(LEN)),
        Err(Bad::TooLong {
            kind: 2,
            length: 8 + MAX_WRITE + 1
        })
    );
    let mut flush = vec![4u8];
    flush.extend_from_slice(&1u32.to_be_bytes());
    assert!(matches!(
        Frame::decode(&flush, Some(LEN)),
        Err(Bad::TooLong { .. })
    ));
    assert_eq!(
        Frame::decode(&[9, 0, 0, 0, 0], Some(LEN)),
        Err(Bad::Kind(9))
    );
    let mut digests = vec![4u8];
    digests.extend_from_slice(&(MAX_HASH_REGIONS * DIGEST as u32 + 32).to_be_bytes());
    assert!(matches!(Answer::decode(&digests), Err(Bad::TooLong { .. })));
}

#[test]
fn nothing_reaches_past_the_volume() {
    let past = |f: Frame| Frame::decode(&f.encode(), Some(LEN));
    assert_eq!(
        past(Frame::Write {
            offset: LEN,
            data: vec![1]
        }),
        Err(Bad::PastEnd)
    );
    assert_eq!(
        past(Frame::Write {
            offset: u64::MAX,
            data: vec![1]
        }),
        Err(Bad::PastEnd)
    );
    assert_eq!(
        past(Frame::Zero {
            offset: 1,
            length: LEN
        }),
        Err(Bad::PastEnd)
    );
    assert_eq!(
        past(Frame::Zero {
            offset: u64::MAX,
            length: 2
        }),
        Err(Bad::PastEnd)
    );
    assert_eq!(
        past(Frame::Hash {
            first: LEN / REGION,
            count: 1
        }),
        Err(Bad::PastEnd)
    );
    assert_eq!(
        past(Frame::Hash {
            first: u64::MAX,
            count: 1
        }),
        Err(Bad::PastEnd)
    );
    assert_eq!(past(Frame::Hash { first: 0, count: 0 }), Err(Bad::Body(5)));
    assert_eq!(
        past(Frame::Read {
            offset: LEN - 1,
            length: 2
        }),
        Err(Bad::PastEnd)
    );
    assert_eq!(
        past(Frame::Read {
            offset: 0,
            length: MAX_WRITE + 1
        }),
        Err(Bad::Body(6))
    );
    assert_eq!(
        past(Frame::Read {
            offset: 0,
            length: 0
        }),
        Err(Bad::Body(6))
    );
    assert_eq!(
        past(Frame::Hash {
            first: 0,
            count: MAX_HASH_REGIONS + 1
        }),
        Err(Bad::Body(5))
    );
}

#[test]
fn the_hello_comes_first_and_names_a_plain_volume() {
    assert_eq!(
        Frame::decode(&Frame::Flush.encode(), None),
        Err(Bad::Body(4))
    );
    let hello = |volume: &str| {
        Frame::decode(
            &Frame::Hello {
                volume: volume.into(),
                copy: "c0".into(),
                epoch: 1,
                session: 1,
            }
            .encode(),
            None,
        )
    };
    assert_eq!(hello("../etc"), Err(Bad::Body(1)));
    assert_eq!(hello(""), Err(Bad::Body(1)));
    assert_eq!(hello(&"a".repeat(MAX_VOLUME_ID + 1)), Err(Bad::Body(1)));
    assert!(hello(&"a".repeat(MAX_VOLUME_ID)).is_ok());
}

/// Bytes from a fixed xorshift, so a failure replays.
fn noise(seed: u64, n: usize) -> Vec<u8> {
    let mut x = seed | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

#[test]
fn garbage_never_panics_and_never_reads_past_its_limit() {
    for seed in 0..20_000u64 {
        let mut bytes = noise(seed, (seed % 64) as usize + 1);
        // Half the cases start with a real kind, so bodies get parsed too.
        bytes[0] = (seed % 8) as u8;
        if let Ok((frame, used)) = Frame::decode(&bytes, Some(LEN)) {
            assert!(used <= bytes.len());
            assert_eq!(Frame::decode(&frame.encode(), Some(LEN)).unwrap().0, frame);
        }
        let _ = Frame::decode(&bytes, None);
        let _ = Answer::decode(&bytes);
        let _ = body_length(&bytes);
    }
}

#[test]
fn the_hello_names_a_hex_copy_id() {
    let hello = |copy: &str| {
        Frame::decode(
            &Frame::Hello {
                volume: "v".into(),
                copy: copy.into(),
                epoch: 1,
                session: 1,
            }
            .encode(),
            None,
        )
    };
    assert!(hello("9f3a").is_ok());
    assert_eq!(hello(""), Err(Bad::Body(1)));
    assert_eq!(hello("xyz"), Err(Bad::Body(1)));
    assert_eq!(hello(&"a".repeat(MAX_COPY_ID + 1)), Err(Bad::Body(1)));
}

#[test]
fn a_zero_is_no_longer_than_a_write() {
    let zero = |length| Frame::Zero { offset: 0, length }.encode();
    let volume = Some(u64::from(MAX_WRITE) * 2);
    let most = u64::from(MAX_WRITE);
    assert!(Frame::decode(&zero(most), volume).is_ok());
    assert_eq!(Frame::decode(&zero(most + 1), volume), Err(Bad::Body(ZERO)));
}
