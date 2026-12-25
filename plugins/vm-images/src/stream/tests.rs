#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;

/// An image of `len` bytes with data in chunks 0, 2 and the last, and
/// zeros elsewhere.
fn image(len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    let c = CHUNK as usize;
    for (i, b) in v.iter_mut().enumerate() {
        let chunk = i / c;
        if chunk == 0 || chunk == 2 || chunk == (len - 1) / c {
            *b = (i % 251) as u8 + 1;
        }
    }
    v
}

fn messages(raw: &[u8]) -> Vec<Message> {
    let mut out = Vec::new();
    Sender::messages(raw, |m| {
        out.push(m);
        Ok(())
    })
    .unwrap();
    out
}

fn check(id: ImageId, length: u64, messages: &[Message]) -> Result<(), Refused> {
    let mut c = Check::new(id, length);
    for m in messages {
        if c.next(m)? == Progress::Done {
            break;
        }
    }
    c.end()
}

#[test]
fn zero_chunks_are_left_out_and_the_stream_checks() {
    let raw = image(5 * CHUNK as usize + 4096);
    let (id, len) = Sender::id(&raw[..]).unwrap();
    assert_eq!(len, raw.len() as u64);
    let m = messages(&raw);
    let offsets: Vec<_> = m
        .iter()
        .map(|m| match m {
            Message::Chunk { offset, .. } => *offset / CHUNK,
            Message::Seal { .. } => u64::MAX,
        })
        .collect();
    assert_eq!(offsets, [0, 2, 5, u64::MAX]);
    assert_eq!(m.last(), Some(&Message::Seal { length: len }));
    assert_eq!(check(id, len, &m), Ok(()));
    for msg in &m {
        assert_eq!(&Message::decode(&msg.encode()).unwrap(), msg);
    }
}

#[test]
fn an_image_of_whole_chunks_and_an_all_zero_image() {
    for raw in [
        image(3 * CHUNK as usize),
        vec![0u8; 2 * CHUNK as usize + 512],
    ] {
        let (id, len) = Sender::id(&raw[..]).unwrap();
        assert_eq!(check(id, len, &messages(&raw)), Ok(()));
    }
}

#[test]
fn each_refusal() {
    let raw = image(3 * CHUNK as usize + 512);
    let (id, len) = Sender::id(&raw[..]).unwrap();
    let m = messages(&raw);
    let chunk = |offset: u64, n: usize| Message::Chunk {
        offset,
        data: vec![1; n],
    };
    let seal = Message::Seal { length: len };

    // Out of order, unaligned, short before the last, past the length.
    assert_eq!(
        check(id, len, &[m[1].clone(), m[0].clone()]),
        Err(Refused::Layout)
    );
    assert_eq!(check(id, len, &[chunk(512, 512)]), Err(Refused::Layout));
    assert_eq!(
        check(id, len, &[chunk(0, 512), chunk(CHUNK, 512)]),
        Err(Refused::Layout)
    );
    assert_eq!(
        check(id, len, &[chunk(3 * CHUNK, 1024)]),
        Err(Refused::Layout)
    );
    assert_eq!(
        check(
            id,
            len,
            &[chunk(0, CHUNK as usize), chunk(0, CHUNK as usize)]
        ),
        Err(Refused::Layout)
    );
    // The wrong length, the wrong bytes, no seal.
    assert_eq!(
        check(id, len, &[Message::Seal { length: len - 512 }]),
        Err(Refused::Length)
    );
    assert_eq!(
        check(id, len, &[m[0].clone(), seal.clone()]),
        Err(Refused::Checksum)
    );
    assert_eq!(check(id, len, &m[..m.len() - 1]), Err(Refused::Incomplete));
    assert_eq!(check(id, len - 512, &m), Err(Refused::Layout));
    // Anything after the seal.
    let mut c = Check::new(id, len);
    for msg in &m {
        c.next(msg).unwrap();
    }
    assert_eq!(c.next(&m[0]), Err(Refused::Layout));
    assert_eq!(c.end(), Ok(()));
}

#[test]
fn malformed_messages() {
    assert_eq!(Message::decode(&[1, 2, 3]), Err(Malformed));
    assert_eq!(Message::decode(&0u64.to_le_bytes()), Err(Malformed));
    let mut big = 0u64.to_le_bytes().to_vec();
    big.resize(8 + CHUNK as usize + 1, 1);
    assert_eq!(Message::decode(&big), Err(Malformed));
    let mut seal = u64::MAX.to_le_bytes().to_vec();
    seal.extend_from_slice(&[0; 7]);
    assert_eq!(Message::decode(&seal), Err(Malformed));
}
