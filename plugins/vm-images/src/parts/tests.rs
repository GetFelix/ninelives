#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::io::Read;

use super::*;

/// A source of `len` bytes that are a function of their offset, so a
/// multi-GiB image costs no memory.
struct Pattern {
    at: u64,
    len: u64,
}

impl Read for Pattern {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = (buf.len() as u64).min(self.len - self.at) as usize;
        for (i, b) in buf[..n].iter_mut().enumerate() {
            let x = self.at + i as u64;
            *b = (x ^ (x >> 11) ^ (x >> 23)) as u8;
        }
        self.at += n as u64;
        Ok(n)
    }
}

fn pattern(len: u64) -> Pattern {
    Pattern { at: 0, len }
}

/// Feeds a fetch `len` bytes of the pattern in 8 MiB ranges.
fn fetch(record: &Parts, mut src: impl Read) -> Result<(), Refused> {
    let mut f = Fetch::new(record);
    let mut buf = vec![0u8; 8 << 20];
    loop {
        let n = src.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        f.next(&buf[..n])?;
    }
    f.finish()
}

#[test]
fn ranges_and_counts() {
    assert_eq!(count(512), 1);
    assert_eq!(count(PART), 1);
    assert_eq!(count(PART + 512), 2);
    assert_eq!(count(MAX_LENGTH), 8192);
    assert_eq!(range(PART + 512, 1), Some((PART, PART + 512)));
    assert_eq!(range(PART + 512, 2), None);
}

/// Parts of 64 KiB, so the tests hold little.
const P: u64 = 64 << 10;

#[test]
fn parts_of_an_image_and_its_fetch() {
    let len = 2 * P + 4096;
    let record = Parts::of_with_part(pattern(len), P).unwrap();
    // Not a record: its parts are not PART.
    assert!(!record.check());
    assert_eq!(record.parts.len(), 3);
    // The parts are the SHA-256 of each range.
    let mut all = Vec::new();
    pattern(len).read_to_end(&mut all).unwrap();
    let want: [u8; 32] = ring::digest::digest(&SHA256, &all[P as usize..2 * P as usize])
        .as_ref()
        .try_into()
        .unwrap();
    assert_eq!(record.parts[1], want);
    assert_eq!(
        *record.id.bytes(),
        <[u8; 32]>::try_from(ring::digest::digest(&SHA256, &all).as_ref()).unwrap()
    );
    assert_eq!(fetch(&record, &all[..]), Ok(()));
}

#[test]
fn what_a_fetch_refuses_and_a_rewind() {
    let len = 2 * P + 4096;
    let mut all = Vec::new();
    pattern(len).read_to_end(&mut all).unwrap();
    let record = Parts::of_with_part(&all[..], P).unwrap();

    // A byte changed in part 1: refused as that part, as it ends.
    let mut bad = all.clone();
    bad[P as usize + 7] ^= 1;
    assert_eq!(fetch(&record, &bad[..]), Err(Refused::Part(1)));
    // Short, long.
    assert_eq!(fetch(&record, &all[..all.len() - 1]), Err(Refused::Short));
    let mut long = all.clone();
    long.push(0);
    assert_eq!(fetch(&record, &long[..]), Err(Refused::Layout));
    // Parts that match but add up to other bytes than the id.
    let mut lying = record.clone();
    lying.id = crate::ImageId::from_digest([9; 32]);
    assert_eq!(fetch(&lying, &all[..]), Err(Refused::Checksum));

    // The bad part read again, right this time.
    let mut f = Fetch::new(&record);
    f.next(&all[..P as usize]).unwrap();
    assert_eq!(
        f.next(&bad[P as usize..2 * P as usize]),
        Err(Refused::Part(1))
    );
    assert_eq!(f.part(), 1);
    // Nothing goes on until the part is read again.
    assert_eq!(f.next(&all[2 * P as usize..]), Err(Refused::Layout));
    f.rewind();
    assert_eq!(f.at(), P);
    f.next(&all[P as usize..]).unwrap();
    assert_eq!(f.finish(), Ok(()));
}

/// A multi-GiB image, as the design's test plan asks: computed, then
/// fetched, with memory bounded by the read buffer. Run in release:
/// `cargo test --release -- --ignored`.
#[test]
#[ignore = "4 GiB of SHA-256 twice; CI runs it in release"]
fn a_four_gib_image() {
    let len = 4 << 30;
    let record = Parts::of(pattern(len)).unwrap();
    assert!(record.check());
    assert_eq!(record.parts.len(), 16);
    assert_eq!(fetch(&record, pattern(len)), Ok(()));
}

#[test]
fn a_record_as_text() {
    let record = Parts {
        id: crate::ImageId::from_digest([1; 32]),
        length: PART + 512,
        part: PART,
        parts: vec![[2; 32], [3; 32]],
    };
    let text = record.to_text();
    assert!(text.starts_with("id 0101"), "{text}");
    assert_eq!(Parts::from_text(&text), Some(record.clone()));
    // A part too few, another part size, no last newline, an extra line.
    let short = text.rsplitn(3, '\n').nth(2).unwrap().to_owned() + "\n";
    assert_eq!(Parts::from_text(&short), None);
    assert_eq!(
        Parts::from_text(&text.replace("part 268435456", "part 4096")),
        None
    );
    assert_eq!(Parts::from_text(text.trim_end()), None);
    assert_eq!(Parts::from_text(&(text + "x\n")), None);
}
