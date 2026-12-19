use super::*;
use crate::entry::AlertKind;
use crate::testutil::{self, NOW};

fn alert(n: u8) -> Entry {
    Entry::Alert {
        kind: AlertKind::WrongSecret,
        subject: vec![n],
        time: NOW,
    }
}

/// A log of `n` entries and the offset each ends at.
fn log_of(n: u8) -> (Vec<u8>, Vec<usize>, Vec<Hash>) {
    let mut out = Vec::new();
    let mut ends = Vec::new();
    let mut hashes = Vec::new();
    let mut last = GENESIS;
    for i in 0..n {
        let entry = if i == 0 { testutil::start() } else { alert(i) };
        let (bytes, hash) = bytes(&last, &entry).unwrap();
        out.extend_from_slice(&bytes);
        ends.push(out.len());
        hashes.push(hash);
        last = hash;
    }
    (out, ends, hashes)
}

#[test]
fn a_log_reads_back_with_its_chain() {
    let (bytes, ends, hashes) = log_of(4);
    let log = read(&bytes).unwrap();
    assert_eq!(log.entries.len(), 4);
    assert_eq!(log.entries[0].0, testutil::start());
    assert_eq!(log.entries[3].0, alert(3));
    let read_hashes: Vec<Hash> = log.entries.iter().map(|(_, h)| *h).collect();
    assert_eq!(read_hashes, hashes);
    assert_eq!(log.end, *ends.last().unwrap());
    assert_eq!(log.last, hashes[3]);
    assert!(!log.torn);
}

#[test]
fn the_first_entry_chains_from_zero_and_the_hash_covers_the_length() {
    let (bytes, ends, hashes) = log_of(1);
    let frame = &bytes[..ends[0] - 32];
    assert_eq!(seal(&[0; 32], frame), hashes[0]);
    assert_eq!(&bytes[ends[0] - 32..ends[0]], &hashes[0]);
    let body_len = u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize;
    assert_eq!(body_len, frame.len() - 4);
}

#[test]
fn an_empty_log_reads_as_nothing() {
    let log = read(&[]).unwrap();
    assert!(log.entries.is_empty());
    assert_eq!((log.end, log.last, log.torn), (0, GENESIS, false));
}

#[test]
fn every_strict_prefix_of_the_last_entry_is_torn() {
    let (bytes, ends, hashes) = log_of(3);
    for cut in ends[1] + 1..ends[2] {
        let log = read(&bytes[..cut]).unwrap();
        assert!(log.torn, "{cut}");
        assert_eq!(log.entries.len(), 2, "{cut}");
        assert_eq!(log.end, ends[1]);
        assert_eq!(log.last, hashes[1]);
    }
}

#[test]
fn a_changed_byte_anywhere_is_corruption_not_a_tear() {
    let (bytes, ends, _) = log_of(3);
    for at in 0..bytes.len() {
        let mut bad = bytes.clone();
        bad[at] ^= 0x01;
        match read(&bad) {
            Err(_) => {}
            // A flipped bit in a length can make an entry run past the end,
            // which reads as torn. The entry at fault is never read as
            // whole: the tear starts at or before it (and the registry keeps
            // the torn bytes, so nothing is lost).
            Ok(log) => assert!(log.torn && log.end <= at, "byte {at}"),
        }
    }
    // Anywhere but a length, it is never taken for a tear.
    for (start, end) in [(0, ends[0]), (ends[0], ends[1]), (ends[1], ends[2])] {
        for at in start + 4..end {
            let mut bad = bytes.clone();
            bad[at] ^= 0x01;
            assert!(read(&bad).is_err(), "byte {at}");
        }
    }
}

#[test]
fn entries_swapped_or_dropped_do_not_chain() {
    let (bytes, ends, _) = log_of(3);
    let mut dropped = bytes[..ends[0]].to_vec();
    dropped.extend_from_slice(&bytes[ends[1]..]);
    assert_eq!(read(&dropped), Err(Corrupt::Hash(ends[0])));
}

#[test]
fn a_bad_length_is_corruption() {
    let (bytes, ends, _) = log_of(1);
    for length in [0u32, (MAX_BODY + 1) as u32, u32::MAX] {
        let mut bad = bytes.clone();
        bad.extend_from_slice(&length.to_be_bytes());
        bad.extend_from_slice(&[0; 40]);
        assert_eq!(read(&bad), Err(Corrupt::Length(ends[0])), "{length}");
    }
}

#[test]
fn a_sealed_frame_that_is_not_an_entry_is_corruption() {
    let (mut bytes, ends, hashes) = log_of(1);
    let mut frame = 3u32.to_be_bytes().to_vec();
    frame.extend_from_slice(&[0, 1, 0]);
    let hash = seal(&hashes[0], &frame);
    bytes.extend_from_slice(&frame);
    bytes.extend_from_slice(&hash);
    assert!(matches!(read(&bytes), Err(Corrupt::Entry(at, _)) if at == ends[0]));
}
