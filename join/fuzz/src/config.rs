//! The join config partition (docs/components/join.md, "The config
//! partition"; J9).

use std::cell::RefCell;

use ninelives_join::config::{self, MAGIC, MAX_BODY, PARTITION_SIZE, Source, VERSION};
use sha2::{Digest, Sha256};

use crate::peak;

/// The most the parser may hold at once. A body of 4096 bytes holds at most
/// 1024 records, whose list is under 32 KiB, and the config itself is small.
const MAX_PEAK: usize = 64 * 1024;

thread_local! {
    /// The partition, kept between runs: making 1 MiB each time would be most
    /// of a run. All zeros whenever no check is using it.
    static PARTITION: RefCell<Vec<u8>> = RefCell::new(vec![0; PARTITION_SIZE]);
}

/// Checks `data` twice: as the start of the partition, which reaches the
/// header, and as a body sealed with the right header and digest, which a
/// fuzzer could not guess. True if the sealed body was accepted.
///
/// # Panics
///
/// The parser panics, holds too much memory, or accepts bytes that are not
/// the one encoding of what it read.
pub fn check(data: &[u8]) -> bool {
    if data.len() <= PARTITION_SIZE {
        parse(data);
    }
    let sealed = seal(data);
    let accepted = sealed.len() <= PARTITION_SIZE && parse(&sealed);
    assert!(
        !accepted || (1..=MAX_BODY).contains(&data.len()),
        "a body of {} bytes was accepted",
        data.len()
    );
    accepted
}

/// The header, the body and the digest of both.
pub fn seal(body: &[u8]) -> Vec<u8> {
    let length = u32::try_from(body.len()).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(body.len() + 48);
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&VERSION.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(body);
    let digest = Sha256::digest(&out);
    out.extend_from_slice(digest.as_slice());
    out
}

/// Parses a partition that starts with `start` and is zero after it. True if
/// it holds a config.
fn parse(start: &[u8]) -> bool {
    PARTITION.with_borrow_mut(|partition| {
        partition[..start.len()].copy_from_slice(start);
        let (parsed, held) = peak(|| config::parse(partition));
        assert!(held <= MAX_PEAK, "parsing held {held} bytes");
        let accepted = match parsed {
            Ok(Source::Config(c)) => {
                let again = config::encode_unpadded(&c).expect("a parsed config encodes");
                assert!(
                    start.starts_with(&again) && start[again.len()..].iter().all(|&b| b == 0),
                    "the config does not encode to the bytes it was read from"
                );
                true
            }
            Ok(Source::Empty) => {
                assert!(start.iter().all(|&b| b == 0), "a config read as empty");
                false
            }
            Err(e) => {
                // The join logs it, so writing it must not fail either.
                let _ = e.to_string();
                false
            }
        };
        partition[..start.len()].fill(0);
        accepted
    })
}
