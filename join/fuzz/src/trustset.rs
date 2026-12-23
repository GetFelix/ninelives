//! A trust root set (docs/components/trust-updater.md, "The signed set"),
//! which `nl-trust` reads from an inbox any renewal helper can write.

use ninelives_join::keys::SPKI_LEN;
use ninelives_join::trustset::{self, Ca, Unsigned};

use crate::peak;

/// Room for the parser's small values.
const SLACK: usize = 4 * 1024;
/// How many bytes the parser may hold for each byte of the set. An empty
/// record is 4 bytes in the set and 24 in the list of records, which may
/// have twice the room it needs; the roots it copies are no longer than the
/// set.
const PER_BYTE: usize = 14;

/// Parses `data` as a set. True if it was one.
///
/// # Panics
///
/// The parser panics, holds too much memory, or accepts bytes that are not
/// the one encoding of the set it read.
pub fn check(data: &[u8]) -> bool {
    let (parsed, held) = peak(|| trustset::parse(data));
    let bound = data.len() * PER_BYTE + SLACK;
    assert!(held <= bound, "parsing held {held} bytes, over {bound}");
    let set = match parsed {
        Ok(set) => set,
        Err(e) => {
            let _ = e.to_string();
            return false;
        }
    };
    let next: &[u8; SPKI_LEN] = set
        .next_signer
        .as_slice()
        .try_into()
        .expect("a parsed next signer is an SPKI");
    let roots = Ca::ALL.map(|ca| set.roots(ca));
    let mut again = trustset::encode(&Unsigned {
        issuer_name: &set.issuer_name,
        generation: set.generation,
        roots,
        next_signer: next,
    })
    .expect("a parsed set encodes");
    if let Some(sig) = set.signature() {
        again = trustset::with_signature(again, sig).expect("a signature encodes");
    }
    assert_eq!(again, data, "the set does not encode to its bytes");
    true
}
