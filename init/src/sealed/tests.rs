#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::*;

fn keys() -> Keys {
    let mut random = [0u8; PART_KEY];
    for (i, b) in random.iter_mut().enumerate() {
        *b = u8::try_from(i % 251).unwrap().wrapping_add(1);
    }
    Keys::from_random(&random)
}

#[test]
fn the_key_file_reads_back_and_nothing_else_does() {
    let k = keys();
    let bytes = k.encode();
    assert_eq!(bytes.len(), KEY_FILE_LEN);
    assert_eq!(Keys::decode(&bytes), Ok(k.clone()));
    assert_eq!(Keys::decode(&bytes[..bytes.len() - 1]), Err(BadKeys));
    let mut longer = bytes.clone();
    longer.push(0);
    assert_eq!(Keys::decode(&longer), Err(BadKeys));
    let mut magic = bytes.clone();
    magic[0] ^= 1;
    assert_eq!(Keys::decode(&magic), Err(BadKeys));
    // A file that a crash left with zeros in place of a key.
    let mut zeros = bytes.clone();
    zeros[KEY_MAGIC.len() + XTS_KEY..].fill(0);
    assert_eq!(Keys::decode(&zeros), Err(BadKeys));
    // Keys are never printed.
    assert_eq!(format!("{k:?}"), "Keys(..)");
}

#[test]
fn the_sums_partition_is_empty_sealed_or_not_ours() {
    assert_eq!(sums(&[0; 512]), Sums::Empty);
    let mut sb = [0u8; 512];
    sb[..8].copy_from_slice(INTEGRITY_MAGIC);
    assert_eq!(sums(&sb), Sums::Sealed);
    sb[0] = b'X';
    assert_eq!(sums(&sb), Sums::Other);
}

#[test]
fn the_superblock_gives_whole_blocks() {
    let mut sb = [0u8; 512];
    sb[..8].copy_from_slice(INTEGRITY_MAGIC);
    sb[16..24].copy_from_slice(&1_000_003u64.to_le_bytes());
    assert_eq!(provided(&sb), Some(1_000_000));
    sb[16..24].copy_from_slice(&7u64.to_le_bytes());
    assert_eq!(provided(&sb), None);
    sb[0] = 0;
    assert_eq!(provided(&sb), None);
}

#[test]
fn the_tables_say_what_0037_chose() {
    let k = keys();
    let i = integrity((259, 3), (259, 4), 8, &k.hmac);
    assert_eq!(i.kind, "integrity");
    assert!(i.params.starts_with("259:3 0 32 B 4 meta_device:259:4 block_size:4096 "));
    assert!(i.params.contains(" internal_hash:hmac(sha256):0102"));
    assert!(i.params.ends_with(" recalculate"));
    let c = crypt((253, 0), 1_000_000, &k.xts);
    assert_eq!(c.kind, "crypt");
    assert!(c.params.starts_with("aes-xts-plain64 0102"));
    assert!(c.params.ends_with(" 0 253:0 0 1 sector_size:4096"));
    assert_eq!(c.params.split(' ').nth(1).unwrap().len(), XTS_KEY * 2);
    // The keys never show in a debug print of a table.
    assert!(!format!("{c:?}").contains("0102"));
}

#[test]
fn what_is_sealed_stays_sealed_and_what_is_plain_stays_plain() {
    assert_eq!(plan(true, Sums::Empty, true), Plan::Seal);
    assert_eq!(plan(false, Sums::Empty, true), Plan::Plain);
    // Made plain before the image asked for it.
    assert_eq!(plan(true, Sums::Empty, false), Plan::Plain);
    // Sealed before, whatever the switch is now.
    for switch in [true, false] {
        assert_eq!(plan(switch, Sums::Sealed, false), Plan::Open);
        assert_eq!(plan(switch, Sums::Other, true), Plan::NotOurs);
    }
}
