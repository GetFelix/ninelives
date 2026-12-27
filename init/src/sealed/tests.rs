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
    assert!(
        i.params
            .starts_with("259:3 0 32 B 4 meta_device:259:4 block_size:4096 ")
    );
    assert!(i.params.contains(" internal_hash:hmac(sha256):4142"));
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

#[test]
fn a_table_load_is_laid_out_as_dm_ioctl_h_says() {
    let k = keys();
    let t = crypt((253, 0), 16, &k.xts);
    let m = dm::message("nl-volumes", std::slice::from_ref(&t)).unwrap();
    assert_eq!(m.len(), dm::BUFFER);
    let u32_at = |at: usize| u32::from_ne_bytes(m[at..at + 4].try_into().unwrap());
    assert_eq!((u32_at(0), u32_at(4), u32_at(8)), (4, 0, 0));
    assert_eq!(u32_at(12) as usize, dm::BUFFER);
    assert_eq!(u32_at(16) as usize, dm::HEADER);
    assert_eq!(u32_at(20), 1);
    assert_eq!(&m[48..58], b"nl-volumes");
    assert_eq!(m[58], 0);
    let spec = &m[dm::HEADER..];
    assert_eq!(u64::from_ne_bytes(spec[0..8].try_into().unwrap()), 0);
    assert_eq!(u64::from_ne_bytes(spec[8..16].try_into().unwrap()), 16);
    let next = u32::from_ne_bytes(spec[20..24].try_into().unwrap()) as usize;
    assert_eq!(next % 8, 0);
    assert!(next >= 40 + t.params.len() + 1);
    assert_eq!(&spec[24..29], b"crypt");
    assert_eq!(&spec[40..40 + t.params.len()], t.params.as_bytes());
    assert_eq!(spec[40 + t.params.len()], 0);
    // A plain call has no targets.
    let plain = dm::message("nl-volumes", &[]).unwrap();
    assert_eq!(u32::from_ne_bytes(plain[20..24].try_into().unwrap()), 0);
    assert!(dm::message("", &[]).is_err());
    assert!(dm::message("a/b", &[]).is_err());
    assert!(dm::message(&"x".repeat(128), &[]).is_err());
    assert_eq!(dm::request(dm::TABLE_LOAD), 0xc138_fd09);
}

#[test]
fn an_answers_device_number_reads_as_the_kernel_encodes_it() {
    let mut answer = vec![0u8; dm::HEADER];
    // major 253, minor 2 (new_encode_dev).
    let raw: u64 = (253 << 8) | 2;
    answer[40..48].copy_from_slice(&raw.to_ne_bytes());
    assert_eq!(dm::dev(&answer), Some((253, 2)));
    let raw: u64 = (253 << 8) | 0x34 | (0x12 << 20);
    answer[40..48].copy_from_slice(&raw.to_ne_bytes());
    assert_eq!(dm::dev(&answer), Some((253, 0x1234)));
}
