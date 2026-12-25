#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

use std::path::PathBuf;

use super::*;

pub(crate) fn dir(name: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("nl-replicated-copy-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn writes_reads_and_zeros_stay_within_the_length() {
    let dir = dir("io");
    let length = 3 * REGION + 100;
    let copy = CopyFile::create(&dir.join("v.raw"), length).unwrap();
    assert!(CopyFile::create(&dir.join("v.raw"), length).is_err());
    copy.write(REGION - 2, &[1, 2, 3, 4]).unwrap();
    let mut back = [0u8; 4];
    copy.read(REGION - 2, &mut back).unwrap();
    assert_eq!(back, [1, 2, 3, 4]);
    copy.zero(REGION - 1, 2).unwrap();
    copy.read(REGION - 2, &mut back).unwrap();
    assert_eq!(back, [1, 0, 0, 4]);
    // Past the end, by a byte or by wrapping around.
    assert!(copy.write(length, &[1]).is_err());
    assert!(copy.write(u64::MAX, &[1, 2]).is_err());
    assert!(copy.zero(1, length).is_err());
    copy.zero(0, length).unwrap();
    copy.flush().unwrap();
    drop(copy);
    assert!(CopyFile::open(&dir.join("v.raw"), length + 1).is_err());
    assert_eq!(
        CopyFile::open(&dir.join("v.raw"), length).unwrap().length(),
        length
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn digests_are_per_region_and_stop_at_the_end() {
    let dir = dir("hash");
    let length = 2 * REGION + 10;
    let a = CopyFile::create(&dir.join("a.raw"), length).unwrap();
    let b = CopyFile::create(&dir.join("b.raw"), length).unwrap();
    assert_eq!(a.digests(0, 10).unwrap().len(), 3);
    assert_eq!(a.digests(0, 10).unwrap(), b.digests(0, 10).unwrap());
    b.write(2 * REGION + 9, &[1]).unwrap();
    let (da, db) = (a.digests(0, 3).unwrap(), b.digests(0, 3).unwrap());
    assert_eq!(da[..2], db[..2]);
    assert_ne!(da[2], db[2]);
    assert_eq!(a.digests(1, 1).unwrap(), vec![da[1]]);
    assert!(a.digests(3, 1).unwrap().is_empty());
    assert!(a.digests(u64::MAX, 2).unwrap().is_empty());
    std::fs::remove_dir_all(dir).unwrap();
}
