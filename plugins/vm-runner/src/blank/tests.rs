#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fs::File;
use std::os::unix::fs::FileExt as _;

use super::*;

fn volume(len: u64) -> (File, std::path::PathBuf) {
    let p = std::env::temp_dir().join(format!(
        "nl-runner-blank-{}-{len}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let f = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&p)
        .unwrap();
    f.set_len(len).unwrap();
    (f, p)
}

#[test]
fn one_byte_in_the_first_or_last_mib_is_not_blank() {
    let len = 8 << 20;
    let (f, p) = volume(len);
    assert!(is_blank(&f, len).unwrap());
    // A byte in the middle is not looked at.
    f.write_all_at(&[1], 4 << 20).unwrap();
    assert!(is_blank(&f, len).unwrap());
    f.write_all_at(&[1], SPAN - 1).unwrap();
    assert!(!is_blank(&f, len).unwrap());
    f.write_all_at(&[0], SPAN - 1).unwrap();
    f.write_all_at(&[1], len - SPAN).unwrap();
    assert!(!is_blank(&f, len).unwrap());
    std::fs::remove_file(p).unwrap();
}

#[test]
fn a_small_volume_is_read_whole_and_a_short_one_is_an_error() {
    let len = 1_500_000;
    let (f, p) = volume(len);
    assert!(is_blank(&f, len).unwrap());
    f.write_all_at(&[9], len - 1).unwrap();
    assert!(!is_blank(&f, len).unwrap());
    // Asked for more than the file holds.
    assert!(is_blank(&f, len + (4 << 20)).is_err());
    std::fs::remove_file(p).unwrap();
}
