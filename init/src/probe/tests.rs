use std::ffi::OsString;

use super::{Probe, parse};

fn args(words: &[&str]) -> Vec<OsString> {
    words.iter().map(OsString::from).collect()
}

#[test]
fn exit_takes_a_status_from_0_to_255() {
    assert_eq!(parse(&args(&["exit", "0"])), Some(Probe::Exit(0)));
    assert_eq!(parse(&args(&["exit", "3"])), Some(Probe::Exit(3)));
    assert_eq!(parse(&args(&["exit", "255"])), Some(Probe::Exit(255)));
}

#[test]
fn exit_refuses_anything_but_digits_in_range() {
    for bad in ["", "256", "-1", "+1", " 1", "1 ", "x", "0x1"] {
        assert_eq!(parse(&args(&["exit", bad])), None, "{bad:?}");
    }
    assert_eq!(parse(&args(&["exit"])), None);
    assert_eq!(parse(&args(&["exit", "1", "2"])), None);
}

#[test]
fn deaf_takes_no_argument() {
    assert_eq!(parse(&args(&["deaf"])), Some(Probe::Deaf));
    assert_eq!(parse(&args(&["deaf", "1"])), None);
}

#[test]
fn fs_takes_no_argument() {
    assert_eq!(parse(&args(&["fs"])), Some(Probe::Fs));
    assert_eq!(parse(&args(&["fs", "/"])), None);
}

#[test]
fn fs_failures_are_distinct_bits() {
    use super::{FS_DATA_EXEC, FS_DATA_LOADER, FS_NO_COPY, FS_ROOT_WRITABLE};
    let all = [FS_ROOT_WRITABLE, FS_DATA_EXEC, FS_DATA_LOADER, FS_NO_COPY];
    assert_eq!(all.iter().fold(0, |a, b| a | b), 15);
    assert!(all.iter().all(|b| b.count_ones() == 1));
}

#[test]
fn anything_else_is_a_usage_error() {
    assert_eq!(parse(&args(&[])), None);
    assert_eq!(parse(&args(&["crash"])), None);
    assert_eq!(parse(&args(&["Deaf"])), None);
}
