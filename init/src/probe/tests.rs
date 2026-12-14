use std::ffi::OsString;

use super::{Probe, parse, status_problems};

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
fn creds_takes_a_uid_and_a_gid_that_are_not_root() {
    assert_eq!(
        parse(&args(&["creds", "1904", "1905"])),
        Some(Probe::Creds {
            uid: 1904,
            gid: 1905
        })
    );
    for bad in [
        &["creds", "0", "1904"][..],
        &["creds", "1904", "0"],
        &["creds", "1904"],
        &["creds", "-1", "1904"],
        &["creds", "1904", "+5"],
        &["creds", "1904", "1904", "x"],
    ] {
        assert_eq!(parse(&args(bad)), None, "{bad:?}");
    }
}

/// A probe service's /proc/self/status, trimmed to the fields that matter.
const GOOD: &str = "Name:\tinit\nUid:\t1904\t1904\t1904\t1904\nGid:\t1904\t1904\t1904\t1904\n\
FDSize:\t64\nGroups:\t\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\n\
CapEff:\t0000000000000000\nCapBnd:\t0000000000000000\nCapAmb:\t0000000000000000\n\
NoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t1\n";

#[test]
fn a_dropped_service_has_no_problems() {
    assert_eq!(status_problems(GOOD, 1904, 1904), 0);
}

#[test]
fn each_wrong_field_sets_its_bit() {
    use super::{CREDS_CAPABILITIES, CREDS_IDS, CREDS_NO_NEW_PRIVS};
    let cases = [
        (
            "Uid:\t1904\t1904\t1904\t1904",
            "Uid:\t1904\t0\t1904\t1904",
            CREDS_IDS,
        ),
        (
            "Gid:\t1904\t1904\t1904\t1904",
            "Gid:\t1904\t1904\t1904",
            CREDS_IDS,
        ),
        ("Groups:\t\n", "Groups:\t0\n", CREDS_IDS),
        (
            "CapBnd:\t0000000000000000",
            "CapBnd:\t0000000000000400",
            CREDS_CAPABILITIES,
        ),
        ("CapAmb:\t0000000000000000\n", "", CREDS_CAPABILITIES),
        ("NoNewPrivs:\t1", "NoNewPrivs:\t0", CREDS_NO_NEW_PRIVS),
        ("Seccomp:\t2\n", "Seccomp:\t0\n", CREDS_NO_NEW_PRIVS),
    ];
    for (from, to, bit) in cases {
        let status = GOOD.replacen(from, to, 1);
        assert_ne!(status, GOOD, "{from}");
        assert_eq!(status_problems(&status, 1904, 1904), bit, "{to}");
    }
    assert_eq!(status_problems(GOOD, 1905, 1904), CREDS_IDS);
    assert_eq!(status_problems("", 1904, 1904), 7);
}

#[test]
fn creds_failures_are_distinct_bits() {
    use super::{
        CREDS_CAPABILITIES, CREDS_IDS, CREDS_NO_NEW_PRIVS, CREDS_SECUREBITS, CREDS_SEES_PID1,
        CREDS_SETUID, CREDS_UNREADABLE,
    };
    let all = [
        CREDS_IDS,
        CREDS_CAPABILITIES,
        CREDS_NO_NEW_PRIVS,
        CREDS_SECUREBITS,
        CREDS_SEES_PID1,
        CREDS_SETUID,
        CREDS_UNREADABLE,
    ];
    assert_eq!(all.iter().fold(0, |a, b| a | b), 127);
    assert!(all.iter().all(|b| b.count_ones() == 1));
}

#[test]
fn anything_else_is_a_usage_error() {
    assert_eq!(parse(&args(&[])), None);
    assert_eq!(parse(&args(&["crash"])), None);
    assert_eq!(parse(&args(&["Deaf"])), None);
}
