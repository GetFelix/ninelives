use std::ffi::OsString;

use super::*;
use crate::relay::{Exit, Reason};

fn args(a: &[&str]) -> Vec<OsString> {
    a.iter().map(OsString::from).collect()
}

#[test]
fn a_child_is_told_exactly_one_of_three_things() {
    assert_eq!(parse_child(&args(&["sleep"])), Some(Child::Sleep));
    assert_eq!(
        parse_child(&args(&["check", "2", "300002", "1959", "4242"])),
        Some(Child::Check {
            slot: 2,
            uid: 300_002,
            gid: 1959,
            sibling: 4242
        })
    );
    assert_eq!(
        parse_child(&args(&["empty", "0"])),
        Some(Child::Empty { slot: 0 })
    );
    for bad in [
        &[][..],
        &["sleep", "x"],
        &["check", "4", "1", "1", "9"],
        &["check", "0", "1", "1", "1"],
        &["check", "0", "-1", "1", "9"],
        &["empty", "4"],
        &["empty", ""],
        &["other"],
    ] {
        assert_eq!(parse_child(&args(bad)), None, "{bad:?}");
    }
}

#[test]
fn a_pidfd_names_its_pid_in_fdinfo() {
    let info = "pos:\t0\nflags:\t02000002\nmnt_id:\t15\nino:\t1059\nPid:\t4242\nNSpid:\t4242\n";
    assert_eq!(fdinfo_pid(info), Some(4242));
    assert_eq!(fdinfo_pid("Pid:\t-1\n"), None);
    assert_eq!(fdinfo_pid("pos:\t0\n"), None);
}

#[test]
fn the_slot_directory_is_where_the_boot_makes_it() {
    assert_eq!(
        slot_dir("/var/lib/ninelives", "probe-pool", 2),
        "/var/lib/ninelives/children/probe-pool/2"
    );
}

#[test]
fn every_failure_has_its_own_bit() {
    let pool = [
        POOL_FIRST,
        POOL_START,
        POOL_CHILD,
        POOL_REFUSE,
        POOL_RESET,
        POOL_SECOND,
        POOL_IO,
    ];
    let child = [
        CHILD_IDS,
        CHILD_CGROUP,
        CHILD_REACH,
        CHILD_NS,
        CHILD_LANDLOCK,
        CHILD_FD,
        CHILD_STATE,
    ];
    for bits in [&pool[..], &child[..]] {
        assert_eq!(
            bits.iter().fold(0, |a, b| a | b).count_ones() as usize,
            bits.len()
        );
        assert!(bits.iter().all(|b| b.count_ones() == 1 && *b < 128));
    }
}

#[test]
fn a_start_is_answered_past_an_earlier_childs_exit() {
    let exited = |slot| Reply::Exited {
        slot,
        exit: Exit::Code(0),
    };
    let up = |slot| Reply::Started {
        id: u64::from(slot),
        slot,
    };
    // Slot 0's child exits before slot 1's launcher answers, and slot 1's
    // before slot 2's.
    let mut replies = vec![
        (up(0), Some('a')),
        (exited(0), None),
        (up(1), Some('b')),
        (exited(1), None),
        (up(2), Some('c')),
    ]
    .into_iter();
    let mut early = Vec::new();
    for (slot, pidfd) in [(0, 'a'), (1, 'b'), (2, 'c')] {
        assert_eq!(
            started(u64::from(slot), slot, &mut early, || replies.next()),
            Ok(pidfd)
        );
    }
    assert_eq!(early, [exited(0), exited(1)]);
    // Nothing more, a refusal, another start's answer and a `started`
    // without its pidfd are not the answer.
    assert_eq!(
        started::<char>(3, 0, &mut early, || replies.next()),
        Err(None)
    );
    let refused = Reply::Refused {
        id: 1,
        reason: Reason::Setup,
        errno: 5,
    };
    for (reply, pidfd) in [(refused, None), (up(2), Some('d')), (up(1), None)] {
        let mut one = Some((reply.clone(), pidfd));
        assert_eq!(started(1, 1, &mut early, || one.take()), Err(Some(reply)));
    }
    assert_eq!(early.len(), 2);
}
