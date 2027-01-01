use std::ffi::OsString;

use super::{
    NET_ADMIN, Opened, Probe, SYSCTL_CAPABILITY, SYSCTL_NET_NOT_EROFS, SYSCTL_NO_NET,
    SYSCTL_OPENED, SYSCTL_OTHER_ERROR, SYSCTL_UNREADABLE, effective, in_run_leaf,
    launcher_oom_problem, lingering, mounts, parse, root_writable, stat_state_ppid,
    status_problems, sysctl_problem,
};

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
        CREDS_CAPABILITIES, CREDS_IDS, CREDS_NO_NEW_PRIVS, CREDS_OOM, CREDS_SECUREBITS,
        CREDS_SEES_PID1, CREDS_SETUID, CREDS_UNREADABLE,
    };
    let all = [
        CREDS_IDS,
        CREDS_CAPABILITIES,
        CREDS_NO_NEW_PRIVS,
        CREDS_SECUREBITS,
        CREDS_SEES_PID1,
        CREDS_SETUID,
        CREDS_UNREADABLE,
        CREDS_OOM,
    ];
    assert_eq!(all.iter().fold(0, |a, b| a | b), 255);
    assert!(all.iter().all(|b| b.count_ones() == 1));
}

#[test]
fn anything_else_is_a_usage_error() {
    assert_eq!(parse(&args(&[])), None);
    assert_eq!(parse(&args(&["crash"])), None);
    assert_eq!(parse(&args(&["Deaf"])), None);
}

#[test]
fn inspect_accepts_only_optional_strict_cpu_flag() {
    assert_eq!(
        parse(&args(&["inspect"])),
        Some(Probe::Inspect { strict_cpu: false })
    );
    assert_eq!(
        parse(&args(&["inspect", "--strict-cpu"])),
        Some(Probe::Inspect { strict_cpu: true })
    );
    assert_eq!(parse(&args(&["inspect", "/"])), None);
    assert_eq!(parse(&args(&["inspect", "--strict-cpu", "extra"])), None);
}

#[test]
fn inspect_failures_are_distinct_bits() {
    use super::{
        INSPECT_KERNEL, INSPECT_LAUNCHER_OOM, INSPECT_NO_LAUNCHERS, INSPECT_PROC_SYS,
        INSPECT_PROCESS, INSPECT_UNREADABLE, INSPECT_WRITABLE, INSPECT_ZOMBIE,
    };
    let all = [
        INSPECT_WRITABLE,
        INSPECT_ZOMBIE,
        INSPECT_LAUNCHER_OOM,
        INSPECT_PROC_SYS,
        INSPECT_KERNEL,
        INSPECT_NO_LAUNCHERS,
        INSPECT_UNREADABLE,
        INSPECT_PROCESS,
    ];
    assert_eq!(all.iter().fold(0, |a, b| a | b), 255);
    assert!(all.iter().all(|b| b.count_ones() == 1));
}

#[test]
fn orphans_takes_a_count_from_1_to_the_most() {
    assert_eq!(
        parse(&args(&["orphans", "1000"])),
        Some(Probe::Orphans(1000))
    );
    assert_eq!(parse(&args(&["orphans", "1"])), Some(Probe::Orphans(1)));
    assert_eq!(
        parse(&args(&["orphans", "100000"])),
        Some(Probe::Orphans(super::ORPHANS_MAX))
    );
    for bad in ["0", "100001", "", "+5", "-1", "1 0", "ten", "99999999999"] {
        assert_eq!(parse(&args(&["orphans", bad])), None, "{bad:?}");
    }
    assert_eq!(parse(&args(&["orphans"])), None);
    assert_eq!(parse(&args(&["orphans", "5", "5"])), None);
}

#[test]
fn orphans_failures_are_distinct_bits() {
    use super::{ORPHANS_FORK, ORPHANS_LEFT, ORPHANS_UNREADABLE, ORPHANS_ZOMBIE};
    let all = [
        ORPHANS_FORK,
        ORPHANS_ZOMBIE,
        ORPHANS_LEFT,
        ORPHANS_UNREADABLE,
    ];
    assert_eq!(all.iter().fold(0, |a, b| a | b), 15);
    assert!(all.iter().all(|b| b.count_ones() == 1));
}

#[test]
fn stat_fields_come_after_the_last_parenthesis() {
    assert_eq!(stat_state_ppid("42 (init) S 1 42 42 0"), Some(('S', 1)));
    assert_eq!(stat_state_ppid("43 (a) Z (b) R 7 1"), Some(('R', 7)));
    assert_eq!(stat_state_ppid("44 (x) Z 1"), Some(('Z', 1)));
    assert_eq!(stat_state_ppid("45 (x)"), None);
    assert_eq!(stat_state_ppid("no parenthesis S 1"), None);
    assert_eq!(stat_state_ppid("46 (x) S notapid"), None);
}

const MOUNTINFO: &str = "\
22 1 254:0 / / ro,relatime shared:1 - erofs /dev/dm-0 ro
23 22 0:21 / /proc rw,nosuid,nodev,noexec shared:2 - proc proc rw,hidepid=invisible,gid=902
24 23 0:21 /sys /proc/sys ro,nosuid,nodev,noexec shared:3 - proc proc rw
25 22 0:22 / /sys rw,nosuid shared:4 - sysfs sysfs rw
26 25 0:23 / /sys/fs/cgroup rw shared:5 - cgroup2 cgroup2 rw
27 22 0:5 / /dev rw,nosuid shared:6 - devtmpfs devtmpfs rw
28 22 0:24 / /run rw,nosuid,nodev,noexec shared:7 - tmpfs tmpfs rw
29 22 254:1 / /var/lib/ninelives rw,nosuid,nodev,noexec shared:8 - ext4 /dev/vda3 rw
30 22 0:25 / /a\\040b rw shared:9 - tmpfs tmpfs rw
31 22 0:26 / /processes rw shared:10 - tmpfs tmpfs rw
";

#[test]
fn writable_mounts_leave_out_proc_sys_and_dev() {
    let (writable, proc_sys_ro) = mounts(MOUNTINFO);
    assert_eq!(
        writable,
        ["/a b", "/processes", "/run", "/var/lib/ninelives"]
    );
    assert!(proc_sys_ro);
}

#[test]
fn proc_sys_read_write_or_missing_is_caught() {
    let rw = MOUNTINFO.replace("/proc/sys ro,", "/proc/sys rw,");
    assert!(!mounts(&rw).1);
    let missing: String = MOUNTINFO
        .lines()
        .filter(|l| !l.contains("/proc/sys"))
        .map(|l| format!("{l}\n"))
        .collect();
    assert!(!mounts(&missing).1);
}

/// A read that lands between a launcher's two writes around a `clone3` shows
/// the service's score, and is no problem once the launcher is back at -1000
/// or gone.
#[test]
fn a_launchers_score_counts_only_once_it_stays() {
    let problem = |answers: Vec<std::io::Result<String>>| {
        let (reads, waits) = (answers.len(), std::cell::Cell::new(0));
        let mut answers = answers.into_iter();
        let got = launcher_oom_problem(
            reads,
            || answers.next().expect("a read too many"),
            || waits.set(waits.get() + 1),
        );
        (got, waits.get())
    };
    let score = |v: &str| Ok(format!("{v}\n"));
    let errno = |e: rustix::io::Errno| Err(e.into());
    assert_eq!(problem(vec![score("-1000")]), (None, 0));
    assert_eq!(
        problem(vec![score("500"), score("-1000"), score("500")]),
        (None, 1)
    );
    for gone in [rustix::io::Errno::NOENT, rustix::io::Errno::SRCH] {
        assert_eq!(problem(vec![score("500"), errno(gone)]), (None, 1));
    }
    let (stays, waits) = problem(vec![score("0"), score("0"), score("0")]);
    assert!(stays.is_some_and(|p| p.contains('0')));
    assert_eq!(waits, 2);
    assert!(problem(vec![errno(rustix::io::Errno::ACCESS)]).0.is_some());
}

#[test]
fn a_zombie_counts_only_once_it_lasts() {
    let samples = vec![
        (0, vec![5]),
        (10, vec![5, 6]),
        (60, vec![6]),
        (99, vec![5]),
        (115, vec![6]),
        (200, vec![]),
    ];
    assert_eq!(lingering(&samples), vec![6]);
    assert!(lingering(&[]).is_empty());
    assert!(lingering(&[(0, vec![9]), (150, vec![])]).is_empty());
}

#[test]
fn root_owned_writable_means_group_or_others() {
    assert!(root_writable(0, 0o664, false, false));
    assert!(root_writable(0, 0o646, false, false));
    assert!(root_writable(0, 0o775, false, true));
    assert!(!root_writable(0, 0o644, false, false));
    assert!(!root_writable(0, 0o755, false, true));
    assert!(!root_writable(0, 0o777, true, false));
    assert!(!root_writable(1000, 0o666, false, false));
}

#[test]
fn a_sticky_directory_is_not_root_writable_but_a_sticky_file_is() {
    // `/tmp`'s root: any uid adds entries, none removes another's.
    assert!(!root_writable(0, 0o1777, false, true));
    assert!(!root_writable(0, 0o1770, false, true));
    // The sticky bit means nothing on a file.
    assert!(root_writable(0, 0o1666, false, false));
}

#[test]
fn a_service_is_told_from_a_launcher_by_its_cgroup_leaf() {
    assert!(in_run_leaf("0::/ninelives/probe-deaf/run\n"));
    assert!(in_run_leaf("0::/run\n"));
    assert!(!in_run_leaf("0::/ninelives/probe-deaf/launcher\n"));
    // A service named `run` still has its leaves under its own name.
    assert!(!in_run_leaf("0::/ninelives/run/launcher\n"));
    assert!(!in_run_leaf("0::/ninelives/probe-run\n"));
    // A zombie's file is empty; a v1 line is not the unified hierarchy.
    assert!(!in_run_leaf(""));
    assert!(!in_run_leaf("1:name=systemd:/a/run\n"));
}

#[test]
fn sysctl_takes_no_argument() {
    assert_eq!(parse(&args(&["sysctl"])), Some(Probe::Sysctl));
    assert_eq!(parse(&args(&["sysctl", "net"])), None);
    // The network stand-in is gone: the test image runs the real service.
    assert_eq!(parse(&args(&["net"])), None);
}

#[test]
fn env_takes_name_value_pairs() {
    assert_eq!(parse(&args(&["env"])), Some(Probe::Env(vec![])));
    assert_eq!(
        parse(&args(&["env", "A=1", "B=two words"])),
        Some(Probe::Env(vec![
            ("A".to_owned(), "1".to_owned()),
            ("B".to_owned(), "two words".to_owned()),
        ]))
    );
    assert_eq!(parse(&args(&["env", "A"])), None);
}

#[test]
fn cgroup_takes_one_service_name() {
    assert_eq!(
        parse(&args(&["cgroup", "probe-deaf"])),
        Some(Probe::Cgroup("probe-deaf".to_owned()))
    );
    assert_eq!(parse(&args(&["cgroup"])), None);
    assert_eq!(parse(&args(&["cgroup", "a", "b"])), None);
    assert_eq!(parse(&args(&["cgroup", "../x"])), None);
    assert_eq!(parse(&args(&["cgroup", "Deaf"])), None);
}

#[test]
fn escalate_takes_one_service_name() {
    assert_eq!(
        parse(&args(&["escalate", "probe-deaf"])),
        Some(Probe::Escalate("probe-deaf".to_owned()))
    );
    assert_eq!(parse(&args(&["escalate"])), None);
    assert_eq!(parse(&args(&["escalate", "a", "b"])), None);
    assert_eq!(parse(&args(&["escalate", "../x"])), None);
}

#[test]
fn links_takes_nothing() {
    assert_eq!(parse(&args(&["links"])), Some(Probe::Links));
    assert_eq!(parse(&args(&["links", "x"])), None);
}

#[test]
fn limits_takes_nothing() {
    assert_eq!(parse(&args(&["limits"])), Some(Probe::Limits));
    assert_eq!(parse(&args(&["limits", "x"])), None);
}

#[test]
fn limits_failures_are_distinct_bits() {
    let bits = [
        super::limits::LIMITS_ON_LAUNCHER,
        super::limits::LIMITS_ON_ITSELF,
        super::limits::LIMITS_THREAD,
        super::limits::LIMITS_QUOTA,
        super::limits::LIMITS_NO_LAUNCHER,
        super::limits::LIMITS_UNREADABLE,
    ];
    assert_eq!(bits.iter().fold(0, |a, b| a | b), 63);
    assert_eq!(bits.iter().map(|b| b.count_ones()).sum::<u32>(), 6);
}

#[test]
fn sysctl_failures_are_distinct_bits() {
    let bits = [
        SYSCTL_OPENED,
        SYSCTL_NET_NOT_EROFS,
        SYSCTL_OTHER_ERROR,
        SYSCTL_NO_NET,
        SYSCTL_CAPABILITY,
        SYSCTL_UNREADABLE,
    ];
    let all = bits.iter().fold(0, |acc, b| {
        assert_eq!(acc & b, 0, "{b} overlaps");
        assert_eq!(b.count_ones(), 1);
        acc | b
    });
    assert!(all < 128, "exit status room");
}

#[test]
fn any_sysctl_that_opens_for_writing_is_a_problem() {
    for net in [false, true] {
        for owner_write in [false, true] {
            assert_eq!(sysctl_problem(net, owner_write, Opened::Yes), SYSCTL_OPENED);
            assert_eq!(sysctl_problem(net, owner_write, Opened::ReadOnly), 0);
            assert_eq!(
                sysctl_problem(net, owner_write, Opened::Other(2)),
                SYSCTL_OTHER_ERROR
            );
        }
    }
}

/// `CAP_NET_ADMIN` gives the owner's access to a network sysctl, so its
/// permission check passes and only `EROFS` shows the mount refusing.
/// Elsewhere the probe is not uid 0, so `EACCES` comes first and is fine.
#[test]
fn eacces_counts_only_where_the_permission_check_cannot_pass() {
    assert_eq!(
        sysctl_problem(true, true, Opened::Denied),
        SYSCTL_NET_NOT_EROFS
    );
    assert_eq!(sysctl_problem(true, false, Opened::Denied), 0);
    assert_eq!(sysctl_problem(false, true, Opened::Denied), 0);
    assert_eq!(sysctl_problem(false, false, Opened::Denied), 0);
}

#[test]
fn effective_reads_capeff_as_hex() {
    let status = "Name:\tinit\nCapPrm:\t0000000000001000\nCapEff:\t0000000000001000\n";
    assert_eq!(effective(status), Some(NET_ADMIN));
    assert_eq!(effective("CapEff:\t0000000000000000\n"), Some(0));
    assert_eq!(effective("CapEff:\tzz\n"), None);
    assert_eq!(effective("CapPrm:\t0000000000001000\n"), None);
}

#[test]
fn secret_takes_nothing() {
    assert_eq!(parse(&args(&["secret"])), Some(Probe::Secret));
    assert_eq!(parse(&args(&["secret", "x"])), None);
}

#[test]
fn daemon_takes_nothing() {
    assert_eq!(parse(&args(&["daemon"])), Some(Probe::Daemon));
    assert_eq!(parse(&args(&["daemon", "x"])), None);
    assert_eq!(parse(&args(&["dump"])), Some(Probe::Dump));
    assert_eq!(parse(&args(&["dump", "x"])), None);
    assert_eq!(parse(&args(&["nosys"])), Some(Probe::Nosys));
    assert_eq!(parse(&args(&["nosys", "x"])), None);
    assert_eq!(parse(&args(&["trace"])), Some(Probe::Trace));
    assert_eq!(parse(&args(&["trace", "x"])), None);
    assert_eq!(parse(&args(&["fill", "8"])), Some(Probe::Fill(8)));
    assert_eq!(parse(&args(&["fill", "1024"])), Some(Probe::Fill(1024)));
    for bad in ["0", "1025", "+8", "8M", "", " 8"] {
        assert_eq!(parse(&args(&["fill", bad])), None, "{bad:?}");
    }
    assert_eq!(parse(&args(&["fill"])), None);
    assert_eq!(parse(&args(&["flood", "48"])), Some(Probe::Flood(48)));
    assert_eq!(parse(&args(&["flood", "1024"])), Some(Probe::Flood(1024)));
    for bad in ["0", "1025", "+8", "8M", "", " 8"] {
        assert_eq!(parse(&args(&["flood", bad])), None, "{bad:?}");
    }
    assert_eq!(parse(&args(&["flood"])), None);
    assert_eq!(parse(&args(&["writer"])), Some(Probe::Writer));
    assert_eq!(parse(&args(&["writer", "1"])), None);
}

#[test]
fn lan_takes_one_link_name() {
    assert_eq!(
        parse(&args(&["lan", "veth-nic"])),
        Some(Probe::Lan("veth-nic".into()))
    );
    for bad in [
        &["lan"][..],
        &["lan", ""],
        &["lan", "a/b"],
        &["lan", "sixteen-chars-xx"],
        &["lan", "a", "b"],
    ] {
        assert_eq!(parse(&args(bad)), None, "{bad:?}");
    }
}
