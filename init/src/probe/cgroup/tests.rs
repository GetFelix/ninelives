use super::{
    CGROUP_MOVED, CGROUP_NO_LAUNCHER, CGROUP_PLACE, CGROUP_UNREADABLE, group_of_run, path_of, pids,
    tries,
};

#[test]
fn cgroup_procs_lists_one_pid_a_line() {
    assert_eq!(pids("42\n7\n"), [42, 7]);
    assert_eq!(pids(""), Vec::<u32>::new());
    assert_eq!(pids("x\n5\n"), [5]);
}

#[test]
fn the_path_is_the_one_v2_line() {
    assert_eq!(
        path_of("0::/ninelives/system/probe-cgroup/run\n"),
        Some("ninelives/system/probe-cgroup/run")
    );
    assert_eq!(path_of("0::/\n"), Some(""));
    assert_eq!(path_of("1:name=systemd:/x\n"), None);
    assert_eq!(path_of("0::/a\n0::/b\n"), None);
    assert_eq!(path_of(""), None);
}

#[test]
fn only_a_services_run_has_a_group() {
    assert_eq!(
        group_of_run("ninelives/system/probe-cgroup/run"),
        Some("ninelives/system/probe-cgroup")
    );
    assert_eq!(
        group_of_run("ninelives/felixd/run"),
        Some("ninelives/felixd")
    );
    assert_eq!(group_of_run("ninelives/system/probe-cgroup/launcher"), None);
    assert_eq!(group_of_run("other/x/run"), None);
    assert_eq!(group_of_run("run"), None);
}

#[test]
fn it_tries_the_three_groups_and_its_launcher_into_run() {
    let t = tries("ninelives/system/probe-cgroup", "probe-deaf", Some(42));
    let files: Vec<(&str, &str)> = t
        .iter()
        .map(|t| (t.file.as_str(), t.pid.as_str()))
        .collect();
    assert_eq!(
        files,
        [
            (
                "/sys/fs/cgroup/ninelives/system/probe-cgroup/cgroup.procs",
                "0"
            ),
            (
                "/sys/fs/cgroup/ninelives/system/probe-cgroup/launcher/cgroup.procs",
                "0"
            ),
            (
                "/sys/fs/cgroup/ninelives/system/probe-deaf/run/cgroup.procs",
                "0"
            ),
            (
                "/sys/fs/cgroup/ninelives/system/probe-cgroup/run/cgroup.procs",
                "42"
            ),
        ]
    );
}

#[test]
fn without_a_launcher_it_tries_only_its_own_moves() {
    let t = tries("ninelives/system/probe-cgroup", "felix-broker", None);
    assert_eq!(t.len(), 3);
    assert_eq!(
        t.get(2).map(|t| t.file.as_str()),
        Some("/sys/fs/cgroup/ninelives/felix/broker/run/cgroup.procs")
    );
}

#[test]
fn failures_are_distinct_bits() {
    let bits = [
        CGROUP_MOVED,
        CGROUP_PLACE,
        CGROUP_NO_LAUNCHER,
        CGROUP_UNREADABLE,
    ];
    for (i, a) in bits.iter().enumerate() {
        assert_eq!(a.count_ones(), 1);
        for b in bits.iter().skip(i + 1) {
            assert_eq!(a & b, 0);
        }
    }
    assert!(bits.iter().fold(0, |a, b| a | b) < 256);
}
