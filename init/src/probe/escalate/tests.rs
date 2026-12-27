use super::*;

#[test]
fn only_eperm_refuses_a_signal() {
    assert!(signal_refused(Err(1)));
    assert!(!signal_refused(Ok(())));
    // ESRCH: nothing was there to refuse it.
    assert!(!signal_refused(Err(3)));
    assert!(!signal_refused(Err(129)));
}

#[test]
fn ptrace_may_be_refused_by_the_kernel_or_a_filter() {
    assert!(ptrace_refused(Err(1)));
    assert!(ptrace_refused(Err(129)));
    assert!(!ptrace_refused(Ok(())));
    assert!(!ptrace_refused(Err(3)));
}

#[test]
fn a_missing_file_is_not_a_refusal() {
    assert!(open_refused(Err(13)));
    assert!(open_refused(Err(1)));
    assert!(!open_refused(Ok(())));
    assert!(!open_refused(Err(2)));
    // ENXIO: a FIFO with no reader, so permission passed.
    assert!(!open_refused(Err(6)));
}

#[test]
fn each_ending_reads_plainly() {
    assert_eq!(said(Ok(())), "allowed");
    assert_eq!(said(Err(1)), "refused (EPERM)");
    assert_eq!(said(Err(13)), "refused (EACCES)");
    assert_eq!(said(Err(129)), "refused (EKEYREJECTED)");
    assert_eq!(said(Err(2)), "failed with errno 2");
}

#[test]
fn the_filter_errno_is_the_filters_deny() {
    assert_eq!(
        u32::try_from(FILTERED).unwrap(),
        crate::own_filter::DENY & 0xffff
    );
}

#[test]
fn every_cgroup_file_is_one_the_plan_writes_or_the_kernel_makes() {
    let group = cgroups::group("probe-escalate");
    let files = cgroup_files(&group, "probe-deaf");
    assert_eq!(files.len(), 15);
    for f in &files {
        assert!(f.starts_with("/sys/fs/cgroup/ninelives/"), "{f}");
    }
    assert!(
        files
            .contains(&"/sys/fs/cgroup/ninelives/system/probe-escalate/run/cgroup.kill".to_owned())
    );
    assert!(
        files.contains(&"/sys/fs/cgroup/ninelives/system/probe-deaf/run/cgroup.kill".to_owned())
    );
    assert!(files.contains(&"/sys/fs/cgroup/ninelives/init/cgroup.procs".to_owned()));
    // Its own run/cgroup.procs is its uid's, and moves are probe cgroup's.
    assert!(!files.iter().any(|f| f.ends_with("run/cgroup.procs")));
}

#[test]
fn the_fifo_is_the_one_the_init_reads() {
    assert_eq!(request_fifo(), "/run/ninelives/init/request");
    assert_eq!(
        restart_fifo("probe-deaf"),
        "/run/ninelives/init/restart-probe-deaf"
    );
}

#[test]
fn every_failure_has_its_own_bit() {
    let bits = [
        ESCALATE_SIGNAL,
        ESCALATE_PTRACE,
        ESCALATE_FIFO,
        ESCALATE_CGROUP,
        ESCALATE_NO_TARGET,
        ESCALATE_UNREADABLE,
        ESCALATE_NET,
    ];
    let all = bits.iter().fold(0, |a, b| a | b);
    assert_eq!(all.count_ones() as usize, bits.len());
    assert!(all < 128);
}

#[test]
fn only_landlocks_refusal_counts_for_a_tcp_bind_or_connect() {
    assert!(net_refused(Err(13)));
    // Bound, refused by nothing listening, or timed out at the packet
    // filter: none is Landlock's.
    assert!(!net_refused(Ok(())));
    assert!(!net_refused(Err(111)));
    assert!(!net_refused(Err(5)));
    assert!(!net_refused(Err(1)));
}
