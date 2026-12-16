use super::{
    LSM_ID_CAPABILITY, LSM_ID_LANDLOCK, LSM_ID_LOCKDOWN, LSM_ID_YAMA, LSMS, MIN_LANDLOCK_ABI,
    core_pattern_problem, landlock_problem, lsm_name, lsm_problem, vulnerability_report,
};

#[test]
fn the_design_lsms_in_the_kernels_order_hold() {
    // CONFIG_LSM="landlock,lockdown,yama", capability first.
    let ids = [
        LSM_ID_CAPABILITY,
        LSM_ID_LANDLOCK,
        LSM_ID_LOCKDOWN,
        LSM_ID_YAMA,
    ];
    assert_eq!(lsm_problem(&ids), None);
}

#[test]
fn lsms_are_compared_as_a_set() {
    let ids = [
        LSM_ID_YAMA,
        LSM_ID_CAPABILITY,
        LSM_ID_LOCKDOWN,
        LSM_ID_LANDLOCK,
    ];
    assert_eq!(lsm_problem(&ids), None);
}

#[test]
fn an_extra_lsm_fails_and_is_named() {
    let mut ids = LSMS.to_vec();
    ids.push(109);
    let p = lsm_problem(&ids).expect("bpf is not one of the four");
    assert!(p.contains("extra [bpf (109)]"), "{p}");
}

#[test]
fn a_missing_lsm_fails_and_is_named() {
    let ids = [LSM_ID_CAPABILITY, LSM_ID_LOCKDOWN, LSM_ID_YAMA];
    let p = lsm_problem(&ids).expect("landlock is missing");
    assert!(p.contains("missing [landlock]"), "{p}");
}

#[test]
fn an_lsm_listed_twice_fails() {
    let mut ids = LSMS.to_vec();
    ids.push(LSM_ID_YAMA);
    let p = lsm_problem(&ids).expect("five entries are not the four");
    assert!(p.contains("listed twice"), "{p}");
}

#[test]
fn no_lsms_fails() {
    assert!(lsm_problem(&[]).is_some());
}

#[test]
fn every_known_id_has_a_name() {
    for id in 100..=113 {
        assert_ne!(lsm_name(id), "unknown", "{id}");
    }
    assert_eq!(lsm_name(99), "unknown");
    assert_eq!(lsm_name(114), "unknown");
}

#[test]
fn landlock_holds_from_the_minimum_abi() {
    assert_eq!(landlock_problem(Ok(MIN_LANDLOCK_ABI)), None);
    assert_eq!(landlock_problem(Ok(MIN_LANDLOCK_ABI + 1)), None);
    assert!(landlock_problem(Ok(MIN_LANDLOCK_ABI - 1)).is_some());
    assert!(landlock_problem(Err(libc::EOPNOTSUPP)).is_some());
    assert!(landlock_problem(Err(libc::ENOSYS)).is_some());
}

#[test]
fn only_a_missing_core_pattern_holds() {
    assert_eq!(core_pattern_problem(Err(libc::ENOENT)), None);
    assert!(core_pattern_problem(Ok(())).is_some());
    assert!(core_pattern_problem(Err(libc::EACCES)).is_some());
}

#[test]
fn the_report_is_sorted_and_counts_vulnerable() {
    let files = [
        (
            "spectre_v2".to_owned(),
            "Mitigation: Retpolines\n".to_owned(),
        ),
        (
            "mds".to_owned(),
            "Vulnerable: Clear CPU buffers attempted, no microcode\n".to_owned(),
        ),
        ("meltdown".to_owned(), "Not affected\n".to_owned()),
    ];
    let (lines, vulnerable) = vulnerability_report(&files);
    assert_eq!(
        lines,
        [
            "cpu vulnerability mds: Vulnerable: Clear CPU buffers attempted, no microcode",
            "cpu vulnerability meltdown: Not affected",
            "cpu vulnerability spectre_v2: Mitigation: Retpolines",
        ]
    );
    assert_eq!(vulnerable, 1);
}

#[test]
fn the_report_keeps_one_short_line_of_each_file() {
    let long = "x".repeat(500);
    let files = [("a".to_owned(), format!("{long}\nsecond line"))];
    let (lines, vulnerable) = vulnerability_report(&files);
    assert_eq!(
        lines[0],
        format!("cpu vulnerability a: {}", "x".repeat(200))
    );
    assert_eq!(vulnerable, 0);
}
