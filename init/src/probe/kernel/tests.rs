use super::{
    LSM_ID_CAPABILITY, LSM_ID_LANDLOCK, LSM_ID_LOCKDOWN, LSM_ID_YAMA, LSMS, MIN_LANDLOCK_ABI,
    REVIEWED_CONFIG, REVIEWED_SYSCTLS, config_problem, core_pattern_problem, crc32, gzip_trailer,
    landlock_problem, lsm_name, lsm_problem, root_only, sysctl_list, sysctl_value_problem,
    vulnerability_report,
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

/// `printf 'CONFIG_A=y\n' | gzip -n -9`, as the kernel writes config.gz.
const GZ: [u8; 31] = [
    0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x03, 0x73, 0xf6, 0xf7, 0x73, 0xf3, 0x74,
    0x8f, 0x77, 0xb4, 0xad, 0xe4, 0x02, 0x00, 0x8e, 0xb1, 0x80, 0xda, 0x0b, 0x00, 0x00, 0x00,
];

#[test]
fn crc32_is_zlibs() {
    assert_eq!(crc32(b""), 0);
    assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
}

#[test]
fn the_trailer_holds_the_texts_crc_and_length() {
    assert_eq!(gzip_trailer(&GZ), Ok((crc32(b"CONFIG_A=y\n"), 11)));
}

#[test]
fn a_config_gz_of_the_reviewed_config_passes() {
    assert_eq!(config_problem(&GZ, b"CONFIG_A=y\n"), None);
}

#[test]
fn another_config_fails_and_names_both() {
    let p = config_problem(&GZ, b"CONFIG_A=n\n").unwrap_or_default();
    assert!(
        p.contains(&format!("crc32 {:08x}, 11 bytes", crc32(b"CONFIG_A=y\n"))),
        "{p}"
    );
    assert!(p.contains(REVIEWED_CONFIG), "{p}");
    // The same text with one more line is longer, whatever its CRC.
    assert!(config_problem(&GZ, b"CONFIG_A=y\nCONFIG_B=y\n").is_some());
}

#[test]
fn what_is_not_gzip_fails() {
    assert!(config_problem(b"", b"").is_some_and(|p| p.contains("too short")));
    let mut not = GZ;
    not[0] = 0;
    assert!(config_problem(&not, b"CONFIG_A=y\n").is_some_and(|p| p.contains("header")));
}

#[test]
fn a_sysctl_list_gives_each_path_under_proc_sys() {
    let list = sysctl_list("fs.suid_dumpable = 0\nkernel.yama.ptrace_scope = 3\n").unwrap();
    assert_eq!(
        list,
        vec![
            ("/proc/sys/fs/suid_dumpable".to_owned(), "0".to_owned()),
            (
                "/proc/sys/kernel/yama/ptrace_scope".to_owned(),
                "3".to_owned()
            ),
        ]
    );
}

#[test]
fn a_sysctl_list_refuses_what_could_leave_proc_sys() {
    for bad in [
        "",
        "kernel.x=1",
        "kernel..x = 1",
        "kernel.x. = 1",
        "x = 1",
        "kernel/x.y = 1",
        "kernel.X = 1",
        "../etc.x = 1",
        "kernel.x = ",
        "kernel.x = 1 2",
        "kernel.x = -1",
    ] {
        assert!(sysctl_list(bad).is_err(), "{bad:?}");
    }
    assert!(sysctl_list("kernel.x = 1\n\n").is_err());
    assert!(sysctl_list("").unwrap_err().contains(REVIEWED_SYSCTLS));
}

#[test]
fn a_sysctl_reads_back_its_value_or_says_what_it_holds() {
    let p = "/proc/sys/fs/suid_dumpable";
    assert_eq!(sysctl_value_problem(p, "0", Ok("0\n"), false), None);
    assert_eq!(sysctl_value_problem(p, "0", Ok("\t0 "), false), None);
    let wrong = sysctl_value_problem(p, "0", Ok("2\n"), false).unwrap();
    assert!(
        wrong.contains(p) && wrong.contains("\"2\"") && wrong.ends_with("not 0"),
        "{wrong}"
    );
    // A wrong value fails even in a file only root could have read.
    assert!(sysctl_value_problem(p, "0", Ok("2\n"), true).is_some());
    let gone = sysctl_value_problem(p, "0", Err(std::io::ErrorKind::NotFound), true).unwrap();
    assert!(gone.contains(p) && gone.contains("not 0"), "{gone}");
}

#[test]
fn a_refused_read_passes_only_for_a_file_root_alone_may_read() {
    let p = "/proc/sys/fs/protected_regular";
    let denied = Err(std::io::ErrorKind::PermissionDenied);
    assert_eq!(sysctl_value_problem(p, "2", denied, true), None);
    assert!(sysctl_value_problem(p, "2", denied, false).is_some());
    assert!(root_only(0, 0o100_600));
    assert!(!root_only(0, 0o100_644));
    assert!(!root_only(0, 0o100_640));
    assert!(!root_only(0, 0o100_604));
    assert!(!root_only(1905, 0o100_600));
}
