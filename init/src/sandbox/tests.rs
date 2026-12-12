use super::*;

fn landlock(read: &[&str], execute: &[&str], write: &[&str], devices: &[&str]) -> Landlock {
    let own = |l: &[&str]| l.iter().map(|s| (*s).to_owned()).collect();
    Landlock {
        read: own(read),
        execute: own(execute),
        write: own(write),
        devices: own(devices),
    }
}

#[test]
fn every_right_of_abi_6_is_handled() {
    assert_eq!(HANDLED_FS, 0xffff);
    for right in [MAKE_CHAR, MAKE_BLOCK, MAKE_SYM, REFER, TRUNCATE, IOCTL_DEV] {
        assert_ne!(HANDLED_FS & right, 0);
    }
    assert_eq!(SCOPED, 0b11);
}

#[test]
fn each_list_grants_its_rights() {
    let l = landlock(
        &["/usr"],
        &["/usr/lib/felixd/felixd"],
        &["/var/lib/x"],
        &["/dev/null"],
    );
    assert_eq!(
        rules(&l),
        vec![
            Rule {
                path: "/usr",
                access: READ_FILE | READ_DIR,
                file_only: false
            },
            Rule {
                path: "/usr/lib/felixd/felixd",
                access: READ_FILE | READ_DIR | EXECUTE,
                file_only: false,
            },
            Rule {
                path: "/var/lib/x",
                access: WRITE | READ,
                file_only: false
            },
            Rule {
                path: "/dev/null",
                access: READ_FILE | WRITE_FILE | IOCTL_DEV,
                file_only: true
            },
        ]
    );
}

#[test]
fn no_list_grants_devices_symlinks_or_execute_from_writable_paths() {
    let l = landlock(&["/a"], &[], &["/b"], &["/dev/c"]);
    for rule in rules(&l) {
        assert_eq!(
            rule.access & (MAKE_CHAR | MAKE_BLOCK | MAKE_SYM),
            0,
            "{rule:?}"
        );
        assert_eq!(rule.access & EXECUTE, 0, "{rule:?}");
    }
}

#[test]
fn a_path_in_two_lists_gets_both_and_one_rule() {
    let l = landlock(&["/usr/lib"], &["/usr/lib"], &[], &[]);
    assert_eq!(
        rules(&l),
        vec![Rule {
            path: "/usr/lib",
            access: READ | EXECUTE,
            file_only: false
        }]
    );
}

#[test]
fn a_rule_on_a_file_keeps_only_file_rights() {
    let l = landlock(&[], &[], &["/var/lib/x/state"], &[]);
    let rule = &rules(&l)[0];
    assert_eq!(rule.access_for(true), rule.access);
    assert_eq!(rule.access_for(false), READ_FILE | WRITE_FILE | TRUNCATE);
    assert_eq!(rule.access_for(false) & !FILE_RIGHTS, 0);
}

#[test]
fn only_plain_absolute_paths_are_opened() {
    assert_eq!(relative("/"), Some("."));
    assert_eq!(relative("/usr/lib"), Some("usr/lib"));
    for bad in ["usr", "", "/usr//lib", "/usr/./lib", "/usr/../etc", "/usr/"] {
        assert_eq!(relative(bad), None, "{bad:?}");
    }
}

#[test]
fn a_program_is_whole_instructions_within_the_kernels_limit() {
    assert_eq!(program_insns(8), Some(1));
    assert_eq!(program_insns(4096 * 8), Some(4096));
    for bad in [0, 7, 9, 4097 * 8, u64::MAX] {
        assert_eq!(program_insns(bad), None, "{bad}");
    }
}
