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
fn a_restart_fifos_write_rule_may_be_absent() {
    // A read rule there is a path like any other.
    let l = landlock(&["/run/ninelives/init/restart-broker"], &[], &[], &[]);
    assert!(rules(&l).iter().all(|r| !r.may_be_absent()));
    let l = landlock(
        &[],
        &[],
        &[
            "/var/lib/ninelives/credentials/broker",
            "/run/ninelives/init/restart-broker",
            "/run/ninelives/init/request",
            "/run/ninelives/init/restart-x/y",
        ],
        &[],
    );
    let absent: Vec<&str> = rules(&l)
        .iter()
        .filter(|r| r.may_be_absent())
        .map(|r| r.path)
        .collect();
    assert_eq!(absent, ["/run/ninelives/init/restart-broker"]);
}

#[test]
fn the_tpms_device_may_be_absent() {
    let l = landlock(
        &["/usr", "/var/lib/ninelives"],
        &["/usr"],
        &["/var/lib/ninelives/join"],
        &["/dev/null", "/dev/tpmrm0"],
    );
    let absent: Vec<&str> = rules(&l)
        .iter()
        .filter(|r| r.may_be_absent())
        .map(|r| r.path)
        .collect();
    assert_eq!(absent, ["/dev/tpmrm0"]);
    // In another list it is a path like any other.
    let l = landlock(&["/dev/tpmrm0"], &[], &[], &["/dev/tpmrm0"]);
    assert!(rules(&l).iter().all(|r| !r.may_be_absent()));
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

/// Runs a classic BPF program over a `struct seccomp_data`, for the few
/// instructions the launcher's prefix and these tests use.
#[allow(clippy::arithmetic_side_effects)]
fn run(program: &[Insn], nr: i64, arch: u32, arg0: u64) -> u32 {
    let mut data = [0u8; 64];
    data[0..4].copy_from_slice(&(nr as u32).to_le_bytes());
    data[4..8].copy_from_slice(&arch.to_le_bytes());
    data[16..24].copy_from_slice(&arg0.to_le_bytes());
    let (mut pc, mut acc) = (0usize, 0u32);
    loop {
        let insn = program[pc];
        match insn.code {
            0x20 => {
                let k = insn.k as usize;
                acc = u32::from_le_bytes(data[k..k + 4].try_into().unwrap());
                pc += 1;
            }
            0x15 => pc += 1 + usize::from(if acc == insn.k { insn.jt } else { insn.jf }),
            0x06 => return insn.k,
            other => panic!("opcode {other:#x}"),
        }
    }
}

/// A service program that allows `getpid` and denies everything else
/// with `EKEYREJECTED`, checking the architecture itself.
fn service_program() -> Vec<Insn> {
    let deny = 0x0005_0000 | 129;
    vec![
        Insn {
            code: 0x20,
            jt: 0,
            jf: 0,
            k: 4,
        },
        Insn {
            code: 0x15,
            jt: 0,
            jf: 3,
            k: AUDIT_ARCH,
        },
        Insn {
            code: 0x20,
            jt: 0,
            jf: 0,
            k: 0,
        },
        Insn {
            code: 0x15,
            jt: 0,
            jf: 1,
            k: libc::SYS_getpid as u32,
        },
        Insn {
            code: 0x06,
            jt: 0,
            jf: 0,
            k: RET_ALLOW,
        },
        Insn {
            code: 0x06,
            jt: 0,
            jf: 0,
            k: deny,
        },
    ]
}

const DENY: u32 = 0x0005_0000 | 129;

#[test]
fn the_launcher_allows_what_a_start_takes_and_leaves_the_rest_to_the_service() {
    let launcher = launcher_program(&service_program()).unwrap();
    assert_eq!(&launcher[launcher.len() - 6..], &service_program()[..]);
    for call in start_calls() {
        assert_eq!(run(&launcher, call, AUDIT_ARCH, 7), RET_ALLOW, "{call}");
    }
    // The service's own call, through the service's program.
    assert_eq!(run(&launcher, libc::SYS_getpid, AUDIT_ARCH, 0), RET_ALLOW);
    for call in [
        libc::SYS_ptrace,
        libc::SYS_kill,
        libc::SYS_openat,
        libc::SYS_setuid,
    ] {
        assert_eq!(run(&launcher, call, AUDIT_ARCH, 0), DENY, "{call}");
    }
}

#[test]
fn prlimit64_is_allowed_only_on_its_own_pid() {
    let launcher = launcher_program(&service_program()).unwrap();
    let call = libc::SYS_prlimit64;
    assert_eq!(run(&launcher, call, AUDIT_ARCH, 0), RET_ALLOW);
    for pid in [1, 0x1_0000_0000, u64::MAX] {
        assert_eq!(run(&launcher, call, AUDIT_ARCH, pid), DENY, "{pid:#x}");
    }
}

#[test]
fn another_architecture_is_denied_before_the_services_program() {
    // A program that allows everything and checks no architecture, as the
    // image build's programs check none (they start from the number).
    let allow_all = vec![Insn {
        code: 0x06,
        jt: 0,
        jf: 0,
        k: RET_ALLOW,
    }];
    let launcher = launcher_program(&allow_all).unwrap();
    for call in start_calls() {
        assert_eq!(run(&launcher, call, 0x4000_0003, 0), DENY, "{call}");
    }
    assert_eq!(run(&launcher, libc::SYS_getpid, 0x4000_0003, 0), DENY);
    assert_eq!(run(&launcher, libc::SYS_getpid, AUDIT_ARCH, 0), RET_ALLOW);
}

#[test]
fn the_launchers_program_fits_the_kernels_limit() {
    // The prefix init.md gives: 32 instructions.
    assert_eq!(launcher_program(&service_program()[5..]).unwrap().len(), 33);
    let room = MAX_INSNS - launcher_program(&service_program()).unwrap().len() + 6;
    let fits = vec![service_program()[5]; room];
    assert_eq!(launcher_program(&fits).unwrap().len(), MAX_INSNS);
    assert_eq!(
        launcher_program(&vec![service_program()[5]; room + 1]),
        None
    );
    assert_eq!(launcher_program(&[]), None);
}

#[test]
fn a_program_is_read_as_whole_instructions_in_the_machines_order() {
    let insn = Insn {
        code: 0x15,
        jt: 2,
        jf: 7,
        k: 0xdead_beef,
    };
    let mut bytes = insn.code.to_ne_bytes().to_vec();
    bytes.extend([insn.jt, insn.jf]);
    bytes.extend(insn.k.to_ne_bytes());
    assert_eq!(instructions(&bytes), Some(vec![insn]));
    assert_eq!(instructions(&bytes[..7]), None);
    assert_eq!(instructions(&[]), Some(vec![]));
}

fn service(name: &str) -> crate::config::Service {
    let c = crate::config::load(crate::config::tests::VALID.as_bytes())
        .unwrap_or_else(|p| panic!("{p:#?}"));
    c.services.into_iter().find(|s| s.name == name).unwrap()
}

#[test]
fn tcp_ports_become_bind_and_connect_rules_and_udp_none() {
    // The time service connects over UDP only: no TCP right at all.
    assert_eq!(ports(&service("time")), []);
    // The join connects to tcp/443 and to the metadata service on tcp/80.
    assert_eq!(
        ports(&service("join")),
        [(80, CONNECT_TCP), (443, CONNECT_TCP)]
    );
    assert_eq!(ports(&service("felix-controlplane")), [(8443, BIND_TCP)]);
    // tcp/7000 is bound; udp/7000 is the packet filter's alone.
    assert_eq!(
        ports(&service("felix-broker")),
        [(7000, BIND_TCP), (8443, CONNECT_TCP)]
    );
    // felixd's unit config also connects to tcp/9095 on loopback alone.
    assert_eq!(
        ports(&service("felixd")),
        [(8443, CONNECT_TCP), (9095, CONNECT_TCP)]
    );
}

#[test]
fn a_local_listen_binds_and_one_port_gets_both_rights() {
    let mut s = service("felix-controlplane");
    s.listen_local = vec![crate::config::Port {
        proto: crate::config::Proto::Tcp,
        number: 8080,
    }];
    s.connect = vec![crate::config::Port {
        proto: crate::config::Proto::Tcp,
        number: 8443,
    }];
    assert_eq!(
        ports(&s),
        [(8080, BIND_TCP), (8443, BIND_TCP | CONNECT_TCP)]
    );
}

#[test]
fn a_local_connect_connects_and_binds_nothing() {
    let mut s = service("time");
    s.connect_local = vec![crate::config::Port {
        proto: crate::config::Proto::Tcp,
        number: 9095,
    }];
    assert_eq!(ports(&s), [(9095, CONNECT_TCP)]);
}

#[test]
fn a_pool_launcher_adds_only_its_wait_and_fd_checks() {
    let prefix = pool_launcher_prefix().unwrap();
    let launcher = stack(&prefix, &service_program()).unwrap();
    for call in start_calls().into_iter().chain(pool_calls()) {
        assert_eq!(run(&launcher, call, AUDIT_ARCH, 7), RET_ALLOW, "{call}");
    }
    // Not a slot's: no reaping, no opening, no unlinking.
    for call in [
        libc::SYS_waitid,
        libc::SYS_openat,
        libc::SYS_unlinkat,
        libc::SYS_getdents64,
        libc::SYS_kill,
        libc::SYS_setuid,
    ] {
        assert_eq!(run(&launcher, call, AUDIT_ARCH, 0), DENY, "{call}");
    }
}

#[test]
fn a_slot_launcher_adds_reaping_and_its_reset() {
    let prefix = slot_launcher_prefix().unwrap();
    let launcher = stack(&prefix, &service_program()).unwrap();
    for call in start_calls().into_iter().chain(slot_calls()) {
        assert_eq!(run(&launcher, call, AUDIT_ARCH, 7), RET_ALLOW, "{call}");
    }
    // PR_SCHED_CORE (62): allowed in the slot launcher's child before the
    // pool's seccomp filter takes over and locks the cookie in place (T56, #347).
    assert_eq!(run(&launcher, libc::SYS_prctl, AUDIT_ARCH, 62), RET_ALLOW);
    for call in [
        libc::SYS_kill,
        libc::SYS_ptrace,
        libc::SYS_setuid,
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_mount,
        libc::SYS_socket,
    ] {
        assert_eq!(run(&launcher, call, AUDIT_ARCH, 0), DENY, "{call}");
    }
    // Another architecture is refused by the prefix itself, whatever the
    // pool's program would say.
    let allow_all = [Insn {
        code: 0x06,
        jt: 0,
        jf: 0,
        k: RET_ALLOW,
    }];
    for prefix in [prefix, pool_launcher_prefix().unwrap()] {
        let launcher = stack(&prefix, &allow_all).unwrap();
        assert_eq!(run(&launcher, libc::SYS_waitid, 0x4000_0003, 0), DENY);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn kernel_loads_and_enforces_launcher_pool_and_slot_prefixes() {
    use crate::sys::{KernelSeccompResult, ProbeVerdict, SeccompProbe, run_seccomp_in_kernel};

    let deny_rest = [Insn {
        code: RET,
        jt: 0,
        jf: 0,
        k: DENY,
    }];
    let bad_fd = (-1i64) as u64;
    let bogus_pid = i32::MAX as u64;
    let high = 1u64 << 32;

    // 1. Base launcher prefix stacked with DENY.
    let base = stack(&launcher_prefix().unwrap(), &deny_rest).unwrap();
    let base_cases = [
        (
            "prlimit64(0)",
            SeccompProbe {
                nr: libc::SYS_prlimit64,
                args: [0, libc::RLIMIT_NOFILE as u64, 0, 0, 0, 0],
            },
            true,
            true,
        ),
        (
            "prlimit64(1)",
            SeccompProbe {
                nr: libc::SYS_prlimit64,
                args: [1, libc::RLIMIT_NOFILE as u64, 0, 0, 0, 0],
            },
            false,
            false,
        ),
        // sandbox::prefix_for checks both ARG0_LOW and ARG0_HIGH == 0.
        (
            "prlimit64(high|0)",
            SeccompProbe {
                nr: libc::SYS_prlimit64,
                args: [high, libc::RLIMIT_NOFILE as u64, 0, 0, 0, 0],
            },
            false,
            false,
        ),
        (
            "read(-1)",
            SeccompProbe {
                nr: libc::SYS_read,
                args: [bad_fd, 0, 0, 0, 0, 0],
            },
            true,
            false,
        ),
        (
            "close(-1)",
            SeccompProbe {
                nr: libc::SYS_close,
                args: [bad_fd, 0, 0, 0, 0, 0],
            },
            true,
            false,
        ),
        (
            "dup3(-1)",
            SeccompProbe {
                nr: libc::SYS_dup3,
                args: [bad_fd, bad_fd, 0, 0, 0, 0],
            },
            true,
            false,
        ),
        (
            "chdir(0)",
            SeccompProbe {
                nr: libc::SYS_chdir,
                args: [0; 6],
            },
            true,
            false,
        ),
        (
            "recvmsg(-1)",
            SeccompProbe {
                nr: libc::SYS_recvmsg,
                args: [bad_fd, 0, 0, 0, 0, 0],
            },
            true,
            false,
        ),
        (
            "sendmsg(-1)",
            SeccompProbe {
                nr: libc::SYS_sendmsg,
                args: [bad_fd, 0, 0, 0, 0, 0],
            },
            true,
            false,
        ),
        // Not in base launcher prefix:
        (
            "ppoll",
            SeccompProbe {
                nr: libc::SYS_ppoll,
                args: [0, 1, 0, 0, 0, 0],
            },
            false,
            false,
        ),
        (
            "waitid",
            SeccompProbe {
                nr: libc::SYS_waitid,
                args: [0; 6],
            },
            false,
            false,
        ),
        (
            "openat",
            SeccompProbe {
                nr: libc::SYS_openat,
                args: [bad_fd, 0, 0, 0, 0, 0],
            },
            false,
            false,
        ),
        (
            "getpid",
            SeccompProbe {
                nr: libc::SYS_getpid,
                args: [0; 6],
            },
            false,
            false,
        ),
        (
            "kill",
            SeccompProbe {
                nr: libc::SYS_kill,
                args: [bogus_pid, 0, 0, 0, 0, 0],
            },
            false,
            false,
        ),
        (
            "ptrace",
            SeccompProbe {
                nr: libc::SYS_ptrace,
                args: [0; 6],
            },
            false,
            false,
        ),
    ];
    let probes: Vec<SeccompProbe> = base_cases.iter().map(|(_, p, _, _)| *p).collect();
    let KernelSeccompResult::Probed(verdicts) = run_seccomp_in_kernel(&base, &probes).unwrap()
    else {
        panic!("expected kernel to load launcher_prefix");
    };
    for ((label, _, expect_allowed, expect_ok), verdict) in base_cases.iter().zip(verdicts) {
        if *expect_ok {
            assert_eq!(verdict, ProbeVerdict::AllowedOk, "base {label}");
        } else if *expect_allowed {
            assert_ne!(
                verdict,
                ProbeVerdict::Errno(libc::EKEYREJECTED),
                "base {label}"
            );
        } else {
            assert_eq!(
                verdict,
                ProbeVerdict::Errno(libc::EKEYREJECTED),
                "base {label}"
            );
        }
    }

    // 2. Pool launcher prefix stacked with DENY: adds pool_calls, still denies slot_calls.
    let pool = stack(&pool_launcher_prefix().unwrap(), &deny_rest).unwrap();
    let pool_cases = [
        (
            "prlimit64(0)",
            SeccompProbe {
                nr: libc::SYS_prlimit64,
                args: [0, libc::RLIMIT_NOFILE as u64, 0, 0, 0, 0],
            },
            true,
            true,
        ),
        (
            "prlimit64(1)",
            SeccompProbe {
                nr: libc::SYS_prlimit64,
                args: [1, libc::RLIMIT_NOFILE as u64, 0, 0, 0, 0],
            },
            false,
            false,
        ),
        (
            "ppoll",
            SeccompProbe {
                nr: libc::SYS_ppoll,
                args: [0, 1, 0, 0, 0, 0],
            },
            true,
            false,
        ),
        (
            "fstat(-1)",
            SeccompProbe {
                nr: libc::SYS_fstat,
                args: [bad_fd, 0, 0, 0, 0, 0],
            },
            true,
            false,
        ),
        (
            "getsockopt(-1)",
            SeccompProbe {
                nr: libc::SYS_getsockopt,
                args: [bad_fd, 0, 0, 0, 0, 0],
            },
            true,
            false,
        ),
        (
            "fcntl(-1)",
            SeccompProbe {
                nr: libc::SYS_fcntl,
                args: [bad_fd, 1, 0, 0, 0, 0],
            },
            true,
            false,
        ),
        (
            "waitid",
            SeccompProbe {
                nr: libc::SYS_waitid,
                args: [0; 6],
            },
            false,
            false,
        ),
        (
            "openat",
            SeccompProbe {
                nr: libc::SYS_openat,
                args: [bad_fd, 0, 0, 0, 0, 0],
            },
            false,
            false,
        ),
        (
            "unlinkat",
            SeccompProbe {
                nr: libc::SYS_unlinkat,
                args: [bad_fd, 0, 0, 0, 0, 0],
            },
            false,
            false,
        ),
        (
            "getdents64",
            SeccompProbe {
                nr: libc::SYS_getdents64,
                args: [bad_fd, 0, 0, 0, 0, 0],
            },
            false,
            false,
        ),
        (
            "kill",
            SeccompProbe {
                nr: libc::SYS_kill,
                args: [bogus_pid, 0, 0, 0, 0, 0],
            },
            false,
            false,
        ),
    ];
    let probes: Vec<SeccompProbe> = pool_cases.iter().map(|(_, p, _, _)| *p).collect();
    let KernelSeccompResult::Probed(verdicts) = run_seccomp_in_kernel(&pool, &probes).unwrap()
    else {
        panic!("expected kernel to load pool_launcher_prefix");
    };
    for ((label, _, expect_allowed, expect_ok), verdict) in pool_cases.iter().zip(verdicts) {
        if *expect_ok {
            assert_eq!(verdict, ProbeVerdict::AllowedOk, "pool {label}");
        } else if *expect_allowed {
            assert_ne!(
                verdict,
                ProbeVerdict::Errno(libc::EKEYREJECTED),
                "pool {label}"
            );
        } else {
            assert_eq!(
                verdict,
                ProbeVerdict::Errno(libc::EKEYREJECTED),
                "pool {label}"
            );
        }
    }

    // 3. Slot launcher prefix stacked with DENY: adds slot_calls, still denies everything else.
    let slot = stack(&slot_launcher_prefix().unwrap(), &deny_rest).unwrap();
    let slot_cases = [
        (
            "waitid",
            SeccompProbe {
                nr: libc::SYS_waitid,
                args: [0; 6],
            },
            true,
            false,
        ),
        (
            "openat",
            SeccompProbe {
                nr: libc::SYS_openat,
                args: [bad_fd, 0, 0, 0, 0, 0],
            },
            true,
            false,
        ),
        (
            "unlinkat",
            SeccompProbe {
                nr: libc::SYS_unlinkat,
                args: [bad_fd, 0, 0, 0, 0, 0],
            },
            true,
            false,
        ),
        (
            "getdents64",
            SeccompProbe {
                nr: libc::SYS_getdents64,
                args: [bad_fd, 0, 0, 0, 0, 0],
            },
            true,
            false,
        ),
        (
            "lseek",
            SeccompProbe {
                nr: libc::SYS_lseek,
                args: [bad_fd, 0, 0, 0, 0, 0],
            },
            true,
            false,
        ),
        (
            "fchmodat",
            SeccompProbe {
                nr: libc::SYS_fchmodat,
                args: [bad_fd, 0, 0, 0, 0, 0],
            },
            true,
            false,
        ),
        (
            "pread64",
            SeccompProbe {
                nr: libc::SYS_pread64,
                args: [bad_fd, 0, 0, 0, 0, 0],
            },
            true,
            false,
        ),
        (
            "kill",
            SeccompProbe {
                nr: libc::SYS_kill,
                args: [bogus_pid, 0, 0, 0, 0, 0],
            },
            false,
            false,
        ),
        (
            "ptrace",
            SeccompProbe {
                nr: libc::SYS_ptrace,
                args: [0; 6],
            },
            false,
            false,
        ),
        (
            "socket",
            SeccompProbe {
                nr: libc::SYS_socket,
                args: [libc::AF_INET as u64, libc::SOCK_STREAM as u64, 0, 0, 0, 0],
            },
            false,
            false,
        ),
        (
            "mount",
            SeccompProbe {
                nr: libc::SYS_mount,
                args: [0; 6],
            },
            false,
            false,
        ),
    ];
    let probes: Vec<SeccompProbe> = slot_cases.iter().map(|(_, p, _, _)| *p).collect();
    let KernelSeccompResult::Probed(verdicts) = run_seccomp_in_kernel(&slot, &probes).unwrap()
    else {
        panic!("expected kernel to load slot_launcher_prefix");
    };
    for ((label, _, expect_allowed, expect_ok), verdict) in slot_cases.iter().zip(verdicts) {
        if *expect_ok {
            assert_eq!(verdict, ProbeVerdict::AllowedOk, "slot {label}");
        } else if *expect_allowed {
            assert_ne!(
                verdict,
                ProbeVerdict::Errno(libc::EKEYREJECTED),
                "slot {label}"
            );
        } else {
            assert_eq!(
                verdict,
                ProbeVerdict::Errno(libc::EKEYREJECTED),
                "slot {label}"
            );
        }
    }

    // 4. Verify fall-through into a stacked service program on the real kernel.
    let eperm = 0x0005_0000 | (libc::EPERM as u32);
    let custom_service = [
        Insn {
            code: LD_ABS,
            jt: 0,
            jf: 0,
            k: NR,
        },
        Insn {
            code: JEQ,
            jt: 0,
            jf: 1,
            k: libc::SYS_getpid as u32,
        },
        Insn {
            code: RET,
            jt: 0,
            jf: 0,
            k: RET_ALLOW,
        },
        Insn {
            code: RET,
            jt: 0,
            jf: 0,
            k: eperm,
        },
    ];
    let stacked = stack(&launcher_prefix().unwrap(), &custom_service).unwrap();
    let stacked_probes = [
        SeccompProbe {
            nr: libc::SYS_prlimit64,
            args: [0, libc::RLIMIT_NOFILE as u64, 0, 0, 0, 0],
        },
        SeccompProbe {
            nr: libc::SYS_getpid,
            args: [0; 6],
        },
        SeccompProbe {
            nr: libc::SYS_prlimit64,
            args: [1, libc::RLIMIT_NOFILE as u64, 0, 0, 0, 0],
        },
        SeccompProbe {
            nr: libc::SYS_getuid,
            args: [0; 6],
        },
    ];
    let KernelSeccompResult::Probed(verdicts) =
        run_seccomp_in_kernel(&stacked, &stacked_probes).unwrap()
    else {
        panic!("expected kernel to load stacked launcher filter");
    };
    assert_eq!(
        verdicts,
        [
            ProbeVerdict::AllowedOk,
            ProbeVerdict::AllowedOk,
            ProbeVerdict::Errno(libc::EPERM),
            ProbeVerdict::Errno(libc::EPERM),
        ]
    );
}
