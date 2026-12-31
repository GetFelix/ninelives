// Test arithmetic and casts on known small values.
#![allow(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]

use super::*;
use crate::sandbox::RET_ALLOW;

/// Runs a classic BPF program over a `struct seccomp_data`, for the
/// instructions the prefix uses.
fn run(program: &[Insn], nr: libc::c_long, arch: u32, args: [u64; 6]) -> u32 {
    let mut data = [0u8; 64];
    data[0..4].copy_from_slice(&(nr as u32).to_le_bytes());
    data[4..8].copy_from_slice(&arch.to_le_bytes());
    for (i, a) in args.iter().enumerate() {
        data[16 + 8 * i..24 + 8 * i].copy_from_slice(&a.to_le_bytes());
    }
    let (mut pc, mut acc) = (0usize, 0u32);
    loop {
        let insn = program[pc];
        let jump = |taken: bool| 1 + usize::from(if taken { insn.jt } else { insn.jf });
        match insn.code {
            0x20 => {
                let k = insn.k as usize;
                acc = u32::from_le_bytes(data[k..k + 4].try_into().unwrap());
                pc += 1;
            }
            0x05 => pc += 1 + insn.k as usize,
            0x15 => pc += jump(acc == insn.k),
            0x45 => pc += jump(acc & insn.k != 0),
            0x06 => return insn.k,
            other => panic!("opcode {other:#x}"),
        }
    }
}

/// A service program that allows everything, as the test image's do.
const ALLOW_ALL: Insn = Insn {
    code: 0x06,
    jt: 0,
    jf: 0,
    k: RET_ALLOW,
};
/// A different answer, so a test can tell the service's program decided.
const SERVICE_SAYS: u32 = 0x0005_0000 | 1;

fn call(nr: libc::c_long, args: [u64; 6]) -> u32 {
    run(
        &service_program(&[ALLOW_ALL]).unwrap(),
        nr,
        AUDIT_ARCH,
        args,
    )
}

const LAUNCHER: u64 = 4242;

#[test]
fn limits_and_scheduling_only_on_the_caller() {
    for nr in [
        libc::SYS_prlimit64,
        libc::SYS_sched_setattr,
        libc::SYS_sched_setscheduler,
        libc::SYS_sched_setparam,
        libc::SYS_sched_setaffinity,
    ] {
        assert_eq!(call(nr, [0, 9, 0, 0, 0, 0]), RET_ALLOW, "{nr} on itself");
        assert_eq!(
            call(nr, [LAUNCHER, 9, 0, 0, 0, 0]),
            DENY,
            "{nr} on its launcher"
        );
        // A thread's tid looks like any other pid, so glibc's
        // pthread_setaffinity_np is refused too.
        assert_eq!(call(nr, [1, 0, 0, 0, 0, 0]), DENY, "{nr} on pid 1");
        // The kernel reads the low half; a high half cannot make 0.
        assert_eq!(
            call(nr, [1 << 32, 0, 0, 0, 0, 0]),
            RET_ALLOW,
            "{nr}, high half only"
        );
        assert_eq!(call(nr, [(1 << 32) | LAUNCHER, 0, 0, 0, 0, 0]), DENY);
    }
}

#[test]
fn priorities_only_on_the_calling_process() {
    const PRIO_PGRP: u64 = 1;
    const PRIO_USER: u64 = 2;
    let set = libc::SYS_setpriority;
    assert_eq!(call(set, [0, 0, 10, 0, 0, 0]), RET_ALLOW);
    assert_eq!(call(set, [0, LAUNCHER, 10, 0, 0, 0]), DENY);
    assert_eq!(call(set, [PRIO_PGRP, 0, 10, 0, 0, 0]), DENY);
    assert_eq!(call(set, [PRIO_USER, 0, 10, 0, 0, 0]), DENY);
    assert_eq!(call(set, [PRIO_USER, 1909, 10, 0, 0, 0]), DENY);
    const IOPRIO_WHO_PGRP: u64 = 2;
    const IOPRIO_WHO_USER: u64 = 3;
    let io = libc::SYS_ioprio_set;
    assert_eq!(call(io, [1, 0, 4, 0, 0, 0]), RET_ALLOW);
    assert_eq!(call(io, [1, LAUNCHER, 4, 0, 0, 0]), DENY);
    assert_eq!(call(io, [IOPRIO_WHO_PGRP, 0, 4, 0, 0, 0]), DENY);
    assert_eq!(call(io, [IOPRIO_WHO_USER, 1909, 4, 0, 0, 0]), DENY);
    assert_eq!(call(io, [0, 0, 4, 0, 0, 0]), DENY);
}

#[test]
fn no_ioctl_sets_flags_or_a_project_and_no_file_setattr() {
    for cmd in [FS_IOC_SETFLAGS, FS_IOC32_SETFLAGS, FS_IOC_FSSETXATTR] {
        assert_eq!(call(libc::SYS_ioctl, [3, u64::from(cmd), 0, 0, 0, 0]), DENY);
        // ioctl's request is an unsigned int: the high half changes nothing.
        let high = (0xdead_u64 << 32) | u64::from(cmd);
        assert_eq!(call(libc::SYS_ioctl, [3, high, 0, 0, 0, 0]), DENY);
    }
    // FS_IOC_GETFLAGS and FIONREAD go on to the service's program.
    for cmd in [0x8008_6601_u64, 0x541b] {
        assert_eq!(call(libc::SYS_ioctl, [3, cmd, 0, 0, 0, 0]), RET_ALLOW);
    }
    assert_eq!(call(SYS_FILE_SETATTR, [0, 0, 0, 0, 0, 0]), DENY);
}

#[test]
fn every_other_call_is_the_services_programs_to_decide() {
    let says = Insn {
        k: SERVICE_SAYS,
        ..ALLOW_ALL
    };
    let program = service_program(&[says]).unwrap();
    for nr in [
        libc::SYS_read,
        libc::SYS_getpid,
        libc::SYS_mount,
        libc::SYS_clone3,
    ] {
        assert_eq!(run(&program, nr, AUDIT_ARCH, [7; 6]), SERVICE_SAYS, "{nr}");
    }
    // A call a rule lets through is still the program's to decide.
    assert_eq!(
        run(&program, libc::SYS_prlimit64, AUDIT_ARCH, [0; 6]),
        SERVICE_SAYS
    );
    assert_eq!(
        run(
            &program,
            libc::SYS_ioctl,
            AUDIT_ARCH,
            [3, 0x541b, 0, 0, 0, 0]
        ),
        SERVICE_SAYS
    );
}

#[test]
fn another_architecture_and_x32_are_denied() {
    let program = service_program(&[ALLOW_ALL]).unwrap();
    for arch in [0x4000_0003, 0xc000_003e, 0xc000_00b7, 0x4000_0028] {
        if arch != AUDIT_ARCH {
            assert_eq!(run(&program, libc::SYS_getpid, arch, [0; 6]), DENY);
        }
    }
    let x32 = libc::SYS_prlimit64 | 0x4000_0000;
    assert_eq!(
        run(&program, x32, AUDIT_ARCH, [LAUNCHER, 0, 0, 0, 0, 0]),
        DENY
    );
}

#[test]
fn the_prefix_is_well_formed_and_every_jump_lands_on_the_deny_or_after() {
    let prefix = prefix().unwrap();
    let deny = prefix.len() - 1;
    assert_eq!(prefix[deny].code, 0x06);
    assert_eq!(prefix[deny].k, DENY);
    for (at, insn) in prefix.iter().enumerate().take(deny) {
        let targets: Vec<usize> = match insn.code {
            0x20 => vec![at + 1],
            0x05 => vec![at + 1 + insn.k as usize],
            0x15 | 0x45 => vec![at + 1 + usize::from(insn.jt), at + 1 + usize::from(insn.jf)],
            other => panic!("opcode {other:#x} at {at}"),
        };
        for t in targets {
            // Within the prefix, or the service's first instruction.
            assert!(t <= prefix.len(), "{at} jumps to {t}");
        }
    }
    // Short enough to leave the service nearly all of the kernel's limit.
    assert!(prefix.len() < 64, "{}", prefix.len());
}

#[test]
fn an_empty_or_too_long_program_is_refused() {
    assert_eq!(service_program(&[]), None);
    let room = MAX_INSNS - prefix().unwrap().len();
    assert_eq!(
        service_program(&vec![ALLOW_ALL; room]).unwrap().len(),
        MAX_INSNS
    );
    assert_eq!(service_program(&vec![ALLOW_ALL; room + 1]), None);
}

#[test]
fn the_numbers_are_this_machines() {
    #[cfg(target_arch = "x86_64")]
    let want = [302, 141, 251, 314, 144, 142, 203, 16, 469];
    #[cfg(target_arch = "aarch64")]
    let want = [261, 140, 30, 274, 119, 118, 122, 29, 469];
    let got: Vec<libc::c_long> = rules().iter().map(|&(nr, _)| nr).collect();
    assert_eq!(got, want);
}

/// The image build compiles each service's program from
/// `images/seccomp/syscalls.toml` (`scripts/image_seccomp.py`), not from the
/// libc crate this prefix uses. A number that differs between the two would
/// put a service's own rules on the wrong call, so every call a profile
/// names is checked against libc here, on this machine's architecture.
#[test]
fn the_image_builds_numbers_are_this_machines() {
    #[cfg(target_arch = "x86_64")]
    let (arch, own) = (
        "x86_64",
        vec![
            ("open", libc::SYS_open),
            ("access", libc::SYS_access),
            ("poll", libc::SYS_poll),
            ("epoll_wait", libc::SYS_epoll_wait),
            ("mkdir", libc::SYS_mkdir),
            ("rename", libc::SYS_rename),
            ("unlink", libc::SYS_unlink),
            ("readlink", libc::SYS_readlink),
            ("arch_prctl", libc::SYS_arch_prctl),
        ],
    );
    #[cfg(target_arch = "aarch64")]
    let (arch, own) = ("aarch64", Vec::<(&str, libc::c_long)>::new());
    let common = [
        ("read", libc::SYS_read),
        ("write", libc::SYS_write),
        ("openat", libc::SYS_openat),
        ("openat2", libc::SYS_openat2),
        ("close", libc::SYS_close),
        ("pread64", libc::SYS_pread64),
        ("pwrite64", libc::SYS_pwrite64),
        ("fsync", libc::SYS_fsync),
        ("fdatasync", libc::SYS_fdatasync),
        ("syncfs", libc::SYS_syncfs),
        ("lseek", libc::SYS_lseek),
        ("fstat", libc::SYS_fstat),
        ("statx", libc::SYS_statx),
        ("newfstatat", libc::SYS_newfstatat),
        ("getdents64", libc::SYS_getdents64),
        ("flock", libc::SYS_flock),
        ("mkdirat", libc::SYS_mkdirat),
        ("renameat", libc::SYS_renameat),
        ("renameat2", libc::SYS_renameat2),
        ("unlinkat", libc::SYS_unlinkat),
        ("readlinkat", libc::SYS_readlinkat),
        ("faccessat", libc::SYS_faccessat),
        ("faccessat2", libc::SYS_faccessat2),
        ("fallocate", libc::SYS_fallocate),
        ("ftruncate", libc::SYS_ftruncate),
        ("fchmod", libc::SYS_fchmod),
        ("fcntl", libc::SYS_fcntl),
        ("ioctl", libc::SYS_ioctl),
        ("futex", libc::SYS_futex),
        ("epoll_pwait", libc::SYS_epoll_pwait),
        ("epoll_create1", libc::SYS_epoll_create1),
        ("epoll_ctl", libc::SYS_epoll_ctl),
        ("eventfd2", libc::SYS_eventfd2),
        ("ppoll", libc::SYS_ppoll),
        ("socket", libc::SYS_socket),
        ("socketpair", libc::SYS_socketpair),
        ("bind", libc::SYS_bind),
        ("listen", libc::SYS_listen),
        ("accept4", libc::SYS_accept4),
        ("connect", libc::SYS_connect),
        ("getsockname", libc::SYS_getsockname),
        ("getpeername", libc::SYS_getpeername),
        ("getsockopt", libc::SYS_getsockopt),
        ("setsockopt", libc::SYS_setsockopt),
        ("shutdown", libc::SYS_shutdown),
        ("sendto", libc::SYS_sendto),
        ("recvfrom", libc::SYS_recvfrom),
        ("sendmsg", libc::SYS_sendmsg),
        ("recvmsg", libc::SYS_recvmsg),
        ("recvmmsg", libc::SYS_recvmmsg),
        ("writev", libc::SYS_writev),
        ("mmap", libc::SYS_mmap),
        ("munmap", libc::SYS_munmap),
        ("mprotect", libc::SYS_mprotect),
        ("madvise", libc::SYS_madvise),
        ("mremap", libc::SYS_mremap),
        ("brk", libc::SYS_brk),
        ("memfd_create", libc::SYS_memfd_create),
        ("membarrier", libc::SYS_membarrier),
        ("clone3", libc::SYS_clone3),
        ("set_robust_list", libc::SYS_set_robust_list),
        ("rseq", libc::SYS_rseq),
        ("gettid", libc::SYS_gettid),
        ("getpid", libc::SYS_getpid),
        ("geteuid", libc::SYS_geteuid),
        ("sched_getaffinity", libc::SYS_sched_getaffinity),
        ("sched_setaffinity", libc::SYS_sched_setaffinity),
        ("sched_yield", libc::SYS_sched_yield),
        ("prctl", libc::SYS_prctl),
        ("prlimit64", libc::SYS_prlimit64),
        ("rt_sigaction", libc::SYS_rt_sigaction),
        ("rt_sigprocmask", libc::SYS_rt_sigprocmask),
        ("rt_sigreturn", libc::SYS_rt_sigreturn),
        ("sigaltstack", libc::SYS_sigaltstack),
        ("tgkill", libc::SYS_tgkill),
        ("restart_syscall", libc::SYS_restart_syscall),
        ("clock_gettime", libc::SYS_clock_gettime),
        ("gettimeofday", libc::SYS_gettimeofday),
        ("clock_nanosleep", libc::SYS_clock_nanosleep),
        ("nanosleep", libc::SYS_nanosleep),
        ("adjtimex", libc::SYS_adjtimex),
        ("getrandom", libc::SYS_getrandom),
        ("uname", libc::SYS_uname),
        ("sysinfo", libc::SYS_sysinfo),
        ("set_tid_address", libc::SYS_set_tid_address),
        ("execve", libc::SYS_execve),
        ("exit", libc::SYS_exit),
        ("exit_group", libc::SYS_exit_group),
    ];
    let table = include_str!("../../../images/seccomp/syscalls.toml");
    let section = format!("[{arch}]");
    let mut numbers = std::collections::BTreeMap::new();
    let mut inside = false;
    for line in table.lines() {
        if line.starts_with('[') {
            inside = line == section;
        } else if inside && let Some((name, nr)) = line.split_once(" = ") {
            numbers.insert(name, nr.parse::<libc::c_long>().unwrap());
        }
    }
    for (name, nr) in common.into_iter().chain(own) {
        assert_eq!(numbers.get(name), Some(&nr), "{name} on {arch}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn kernel_loads_and_enforces_service_prefix() {
    use crate::sys::{KernelSeccompResult, ProbeVerdict, SeccompProbe, run_seccomp_in_kernel};

    let program = service_program(&[ALLOW_ALL]).unwrap();
    let bad_fd = (-1i64) as u64;
    let high = 1u64 << 32;

    let mut cases: Vec<(&str, SeccompProbe, bool, bool)> = vec![
        // Unlisted call falls through to ALLOW_ALL.
        (
            "getpid",
            SeccompProbe {
                nr: libc::SYS_getpid,
                args: [0; 6],
            },
            true,
            true,
        ),
        // prlimit64: pid 0 allowed (NULL limits succeeds), nonzero pid denied.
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
            "prlimit64(high|0)",
            SeccompProbe {
                nr: libc::SYS_prlimit64,
                args: [high, libc::RLIMIT_NOFILE as u64, 0, 0, 0, 0],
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
            "prlimit64(LAUNCHER)",
            SeccompProbe {
                nr: libc::SYS_prlimit64,
                args: [LAUNCHER, libc::RLIMIT_NOFILE as u64, 0, 0, 0, 0],
            },
            false,
            false,
        ),
        (
            "prlimit64(high|1)",
            SeccompProbe {
                nr: libc::SYS_prlimit64,
                args: [high | 1, libc::RLIMIT_NOFILE as u64, 0, 0, 0, 0],
            },
            false,
            false,
        ),
        // sched_set* calls: pid 0 passes seccomp (null ptr -> EINVAL/EFAULT), pid != 0 -> EKEYREJECTED.
        (
            "sched_setattr(0)",
            SeccompProbe {
                nr: libc::SYS_sched_setattr,
                args: [0; 6],
            },
            true,
            false,
        ),
        (
            "sched_setattr(1)",
            SeccompProbe {
                nr: libc::SYS_sched_setattr,
                args: [1, 0, 0, 0, 0, 0],
            },
            false,
            false,
        ),
        (
            "sched_setscheduler(0)",
            SeccompProbe {
                nr: libc::SYS_sched_setscheduler,
                args: [0; 6],
            },
            true,
            false,
        ),
        (
            "sched_setscheduler(1)",
            SeccompProbe {
                nr: libc::SYS_sched_setscheduler,
                args: [1, 0, 0, 0, 0, 0],
            },
            false,
            false,
        ),
        (
            "sched_setparam(0)",
            SeccompProbe {
                nr: libc::SYS_sched_setparam,
                args: [0; 6],
            },
            true,
            false,
        ),
        (
            "sched_setparam(1)",
            SeccompProbe {
                nr: libc::SYS_sched_setparam,
                args: [1, 0, 0, 0, 0, 0],
            },
            false,
            false,
        ),
        (
            "sched_setaffinity(0)",
            SeccompProbe {
                nr: libc::SYS_sched_setaffinity,
                args: [0; 6],
            },
            true,
            false,
        ),
        (
            "sched_setaffinity(1)",
            SeccompProbe {
                nr: libc::SYS_sched_setaffinity,
                args: [1, 0, 0, 0, 0, 0],
            },
            false,
            false,
        ),
        // setpriority: PRIO_PROCESS (0) and who 0 allowed; everything else denied.
        (
            "setpriority(PROCESS,0)",
            SeccompProbe {
                nr: libc::SYS_setpriority,
                args: [0, 0, 0, 0, 0, 0],
            },
            true,
            false,
        ),
        (
            "setpriority(PROCESS,1)",
            SeccompProbe {
                nr: libc::SYS_setpriority,
                args: [0, 1, 0, 0, 0, 0],
            },
            false,
            false,
        ),
        (
            "setpriority(PGRP,0)",
            SeccompProbe {
                nr: libc::SYS_setpriority,
                args: [1, 0, 0, 0, 0, 0],
            },
            false,
            false,
        ),
        (
            "setpriority(USER,0)",
            SeccompProbe {
                nr: libc::SYS_setpriority,
                args: [2, 0, 0, 0, 0, 0],
            },
            false,
            false,
        ),
        // ioprio_set: IOPRIO_WHO_PROCESS (1) and who 0 allowed; everything else denied.
        (
            "ioprio_set(PROCESS,0)",
            SeccompProbe {
                nr: libc::SYS_ioprio_set,
                args: [1, 0, 0, 0, 0, 0],
            },
            true,
            false,
        ),
        (
            "ioprio_set(PROCESS,1)",
            SeccompProbe {
                nr: libc::SYS_ioprio_set,
                args: [1, 1, 0, 0, 0, 0],
            },
            false,
            false,
        ),
        (
            "ioprio_set(PGRP,0)",
            SeccompProbe {
                nr: libc::SYS_ioprio_set,
                args: [2, 0, 0, 0, 0, 0],
            },
            false,
            false,
        ),
        (
            "ioprio_set(USER,0)",
            SeccompProbe {
                nr: libc::SYS_ioprio_set,
                args: [3, 0, 0, 0, 0, 0],
            },
            false,
            false,
        ),
        // ioctl: flag/project-setting requests denied (even with high bits set), others pass.
        (
            "ioctl(FS_IOC_SETFLAGS)",
            SeccompProbe {
                nr: libc::SYS_ioctl,
                args: [bad_fd, u64::from(FS_IOC_SETFLAGS), 0, 0, 0, 0],
            },
            false,
            false,
        ),
        (
            "ioctl(FS_IOC32_SETFLAGS)",
            SeccompProbe {
                nr: libc::SYS_ioctl,
                args: [bad_fd, u64::from(FS_IOC32_SETFLAGS), 0, 0, 0, 0],
            },
            false,
            false,
        ),
        (
            "ioctl(FS_IOC_FSSETXATTR)",
            SeccompProbe {
                nr: libc::SYS_ioctl,
                args: [bad_fd, u64::from(FS_IOC_FSSETXATTR), 0, 0, 0, 0],
            },
            false,
            false,
        ),
        (
            "ioctl(high|FS_IOC_SETFLAGS)",
            SeccompProbe {
                nr: libc::SYS_ioctl,
                args: [
                    bad_fd,
                    (0xdead_u64 << 32) | u64::from(FS_IOC_SETFLAGS),
                    0,
                    0,
                    0,
                    0,
                ],
            },
            false,
            false,
        ),
        (
            "ioctl(FS_IOC_GETFLAGS)",
            SeccompProbe {
                nr: libc::SYS_ioctl,
                args: [bad_fd, 0x8008_6601, 0, 0, 0, 0],
            },
            true,
            false,
        ),
        (
            "ioctl(FIONREAD)",
            SeccompProbe {
                nr: libc::SYS_ioctl,
                args: [bad_fd, 0x541b, 0, 0, 0, 0],
            },
            true,
            false,
        ),
        // file_setattr: always denied.
        (
            "file_setattr",
            SeccompProbe {
                nr: SYS_FILE_SETATTR,
                args: [bad_fd, 0, 0, 0, 0, 0],
            },
            false,
            false,
        ),
    ];
    #[cfg(target_arch = "x86_64")]
    cases.push((
        "x32 getpid",
        SeccompProbe {
            nr: libc::SYS_getpid | 0x4000_0000,
            args: [0; 6],
        },
        false,
        false,
    ));

    let probes: Vec<SeccompProbe> = cases.iter().map(|(_, p, _, _)| *p).collect();
    let KernelSeccompResult::Probed(verdicts) = run_seccomp_in_kernel(&program, &probes).unwrap()
    else {
        panic!("expected kernel to load service_filter and complete all probes");
    };
    for ((label, _, expect_allowed, expect_ok), verdict) in cases.iter().zip(verdicts) {
        if *expect_ok {
            assert_eq!(verdict, ProbeVerdict::AllowedOk, "{label}");
        } else if *expect_allowed {
            assert_ne!(
                verdict,
                ProbeVerdict::Errno(libc::EKEYREJECTED),
                "{label} was unexpectedly denied by seccomp"
            );
        } else {
            assert_eq!(
                verdict,
                ProbeVerdict::Errno(libc::EKEYREJECTED),
                "{label} should be denied with EKEYREJECTED"
            );
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn kernel_service_prefix_falls_through_to_stacked_service_program() {
    use crate::sys::{KernelSeccompResult, ProbeVerdict, SeccompProbe, run_seccomp_in_kernel};

    // Minimal service program: allows write/close/exit_group/getpid, denies everything else with EPERM.
    let service = [
        Insn {
            code: LD_ABS,
            jt: 0,
            jf: 0,
            k: NR,
        },
        Insn {
            code: JEQ,
            jt: 4,
            jf: 0,
            k: libc::SYS_write as u32,
        },
        Insn {
            code: JEQ,
            jt: 3,
            jf: 0,
            k: libc::SYS_close as u32,
        },
        Insn {
            code: JEQ,
            jt: 2,
            jf: 0,
            k: libc::SYS_exit_group as u32,
        },
        Insn {
            code: JEQ,
            jt: 1,
            jf: 0,
            k: libc::SYS_getpid as u32,
        },
        Insn {
            code: RET,
            jt: 0,
            jf: 0,
            k: SERVICE_SAYS,
        },
        ALLOW_ALL,
    ];
    let program = service_program(&service).unwrap();
    let probes = [
        SeccompProbe {
            nr: libc::SYS_getpid,
            args: [0; 6],
        },
        SeccompProbe {
            nr: libc::SYS_getuid,
            args: [0; 6],
        },
        SeccompProbe {
            nr: libc::SYS_prlimit64,
            args: [0, libc::RLIMIT_NOFILE as u64, 0, 0, 0, 0],
        },
        SeccompProbe {
            nr: libc::SYS_prlimit64,
            args: [1, libc::RLIMIT_NOFILE as u64, 0, 0, 0, 0],
        },
    ];
    let KernelSeccompResult::Probed(verdicts) = run_seccomp_in_kernel(&program, &probes).unwrap()
    else {
        panic!("expected kernel to load stacked service program");
    };
    assert_eq!(
        verdicts,
        [
            ProbeVerdict::AllowedOk,
            ProbeVerdict::Errno(libc::EPERM),
            ProbeVerdict::Errno(libc::EPERM),
            ProbeVerdict::Errno(libc::EKEYREJECTED),
        ]
    );
}
