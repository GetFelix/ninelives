// Test arithmetic and casts on known small values.
#![allow(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]

use super::*;

/// Runs a classic BPF program over a `struct seccomp_data`, for the
/// instructions the filter uses.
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
            0x15 => pc += jump(acc == insn.k),
            0x45 => pc += jump(acc & insn.k != 0),
            0x06 => return insn.k,
            other => panic!("opcode {other:#x}"),
        }
    }
}

fn call(nr: libc::c_long, args: [u64; 6]) -> u32 {
    run(&program().unwrap(), nr, AUDIT_ARCH, args)
}

#[test]
fn every_listed_call_is_allowed_with_the_arguments_pid_1_uses() {
    for (nr, check) in calls() {
        let mut args = [7u64; 6];
        match check {
            Check::Any => {}
            Check::OneOf { arg, values } => {
                for &v in values {
                    args[arg as usize] = u64::from(v);
                    assert_eq!(call(nr, args), RET_ALLOW, "{nr} with {v:#x}");
                }
                continue;
            }
            Check::NoneOf { arg, .. } => args[arg as usize] = 3, // PROT_READ | PROT_WRITE
        }
        assert_eq!(call(nr, args), RET_ALLOW, "{nr}");
    }
}

#[test]
fn what_the_drop_names_and_more_is_denied() {
    let denied = vec![
        libc::SYS_setuid,
        libc::SYS_setgid,
        libc::SYS_setresuid,
        libc::SYS_setresgid,
        libc::SYS_setreuid,
        libc::SYS_setfsuid,
        libc::SYS_setgroups,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_fsopen,
        libc::SYS_fsmount,
        libc::SYS_move_mount,
        libc::SYS_open_tree,
        libc::SYS_mount_setattr,
        libc::SYS_pivot_root,
        libc::SYS_ptrace,
        libc::SYS_process_vm_writev,
        libc::SYS_bpf,
        libc::SYS_kexec_load,
        libc::SYS_kexec_file_load,
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_delete_module,
        libc::SYS_quotactl,
        libc::SYS_quotactl_fd,
        libc::SYS_clone,
        libc::SYS_clone3,
        libc::SYS_execve,
        libc::SYS_execveat,
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_socket,
        libc::SYS_socketpair,
        libc::SYS_connect,
        libc::SYS_sendmsg,
        libc::SYS_ioctl,
        libc::SYS_mknodat,
        libc::SYS_mkdirat,
        libc::SYS_unlinkat,
        libc::SYS_fchownat,
        libc::SYS_fchmodat,
        libc::SYS_seccomp,
        libc::SYS_landlock_create_ruleset,
        libc::SYS_eventfd2,
        libc::SYS_signalfd4,
        libc::SYS_memfd_create,
        libc::SYS_userfaultfd,
        libc::SYS_perf_event_open,
        libc::SYS_io_uring_setup,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_pkey_mprotect,
        libc::SYS_rt_sigaction,
        libc::SYS_prlimit64,
        libc::SYS_sethostname,
    ];
    #[cfg(target_arch = "x86_64")]
    let only: &[libc::c_long] = &[
        libc::SYS_fork,
        libc::SYS_vfork,
        libc::SYS_iopl,
        libc::SYS_ioperm,
        libc::SYS_uselib,
    ];
    #[cfg(not(target_arch = "x86_64"))]
    let only: &[libc::c_long] = &[];
    for nr in denied.into_iter().chain(only.iter().copied()) {
        assert_eq!(call(nr, [0; 6]), DENY, "{nr}");
        assert!(!calls().iter().any(|(n, _)| *n == nr), "{nr}");
    }
}

#[test]
fn another_architecture_is_denied_whatever_the_call() {
    let program = program().unwrap();
    for arch in [0, 0x4000_0003, AUDIT_ARCH ^ 1] {
        assert_eq!(run(&program, libc::SYS_read, arch, [0; 6]), DENY);
    }
}

#[cfg(target_arch = "x86_64")]
#[test]
fn x32_numbers_are_denied() {
    assert_eq!(call(libc::SYS_read | 0x4000_0000, [0; 6]), DENY);
}

#[test]
fn kill_only_kills_and_the_pidfd_only_asks_to_stop() {
    let mut args = [42, 9, 0, 0, 0, 0];
    assert_eq!(call(libc::SYS_kill, args), RET_ALLOW);
    for sig in [0, 1, 15, 19, 10] {
        args[1] = sig;
        assert_eq!(call(libc::SYS_kill, args), DENY, "kill {sig}");
    }
    let mut args = [3, 15, 0, 0, 0, 0];
    assert_eq!(call(libc::SYS_pidfd_send_signal, args), RET_ALLOW);
    for sig in [0, 9, 19] {
        args[1] = sig;
        assert_eq!(call(libc::SYS_pidfd_send_signal, args), DENY, "{sig}");
    }
}

#[test]
fn reboot_only_restarts_or_powers_off() {
    let magic = [0xfee1_dead, 0x2812_1969];
    for (cmd, want) in [
        (0x0123_4567, RET_ALLOW),
        (0x4321_fedc, RET_ALLOW),
        (0xcdef_0123, DENY), // halt
        (0x89ab_cdef, DENY), // ctrl-alt-del on
        (0x4558_4543, DENY), // kexec
        (0, DENY),
    ] {
        assert_eq!(
            call(libc::SYS_reboot, [magic[0], magic[1], cmd, 0, 0, 0]),
            want,
            "{cmd:#x}"
        );
    }
}

#[test]
fn fcntl_only_asks_whether_an_fd_is_open() {
    assert_eq!(call(libc::SYS_fcntl, [3, 1, 0, 0, 0, 0]), RET_ALLOW);
    // F_DUPFD, F_SETFD, F_SETFL, F_DUPFD_CLOEXEC, F_SETOWN.
    for cmd in [0, 2, 4, 1030, 8] {
        assert_eq!(call(libc::SYS_fcntl, [3, cmd, 0, 0, 0, 0]), DENY, "{cmd}");
    }
}

#[test]
fn prctl_only_names_the_thread() {
    assert_eq!(call(libc::SYS_prctl, [15, 0, 0, 0, 0, 0]), RET_ALLOW);
    // PR_SET_SECUREBITS, PR_CAP_AMBIENT, PR_SET_DUMPABLE, PR_SET_NO_NEW_PRIVS
    // off is impossible anyway, PR_SET_MM, PR_SET_VMA.
    for option in [28, 47, 4, 38, 35, 0x5356_4d41] {
        assert_eq!(call(libc::SYS_prctl, [option, 1, 0, 0, 0, 0]), DENY);
    }
}

#[test]
fn no_mapping_is_ever_made_executable() {
    for nr in [libc::SYS_mmap, libc::SYS_mprotect] {
        for (prot, want) in [
            (0, RET_ALLOW),
            (1, RET_ALLOW),
            (3, RET_ALLOW),
            (4, DENY),
            (5, DENY),
            (7, DENY),
        ] {
            assert_eq!(call(nr, [0, 4096, prot, 0x22, 0, 0]), want, "{nr} {prot}");
        }
    }
}

#[test]
fn the_program_is_well_formed_and_every_jump_lands_inside_it() {
    let program = program().unwrap();
    assert!(program.len() <= MAX_INSNS);
    assert_eq!(program.last().unwrap().code, 0x06);
    assert_eq!(program.last().unwrap().k, DENY);
    for (i, insn) in program.iter().enumerate() {
        if matches!(insn.code, 0x15 | 0x45) {
            assert!(
                i + 1 + usize::from(insn.jt.max(insn.jf)) < program.len(),
                "{i}"
            );
        }
    }
    // No call is listed twice: the second would never be reached.
    let mut nrs: Vec<_> = calls().iter().map(|(n, _)| *n).collect();
    nrs.sort_unstable();
    nrs.dedup();
    assert_eq!(nrs.len(), calls().len());
}

#[test]
fn a_loaded_filter_keeps_the_outcome_and_says_so() {
    let (outcome, record) = after_load(BootOutcome::Up, Ok(()));
    assert_eq!(outcome, BootOutcome::Up);
    let record = record.unwrap();
    assert_eq!(record.step, Some(STEP));
    assert_eq!(record.result, Some("loaded"));
}

#[test]
fn a_failed_load_powers_off_a_boot_that_was_coming_up() {
    let failed = Failure {
        step: "phase 0",
        errno: 5,
    };
    for boot in [
        BootOutcome::Up,
        BootOutcome::Emergency(failed),
        BootOutcome::Degraded(failed),
    ] {
        let (outcome, record) = after_load(boot, Err(13));
        assert_eq!(
            outcome,
            BootOutcome::PowerOff(Failure {
                step: STEP,
                errno: 13
            })
        );
        assert_eq!(record, None);
    }
}

#[test]
fn a_failed_drop_stays_the_reported_failure_when_the_load_then_fails() {
    let drop = Failure {
        step: "drop: no_new_privs",
        errno: 125,
    };
    let (outcome, record) = after_load(BootOutcome::PowerOff(drop), Err(13));
    assert_eq!(outcome, BootOutcome::PowerOff(drop));
    let record = record.unwrap();
    assert_eq!(record.step, Some(STEP));
    assert_eq!(record.result, Some("not loaded"));
    assert_eq!(record.error, Some(13));
}

#[cfg(target_os = "linux")]
#[test]
fn kernel_loads_and_enforces_own_filter() {
    use crate::sys::{KernelSeccompResult, ProbeVerdict, SeccompProbe, run_seccomp_in_kernel};

    let program = program().unwrap();
    let bad_fd = (-1i64) as u64;
    let bogus_pid = i32::MAX as u64;
    let high = 1u64 << 32;

    // Each case: (label, probe, expect_allowed_by_seccomp, expect_ok)
    // When `expect_allowed_by_seccomp` is true, the kernel must NOT return
    // `EKEYREJECTED` (and if `expect_ok`, must return `AllowedOk`).
    // When false, seccomp itself must return `EKEYREJECTED`.
    let mut cases: Vec<(&str, SeccompProbe, bool, bool)> = vec![
        // Allowed Check::Any calls that succeed directly.
        (
            "getpid",
            SeccompProbe {
                nr: libc::SYS_getpid,
                args: [0; 6],
            },
            true,
            true,
        ),
        (
            "gettid",
            SeccompProbe {
                nr: libc::SYS_gettid,
                args: [0; 6],
            },
            true,
            true,
        ),
        (
            "sched_yield",
            SeccompProbe {
                nr: libc::SYS_sched_yield,
                args: [0; 6],
            },
            true,
            true,
        ),
        // Allowed Check::Any calls that pass seccomp and fail in the kernel (EBADF/EFAULT).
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
            "fstat(-1)",
            SeccompProbe {
                nr: libc::SYS_fstat,
                args: [bad_fd, 0, 0, 0, 0, 0],
            },
            true,
            false,
        ),
        (
            "fsync(-1)",
            SeccompProbe {
                nr: libc::SYS_fsync,
                args: [bad_fd, 0, 0, 0, 0, 0],
            },
            true,
            false,
        ),
        (
            "syncfs(-1)",
            SeccompProbe {
                nr: libc::SYS_syncfs,
                args: [bad_fd, 0, 0, 0, 0, 0],
            },
            true,
            false,
        ),
        (
            "openat(-1,0)",
            SeccompProbe {
                nr: libc::SYS_openat,
                args: [bad_fd, 0, 0, 0, 0, 0],
            },
            true,
            false,
        ),
        (
            "capget(0,0)",
            SeccompProbe {
                nr: libc::SYS_capget,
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
            "sendto(-1)",
            SeccompProbe {
                nr: libc::SYS_sendto,
                args: [bad_fd, 0, 0, 0, 0, 0],
            },
            true,
            false,
        ),
        (
            "timerfd_settime(-1)",
            SeccompProbe {
                nr: libc::SYS_timerfd_settime,
                args: [bad_fd, 0, 0, 0, 0, 0],
            },
            true,
            false,
        ),
        // Check::OneOf — fcntl(F_GETFD only, low 32 bits).
        (
            "fcntl(F_GETFD)",
            SeccompProbe {
                nr: libc::SYS_fcntl,
                args: [bad_fd, u64::from(F_GETFD), 0, 0, 0, 0],
            },
            true,
            false,
        ),
        (
            "fcntl(high|F_GETFD)",
            SeccompProbe {
                nr: libc::SYS_fcntl,
                args: [bad_fd, high | u64::from(F_GETFD), 0, 0, 0, 0],
            },
            true,
            false,
        ),
        (
            "fcntl(F_DUPFD)",
            SeccompProbe {
                nr: libc::SYS_fcntl,
                args: [bad_fd, 0, 0, 0, 0, 0],
            },
            false,
            false,
        ),
        (
            "fcntl(F_SETFD)",
            SeccompProbe {
                nr: libc::SYS_fcntl,
                args: [bad_fd, 2, 0, 0, 0, 0],
            },
            false,
            false,
        ),
        (
            "fcntl(F_SETFL)",
            SeccompProbe {
                nr: libc::SYS_fcntl,
                args: [bad_fd, 4, 0, 0, 0, 0],
            },
            false,
            false,
        ),
        // Check::OneOf — kill(SIGKILL only).
        (
            "kill(SIGKILL)",
            SeccompProbe {
                nr: libc::SYS_kill,
                args: [bogus_pid, u64::from(SIGKILL), 0, 0, 0, 0],
            },
            true,
            false,
        ),
        (
            "kill(high|SIGKILL)",
            SeccompProbe {
                nr: libc::SYS_kill,
                args: [bogus_pid, high | u64::from(SIGKILL), 0, 0, 0, 0],
            },
            true,
            false,
        ),
        (
            "kill(SIGTERM)",
            SeccompProbe {
                nr: libc::SYS_kill,
                args: [bogus_pid, u64::from(SIGTERM), 0, 0, 0, 0],
            },
            false,
            false,
        ),
        (
            "kill(0)",
            SeccompProbe {
                nr: libc::SYS_kill,
                args: [bogus_pid, 0, 0, 0, 0, 0],
            },
            false,
            false,
        ),
        // Check::OneOf — pidfd_send_signal(SIGTERM only).
        (
            "pidfd_send_signal(SIGTERM)",
            SeccompProbe {
                nr: libc::SYS_pidfd_send_signal,
                args: [bad_fd, u64::from(SIGTERM), 0, 0, 0, 0],
            },
            true,
            false,
        ),
        (
            "pidfd_send_signal(SIGKILL)",
            SeccompProbe {
                nr: libc::SYS_pidfd_send_signal,
                args: [bad_fd, u64::from(SIGKILL), 0, 0, 0, 0],
            },
            false,
            false,
        ),
        (
            "pidfd_send_signal(0)",
            SeccompProbe {
                nr: libc::SYS_pidfd_send_signal,
                args: [bad_fd, 0, 0, 0, 0, 0],
            },
            false,
            false,
        ),
        // Check::OneOf — reboot(RESTART | POWER_OFF only; magic=0 so kernel returns EINVAL/EPERM safely).
        (
            "reboot(RESTART)",
            SeccompProbe {
                nr: libc::SYS_reboot,
                args: [0, 0, u64::from(RESTART), 0, 0, 0],
            },
            true,
            false,
        ),
        (
            "reboot(POWER_OFF)",
            SeccompProbe {
                nr: libc::SYS_reboot,
                args: [0, 0, u64::from(POWER_OFF), 0, 0, 0],
            },
            true,
            false,
        ),
        (
            "reboot(HALT)",
            SeccompProbe {
                nr: libc::SYS_reboot,
                args: [0, 0, 0xcdef_0123, 0, 0, 0],
            },
            false,
            false,
        ),
        (
            "reboot(KEXEC)",
            SeccompProbe {
                nr: libc::SYS_reboot,
                args: [0, 0, 0x4558_4543, 0, 0, 0],
            },
            false,
            false,
        ),
        // Check::OneOf — prctl(PR_SET_NAME only).
        (
            "prctl(PR_SET_NAME)",
            SeccompProbe {
                nr: libc::SYS_prctl,
                args: [u64::from(PR_SET_NAME), 0, 0, 0, 0, 0],
            },
            true,
            false,
        ),
        (
            "prctl(PR_GET_NAME)",
            SeccompProbe {
                nr: libc::SYS_prctl,
                args: [16, 0, 0, 0, 0, 0],
            },
            false,
            false,
        ),
        (
            "prctl(PR_SET_DUMPABLE)",
            SeccompProbe {
                nr: libc::SYS_prctl,
                args: [4, 1, 0, 0, 0, 0],
            },
            false,
            false,
        ),
        (
            "prctl(PR_SET_SECUREBITS)",
            SeccompProbe {
                nr: libc::SYS_prctl,
                args: [28, 0, 0, 0, 0, 0],
            },
            false,
            false,
        ),
        // Check::OneOf — tgkill(SIGABRT only).
        (
            "tgkill(SIGABRT)",
            SeccompProbe {
                nr: libc::SYS_tgkill,
                args: [bogus_pid, bogus_pid, u64::from(SIGABRT), 0, 0, 0],
            },
            true,
            false,
        ),
        (
            "tgkill(SIGKILL)",
            SeccompProbe {
                nr: libc::SYS_tgkill,
                args: [bogus_pid, bogus_pid, u64::from(SIGKILL), 0, 0, 0],
            },
            false,
            false,
        ),
        (
            "tgkill(0)",
            SeccompProbe {
                nr: libc::SYS_tgkill,
                args: [bogus_pid, bogus_pid, 0, 0, 0, 0],
            },
            false,
            false,
        ),
        // Check::NoneOf — mmap / mprotect without PROT_EXEC.
        (
            "mmap(RW)",
            SeccompProbe {
                nr: libc::SYS_mmap,
                args: [0, 0, 3, 0x22, bad_fd, 0],
            },
            true,
            false,
        ),
        (
            "mmap(RX)",
            SeccompProbe {
                nr: libc::SYS_mmap,
                args: [0, 4096, 5, 0x22, bad_fd, 0],
            },
            false,
            false,
        ),
        (
            "mmap(X)",
            SeccompProbe {
                nr: libc::SYS_mmap,
                args: [0, 4096, u64::from(PROT_EXEC), 0x22, bad_fd, 0],
            },
            false,
            false,
        ),
        (
            "mprotect(RW)",
            SeccompProbe {
                nr: libc::SYS_mprotect,
                args: [0, 4096, 3, 0, 0, 0],
            },
            true,
            false,
        ),
        (
            "mprotect(RX)",
            SeccompProbe {
                nr: libc::SYS_mprotect,
                args: [0, 4096, 5, 0, 0, 0],
            },
            false,
            false,
        ),
        (
            "mprotect(X)",
            SeccompProbe {
                nr: libc::SYS_mprotect,
                args: [0, 4096, u64::from(PROT_EXEC), 0, 0, 0],
            },
            false,
            false,
        ),
        // Denied syscalls: must fail with EKEYREJECTED before reaching the kernel.
        (
            "setuid",
            SeccompProbe {
                nr: libc::SYS_setuid,
                args: [u64::from(u32::MAX), 0, 0, 0, 0, 0],
            },
            false,
            false,
        ),
        (
            "setgid",
            SeccompProbe {
                nr: libc::SYS_setgid,
                args: [u64::from(u32::MAX), 0, 0, 0, 0, 0],
            },
            false,
            false,
        ),
        (
            "setresuid",
            SeccompProbe {
                nr: libc::SYS_setresuid,
                args: [
                    u64::from(u32::MAX),
                    u64::from(u32::MAX),
                    u64::from(u32::MAX),
                    0,
                    0,
                    0,
                ],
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
            "bpf",
            SeccompProbe {
                nr: libc::SYS_bpf,
                args: [0; 6],
            },
            false,
            false,
        ),
        (
            "kexec_load",
            SeccompProbe {
                nr: libc::SYS_kexec_load,
                args: [0; 6],
            },
            false,
            false,
        ),
        (
            "init_module",
            SeccompProbe {
                nr: libc::SYS_init_module,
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
            "socketpair",
            SeccompProbe {
                nr: libc::SYS_socketpair,
                args: [libc::AF_UNIX as u64, libc::SOCK_STREAM as u64, 0, 0, 0, 0],
            },
            false,
            false,
        ),
        (
            "ioctl",
            SeccompProbe {
                nr: libc::SYS_ioctl,
                args: [bad_fd, 0, 0, 0, 0, 0],
            },
            false,
            false,
        ),
        (
            "unshare",
            SeccompProbe {
                nr: libc::SYS_unshare,
                args: [0; 6],
            },
            false,
            false,
        ),
        (
            "setns",
            SeccompProbe {
                nr: libc::SYS_setns,
                args: [bad_fd, 0, 0, 0, 0, 0],
            },
            false,
            false,
        ),
        (
            "seccomp",
            SeccompProbe {
                nr: libc::SYS_seccomp,
                args: [1, 0, 0, 0, 0, 0],
            },
            false,
            false,
        ),
        (
            "prlimit64",
            SeccompProbe {
                nr: libc::SYS_prlimit64,
                args: [0; 6],
            },
            false,
            false,
        ),
        (
            "sethostname",
            SeccompProbe {
                nr: libc::SYS_sethostname,
                args: [0; 6],
            },
            false,
            false,
        ),
        (
            "mkdirat",
            SeccompProbe {
                nr: libc::SYS_mkdirat,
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
            "execve",
            SeccompProbe {
                nr: libc::SYS_execve,
                args: [0; 6],
            },
            false,
            false,
        ),
        (
            "clone3",
            SeccompProbe {
                nr: libc::SYS_clone3,
                args: [0; 6],
            },
            false,
            false,
        ),
        (
            "io_uring_setup",
            SeccompProbe {
                nr: libc::SYS_io_uring_setup,
                args: [0; 6],
            },
            false,
            false,
        ),
        (
            "landlock_create_ruleset",
            SeccompProbe {
                nr: libc::SYS_landlock_create_ruleset,
                args: [0; 6],
            },
            false,
            false,
        ),
        (
            "keyctl",
            SeccompProbe {
                nr: libc::SYS_keyctl,
                args: [0; 6],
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
        panic!("expected kernel to load own_filter and complete all probes");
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
fn kernel_verifier_rejects_broken_filter_and_kill_signals_sigsys() {
    use crate::sys::{KernelSeccompResult, SeccompProbe, run_seccomp_in_kernel};

    // Out-of-bounds jump must be rejected by the real kernel BPF verifier with EINVAL.
    let broken = [
        insn(LD_ABS, 0, 0, NR),
        insn(JEQ, 5, 0, libc::SYS_getpid as u32),
        insn(RET, 0, 0, RET_ALLOW),
    ];
    assert_eq!(
        run_seccomp_in_kernel(&broken, &[]).unwrap(),
        KernelSeccompResult::LoadFailed(libc::EINVAL)
    );

    // SECCOMP_RET_KILL_PROCESS on `getpid` must kill the child with SIGSYS.
    let kill_getpid = [
        insn(LD_ABS, 0, 0, NR),
        insn(JEQ, 0, 1, libc::SYS_getpid as u32),
        insn(RET, 0, 0, 0x8000_0000),
        insn(RET, 0, 0, RET_ALLOW),
    ];
    let res = run_seccomp_in_kernel(
        &kill_getpid,
        &[SeccompProbe {
            nr: libc::SYS_getpid,
            args: [0; 6],
        }],
    )
    .unwrap();
    assert_eq!(res, KernelSeccompResult::Signaled(libc::SIGSYS));
}
