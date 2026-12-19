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
