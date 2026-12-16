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
