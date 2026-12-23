//! The rules every service's seccomp filter keeps, whatever its compiled
//! program allows (init.md, "The config", `seccomp`; I22, quota escape).
//! The image build writes them once (`init filters`, `filters.rs`) and the
//! launcher puts that file in front of the service's program, as it puts
//! its own start calls in front of the launcher's filter, so no profile can
//! leave them out. Pure; `sandbox::linux` reads, checks and loads the result.
//!
//! - `prlimit64`, `setpriority`, `ioprio_set` and the `sched_set*` calls
//!   only on the caller itself: the kernel allows them between any two
//!   processes with the same uid, and a service shares its uid with its
//!   launcher, which it could otherwise starve or kill (I22, T74).
//! - No `ioctl` that sets a file's flags or its `fsxattr`, and no
//!   `file_setattr`: with them a service could clear project inheritance
//!   or change its directory's project id and escape its quota.
//! - Another architecture, and x32's numbers on x86_64, are denied
//!   outright: the rules name only this machine's own numbers.
//!
//! A call that passes goes on to the service's program unchanged, with
//! the call's number or an argument in the accumulator, as the launcher's
//! own prefix leaves it; a program loads what it checks.

use crate::own_filter::DENY;
#[cfg(test)]
use crate::sandbox::MAX_INSNS;
use crate::sandbox::{AUDIT_ARCH, Insn};

/// What a call must be to go on to the service's program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Rule {
    /// Only if the low 32 bits of each argument are the value given. Every
    /// argument checked is an `int` or `pid_t` the kernel truncates, so the
    /// high half cannot change what the call does.
    Only(&'static [(u32, u32)]),
    /// Unless the low 32 bits of argument `arg` are one of these: `ioctl`'s
    /// request is an `unsigned int`.
    NoneOf { arg: u32, values: &'static [u32] },
    /// Never.
    Never,
}

/// `PRIO_PROCESS` and `IOPRIO_WHO_PROCESS`: the caller, with who 0.
const PRIO_PROCESS: u32 = 0;
const IOPRIO_WHO_PROCESS: u32 = 1;
/// `FS_IOC_SETFLAGS` (`_IOW('f', 2, long)`), its 32-bit form, and
/// `FS_IOC_FSSETXATTR` (`_IOW('X', 32, struct fsxattr)`).
pub(crate) const FS_IOC_SETFLAGS: u32 = 0x4008_6602;
pub(crate) const FS_IOC32_SETFLAGS: u32 = 0x4004_6602;
pub(crate) const FS_IOC_FSSETXATTR: u32 = 0x401c_5820;
/// `file_setattr` (Linux 6.17), one number on every architecture since the
/// tables were unified, and not yet in the `libc` crate.
pub(crate) const SYS_FILE_SETATTR: libc::c_long = 469;

const CALLER: &[(u32, u32)] = &[(0, 0)];

/// Every call the rules name, with what it must be.
pub(crate) fn rules() -> [(libc::c_long, Rule); 9] {
    [
        (libc::SYS_prlimit64, Rule::Only(CALLER)),
        (
            libc::SYS_setpriority,
            Rule::Only(&[(0, PRIO_PROCESS), (1, 0)]),
        ),
        (
            libc::SYS_ioprio_set,
            Rule::Only(&[(0, IOPRIO_WHO_PROCESS), (1, 0)]),
        ),
        (libc::SYS_sched_setattr, Rule::Only(CALLER)),
        (libc::SYS_sched_setscheduler, Rule::Only(CALLER)),
        (libc::SYS_sched_setparam, Rule::Only(CALLER)),
        (libc::SYS_sched_setaffinity, Rule::Only(CALLER)),
        (
            libc::SYS_ioctl,
            Rule::NoneOf {
                arg: 1,
                values: &[FS_IOC_SETFLAGS, FS_IOC32_SETFLAGS, FS_IOC_FSSETXATTR],
            },
        ),
        (SYS_FILE_SETATTR, Rule::Never),
    ]
}

// Classic BPF opcodes and the fields of `struct seccomp_data`.
const LD_ABS: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
const JA: u16 = 0x05; // BPF_JMP | BPF_JA
const JEQ: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
const JSET: u16 = 0x45; // BPF_JMP | BPF_JSET | BPF_K
const RET: u16 = 0x06; // BPF_RET | BPF_K
const NR: u32 = 0;
const ARCH: u32 = 4;
/// x32's system calls are numbered from this bit.
const X32_BIT: u32 = 0x4000_0000;

/// Where a jump goes: the next instruction, past the next `n`, the deny,
/// or the service's program.
#[derive(Clone, Copy)]
enum To {
    Next,
    Skip(usize),
    Deny,
    Pass,
}

/// One instruction before its jumps are known.
#[derive(Clone, Copy)]
enum Op {
    Load(u32),
    Jeq(u32, To, To),
    Jset(u32, To, To),
    Ja(To),
}

/// Where argument `arg`'s low half is in `struct seccomp_data`.
fn arg_low(arg: u32) -> Option<u32> {
    arg.checked_mul(8)?.checked_add(16)
}

/// The rules' instructions, before the deny and the service's program.
fn ops() -> Option<Vec<Op>> {
    let mut out = vec![
        Op::Load(ARCH),
        Op::Jeq(AUDIT_ARCH, To::Next, To::Deny),
        Op::Load(NR),
        Op::Jset(X32_BIT, To::Deny, To::Next),
    ];
    for (nr, rule) in rules() {
        let nr = u32::try_from(nr).ok()?;
        match rule {
            // jeq nr, then ld and jeq for each argument, then on to the
            // service's program.
            Rule::Only(args) => {
                out.push(Op::Jeq(
                    nr,
                    To::Next,
                    To::Skip(args.len().checked_mul(2)?.checked_add(1)?),
                ));
                for &(arg, value) in args {
                    out.push(Op::Load(arg_low(arg)?));
                    out.push(Op::Jeq(value, To::Next, To::Deny));
                }
                out.push(Op::Ja(To::Pass));
            }
            // jeq nr, ld the argument, a jeq to the deny for each value,
            // then on to the service's program.
            Rule::NoneOf { arg, values } => {
                out.push(Op::Jeq(
                    nr,
                    To::Next,
                    To::Skip(values.len().checked_add(2)?),
                ));
                out.push(Op::Load(arg_low(arg)?));
                for &value in values {
                    out.push(Op::Jeq(value, To::Deny, To::Next));
                }
                out.push(Op::Ja(To::Pass));
            }
            Rule::Never => out.push(Op::Jeq(nr, To::Deny, To::Next)),
        }
    }
    // No rule named it: on to the service's program, past the deny.
    out.push(Op::Ja(To::Pass));
    Some(out)
}

/// The instructions in front of every service's program: the rules, then
/// the deny they jump to. The service's program starts right after.
pub(crate) fn prefix() -> Option<Vec<Insn>> {
    let ops = ops()?;
    let deny = ops.len();
    let pass = deny.checked_add(1)?;
    let mut out = Vec::with_capacity(pass);
    for (at, op) in ops.into_iter().enumerate() {
        let from = at.checked_add(1)?;
        let offset = |to: To| -> Option<usize> {
            match to {
                To::Next => Some(0),
                To::Skip(n) => Some(n),
                To::Deny => deny.checked_sub(from),
                To::Pass => pass.checked_sub(from),
            }
        };
        let short = |to: To| u8::try_from(offset(to)?).ok();
        let insn = |code: u16, jt: u8, jf: u8, k: u32| Insn { code, jt, jf, k };
        out.push(match op {
            Op::Load(k) => insn(LD_ABS, 0, 0, k),
            Op::Jeq(k, t, f) => insn(JEQ, short(t)?, short(f)?, k),
            Op::Jset(k, t, f) => insn(JSET, short(t)?, short(f)?, k),
            Op::Ja(to) => insn(JA, 0, 0, u32::try_from(offset(to)?).ok()?),
        });
    }
    out.push(Insn {
        code: RET,
        jt: 0,
        jf: 0,
        k: DENY,
    });
    Some(out)
}

/// What a service's child loads: [`prefix`], then the service's program
/// unchanged, as a launcher stacks it from the file the image build wrote.
/// `None` if the program is empty or the two together are longer than the
/// kernel takes.
#[cfg(test)]
pub(crate) fn service_program(service: &[Insn]) -> Option<Vec<Insn>> {
    crate::sandbox::stack(&prefix()?, service)
}

#[cfg(test)]
mod tests;
