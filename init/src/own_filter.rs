//! PID 1's own seccomp filter, the last step of the drop (init.md,
//! "Privilege", step 6; S24, #68): an allow-list of what the loop and its
//! worker thread call once boot is over. Everything else, the `setuid`
//! family, `mount`, `ptrace`, `bpf`, `kexec_load`, module loading,
//! `quotactl`, `clone` and `clone3`, `execve`, sockets and every `ioctl`,
//! fails with `EKEYREJECTED` (#85). Pure: the image build compiles it
//! (`init filters`, `filters.rs`), and `linux` reads that file back, checks
//! it and loads it.
//!
//! The list comes from an audit of every call after `host::LinuxOs::new`,
//! in the code and in Rust's std and glibc beneath it, on both machines.
//! Where an argument says what a call does and is a plain number, the
//! filter checks it too: `kill` only sends `SIGKILL`, `pidfd_send_signal`
//! only `SIGTERM`, `reboot` only restarts or powers off, `prctl` only names
//! the thread, and no mapping is ever made executable.

use crate::machine::{BootOutcome, Failure};
use crate::record::{MachineState, Record};
use crate::sandbox::{AUDIT_ARCH, Insn, MAX_INSNS, RET_ALLOW};

/// The step a failed load is recorded with, a step of the drop.
pub(crate) const STEP: &str = "drop: seccomp";

/// `SECCOMP_RET_ERRNO | EKEYREJECTED`, the deny every filter uses (#85).
pub(crate) const DENY: u32 = 0x0005_0000 | 129;

/// What the filter asks of a call besides its number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Check {
    /// Allowed whatever its arguments.
    Any,
    /// Allowed only if the low 32 bits of argument `arg` are one of these.
    /// Every argument checked this way is an `int` the kernel truncates, so
    /// the high half cannot change what the call does.
    OneOf { arg: u32, values: &'static [u32] },
    /// Allowed only if argument `arg` has none of these bits.
    NoneOf { arg: u32, bits: u32 },
}

const SIGKILL: u32 = 9;
const SIGTERM: u32 = 15;
const SIGABRT: u32 = 6;
const PR_SET_NAME: u32 = 15;
const F_GETFD: u32 = 1;
const PROT_EXEC: u32 = 4;
const RESTART: u32 = 0x0123_4567;
const POWER_OFF: u32 = 0x4321_fedc;

/// Every call PID 1 may make after the filter loads, with its check.
pub(crate) fn calls() -> Vec<(libc::c_long, Check)> {
    use Check::{Any, NoneOf, OneOf};
    let calls = vec![
        // Files: the console, the watchdog, `/dev/kmsg`, the service
        // pipes, the request FIFO, the signalfd and eventfd, `cgroup.kill`,
        // `cgroup.events`, the records and output on `$DATA`, the role and
        // env, and `state.json`.
        (libc::SYS_read, Any),
        (libc::SYS_write, Any),
        // glibc's fatal messages, just before an abort.
        (libc::SYS_writev, Any),
        (libc::SYS_close, Any),
        // Rust's debug builds, as the namespace tests run, check that an fd
        // is still open when it is dropped. Only that query.
        (
            libc::SYS_fcntl,
            OneOf {
                arg: 1,
                values: &[F_GETFD],
            },
        ),
        (libc::SYS_openat, Any),
        (libc::SYS_openat2, Any),
        (libc::SYS_fstat, Any),
        (libc::SYS_newfstatat, Any),
        (libc::SYS_statx, Any),
        (libc::SYS_pread64, Any),
        (libc::SYS_renameat, Any),
        // The shutdown sync, on the worker.
        (libc::SYS_fsync, Any),
        (libc::SYS_syncfs, Any),
        (libc::SYS_sync, Any),
        // The loop's wait and time.
        (libc::SYS_ppoll, Any),
        (libc::SYS_nanosleep, Any),
        (libc::SYS_clock_gettime, Any),
        // The clock watch (T69): re-arming its timerfd, and the kernel's
        // sync state. `adjtimex` and `clock_adjtime` can set the clock only
        // with `CAP_SYS_TIME`, which PID 1 never holds, so only the read
        // goes through; glibc's `adjtimex` is `clock_adjtime` on some
        // machines.
        (libc::SYS_timerfd_settime, Any),
        (libc::SYS_adjtimex, Any),
        (libc::SYS_clock_adjtime, Any),
        (libc::SYS_restart_syscall, Any),
        // Children: reaping, and the two signals a stop sends.
        (libc::SYS_wait4, Any),
        (libc::SYS_waitid, Any),
        (
            libc::SYS_kill,
            OneOf {
                arg: 1,
                values: &[SIGKILL],
            },
        ),
        (
            libc::SYS_pidfd_send_signal,
            OneOf {
                arg: 1,
                values: &[SIGTERM],
            },
        ),
        // `CAP_KILL` and `CAP_SYS_BOOT` raised around their calls. The
        // kernel refuses anything outside the permitted set.
        (libc::SYS_capget, Any),
        (libc::SYS_capset, Any),
        (
            libc::SYS_reboot,
            OneOf {
                arg: 2,
                values: &[RESTART, POWER_OFF],
            },
        ),
        // The launchers' sockets.
        (libc::SYS_recvmsg, Any),
        (libc::SYS_sendto, Any),
        // Memory, threads and locks under std and glibc.
        (libc::SYS_brk, Any),
        (
            libc::SYS_mmap,
            NoneOf {
                arg: 2,
                bits: PROT_EXEC,
            },
        ),
        (
            libc::SYS_mprotect,
            NoneOf {
                arg: 2,
                bits: PROT_EXEC,
            },
        ),
        (libc::SYS_munmap, Any),
        (libc::SYS_mremap, Any),
        (libc::SYS_madvise, Any),
        (libc::SYS_futex, Any),
        (libc::SYS_sched_yield, Any),
        (libc::SYS_getrandom, Any),
        // The worker thread's own start, which can come after the load.
        (libc::SYS_rt_sigprocmask, Any),
        (libc::SYS_set_robust_list, Any),
        (libc::SYS_rseq, Any),
        (
            libc::SYS_prctl,
            OneOf {
                arg: 0,
                values: &[PR_SET_NAME],
            },
        ),
        (libc::SYS_exit, Any),
        // The panic hook's `getpid` and `exit_group`, and an abort (an
        // allocation failure), which ends in a kernel panic.
        (libc::SYS_getpid, Any),
        (libc::SYS_gettid, Any),
        (
            libc::SYS_tgkill,
            OneOf {
                arg: 2,
                values: &[SIGABRT],
            },
        ),
        (libc::SYS_exit_group, Any),
    ];
    calls.into_iter().chain(ARCH_ONLY.iter().copied()).collect()
}

/// rustix opens with `open` itself on x86_64; aarch64 has only `openat`.
#[cfg(target_arch = "x86_64")]
const ARCH_ONLY: &[(libc::c_long, Check)] = &[(libc::SYS_open, Check::Any)];
#[cfg(not(target_arch = "x86_64"))]
const ARCH_ONLY: &[(libc::c_long, Check)] = &[];

// Classic BPF opcodes and the fields of `struct seccomp_data`.
const LD_ABS: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
const JEQ: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
const JSET: u16 = 0x45; // BPF_JMP | BPF_JSET | BPF_K
const RET: u16 = 0x06; // BPF_RET | BPF_K
const NR: u32 = 0;
const ARCH: u32 = 4;

/// Where argument `arg`'s low half is in `struct seccomp_data`.
fn arg_low(arg: u32) -> Option<u32> {
    arg.checked_mul(8)?.checked_add(16)
}

fn insn(code: u16, jt: u8, jf: u8, k: u32) -> Insn {
    Insn { code, jt, jf, k }
}

/// The instructions that decide one call once its number matched: each
/// ends in a return, so the number need not stay loaded.
fn block(check: Check) -> Option<Vec<Insn>> {
    Some(match check {
        Check::Any => vec![insn(RET, 0, 0, RET_ALLOW)],
        // ld arg, one jeq per value to the allow, ret deny, ret allow.
        Check::OneOf { arg, values } => {
            let n = values.len();
            let mut out = vec![insn(LD_ABS, 0, 0, arg_low(arg)?)];
            for (i, &v) in values.iter().enumerate() {
                out.push(insn(JEQ, u8::try_from(n.checked_sub(i)?).ok()?, 0, v));
            }
            out.push(insn(RET, 0, 0, DENY));
            out.push(insn(RET, 0, 0, RET_ALLOW));
            out
        }
        // ld arg, jset to the deny, ret allow, ret deny.
        Check::NoneOf { arg, bits } => vec![
            insn(LD_ABS, 0, 0, arg_low(arg)?),
            insn(JSET, 1, 0, bits),
            insn(RET, 0, 0, RET_ALLOW),
            insn(RET, 0, 0, DENY),
        ],
    })
}

/// The filter: another architecture is denied outright, so an x86_64
/// program cannot reach the 32-bit table; then each call's number, with
/// its block after it; then the deny for everything not listed. x32's
/// numbers have bit 30 set and match none of these. `None` only if the
/// list could not fit, which the tests rule out.
pub(crate) fn program() -> Option<Vec<Insn>> {
    let mut out = vec![
        insn(LD_ABS, 0, 0, ARCH),
        // Equal: on to the number. Otherwise: to the deny just after.
        insn(JEQ, 1, 0, AUDIT_ARCH),
        insn(RET, 0, 0, DENY),
        insn(LD_ABS, 0, 0, NR),
    ];
    for (nr, check) in calls() {
        let block = block(check)?;
        out.push(insn(
            JEQ,
            0,
            u8::try_from(block.len()).ok()?,
            u32::try_from(nr).ok()?,
        ));
        out.extend(block);
    }
    out.push(insn(RET, 0, 0, DENY));
    (out.len() <= MAX_INSNS).then_some(out)
}

/// The boot's outcome once the load was tried, and a record of the load
/// to go out first, if one is owed. A failed load powers off, as any failed
/// step of the drop does. But a boot already powering off keeps its own
/// failure, most often a failed drop: a PID 1 still without
/// `no_new_privs` or `CAP_SYS_ADMIN` cannot load a filter at all, and the
/// record must name the step that failed first, not the load it then kept
/// from working (I18). That load's failure is still recorded, before it.
pub(crate) fn after_load(
    boot: BootOutcome,
    loaded: Result<(), i32>,
) -> (BootOutcome, Option<Record>) {
    match (boot, loaded) {
        (boot, Ok(())) => (
            boot,
            Some(Record {
                step: Some(STEP),
                result: Some("loaded"),
                ..Record::new(MachineState::Booting)
            }),
        ),
        (BootOutcome::PowerOff(first), Err(errno)) => (
            BootOutcome::PowerOff(first),
            Some(Record {
                step: Some(STEP),
                result: Some("not loaded"),
                error: Some(errno),
                ..Record::new(MachineState::Booting)
            }),
        ),
        (_, Err(errno)) => (BootOutcome::PowerOff(Failure { step: STEP, errno }), None),
    }
}

#[cfg(all(target_os = "linux", not(test)))]
pub(crate) mod linux;

#[cfg(test)]
mod tests;
