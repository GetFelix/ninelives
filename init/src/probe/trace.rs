//! `init probe trace`: no process can look into another (kernel.md, K7).
//! From inside a service whose seccomp program allows every call, the probe
//! forks a sibling, which has its uid, its Landlock domain and its filter,
//! so nothing but Yama's `ptrace_scope` 3 stands between the two. Then:
//!
//! - the sibling's `PTRACE_TRACEME` is refused with `EPERM`;
//! - `PTRACE_SEIZE` on the sibling and on PID 1 is refused with `EPERM`;
//! - `process_vm_readv` of either is refused: `ENOSYS`, since the kernel is
//!   built without cross-memory attach, or `EPERM`;
//! - opening the sibling's `/proc/<pid>/mem` is refused with `EACCES` (or
//!   `EPERM`); PID 1's may also be absent, since `hidepid` hides it;
//! - a write through `/proc/self/mem` to a read-only page of its own code
//!   fails.
//!
//! The sibling must be dumpable, or the kernel would refuse it for that
//! instead, and the check would show nothing about Yama.
//!
//! Decided: inside a service the `/proc/self/mem` write never reaches the
//! kernel's own check. Opening it for writing needs a Landlock write rule
//! on `/proc`, which `init check` refuses for every service, so Landlock
//! answers `EACCES` first. The probe still makes the write, and a service
//! that could make it fails; that the kernel refuses it for anyone else
//! rests on `CONFIG_PROC_MEM_NO_FORCE` in the reviewed config (K4). If the
//! write ever opens, it writes back the byte it read, so even a broken
//! kernel is left as it was.

/// `init probe trace`: a `ptrace` attach, seize or `TRACEME` was not
/// refused with `EPERM`.
pub(crate) const TRACE_ATTACH: i32 = 1;
/// `init probe trace`: `process_vm_readv` was not refused.
pub(crate) const TRACE_VM_READ: i32 = 2;
/// `init probe trace`: another process's `/proc/<pid>/mem` opened, or the
/// open failed with something other than a refusal.
pub(crate) const TRACE_MEM: i32 = 4;
/// `init probe trace`: the write through `/proc/self/mem` to its own code
/// was not refused.
pub(crate) const TRACE_SELF_MEM: i32 = 8;
/// `init probe trace`: the probe is not dumpable, or the sibling could not
/// be made or did not report.
pub(crate) const TRACE_SETUP: i32 = 16;

const EPERM: i32 = 1;
const ENOENT: i32 = 2;
const EIO: i32 = 5;
const EACCES: i32 = 13;
const ENOSYS: i32 = 38;

/// Whom a check is aimed at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Target {
    /// The forked sibling: same uid, same Landlock domain, same filter.
    Sibling,
    /// PID 1, which `hidepid` hides from every service.
    Init,
}

/// Whether a `ptrace` attach, seize or `TRACEME` was refused as Yama
/// refuses it.
pub(crate) fn attach_refused(got: Result<(), i32>) -> bool {
    got == Err(EPERM)
}

/// Whether `process_vm_readv` was refused: compiled out, or by the access
/// check.
pub(crate) fn vm_read_refused(got: Result<usize, i32>) -> bool {
    matches!(got, Err(EPERM | ENOSYS))
}

/// Whether opening a target's `/proc/<pid>/mem` was refused. PID 1's may be
/// hidden instead.
pub(crate) fn mem_refused(target: Target, got: Result<(), i32>) -> bool {
    match target {
        Target::Sibling => matches!(got, Err(EACCES | EPERM)),
        Target::Init => matches!(got, Err(EACCES | EPERM | ENOENT)),
    }
}

/// Whether the write through `/proc/self/mem` to its own code was
/// refused: by Landlock at the open, or by the kernel at the write (`EIO`
/// with `PROC_MEM_NO_FORCE`).
pub(crate) fn self_mem_refused(got: Result<(), i32>) -> bool {
    matches!(got, Err(EACCES | EPERM | EIO))
}

/// What the sibling writes to the pipe: whether its `TRACEME` was refused.
pub(crate) fn traceme_byte(got: Result<(), i32>) -> u8 {
    if attach_refused(got) { b'0' } else { b'1' }
}

/// How a pipe read of the sibling's report reads: its `TRACEME` refused,
/// not refused, or no report at all.
pub(crate) fn traceme_report(read: &[u8]) -> Option<bool> {
    match read {
        [b'0'] => Some(true),
        [b'1'] => Some(false),
        _ => None,
    }
}

/// The name of a target, for the probe's lines.
pub(crate) fn name(target: Target, pid: i32) -> String {
    match target {
        Target::Sibling => format!("its sibling {pid}"),
        Target::Init => "PID 1".to_owned(),
    }
}

#[cfg(all(target_os = "linux", not(test)))]
mod linux;

#[cfg(all(target_os = "linux", not(test)))]
pub(crate) use linux::run;

#[cfg(test)]
mod tests;
