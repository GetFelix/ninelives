//! A slot of a child pool (decision 0017; init.md, "Child pools"): what its
//! launcher builds for one child before `clone3`, and the record a child
//! that fails before `execve` sends back. Pure; `linux` is the slot's
//! launcher and the relay in its service's launcher.

#![cfg_attr(not(test), allow(dead_code))]

use std::ffi::CString;

use crate::config::pool::Pool;
use crate::start::Limit;

/// What a slot's child does between `clone3` and `execve`, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// Unblock every signal and reset the handlers.
    Signals,
    Setsid,
    /// Per-child core-scheduling cookie (`PR_SCHED_CORE_CREATE`), skipped when
    /// the kernel lacks `CONFIG_SCHED_CORE` (`EINVAL`/`ENOSYS`) or the machine
    /// has no SMT threads (`ENODEV`, Linux `sched_core_share_pid`).
    SchedCore,
    /// stderr a copy of stdout, the service's output pipe.
    Stdio,
    /// The start's fds onto 0, then 3 upward ([`start_fd`]), in order,
    /// kept across `execve`.
    Fds,
    /// Everything above them close-on-exec.
    CloseRange,
    Rlimits,
    Landlock,
    Seccomp,
    Execve,
}

impl Step {
    pub(crate) const ALL: [Step; 10] = [
        Step::Signals,
        Step::Setsid,
        Step::SchedCore,
        Step::Stdio,
        Step::Fds,
        Step::CloseRange,
        Step::Rlimits,
        Step::Landlock,
        Step::Seccomp,
        Step::Execve,
    ];

    fn code(self) -> u8 {
        let i = Step::ALL.iter().position(|s| *s == self).unwrap_or(0);
        u8::try_from(i).unwrap_or(u8::MAX)
    }
}

/// Whether an errno from `prctl(PR_SCHED_CORE, PR_SCHED_CORE_CREATE, ...)`
/// means core scheduling does not apply on this kernel or hardware, so the
/// child should continue without a cookie instead of refusing the start:
/// - `EINVAL` / `ENOSYS`: kernel built without `CONFIG_SCHED_CORE`
/// - `ENODEV`: kernel has `CONFIG_SCHED_CORE`, but `sched_smt_present` is
///   false (no SMT threads on this machine, e.g. QEMU `-smp N`, Apple Silicon,
///   or `nosmt`), so sibling slots cannot share an SMT core anyway
pub(crate) fn sched_core_unsupported(errno: i32) -> bool {
    matches!(errno, libc::EINVAL | libc::ENOSYS | libc::ENODEV)
}

/// The record a child writes to its close-on-exec pipe when a step fails:
/// the step and its errno. A pipe that closes with nothing on it means the
/// `execve` worked.
pub(crate) const FAILURE_LEN: usize = 5;

pub(crate) fn encode_failure(step: Step, errno: i32) -> [u8; FAILURE_LEN] {
    let [a, b, c, d] = errno.to_le_bytes();
    [step.code(), a, b, c, d]
}

/// The errno of a child's failure record, or `None` for a pipe that closed
/// empty. A record of another length or with an unknown step reads as
/// `EPROTO`, never as a success.
pub(crate) fn heard(record: &[u8]) -> Option<(Step, i32)> {
    match record {
        [] => None,
        [step, a, b, c, d] => match Step::ALL.get(usize::from(*step)) {
            Some(step) => Some((*step, i32::from_le_bytes([*a, *b, *c, *d]))),
            None => Some((Step::Execve, libc::EPROTO)),
        },
        _ => Some((Step::Execve, libc::EPROTO)),
    }
}

/// What a slot's launcher builds for one child before the clone, so the
/// child allocates nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Exec {
    pub(crate) path: CString,
    /// The program's path first, then the start's arguments.
    pub(crate) argv: Vec<CString>,
    /// The pool's `env`, and nothing of the service's.
    pub(crate) env: Vec<CString>,
    pub(crate) rlimits: Vec<(Limit, u64)>,
    pub(crate) oom_score_adj: i16,
}

/// The child's program and environment for these arguments. `None` if an
/// argument holds a NUL, which [`crate::relay::check_start`] refuses
/// already, or the pool names a limit the init does not know.
pub(crate) fn exec(pool: &Pool, args: &[&[u8]]) -> Option<Exec> {
    let path = CString::new(pool.exec.as_bytes()).ok()?;
    let mut argv = Vec::with_capacity(args.len().saturating_add(1));
    argv.push(path.clone());
    for arg in args {
        argv.push(CString::new(*arg).ok()?);
    }
    let env = pool
        .env
        .iter()
        .map(|(k, v)| CString::new(format!("{k}={v}")).ok())
        .collect::<Option<Vec<_>>>()?;
    let rlimits = pool
        .rlimits
        .iter()
        .map(|(name, &v)| Limit::from_name(name).map(|l| (l, v)))
        .collect::<Option<Vec<_>>>()?;
    Some(Exec {
        path,
        argv,
        env,
        rlimits,
        oom_score_adj: pool.oom_score_adj,
    })
}

/// The line a slot's launcher writes to its service's output for each
/// start and exit, which PID 1 records as the service's: the slot and what
/// happened, in a fixed form with no text from the start.
pub(crate) fn note(slot: u32, what: Note) -> String {
    match what {
        Note::Started => format!("init slot {slot}: started\n"),
        Note::Refused(errno) => format!("init slot {slot}: start refused (errno {errno})\n"),
        Note::Exited(code) => format!("init slot {slot}: exited with {code}\n"),
        Note::Killed(signal) => format!("init slot {slot}: killed by signal {signal}\n"),
        Note::Reset => format!("init slot {slot}: emptied\n"),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Note {
    Started,
    Refused(i32),
    Exited(i32),
    Killed(i32),
    Reset,
}

#[cfg(target_os = "linux")]
pub(crate) mod empty;
#[cfg(all(target_os = "linux", not(test)))]
pub(crate) mod linux;

/// Where a start's `i`th fd goes in the child: the first on its stdin, fd
/// 0, in place of the slot launcher's `/dev/null`, which a program can take
/// without `unsafe`, and the rest on 3 upward, past stdout and stderr.
pub(crate) fn start_fd(i: usize) -> i32 {
    match i {
        0 => 0,
        i => 2i32.saturating_add(i32::try_from(i).unwrap_or(i32::MAX)),
    }
}

/// The lowest fd a child's start fds leave free: past the last one
/// [`start_fd`] placed, and never below 3, past stdout and stderr.
pub(crate) fn first_unplaced(count: usize) -> i32 {
    match count.checked_sub(1) {
        Some(last) => start_fd(last).saturating_add(1).max(3),
        None => 3,
    }
}

#[cfg(test)]
mod tests;
