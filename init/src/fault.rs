//! The test image's fault hooks (init.md, "Test plan"; #98), built only
//! with the `test-image` feature. A production init has none of this.
//!
//! The first hook checks I17 from PID 1 itself: once the drop is done, PID
//! 1 tries to become root again, to become a service's uid and to mount,
//! and records what each attempt got. It runs twice: right after the drop,
//! where the capabilities and securebits alone must refuse each call with
//! `EPERM`, and again once PID 1's own seccomp filter is loaded, where the
//! filter must refuse each with its `EKEYREJECTED`. Both, because each
//! layer has to hold without the other. Every attempt is one record
//! (`step` the stage, `action` the call, `result` `refused` or `allowed`,
//! `error` the errno), and the init keeps running whatever they show:
//! the qemu test reads the records and fails on any that is not a refusal
//! with the stage's errno.

use crate::record::{MachineState, Record};

/// The step of the attempts made right after the drop.
pub(crate) const AFTER_DROP: &str = "fault hook: after drop";
/// The step of the attempts made once PID 1's own filter is loaded.
pub(crate) const AFTER_FILTER: &str = "fault hook: after seccomp";

/// One call PID 1 must not be able to make after the drop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Attempt {
    /// `setresuid(0, 0, 0)`.
    Root,
    /// `setresuid(u, u, u)` to a service's uid.
    ServiceUid(u32),
    /// A bind mount of `/run` onto itself, which changes nothing if it is
    /// ever allowed, so a failing test leaves the machine as it was.
    Mount,
}

impl Attempt {
    pub(crate) fn action(self) -> &'static str {
        match self {
            Attempt::Root => "setresuid 0",
            Attempt::ServiceUid(_) => "setresuid service",
            Attempt::Mount => "mount",
        }
    }
}

/// What the hook tries: root, then the first service's uid if the config
/// has a service, then a mount.
pub(crate) fn attempts(service_uid: Option<u32>) -> Vec<Attempt> {
    let mut out = vec![Attempt::Root];
    out.extend(service_uid.map(Attempt::ServiceUid));
    out.push(Attempt::Mount);
    out
}

/// The record of one attempt: `Err(errno)` is a refusal, `Ok` a call that
/// went through.
pub(crate) fn record(step: &'static str, attempt: Attempt, got: Result<(), i32>) -> Record {
    let (result, error) = match got {
        Ok(()) => ("allowed", None),
        Err(errno) => ("refused", Some(errno)),
    };
    Record {
        step: Some(step),
        action: Some(attempt.action()),
        result: Some(result),
        error,
        ..Record::new(MachineState::Booting)
    }
}

/// Makes each attempt and returns its record.
#[cfg(all(target_os = "linux", not(test)))]
pub(crate) fn run(step: &'static str, service_uid: Option<u32>) -> Vec<Record> {
    attempts(service_uid)
        .into_iter()
        .map(|a| record(step, a, linux::attempt(a)))
        .collect()
}

#[cfg(all(target_os = "linux", not(test)))]
mod linux {
    use super::Attempt;
    use rustix::process::Uid;
    use rustix::thread::set_thread_res_uid;

    pub(super) fn attempt(attempt: Attempt) -> Result<(), i32> {
        let got = match attempt {
            Attempt::Root => set_thread_res_uid(Uid::ROOT, Uid::ROOT, Uid::ROOT),
            Attempt::ServiceUid(u) => {
                let u = Uid::from_raw(u);
                set_thread_res_uid(u, u, u)
            }
            Attempt::Mount => rustix::mount::mount_bind("/run", "/run"),
        };
        got.map_err(|e| e.raw_os_error())
    }
}

#[cfg(test)]
mod tests;
