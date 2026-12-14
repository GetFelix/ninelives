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
//!
//! The second checks I20 from each launcher: once it has entered its own
//! sandbox, in the state it serves every start from, it tries what its
//! filter and its drop deny (`ptrace` and `prlimit64` and
//! `sched_setaffinity` on PID 1, a mount, `setresuid(0)`, a raw packet
//! socket) and reports what each got to PID 1 in a `faults` message before
//! `up` (`launch`). PID 1 records each as above, with the step
//! [`LAUNCHER`] and the service's name; it reads the message only in this
//! build, so a production launcher never sends one.

use crate::record::{MachineState, Record};

/// The step of the attempts made right after the drop.
pub(crate) const AFTER_DROP: &str = "fault hook: after drop";
/// The step of the attempts made once PID 1's own filter is loaded.
pub(crate) const AFTER_FILTER: &str = "fault hook: after seccomp";

/// The step of each launcher's attempts.
pub(crate) const LAUNCHER: &str = "fault hook: launcher";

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

/// One call a launcher must not be able to make from its own sandbox. Each
/// is chosen to change nothing that matters if it is ever allowed, so a
/// failing test still reaches its verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LauncherAttempt {
    /// `ptrace(PTRACE_SEIZE)` on PID 1, which does not stop it.
    Ptrace,
    /// A bind mount of `/run` onto itself.
    Mount,
    /// `setresuid(0, 0, 0)`.
    Root,
    /// `socket(AF_PACKET, SOCK_RAW)`, a family no service has; closed if
    /// it is ever made.
    Socket,
    /// `prlimit64` on PID 1, setting its core limit to 0.
    Prlimit,
    /// `sched_setaffinity` on PID 1, to every CPU.
    Affinity,
}

impl LauncherAttempt {
    /// Every attempt, in the order the launcher makes them and the
    /// `faults` message carries them.
    pub(crate) const ALL: [LauncherAttempt; 6] = [
        LauncherAttempt::Ptrace,
        LauncherAttempt::Mount,
        LauncherAttempt::Root,
        LauncherAttempt::Socket,
        LauncherAttempt::Prlimit,
        LauncherAttempt::Affinity,
    ];

    pub(crate) fn action(self) -> &'static str {
        match self {
            LauncherAttempt::Ptrace => "ptrace pid 1",
            LauncherAttempt::Mount => "mount",
            LauncherAttempt::Root => "setresuid 0",
            LauncherAttempt::Socket => "socket packet",
            LauncherAttempt::Prlimit => "prlimit64 pid 1",
            LauncherAttempt::Affinity => "sched_setaffinity pid 1",
        }
    }
}

/// What one launcher attempt got: `Err(errno)` is a refusal.
pub(crate) type Fault = (LauncherAttempt, Result<(), i32>);

/// The record of one attempt by `service`'s launcher.
pub(crate) fn launcher_record(service: &'static str, (attempt, got): Fault) -> Record {
    Record {
        service: Some(service),
        ..record(LAUNCHER, attempt.action(), got)
    }
}

/// The record of one attempt: `Err(errno)` is a refusal, `Ok` a call that
/// went through.
pub(crate) fn record(step: &'static str, action: &'static str, got: Result<(), i32>) -> Record {
    let (result, error) = match got {
        Ok(()) => ("allowed", None),
        Err(errno) => ("refused", Some(errno)),
    };
    Record {
        step: Some(step),
        action: Some(action),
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
        .map(|a| record(step, a.action(), linux::attempt(a)))
        .collect()
}

/// Makes each launcher attempt, in order, and returns what each got.
#[cfg(all(target_os = "linux", not(test)))]
pub(crate) fn run_launcher() -> Vec<Fault> {
    LauncherAttempt::ALL
        .into_iter()
        .map(|a| (a, linux::launcher_attempt(a)))
        .collect()
}

#[cfg(all(target_os = "linux", not(test)))]
mod linux {
    use super::{Attempt, LauncherAttempt};
    use rustix::net::{AddressFamily, SocketType, socket};
    use rustix::process::{Pid, Resource, Rlimit, Uid, prlimit};
    use rustix::thread::{CpuSet, sched_setaffinity, set_thread_res_uid};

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

    pub(super) fn launcher_attempt(attempt: LauncherAttempt) -> Result<(), i32> {
        let init = Pid::INIT;
        let got = match attempt {
            LauncherAttempt::Ptrace => {
                return crate::sys::ptrace_seize(init.as_raw_nonzero().get()).map_err(|e| {
                    e.raw_os_error()
                        .unwrap_or(rustix::io::Errno::IO.raw_os_error())
                });
            }
            LauncherAttempt::Mount => rustix::mount::mount_bind("/run", "/run"),
            LauncherAttempt::Root => set_thread_res_uid(Uid::ROOT, Uid::ROOT, Uid::ROOT),
            LauncherAttempt::Socket => {
                socket(AddressFamily::PACKET, SocketType::RAW, None).map(drop)
            }
            LauncherAttempt::Prlimit => prlimit(
                Some(init),
                Resource::Core,
                Rlimit {
                    current: Some(0),
                    maximum: Some(0),
                },
            )
            .map(drop),
            LauncherAttempt::Affinity => {
                let mut every = CpuSet::new();
                for cpu in 0..CpuSet::MAX_CPU {
                    every.set(cpu);
                }
                sched_setaffinity(Some(init), &every)
            }
        };
        got.map_err(|e| e.raw_os_error())
    }
}

#[cfg(test)]
mod tests;
