//! One start of a service on its launcher's side (init.md, "Starting a
//! service"): which messages it takes in which order, what it builds before
//! `clone3` so the child only makes system calls, the child's steps, and
//! the one record the child writes back. Pure; `linux` makes the calls.
//!
//! A start is `start`, then the child's setup, then `ready` with the
//! child's pidfd, then `go`, then `execve`. The child reports through a
//! close-on-exec pipe: one byte when it is ready, a failure record if a
//! step fails, and end of file once `execve` has worked.

#![cfg_attr(not(test), allow(dead_code))]

use std::ffi::CString;

use crate::config::Service;
use crate::firewall::Scope;
use crate::launch::{Bad, Command, Step, Value, check_scope, check_start};

/// The child's steps between `clone3` and its wait for `go`, in order.
/// Seccomp is last so the service's filter can forbid what the others
/// used.
pub(crate) const CHILD: [Step; 9] = [
    Step::Signals,
    Step::Setsid,
    Step::Stdio,
    Step::CloseRange,
    Step::Chdir,
    Step::Rlimits,
    Step::Capabilities,
    Step::Landlock,
    Step::Seccomp,
];

pub(crate) trait ChildOps {
    fn apply(&mut self, step: Step) -> Result<(), i32>;
}

/// The child's setup: the first failing step stops it, so a service never
/// runs with half its restrictions.
pub(crate) fn set_up_child(ops: &mut impl ChildOps) -> Result<(), (Step, i32)> {
    for step in CHILD {
        ops.apply(step).map_err(|errno| (step, errno))?;
    }
    Ok(())
}

/// The byte a child writes when its setup is done.
pub(crate) const READY: u8 = 0xa5;
/// A failure record: the step's code and the errno, little-endian.
pub(crate) const FAILURE_LEN: usize = 5;
/// The largest errno a record carries; PID 1 refuses a larger one.
const MAX_ERRNO: i32 = 4095;
/// `EIO`, for a child that wrote something no child writes.
const EIO: i32 = 5;

pub(crate) fn encode_failure(step: Step, errno: i32) -> [u8; FAILURE_LEN] {
    let [a, b, c, d] = errno.to_le_bytes();
    [step.code(), a, b, c, d]
}

/// What the launcher read from the child's pipe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Heard {
    Ready,
    Failed {
        step: Step,
        errno: i32,
    },
    /// End of file: before `go`, the child died; after it, `execve` worked.
    Closed,
}

/// Reads one record. Anything a child would not write is a failure the
/// launcher still reports, as `exited` with `EIO`.
pub(crate) fn heard(bytes: &[u8]) -> Heard {
    let odd = Heard::Failed {
        step: Step::Exited,
        errno: EIO,
    };
    match bytes {
        [] => Heard::Closed,
        [READY] => Heard::Ready,
        &[code, a, b, c, d] => {
            let errno = i32::from_le_bytes([a, b, c, d]);
            match Step::from_code(code) {
                Some(step) if (0..=MAX_ERRNO).contains(&errno) => Heard::Failed { step, errno },
                _ => odd,
            }
        }
        _ => odd,
    }
}

/// A resource limit a service may set, as `init check` names them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Limit {
    Nofile,
    Nproc,
    Memlock,
    Core,
    Stack,
    Fsize,
}

impl Limit {
    pub(crate) fn from_name(name: &str) -> Option<Limit> {
        match name {
            "nofile" => Some(Limit::Nofile),
            "nproc" => Some(Limit::Nproc),
            "memlock" => Some(Limit::Memlock),
            "core" => Some(Limit::Core),
            "stack" => Some(Limit::Stack),
            "fsize" => Some(Limit::Fsize),
            _ => None,
        }
    }
}

/// What the launcher builds for one start before `clone3`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Exec {
    /// `exec[0]`, which `execve` runs.
    pub(crate) path: CString,
    pub(crate) argv: Vec<CString>,
    /// The config's `env` in name order, then the `join_env` values in the
    /// order of the list, less any `env_unless` leaves out: built from
    /// nothing, never the launcher's own.
    pub(crate) env: Vec<CString>,
    /// The state directory under the data partition, or `/` for a service
    /// without one.
    pub(crate) dir: CString,
    /// Soft limits only; the hard limits stay the launcher's.
    pub(crate) rlimits: Vec<(Limit, u64)>,
}

/// Builds a start's [`Exec`], with the state directory under `data`, the
/// data partition's mount, and the scope, if any, as the last argument.
/// With `unless`, boot found the service's `env_unless` file, and the
/// names it lists are left out, from `env` and from the values alike.
/// `None` if a string holds a NUL or a limit is one the launcher does not
/// know, which `init check` refuses already.
pub(crate) fn exec(
    service: &Service,
    data: &str,
    values: &[Value<'_>],
    scope: Option<Scope>,
    unless: bool,
) -> Option<Exec> {
    let c = |s: &str| CString::new(s).ok();
    let argv = service
        .exec
        .iter()
        .map(String::as_str)
        .chain(scope.map(Scope::word))
        .map(c)
        .collect::<Option<Vec<_>>>()?;
    let path = argv.first()?.clone();
    let dropped = |name: &str| {
        unless
            && service
                .env_unless
                .as_ref()
                .is_some_and(|u| u.drop.iter().any(|d| d == name))
    };
    let env = service
        .env
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .chain(values.iter().copied())
        .filter(|(k, _)| !dropped(k))
        .map(|(k, v)| c(&format!("{k}={v}")))
        .collect::<Option<Vec<_>>>()?;
    let dir = match &service.state_dir {
        Some(state) => c(&format!("{data}/{state}"))?,
        None => c("/")?,
    };
    let rlimits = service
        .rlimits
        .iter()
        .map(|(name, &v)| Limit::from_name(name).map(|l| (l, v)))
        .collect::<Option<Vec<_>>>()?;
    Some(Exec {
        path,
        argv,
        env,
        dir,
        rlimits,
    })
}

/// What the launcher accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Accepted<'a> {
    Start {
        generation: u64,
        values: &'a [Value<'a>],
        scope: Option<Scope>,
    },
    Go {
        generation: u64,
    },
}

/// The order of messages: `go` only for the child that reported `ready`,
/// once, so neither an old message nor one out of turn starts anything. A
/// newer `start` while a child waits abandons that child: PID 1 gave up on
/// it (its attempt timed out and was killed), and a launcher that refused
/// the retry would be lost for good.
#[derive(Debug, Default)]
pub(crate) struct Starts {
    last: Option<u64>,
    waiting: Option<u64>,
}

impl Starts {
    /// `takes_scope` is whether this launcher's service is the phase 0
    /// one, the only one given a scope.
    pub(crate) fn accept<'a, S: AsRef<str>>(
        &mut self,
        command: &'a Command<'a>,
        join_env: &[S],
        takes_scope: bool,
    ) -> Result<Accepted<'a>, Bad> {
        match command {
            Command::Start { .. } => {
                let (generation, values) = check_start(command, join_env, self.last)?;
                let scope = check_scope(command, takes_scope)?;
                self.last = Some(generation);
                self.waiting = None;
                Ok(Accepted::Start {
                    generation,
                    values,
                    scope,
                })
            }
            Command::Go { generation } => {
                if self.waiting != Some(*generation) {
                    return Err(Bad::Order);
                }
                self.waiting = None;
                Ok(Accepted::Go {
                    generation: *generation,
                })
            }
        }
    }

    /// The child of `generation` is ready and waits for `go`.
    pub(crate) fn ready(&mut self, generation: u64) {
        self.waiting = Some(generation);
    }
}

#[cfg(all(target_os = "linux", not(test)))]
pub(crate) mod linux;

#[cfg(test)]
mod tests;
