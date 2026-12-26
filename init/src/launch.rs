//! The messages between PID 1 and a service's launcher (init.md,
//! "Launchers"): their fixed layouts, and the checks each side makes on what
//! it receives. Pure, so both sides are tested without a socket.
//!
//! Each message is one `SOCK_SEQPACKET` datagram of at most
//! `MAX_DATAGRAM` bytes: a type byte and the generation (`u64`,
//! little-endian), then a fixed body, except `start`, whose values vary.
//!
//! | Type | Body |
//! |---|---|
//! | `start` | count (`u8`), then per value: name length (`u8`), name, value length (`u16`), value; then the scope (`u8`): 0 none, 1 `first-boot`, 2 `core`, 3 `storage`, 4 `worker`, 5 `issuer` |
//! | `go` | none |
//! | `ready` | none; the child's pidfd travels as `SCM_RIGHTS` |
//! | `setup_failed` | step (`u8`), errno (`i32`) |
//! | `started` | none: the child's `execve` succeeded |
//! | `up` | none; generation 0 |
//! | `up_failed` | step (`u8`, an index into `launcher::FAILURES`), errno (`i32`); generation 0 |
//! | `faults` | test image only: per `fault::LauncherAttempt::ALL`, in order, its index (`u8`) and errno (`i32`, 0 if the call went through); then the launcher's read-back after its drop: uids and gids (3 `u32` each), groups (`u32`), the permitted, effective, inheritable, ambient and bounding sets (`u64` each), securebits (`u32`), no_new_privs and dumpable (`u8`, 0 or 1), fsuid and fsgid (`u32`); generation 0 |
//!
//! A launcher sends `up` or `up_failed` once, as its first message, before
//! it waits for `start`; the test image's launcher sends `faults` just
//! before `up`, and only its PID 1 reads one. After `go` it answers once more, `started` or
//! `setup_failed`, so PID 1 knows how the `execve` went before it acts on
//! the child's exit.
//!
//! Neither side trusts the other. The launcher runs at its service's uid,
//! so PID 1 refuses anything but the exact layouts. The launcher refuses a
//! `start` whose names are not its own `join_env` list in order, or whose
//! values a join could not have written, so a compromised PID 1 can choose
//! no more than the join could. Only the phase 0 firewall's launcher takes
//! a scope, one of five fixed words.
//!

use crate::config::Role;
use crate::firewall::Scope;
use crate::launcher;
#[cfg(feature = "test-image")]
use crate::privilege::State;

/// The largest datagram either side sends or accepts.
pub(crate) const MAX_DATAGRAM: usize = 8 * 1024;

/// A `join_env` value is under 1 KiB (init.md, "Launchers").
pub(crate) const MAX_VALUE: usize = 1023;

const START: u8 = 1;
const GO: u8 = 2;
const READY: u8 = 3;
const SETUP_FAILED: u8 = 4;
const UP: u8 = 5;
const UP_FAILED: u8 = 6;
const STARTED: u8 = 7;
#[cfg(feature = "test-image")]
const FAULTS: u8 = 8;

/// The type byte and the generation.
const HEADER: usize = 9;
const SETUP_FAILED_LEN: usize = HEADER + 1 + 4;

const UP_FAILED_LEN: usize = HEADER + 1 + 4;

#[cfg(feature = "test-image")]
const FAULTS_LEN: usize =
    HEADER + crate::fault::LauncherAttempt::ALL.len() * (1 + 4) + STATE_LEN + FDS_LEN;

/// The longest datagram PID 1 reads from a launcher before `up`: `up`,
/// `up failed` and, in the test image, `faults`. Each must fit, or PID 1
/// takes it as too long and the launcher as lost.
pub(crate) const FIRST_REPLY_MAX: usize = 256;
const _: () = assert!(UP_FAILED_LEN <= FIRST_REPLY_MAX);
#[cfg(feature = "test-image")]
const _: () = assert!(FAULTS_LEN <= FIRST_REPLY_MAX);

/// The fds in `faults`: how many are open, how many are extra, and the two
/// flags.
#[cfg(feature = "test-image")]
const FDS_LEN: usize = 2 * 4 + 2;

/// A drop's read-back in `faults`.
#[cfg(feature = "test-image")]
const STATE_LEN: usize = 6 * 4 + 4 + 5 * 8 + 4 + 2 + 2 * 4;

/// The largest errno the kernel returns (`MAX_ERRNO`).
const MAX_ERRNO: i32 = 4095;

/// A `join_env` name and its value.
pub(crate) type Value<'a> = (&'a str, &'a str);

/// From PID 1 to a launcher.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Command<'a> {
    /// Start one instance, with the `join_env` values, name and value, and
    /// for the phase 0 firewall the scope, its last argument.
    Start {
        generation: u64,
        values: Vec<Value<'a>>,
        scope: Option<Scope>,
    },
    /// PID 1 has recorded the child's pid; it may `execve`.
    Go { generation: u64 },
}

/// From a launcher to PID 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reply {
    /// The child finished its setup and waits for `go`.
    Ready { generation: u64 },
    /// The child exited before `execve`, or a step failed.
    SetupFailed {
        generation: u64,
        step: Step,
        errno: i32,
    },
    /// After `go`: the child's `execve` succeeded, or the child was gone
    /// before it could fail.
    Started { generation: u64 },
}

impl Reply {
    pub(crate) fn generation(self) -> u64 {
        match self {
            Reply::Ready { generation }
            | Reply::SetupFailed { generation, .. }
            | Reply::Started { generation } => generation,
        }
    }
}

/// A launcher's first message: its drop worked and the kernel confirmed it,
/// or the step it stopped at, one of `launcher::FAILURES`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Up {
    Up,
    Failed { step: &'static str, errno: i32 },
}

/// Where a start failed, for `setup_failed` and the service's record. The
/// launcher's own steps around `clone3`, then the child's, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    OomScore,
    Clone3,
    /// The child's signal mask and dispositions, reset.
    Signals,
    Setsid,
    Stdio,
    CloseRange,
    Chdir,
    Rlimits,
    Capabilities,
    Landlock,
    Seccomp,
    Execve,
    /// The child exited before `execve` without reporting a step.
    Exited,
}

const STEPS: [Step; 13] = [
    Step::OomScore,
    Step::Clone3,
    Step::Signals,
    Step::Setsid,
    Step::Stdio,
    Step::CloseRange,
    Step::Chdir,
    Step::Rlimits,
    Step::Capabilities,
    Step::Landlock,
    Step::Seccomp,
    Step::Execve,
    Step::Exited,
];

impl Step {
    /// The step's name. PID 1's records name the coarser `service::Step`,
    /// so only the tests read this for now.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn name(self) -> &'static str {
        match self {
            Step::OomScore => "oom_score_adj",
            Step::Clone3 => "clone3",
            Step::Signals => "signals",
            Step::Setsid => "setsid",
            Step::Stdio => "stdio",
            Step::CloseRange => "close_range",
            Step::Chdir => "chdir",
            Step::Rlimits => "rlimits",
            Step::Capabilities => "capabilities",
            Step::Landlock => "landlock",
            Step::Seccomp => "seccomp",
            Step::Execve => "execve",
            Step::Exited => "exited",
        }
    }

    /// Its number on the wire. `Signals` came last, so it has the next.
    pub(crate) fn code(self) -> u8 {
        match self {
            Step::OomScore => 1,
            Step::Clone3 => 2,
            Step::Setsid => 3,
            Step::Stdio => 4,
            Step::CloseRange => 5,
            Step::Chdir => 6,
            Step::Rlimits => 7,
            Step::Capabilities => 8,
            Step::Landlock => 9,
            Step::Seccomp => 10,
            Step::Execve => 11,
            Step::Exited => 12,
            Step::Signals => 13,
        }
    }

    pub(crate) fn from_code(code: u8) -> Option<Step> {
        STEPS.into_iter().find(|s| s.code() == code)
    }
}

/// Why a message was refused. Either side treats any of these as the
/// other side being broken or compromised, never as a reason to guess.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Bad {
    Empty,
    UnknownType,
    /// A layout's length is not exactly what its type gives.
    Length,
    TooLarge,
    /// A `start` whose names are not the launcher's `join_env` list.
    Names,
    /// A value that is not printable ASCII, or is 1 KiB or longer.
    Value,
    /// A generation no greater than the last `start`'s.
    Generation,
    /// A scope byte that names none, or a scope for a service that takes
    /// none, or none for the one that does.
    Scope,
    UnknownStep,
    Errno,
    /// A `start` while a child waits for `go`, or a `go` for no waiting
    /// child or another generation.
    Order,
}

/// The largest `start` a service with these `join_env` names can need:
/// every value at `MAX_VALUE`. `init check` refuses a list for which this
/// is over `MAX_DATAGRAM`, so a start never fails for its size.
pub(crate) fn start_max_len<S: AsRef<str>>(names: &[S]) -> usize {
    // The count, then the values, then the scope byte.
    names.iter().fold(HEADER.saturating_add(2), |len, name| {
        len.saturating_add(1)
            .saturating_add(name.as_ref().len())
            .saturating_add(2)
            .saturating_add(MAX_VALUE)
    })
}

/// A value a join could have written: printable ASCII, under 1 KiB.
pub(crate) fn valid_value(value: &str) -> bool {
    value.len() <= MAX_VALUE && value.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

fn header(kind: u8, generation: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER);
    out.push(kind);
    out.extend_from_slice(&generation.to_le_bytes());
    out
}

/// `start` with no scope, as PID 1 sends it to every service after phase 0;
/// the tests' shorthand.
#[cfg(test)]
pub(crate) fn encode_start(generation: u64, values: &[(&str, &str)]) -> Result<Vec<u8>, Bad> {
    encode_start_with(generation, values, None)
}

/// `start`, as PID 1 sends it. PID 1 checks the values as the launcher
/// will, so a value the join wrote badly fails the start on PID 1's side
/// with a reason, not as a broken launcher. The last byte is the scope:
/// 0 for none.
pub(crate) fn encode_start_with(
    generation: u64,
    values: &[(&str, &str)],
    scope: Option<Scope>,
) -> Result<Vec<u8>, Bad> {
    let count = u8::try_from(values.len()).map_err(|_| Bad::TooLarge)?;
    let mut out = header(START, generation);
    out.push(count);
    for (name, value) in values {
        if !valid_value(value) {
            return Err(Bad::Value);
        }
        let name_len = u8::try_from(name.len()).map_err(|_| Bad::TooLarge)?;
        let value_len = u16::try_from(value.len()).map_err(|_| Bad::Value)?;
        out.push(name_len);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&value_len.to_le_bytes());
        out.extend_from_slice(value.as_bytes());
    }
    out.push(scope_code(scope));
    if out.len() > MAX_DATAGRAM {
        return Err(Bad::TooLarge);
    }
    Ok(out)
}

pub(crate) fn encode_go(generation: u64) -> Vec<u8> {
    header(GO, generation)
}

pub(crate) fn encode_reply(reply: Reply) -> Vec<u8> {
    match reply {
        Reply::Ready { generation } => header(READY, generation),
        Reply::Started { generation } => header(STARTED, generation),
        Reply::SetupFailed {
            generation,
            step,
            errno,
        } => {
            let mut out = header(SETUP_FAILED, generation);
            out.push(step.code());
            out.extend_from_slice(&errno.to_le_bytes());
            out
        }
    }
}

/// `up` or `up_failed`. A step with no code goes as one PID 1 refuses, so
/// the failure is still reported, as a broken launcher.
pub(crate) fn encode_up(up: Up) -> Vec<u8> {
    match up {
        Up::Up => header(UP, 0),
        Up::Failed { step, errno } => {
            let mut out = header(UP_FAILED, 0);
            out.push(launcher::failure_code(step).unwrap_or(u8::MAX));
            out.extend_from_slice(&errno.to_le_bytes());
            out
        }
    }
}

/// A launcher's first message, as PID 1 reads it. The step comes back as
/// PID 1's own copy of the name.
pub(crate) fn decode_up(bytes: &[u8]) -> Result<Up, Bad> {
    let (kind, generation, body) = split_header(bytes)?;
    if !matches!(kind, UP | UP_FAILED) {
        return Err(Bad::UnknownType);
    }
    if generation != 0 {
        return Err(Bad::Generation);
    }
    match kind {
        UP if body.is_empty() => Ok(Up::Up),
        UP_FAILED if bytes.len() == UP_FAILED_LEN => {
            let (&code, errno) = body.split_first().ok_or(Bad::Length)?;
            let step = launcher::FAILURES
                .get(usize::from(code))
                .copied()
                .ok_or(Bad::UnknownStep)?;
            let errno = i32::from_le_bytes(errno.try_into().map_err(|_| Bad::Length)?);
            if !(0..=MAX_ERRNO).contains(&errno) {
                return Err(Bad::Errno);
            }
            Ok(Up::Failed { step, errno })
        }
        _ => Err(Bad::Length),
    }
}

/// The test image's `faults`: what each launcher attempt got, its drop's
/// read-back, and the fds it holds.
#[cfg(feature = "test-image")]
pub(crate) fn encode_faults(
    faults: &[crate::fault::Fault],
    dropped: &State,
    fds: crate::fault::Fds,
) -> Vec<u8> {
    let mut out = header(FAULTS, 0);
    for (attempt, got) in faults {
        let code = crate::fault::LauncherAttempt::ALL
            .iter()
            .position(|a| a == attempt)
            .and_then(|i| u8::try_from(i).ok())
            .unwrap_or(u8::MAX);
        out.push(code);
        out.extend_from_slice(&got.err().unwrap_or(0).to_le_bytes());
    }
    for id in dropped.uid.iter().chain(&dropped.gid) {
        out.extend_from_slice(&id.to_le_bytes());
    }
    out.extend_from_slice(
        &u32::try_from(dropped.groups)
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    for set in [
        dropped.permitted,
        dropped.effective,
        dropped.inheritable,
        dropped.ambient,
        dropped.bounding,
    ] {
        out.extend_from_slice(&set.to_le_bytes());
    }
    out.extend_from_slice(&dropped.securebits.to_le_bytes());
    out.push(u8::from(dropped.no_new_privs));
    out.push(u8::from(dropped.dumpable));
    out.extend_from_slice(&dropped.fsuid.to_le_bytes());
    out.extend_from_slice(&dropped.fsgid.to_le_bytes());
    out.extend_from_slice(&fds.open.to_le_bytes());
    out.extend_from_slice(&fds.extra.to_le_bytes());
    out.push(u8::from(fds.stdin));
    out.push(u8::from(fds.stdio));
    out
}

/// `faults`, as the test image's PID 1 reads it: every attempt, in order,
/// each with an errno the kernel could return, or 0, then a read-back
/// whose flags are 0 or 1, then the fds, with no more extra than open and
/// flags that are 0 or 1.
#[cfg(feature = "test-image")]
pub(crate) fn decode_faults(bytes: &[u8]) -> Result<crate::fault::Report, Bad> {
    let (kind, generation, mut body) = split_header(bytes)?;
    if kind != FAULTS {
        return Err(Bad::UnknownType);
    }
    if generation != 0 {
        return Err(Bad::Generation);
    }
    if bytes.len() != FAULTS_LEN {
        return Err(Bad::Length);
    }
    let mut attempts = Vec::with_capacity(crate::fault::LauncherAttempt::ALL.len());
    for (i, attempt) in crate::fault::LauncherAttempt::ALL.into_iter().enumerate() {
        let (&code, errno) = take(&mut body, 5)?.split_first().ok_or(Bad::Length)?;
        if usize::from(code) != i {
            return Err(Bad::UnknownStep);
        }
        let errno = i32::from_le_bytes(errno.try_into().map_err(|_| Bad::Length)?);
        if !(0..=MAX_ERRNO).contains(&errno) {
            return Err(Bad::Errno);
        }
        attempts.push((attempt, if errno == 0 { Ok(()) } else { Err(errno) }));
    }
    let mut u32s = |n: usize| -> Result<Vec<u32>, Bad> {
        (0..n)
            .map(|_| {
                let b = take(&mut body, 4)?;
                Ok(u32::from_le_bytes(b.try_into().map_err(|_| Bad::Length)?))
            })
            .collect()
    };
    let ids = u32s(7)?;
    let mut sets = [0u64; 5];
    for set in &mut sets {
        *set = u64::from_le_bytes(take(&mut body, 8)?.try_into().map_err(|_| Bad::Length)?);
    }
    let securebits = u32::from_le_bytes(take(&mut body, 4)?.try_into().map_err(|_| Bad::Length)?);
    let flag = |b: u8| match b {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Bad::Value),
    };
    let &[no_new_privs, dumpable] = take(&mut body, 2)? else {
        return Err(Bad::Length);
    };
    let fsuid = u32::from_le_bytes(take(&mut body, 4)?.try_into().map_err(|_| Bad::Length)?);
    let fsgid = u32::from_le_bytes(take(&mut body, 4)?.try_into().map_err(|_| Bad::Length)?);
    let open = u32::from_le_bytes(take(&mut body, 4)?.try_into().map_err(|_| Bad::Length)?);
    let extra = u32::from_le_bytes(take(&mut body, 4)?.try_into().map_err(|_| Bad::Length)?);
    let &[stdin, stdio] = take(&mut body, 2)? else {
        return Err(Bad::Length);
    };
    if extra > open {
        return Err(Bad::Value);
    }
    let fds = crate::fault::Fds {
        open,
        extra,
        stdin: flag(stdin)?,
        stdio: flag(stdio)?,
    };
    let id = |i: usize| ids.get(i).copied().ok_or(Bad::Length);
    let [permitted, effective, inheritable, ambient, bounding] = sets;
    Ok(crate::fault::Report {
        attempts,
        dropped: State {
            uid: [id(0)?, id(1)?, id(2)?],
            gid: [id(3)?, id(4)?, id(5)?],
            groups: usize::try_from(id(6)?).map_err(|_| Bad::Length)?,
            // The report carries the count; the launcher compared the list.
            group_ids: [0; crate::privilege::MAX_GROUPS],
            permitted,
            effective,
            inheritable,
            ambient,
            bounding,
            securebits,
            no_new_privs: flag(no_new_privs)?,
            dumpable: flag(dumpable)?,
            fsuid,
            fsgid,
        },
        fds,
    })
}

/// A `start` with no scope and none of PID 1's checks on its values, for
/// the test image's bad starts (`fault::BadStart`).
#[cfg(feature = "test-image")]
pub(crate) fn encode_start_unchecked(generation: u64, values: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut out = header(START, generation);
    out.push(u8::try_from(values.len()).unwrap_or(u8::MAX));
    for (name, value) in values {
        out.push(u8::try_from(name.len()).unwrap_or(u8::MAX));
        out.extend_from_slice(name);
        out.extend_from_slice(&u16::try_from(value.len()).unwrap_or(u16::MAX).to_le_bytes());
        out.extend_from_slice(value);
    }
    out.push(scope_code(None));
    out
}

/// Splits off the type byte and the generation.
fn split_header(bytes: &[u8]) -> Result<(u8, u64, &[u8]), Bad> {
    if bytes.is_empty() {
        return Err(Bad::Empty);
    }
    if bytes.len() > MAX_DATAGRAM {
        return Err(Bad::TooLarge);
    }
    let (head, body) = bytes.split_at_checked(HEADER).ok_or(Bad::Length)?;
    let (&kind, generation) = head.split_first().ok_or(Bad::Length)?;
    let generation = u64::from_le_bytes(generation.try_into().map_err(|_| Bad::Length)?);
    Ok((kind, generation, body))
}

/// Takes `n` bytes from the front of `rest`.
fn take<'a>(rest: &mut &'a [u8], n: usize) -> Result<&'a [u8], Bad> {
    let (front, back) = rest.split_at_checked(n).ok_or(Bad::Length)?;
    *rest = back;
    Ok(front)
}

/// A message from PID 1, as the launcher reads it.
pub(crate) fn decode_command(bytes: &[u8]) -> Result<Command<'_>, Bad> {
    let (kind, generation, mut body) = split_header(bytes)?;
    match kind {
        GO if body.is_empty() => Ok(Command::Go { generation }),
        GO => Err(Bad::Length),
        START => {
            let &[count] = take(&mut body, 1)? else {
                return Err(Bad::Length);
            };
            let mut values = Vec::with_capacity(usize::from(count));
            for _ in 0..count {
                let &[name_len] = take(&mut body, 1)? else {
                    return Err(Bad::Length);
                };
                let name = take(&mut body, usize::from(name_len))?;
                let value_len = take(&mut body, 2)?;
                let value_len = u16::from_le_bytes(value_len.try_into().map_err(|_| Bad::Length)?);
                let value = take(&mut body, usize::from(value_len))?;
                let name = std::str::from_utf8(name).map_err(|_| Bad::Names)?;
                let value = std::str::from_utf8(value).map_err(|_| Bad::Value)?;
                values.push((name, value));
            }
            let &[scope] = take(&mut body, 1)? else {
                return Err(Bad::Length);
            };
            let scope = scope_from_code(scope).ok_or(Bad::Scope)?;
            if !body.is_empty() {
                return Err(Bad::Length);
            }
            Ok(Command::Start {
                generation,
                values,
                scope,
            })
        }
        _ => Err(Bad::UnknownType),
    }
}

/// The launcher's checks on a `start`, beyond its layout: the names are its
/// own `join_env` list in order, every value is one a join could write, and
/// the generation is greater than the last `start`'s, so an old `start`
/// cannot be sent again.
pub(crate) fn check_start<'a, S: AsRef<str>>(
    command: &'a Command<'a>,
    join_env: &[S],
    last: Option<u64>,
) -> Result<(u64, &'a [Value<'a>]), Bad> {
    let Command::Start {
        generation, values, ..
    } = command
    else {
        return Err(Bad::UnknownType);
    };
    if values.len() != join_env.len()
        || values
            .iter()
            .zip(join_env)
            .any(|((name, _), want)| *name != want.as_ref())
    {
        return Err(Bad::Names);
    }
    if !values.iter().all(|(_, value)| valid_value(value)) {
        return Err(Bad::Value);
    }
    if last.is_some_and(|last| *generation <= last) {
        return Err(Bad::Generation);
    }
    Ok((*generation, values.as_slice()))
}

/// The launcher's check on a `start`'s scope: the phase 0 service, and only
/// it, is given one.
pub(crate) fn check_scope(command: &Command<'_>, takes_scope: bool) -> Result<Option<Scope>, Bad> {
    let Command::Start { scope, .. } = command else {
        return Err(Bad::UnknownType);
    };
    if scope.is_some() != takes_scope {
        return Err(Bad::Scope);
    }
    Ok(*scope)
}

fn scope_code(scope: Option<Scope>) -> u8 {
    match scope {
        None => 0,
        Some(Scope::FirstBoot) => 1,
        Some(Scope::Role(Role::Core)) => 2,
        Some(Scope::Role(Role::Storage)) => 3,
        Some(Scope::Role(Role::Worker)) => 4,
        Some(Scope::Role(Role::Issuer)) => 5,
    }
}

/// `None` for a byte that names no scope; `Some(None)` for 0.
fn scope_from_code(code: u8) -> Option<Option<Scope>> {
    Some(match code {
        0 => None,
        1 => Some(Scope::FirstBoot),
        2 => Some(Scope::Role(Role::Core)),
        3 => Some(Scope::Role(Role::Storage)),
        4 => Some(Scope::Role(Role::Worker)),
        5 => Some(Scope::Role(Role::Issuer)),
        _ => return None,
    })
}

/// A message from a launcher, as PID 1 reads it.
pub(crate) fn decode_reply(bytes: &[u8]) -> Result<Reply, Bad> {
    let (kind, generation, body) = split_header(bytes)?;
    match kind {
        READY if body.is_empty() => Ok(Reply::Ready { generation }),
        READY | STARTED if !body.is_empty() => Err(Bad::Length),
        STARTED => Ok(Reply::Started { generation }),
        SETUP_FAILED if bytes.len() == SETUP_FAILED_LEN => {
            let (&step, errno) = body.split_first().ok_or(Bad::Length)?;
            let step = Step::from_code(step).ok_or(Bad::UnknownStep)?;
            let errno = i32::from_le_bytes(errno.try_into().map_err(|_| Bad::Length)?);
            if !(0..=MAX_ERRNO).contains(&errno) {
                return Err(Bad::Errno);
            }
            Ok(Reply::SetupFailed {
                generation,
                step,
                errno,
            })
        }
        SETUP_FAILED => Err(Bad::Length),
        _ => Err(Bad::UnknownType),
    }
}

#[cfg(test)]
mod tests;
