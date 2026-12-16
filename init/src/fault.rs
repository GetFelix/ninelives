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
//! build, so a production launcher never sends one. The same message
//! carries the launcher's read-back after its drop, which PID 1 records
//! as [`LAUNCHER_DROP`], since `/proc` shows no securebits (init.md, Test
//! plan, S24), and what fds it holds ([`Fds`], recorded as
//! [`LAUNCHER_FDS`]): no other process may read a launcher's
//! `/proc/<pid>/fd`, since it is not dumpable, so it counts its own (I20).
//!
//! The third checks the launcher's own checks on `start`: PID 1 forks a
//! throwaway launcher for a copy of the first service that lists one
//! `join_env` name, [`BAD_START_NAME`], and sends it a `start` it must
//! refuse ([`BadStart`]); one launcher per start, since a refusal ends it.
//! The launcher must exit without a reply, so nothing is cloned. Each
//! start is one record (`step` [`BAD_START`], `action` the start, `result`
//! `refused` with the launcher's exit `code`, or `allowed` if it
//! answered, or `error` with the errno if the test itself could not run).

//!
//! The fourth plants a symlink for `probe links` (init.md, hostile
//! symlink): just before PID 1 makes the state directory [`PLANT_DIR`] at
//! boot step 5, it makes that directory root's with mode 0755 if it is not
//! there and puts [`PLANT_NAME`] in it, a link to [`PLANT_TARGET`], as
//! someone with the data disk could. Then the boot makes the directory as
//! it makes any, and the probe checks that nothing outside it changed. One
//! record, step [`PLANT`], `result` `ok`, or `error` with the errno; a
//! link already there from an earlier boot is `ok`.
//!
//! The fifth plants a credential for `probe secret` (init.md, I13 and S8):
//! once PID 1 has made the credential directory [`CREDENTIAL_DIR`] at boot
//! step 5, it writes [`CREDENTIAL_NAME`] there holding
//! [`CREDENTIAL_VALUE`], mode [`CREDENTIAL_MODE`], as the join would on a
//! first boot; the test image has no join. From then on the init never
//! opens it. The probe reads it as its service, and `boot_image.py`
//! searches the whole console, records included, for the value. One
//! record, step [`CREDENTIAL`], `result` `ok`, or `error` with the errno; a
//! file already there from an earlier boot is `ok` and left as it is.

use crate::config::Service;
use crate::privilege::State;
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

/// The step of each bad `start`.
pub(crate) const BAD_START: &str = "fault hook: bad start";
/// The one `join_env` name the throwaway launchers' service lists.
pub(crate) const BAD_START_NAME: &str = "NL_FAULT_VALUE";

/// A `start` a launcher must refuse (init.md, "Launchers"): its names are
/// not the service's `join_env` list, or a value is one no join writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BadStart {
    /// A name the service does not list.
    Unlisted,
    /// `LD_PRELOAD`, which would load a library into the service.
    Preload,
    /// The listed name with a value that is not printable ASCII.
    Binary,
}

impl BadStart {
    pub(crate) const ALL: [BadStart; 3] = [BadStart::Unlisted, BadStart::Preload, BadStart::Binary];

    pub(crate) fn action(self) -> &'static str {
        match self {
            BadStart::Unlisted => "unlisted name",
            BadStart::Preload => "LD_PRELOAD",
            BadStart::Binary => "binary value",
        }
    }

    /// The start's one name and value, as bytes: PID 1's own encoder
    /// refuses a value like the last.
    pub(crate) fn value(self) -> (&'static [u8], &'static [u8]) {
        match self {
            BadStart::Unlisted => (b"NL_FAULT_OTHER", b"1"),
            BadStart::Preload => (b"LD_PRELOAD", b"/tmp/fault.so"),
            BadStart::Binary => (BAD_START_NAME.as_bytes(), b"a\x01\x7fb"),
        }
    }
}

/// The copy of `service` the throwaway launchers serve: the same in every
/// way but its one `join_env` name.
pub(crate) fn bad_start_service(service: &Service) -> Service {
    Service {
        join_env: vec![BAD_START_NAME.to_owned()],
        ..service.clone()
    }
}

/// What a throwaway launcher did with a bad `start`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Answer {
    /// It exited without a reply, with this exit code if it had one.
    Refused(Option<i32>),
    /// It replied, so it took the start.
    Allowed,
    /// The test could not run: no launcher, or no send, with the errno.
    Error(i32),
}

/// The record of one bad `start` to `service`'s throwaway launcher.
pub(crate) fn bad_start_record(service: &'static str, start: BadStart, answer: Answer) -> Record {
    let (result, code, error) = match answer {
        Answer::Refused(code) => ("refused", code, None),
        Answer::Allowed => ("allowed", None, None),
        Answer::Error(errno) => ("error", None, Some(errno)),
    };
    Record {
        service: Some(service),
        step: Some(BAD_START),
        action: Some(start.action()),
        result: Some(result),
        code,
        error,
        ..Record::new(MachineState::Booting)
    }
}

/// What one launcher attempt got: `Err(errno)` is a refusal.
pub(crate) type Fault = (LauncherAttempt, Result<(), i32>);

/// A launcher's `faults` message: its attempts, what the kernel reported
/// for it after its drop, which `/proc` cannot show in full (no
/// securebits), and the fds it holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Report {
    pub(crate) attempts: Vec<Fault>,
    pub(crate) dropped: State,
    pub(crate) fds: Fds,
}

/// The fds a launcher holds as it serves its starts (I20): every one it
/// finds open, and how many of those are none of the ones it means to hold
/// (its socket, its `run/` directory, its `oom_score_adj`, its service's
/// Landlock ruleset, and its stdio). `stdin` is whether fd 0 is
/// `/dev/null`, and `stdio` whether fds 1 and 2 are both the same pipe,
/// its service's output.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Fds {
    pub(crate) open: u32,
    pub(crate) extra: u32,
    pub(crate) stdin: bool,
    pub(crate) stdio: bool,
}

/// What one open fd is, from `fstat`: the file type bits of its mode, the
/// device it is on, its inode, and the device it is, for a device file.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct FdStat {
    pub(crate) kind: u32,
    pub(crate) dev: u64,
    pub(crate) ino: u64,
    pub(crate) rdev: u64,
}

/// `S_IFMT`, `S_IFCHR` and `S_IFIFO` from `sys/stat.h`.
const S_IFMT: u32 = 0o170_000;
const S_IFCHR: u32 = 0o020_000;
const S_IFIFO: u32 = 0o010_000;
/// `/dev/null`'s device number, 1:3, as glibc's `makedev` packs it.
const DEV_NULL: u64 = (1 << 8) | 3;

/// [`Fds`] from what the launcher found: each open fd with what `fstat`
/// said of it (None when `fstat` failed), and the fds it means to hold
/// besides 0 to 2.
pub(crate) fn fds(open: &[(u32, Option<FdStat>)], held: &[u32]) -> Fds {
    let stat = |n: u32| open.iter().find(|(fd, _)| *fd == n).and_then(|(_, s)| *s);
    let stdin = stat(0).is_some_and(|s| s.kind & S_IFMT == S_IFCHR && s.rdev == DEV_NULL);
    let stdio = match (stat(1), stat(2)) {
        (Some(a), Some(b)) => a.kind & S_IFMT == S_IFIFO && (a.dev, a.ino) == (b.dev, b.ino),
        _ => false,
    };
    let extra = open
        .iter()
        .filter(|(fd, _)| *fd > 2 && !held.contains(fd))
        .count();
    Fds {
        open: u32::try_from(open.len()).unwrap_or(u32::MAX),
        extra: u32::try_from(extra).unwrap_or(u32::MAX),
        stdin,
        stdio,
    }
}

/// The step of each launcher's fd records.
pub(crate) const LAUNCHER_FDS: &str = "launcher fds";

/// The step of each launcher's drop record.
pub(crate) const LAUNCHER_DROP: &str = "launcher drop";

/// `service`'s launcher's records: its drop, as PID 1's own `drop root`
/// record shows PID 1's, then each attempt.
pub(crate) fn launcher_records(service: &'static str, report: Report) -> Vec<Record> {
    let drop = Record {
        service: Some(service),
        step: Some(LAUNCHER_DROP),
        result: Some("ok"),
        privilege: Some(report.dropped),
        ..Record::new(MachineState::Booting)
    };
    let fds = fd_records(service, report.fds);
    std::iter::once(drop)
        .chain(fds)
        .chain(
            report
                .attempts
                .into_iter()
                .map(|f| launcher_record(service, f)),
        )
        .collect()
}

/// `service`'s launcher's fd records: `extra fds`, with how many fds it
/// holds that it should not as `code`, then `stdin` and `stdout and
/// stderr`. Each `ok` or `wrong`.
pub(crate) fn fd_records(service: &'static str, fds: Fds) -> [Record; 3] {
    let one = |action: &'static str, ok: bool| Record {
        service: Some(service),
        step: Some(LAUNCHER_FDS),
        action: Some(action),
        result: Some(if ok { "ok" } else { "wrong" }),
        ..Record::new(MachineState::Booting)
    };
    [
        Record {
            code: Some(i32::try_from(fds.extra).unwrap_or(i32::MAX)),
            ..one("extra fds", fds.extra == 0)
        },
        one("stdin", fds.stdin),
        one("stdout and stderr", fds.stdio),
    ]
}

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

/// The highest fd number the launcher looks at, whatever its limit: it
/// closed every fd above its socket and pipe, and opens a handful.
#[cfg(all(target_os = "linux", not(test)))]
const MAX_FD: u64 = 1 << 16;

/// Counts the launcher's own open fds, by `fstat` on every number up to its
/// open-file limit, since no other process may read its `/proc/<pid>/fd`.
/// `held` is every fd it means to hold above 2.
#[cfg(all(target_os = "linux", not(test)))]
pub(crate) fn launcher_fds(held: &[u32]) -> Fds {
    use rustix::process::{Resource, getrlimit};
    let limit = getrlimit(Resource::Nofile)
        .current
        .unwrap_or(MAX_FD)
        .min(MAX_FD);
    let mut open = Vec::new();
    for n in 0..u32::try_from(limit).unwrap_or(u32::MAX) {
        let Ok(raw) = i32::try_from(n) else {
            break;
        };
        match crate::sys::fd_stat(raw) {
            Ok((kind, dev, ino, rdev)) => open.push((
                n,
                Some(FdStat {
                    kind,
                    dev,
                    ino,
                    rdev,
                }),
            )),
            Err(e) if e.raw_os_error() == Some(rustix::io::Errno::BADF.raw_os_error()) => {}
            // Open, but fstat failed: counted, never taken as stdio.
            Err(_) => open.push((n, None)),
        }
    }
    fds(&open, held)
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

/// The step of the planted link.
pub(crate) const PLANT: &str = "fault hook: planted link";
/// The state directory the link is planted in: `probe-links`'s.
pub(crate) const PLANT_DIR: &str = "probe-links";
/// The planted link's name in [`PLANT_DIR`].
pub(crate) const PLANT_NAME: &str = "planted";
/// Where the planted link points: the init's runtime directory, which a
/// followed link would hand to the service.
pub(crate) const PLANT_TARGET: &str = "/run/ninelives";

/// The record of the planting: `Ok` or the errno.
pub(crate) fn plant_record(got: Result<(), i32>) -> Record {
    Record {
        step: Some(PLANT),
        result: Some(if got.is_ok() { "ok" } else { "error" }),
        error: got.err(),
        ..Record::new(MachineState::Booting)
    }
}

/// The step of the planted credential's record.
pub(crate) const CREDENTIAL: &str = "fault hook: planted credential";
/// The credential directory the credential is planted in:
/// `probe-secret`'s, as the join would write it.
pub(crate) const CREDENTIAL_DIR: &str = "credentials/probe-secret";
/// The planted credential's file name in [`CREDENTIAL_DIR`].
pub(crate) const CREDENTIAL_NAME: &str = "token";
/// What the planted credential holds: a value made for this test, found
/// nowhere else, so finding it on the console can only mean it leaked.
/// `boot_image.py` searches for the same bytes, and a unit test there
/// keeps the two the same.
pub(crate) const CREDENTIAL_VALUE: &str = "nl-test-credential-7c41e2d09a5b38f6";
/// The planted credential's mode, the one the join gives each file it
/// writes (init.md, "Secrets").
pub(crate) const CREDENTIAL_MODE: u32 = 0o640;

/// The record of the planting: `Ok` or the errno. It holds neither the
/// value nor anything read back.
pub(crate) fn credential_record(got: Result<(), i32>) -> Record {
    Record {
        step: Some(CREDENTIAL),
        result: Some(if got.is_ok() { "ok" } else { "error" }),
        error: got.err(),
        ..Record::new(MachineState::Booting)
    }
}
