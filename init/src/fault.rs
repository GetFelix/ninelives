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
//!
//! The sixth is the fault switch, how a fault test picks a fault for one
//! boot: the test kernel has no `fw_cfg` in sysfs and no built-in command
//! line, so `fault_image.py` attaches a read-only second disk whose serial
//! is [`SWITCH_SERIAL`] and whose first sector names the fault. Right after
//! the role is read, PID 1 looks for that serial under `/sys/block`, reads
//! the sector and records what it found (step [`SWITCH`], `result` `none`,
//! [`RECORDS_FLOOD`], `unknown`, or `error` with the errno). A boot with no
//! such disk reads `none`, and the services test fails on anything else.
//! The data partition is found by its GPT name on the root disk alone, so
//! the switch never stands in for it. The one fault it names so far is the
//! records flood (init.md, I15): from its first round the loop writes
//! [`FLOOD_RECORDS`] records to the records file alone, never the console,
//! [`FLOOD_BATCH`] a round and none while the ring is half full, so the
//! flood waits for the worker instead of dropping records, then one
//! `done` record to both. [`INIT_PANIC`] and [`LOOP_HANG`] name the panic
//! and watchdog rows ([`Fire`]): once the machine is up, PID 1 syncs the
//! records so far, records [`FIRE`] and then panics, or stops its loop
//! for good so the watchdog resets the machine.
//!
//! The seventh reads I15's bound back: at boot step 5, before it makes
//! `$DATA/init/output`, PID 1 counts the bytes and the files the earlier
//! boots left there, one record for the records file and its rotated copy
//! and one per service's output (step [`USAGE`], `action` `records` or
//! `output`, `bytes`, `files`; past [`USAGE_NAMES_MAX`] names the rest are
//! summed in one record with no service). The services test holds each to
//! two files within its bound; after the flood, the fault test also
//! requires two, so the bound is what rotation kept.
//!
//! The eighth shows the durability check can see a skipped sync (init.md,
//! the durability check is sensitive; I10). The test image's
//! `probe-writer` writes a known block into its state directory on
//! `SIGTERM` and exits without `fsync`. At boot step 5, before it makes
//! that directory and so before the writer starts, PID 1 reads the block
//! the last shutdown left (step [`WRITER`], `result` `found`, `missing`,
//! `wrong` with the `bytes` read, or `error` with the errno). The switch
//! word [`SKIP_SYNC`] makes the shutdown's final step 4 skip its `syncfs`
//! and `sync`, and the `synced` line that only a good `syncfs` earns, with
//! one record ([`SKIP_SYNC_STEP`]) when it does. The records file alone
//! keeps its own `fsync`, so the next boot still reads `forced` with the
//! count going on. The fault test requires
//! the next boot to find the block after an ordered shutdown, and not to
//! find it after one with the sync skipped.
//!
//! The ninth checks I18 from a launcher's side: no service starts unless
//! every step of its launcher's drop succeeded. Right after the bad starts,
//! PID 1 forks one more throwaway launcher for the first service per step
//! of its drop and sandbox, and one for the read-back between them
//! ([`FailAt`]), each told to fail that one step: it returns
//! [`STEP_FAILED`] without making the call. PID 1 takes each exactly as it
//! takes any launcher at boot step 9. Each is one record (step
//! [`LAUNCHER_STEP`], `action` the step's name, `result` `stopped` if the
//! launcher reported that step with that errno and went no further, `up`
//! if it reported `up`, `other step` or `other error` with the errno it
//! reported). A launcher that reports a failure exits without serving a
//! start, and PID 1 kills it and leaves it to the loop to reap, so
//! `stopped` is the boot path a real launcher's failure takes. The switch
//! word [`DROP_FAIL`] checks PID 1's side: its own drop fails at
//! [`DROP_FAILS`] the same way ([`FailingDrop`]), and the boot must report
//! that step, start nothing and power off.

use crate::config::Service;
use crate::launcher;
use crate::machine::Failure;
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
        env_unless: None,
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

/// The step of the fault switch's record.
pub(crate) const SWITCH: &str = "fault hook: switch";
/// The serial of the disk that carries the switch: a raw disk that
/// `fault_image.py` attaches to one boot, holding one word. A test boot
/// with no such disk is a normal boot.
pub(crate) const SWITCH_SERIAL: &str = "ninelives-fault";
/// The most bytes of the switch disk read: its first sector.
pub(crate) const SWITCH_READ: usize = 512;
/// The word that turns on the records flood.
pub(crate) const RECORDS_FLOOD: &str = "records-flood";
/// The switch's word for a panic in PID 1 once the machine is up.
pub(crate) const INIT_PANIC: &str = "init-panic";
/// The switch's word for a loop that stops once the machine is up.
pub(crate) const LOOP_HANG: &str = "loop-hang";
/// The switch's word for a shutdown that skips final step 4's `syncfs`
/// and `sync`.
pub(crate) const SKIP_SYNC: &str = "skip-sync";
/// The switch's word for PID 1's own drop failing at [`DROP_FAILS`].
pub(crate) const DROP_FAIL: &str = "drop-fail";
/// The step of PID 1's drop the switch fails: its last, so PID 1 is
/// already its own uid with only `CAP_KILL` and `CAP_SYS_BOOT` permitted,
/// and still without `no_new_privs`, so its own filter cannot load either.
/// The power-off must work from there.
pub(crate) const DROP_FAILS: crate::privilege::Step = crate::privilege::Step::NoNewPrivs;

/// What the fault switch asks of this boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Switch {
    /// No disk carries [`SWITCH_SERIAL`]: a normal test boot.
    Off,
    /// [`RECORDS_FLOOD`]: the loop makes [`FLOOD_RECORDS`] records.
    RecordsFlood,
    /// [`INIT_PANIC`]: PID 1 panics once the machine is up ([`Fire`]).
    InitPanic,
    /// [`LOOP_HANG`]: PID 1's loop stops once the machine is up ([`Fire`]).
    LoopHang,
    /// [`SKIP_SYNC`]: the shutdown leaves out its `syncfs` and `sync`.
    SkipSync,
    /// [`DROP_FAIL`]: PID 1's drop fails at [`DROP_FAILS`].
    DropFail,
    /// A switch disk whose word this init does not know: nothing is done,
    /// and the record says so, so a test that meant a fault sees it did not
    /// happen.
    Unknown,
}

impl Switch {
    /// How many flood records this boot makes.
    pub(crate) fn flood(self) -> u64 {
        match self {
            Switch::RecordsFlood => FLOOD_RECORDS,
            _ => 0,
        }
    }

    /// What PID 1 does to itself once the machine is up, if anything.
    pub(crate) fn fire(self) -> Option<Fire> {
        match self {
            Switch::InitPanic => Some(Fire::Panic),
            Switch::LoopHang => Some(Fire::Hang),
            _ => None,
        }
    }

    /// Whether the shutdown is to skip final step 4.
    pub(crate) fn skip_sync(self) -> bool {
        self == Switch::SkipSync
    }

    /// The step of PID 1's drop this boot fails, if any.
    pub(crate) fn fail_drop(self) -> Option<crate::privilege::Step> {
        (self == Switch::DropFail).then_some(DROP_FAILS)
    }
}

/// Whether a block device's `serial` is the switch disk's. sysfs ends it
/// with a newline.
pub(crate) fn is_switch_serial(serial: &[u8]) -> bool {
    serial.trim_ascii() == SWITCH_SERIAL.as_bytes()
}

/// The word on the switch disk: its first line, up to a newline or a NUL.
pub(crate) fn parse_switch(sector: &[u8]) -> Switch {
    let word = sector
        .split(|b| *b == b'\n' || *b == 0)
        .next()
        .unwrap_or(&[]);
    if word == RECORDS_FLOOD.as_bytes() {
        Switch::RecordsFlood
    } else if word == INIT_PANIC.as_bytes() {
        Switch::InitPanic
    } else if word == LOOP_HANG.as_bytes() {
        Switch::LoopHang
    } else if word == SKIP_SYNC.as_bytes() {
        Switch::SkipSync
    } else if word == DROP_FAIL.as_bytes() {
        Switch::DropFail
    } else {
        Switch::Unknown
    }
}

/// Reads the switch, as root in boot: the first block device whose
/// `serial` is [`SWITCH_SERIAL`], and the word in its first sector. A name
/// in `/sys/block` that is not a plain one is passed over, so nothing odd
/// is ever put after `/dev/`.
#[cfg(all(target_os = "linux", not(test)))]
pub(crate) fn read_switch() -> Result<Switch, i32> {
    use std::io::Read;
    let errno = |e: std::io::Error| {
        e.raw_os_error()
            .unwrap_or(rustix::io::Errno::IO.raw_os_error())
    };
    for entry in std::fs::read_dir("/sys/block").map_err(errno)?.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str().filter(|n| is_device_name(n)) else {
            continue;
        };
        let Ok(serial) = std::fs::read(format!("/sys/block/{name}/serial")) else {
            continue;
        };
        if !is_switch_serial(&serial) {
            continue;
        }
        let mut sector = [0u8; SWITCH_READ];
        let mut disk = std::fs::File::open(format!("/dev/{name}")).map_err(errno)?;
        let n = disk.read(&mut sector).map_err(errno)?;
        return Ok(parse_switch(sector.get(..n).unwrap_or(&[])));
    }
    Ok(Switch::Off)
}

/// A block device's name as sysfs gives it, safe after `/dev/`: letters,
/// digits and `-`, not empty, at most 32 bytes.
pub(crate) fn is_device_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// The record of the switch: `none` with no disk, the word, `unknown`, or
/// `error` with the errno when the disk was there and could not be read.
pub(crate) fn switch_record(got: Result<Switch, i32>) -> Record {
    let (result, error) = match got {
        Ok(Switch::Off) => ("none", None),
        Ok(Switch::RecordsFlood) => (RECORDS_FLOOD, None),
        Ok(Switch::InitPanic) => (INIT_PANIC, None),
        Ok(Switch::LoopHang) => (LOOP_HANG, None),
        Ok(Switch::SkipSync) => (SKIP_SYNC, None),
        Ok(Switch::DropFail) => (DROP_FAIL, None),
        Ok(Switch::Unknown) => ("unknown", None),
        Err(errno) => ("error", Some(errno)),
    };
    Record {
        step: Some(SWITCH),
        result: Some(result),
        error,
        ..Record::new(MachineState::Booting)
    }
}

/// The step of the flood's records.
pub(crate) const FLOOD: &str = "fault hook: records flood";
/// How many records the flood makes: at about 150 bytes each, half as
/// much again as the 8 MiB `$DATA/init` holds (I15), so the records file
/// rotates more than once.
pub(crate) const FLOOD_RECORDS: u64 = 80_000;
/// The most flood records one loop round makes. The ring holds
/// `journal::RING`; the round hands them to the worker before the poll.
pub(crate) const FLOOD_BATCH: u64 = 256;

/// How many flood records to make this round, with `left` still to make
/// and `waiting` records in the ring: none while the ring is half full, so
/// a slow disk loses no flood record to the ring and the flood is paced by
/// what the worker takes.
pub(crate) fn flood_batch(left: u64, waiting: usize) -> u64 {
    if waiting >= crate::record::journal::RING / 2 {
        0
    } else {
        left.min(FLOOD_BATCH)
    }
}

/// One flood record, or the last one, `done`, once all are made.
pub(crate) fn flood_record(machine: MachineState, done: bool) -> Record {
    Record {
        step: Some(FLOOD),
        result: Some(if done { "done" } else { "flooding" }),
        ..Record::new(machine)
    }
}

/// The step of the usage records.
pub(crate) const USAGE: &str = "fault hook: init usage";
/// The most output files' names the usage records name; the rest are
/// counted in one record with no service.
pub(crate) const USAGE_NAMES_MAX: usize = 64;

/// What the previous boots left in `$DATA/init`, as one usage: the bytes
/// and the number of files.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Usage {
    pub(crate) bytes: u64,
    pub(crate) files: u64,
}

impl Usage {
    fn add(&mut self, size: u64) {
        self.bytes = self.bytes.saturating_add(size);
        self.files = self.files.saturating_add(1);
    }
}

/// The records files' usage among the regular files in `$DATA/init`.
pub(crate) fn records_usage(files: &[(String, u64)]) -> Usage {
    use crate::record::journal::{FILE, OLDER};
    let mut usage = Usage::default();
    for (name, size) in files {
        if name == FILE || name == OLDER {
            usage.add(*size);
        }
    }
    usage
}

/// Each output's usage among the regular files in `$DATA/init/output`, by
/// name, `<name>.1` counted with `<name>`, sorted. Past
/// [`USAGE_NAMES_MAX`] names the rest are summed under `None`.
pub(crate) fn output_usage(files: &[(String, u64)]) -> Vec<(Option<String>, Usage)> {
    let mut by_name: std::collections::BTreeMap<&str, Usage> = std::collections::BTreeMap::new();
    for (name, size) in files {
        let base = name.strip_suffix(".1").unwrap_or(name);
        by_name.entry(base).or_default().add(*size);
    }
    let mut out: Vec<(Option<String>, Usage)> = Vec::new();
    let mut rest = Usage::default();
    for (i, (name, usage)) in by_name.into_iter().enumerate() {
        if i < USAGE_NAMES_MAX {
            out.push((Some(name.to_owned()), usage));
        } else {
            rest.bytes = rest.bytes.saturating_add(usage.bytes);
            rest.files = rest.files.saturating_add(usage.files);
        }
    }
    if rest.files > 0 {
        out.push((None, rest));
    }
    out
}

/// One usage record: `action` `records` or `output`, the output's name as
/// `service`.
pub(crate) fn usage_record(
    action: &'static str,
    service: Option<&'static str>,
    usage: &Usage,
) -> Record {
    Record {
        step: Some(USAGE),
        action: Some(action),
        service,
        bytes: Some(usage.bytes),
        files: Some(usage.files),
        ..Record::new(MachineState::Booting)
    }
}

/// Every usage record for what was read of `$DATA/init` and its output
/// directory, records first. Names are leaked: the test init makes these
/// once a boot, for at most [`USAGE_NAMES_MAX`] names.
pub(crate) fn usage_records(init: &[(String, u64)], output: &[(String, u64)]) -> Vec<Record> {
    let mut records = vec![usage_record("records", None, &records_usage(init))];
    for (name, usage) in output_usage(output) {
        let name: Option<&'static str> = name.map(|n| &*Box::leak(n.into_boxed_str()));
        records.push(usage_record("output", name, &usage));
    }
    records
}

/// The record of a usage that could not be read: its errno.
pub(crate) fn usage_error(errno: i32) -> Record {
    Record {
        step: Some(USAGE),
        result: Some("error"),
        error: Some(errno),
        ..Record::new(MachineState::Booting)
    }
}

/// The step of the record PID 1 writes just before it panics or hangs.
pub(crate) const FIRE: &str = "fault hook: fire";
/// The message of the panic, which the fault test looks for on the console.
pub(crate) const PANIC_MESSAGE: &str = "fault hook: init panic";

/// What PID 1 does to itself once the machine is up and the records so far
/// are synced: the panic row and the watchdog row of the test plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fire {
    /// `panic!`, once the console has had time to send what it holds, so
    /// the kernel's panic line is not spliced into the records: the hook
    /// puts the message on the console, PID 1 exits with
    /// `console::PANIC_EXIT`, the kernel panics on the death of init and
    /// reboots.
    Panic,
    /// The loop stops for good, so nothing pets the watchdog again, and
    /// the watchdog resets the machine.
    Hang,
}

impl Fire {
    pub(crate) fn action(self) -> &'static str {
        match self {
            Fire::Panic => "panic",
            Fire::Hang => "hang",
        }
    }
}

/// The record just before the fire: its action, and whether the records
/// before it were synced, `ok` or `error` with the errno. It fires either
/// way: the next boot's count says whether they reached the disk.
pub(crate) fn fire_record(machine: MachineState, fire: Fire, synced: Result<(), i32>) -> Record {
    Record {
        step: Some(FIRE),
        action: Some(fire.action()),
        result: Some(if synced.is_ok() { "ok" } else { "error" }),
        error: synced.err(),
        ..Record::new(machine)
    }
}

/// The step of the record of the writer's block.
pub(crate) const WRITER: &str = "fault hook: writer block";
/// `probe-writer`'s state directory, under `$DATA`.
pub(crate) const WRITER_DIR: &str = "probe-writer";
/// The step of the record of a skipped sync.
pub(crate) const SKIP_SYNC_STEP: &str = "fault hook: skip sync";

/// What the last shutdown left of the writer's block: `Ok(None)` with no
/// file (or no directory), `Ok(Some(bytes))` with what the file holds, up
/// to one byte past the block, or the errno.
pub(crate) fn writer_record(got: Result<Option<Vec<u8>>, i32>) -> Record {
    let (result, bytes, error) = match got {
        Ok(None) => ("missing", None, None),
        Ok(Some(b)) if b == crate::probe::writer::block() => ("found", Some(b.len()), None),
        Ok(Some(b)) => ("wrong", Some(b.len()), None),
        Err(errno) => ("error", None, Some(errno)),
    };
    Record {
        step: Some(WRITER),
        result: Some(result),
        bytes: bytes.and_then(|n| u64::try_from(n).ok()),
        error,
        ..Record::new(MachineState::Booting)
    }
}

/// The record of a shutdown whose `syncfs` and `sync` the switch skipped.
pub(crate) fn skip_sync_record(machine: MachineState) -> Record {
    Record {
        step: Some(SKIP_SYNC_STEP),
        result: Some("skipped"),
        ..Record::new(machine)
    }
}

/// PID 1's drop with one step made to fail (I18): the step `at` returns
/// [`STEP_FAILED`] without its call, and the rest is `ops` as it is.
pub(crate) struct FailingDrop<'a, O> {
    pub(crate) ops: &'a mut O,
    pub(crate) at: Option<crate::privilege::Step>,
}

impl<O: crate::privilege::PrivilegeOps> crate::privilege::PrivilegeOps for FailingDrop<'_, O> {
    fn apply(&mut self, step: crate::privilege::Step) -> Result<(), i32> {
        if self.at == Some(step) {
            return Err(STEP_FAILED);
        }
        self.ops.apply(step)
    }

    fn read_back(&mut self) -> Result<State, i32> {
        self.ops.read_back()
    }
}

/// The step of the records of the launchers told to fail a step.
pub(crate) const LAUNCHER_STEP: &str = "fault hook: launcher step";
/// What a step told to fail returns: Linux's `ECANCELED`, the same number
/// on x86_64 and aarch64, which no call of a launcher's drop or sandbox
/// returns by itself, so the record shows the failure was the one asked for.
pub(crate) const STEP_FAILED: i32 = 125;

/// The one step a throwaway launcher fails (I18).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FailAt {
    /// One of [`launcher::DROP`] or [`launcher::SANDBOX`].
    Step(launcher::Step),
    /// The read-back between them, which the drop's check needs.
    ReadBack,
}

impl FailAt {
    /// Every step in the order a launcher takes them: its drop, the
    /// read-back, then its sandbox.
    pub(crate) fn all() -> Vec<FailAt> {
        launcher::DROP
            .iter()
            .map(|s| FailAt::Step(*s))
            .chain([FailAt::ReadBack])
            .chain(launcher::SANDBOX.iter().map(|s| FailAt::Step(*s)))
            .collect()
    }

    /// The step's name, as the launcher's failure reports it.
    pub(crate) fn name(self) -> &'static str {
        match self {
            FailAt::Step(step) => step.name(),
            FailAt::ReadBack => "launcher: read back",
        }
    }
}

/// The record of the throwaway launcher told to fail `at`: `None` is a
/// launcher that reported `up`, `Some` the failure PID 1 took from it.
pub(crate) fn failed_step_record(
    service: &'static str,
    at: FailAt,
    failure: Option<Failure>,
) -> Record {
    let (result, error) = match failure {
        None => ("up", None),
        Some(f) if f.step != at.name() => ("other step", Some(f.errno)),
        Some(f) if f.errno != STEP_FAILED => ("other error", Some(f.errno)),
        Some(f) => ("stopped", Some(f.errno)),
    };
    Record {
        service: Some(service),
        step: Some(LAUNCHER_STEP),
        action: Some(at.name()),
        result: Some(result),
        error,
        ..Record::new(MachineState::Booting)
    }
}
