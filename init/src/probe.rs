//! `init probe`, built only into the test image's init (the `test-image`
//! feature; image.md, "Variants"). The test image's services run it to
//! give the qemu tests a service that behaves in one known way
//! (init.md, "Test plan"): one that exits at once with a given code, one
//! that never takes `SIGTERM`, one that checks from inside a service that
//! the root is read-only and the data partition runs nothing (S3), and one
//! that checks what a service is left with after its `execve` (#68), the
//! inspector, which looks at the whole machine from the `nl-inspect` group
//! (init.md, "Test plan"; #98), one that leaves PID 1 orphans to reap (I2),
//! one that holds `CAP_NET_ADMIN` and tries to open every sysctl for
//! writing (I19), one that checks its environment and fds (I11), and one
//! that tries to leave its own `run/` and move its launcher into it
//! (init.md, "cgroups"), and one that tries what every service's filter
//! refuses on its launcher, its uid and its state directory (I22, quota
//! escape), and one that starts a program with values its test host
//! planted (#265), and one that runs PID 1's `nll0` step on a link a
//! root test names (`lan`), and one that seals two block devices a root test
//! names as PID 1 seals the volumes partition (`seal`, 0037). A production init has no `probe` and answers it
//! with the usage line, as it does any other unknown command; the image
//! check holds each variant to that.
//!
//! The probe is a service like any other, so it starts with what its
//! launcher left it and asks for nothing.

mod cgroup;
mod daemon;
mod dump;
mod env;
mod escalate;
mod fill;
mod flood;
mod limits;
mod links;
mod nosys;
mod planted;
mod pool;
mod process;
mod refused;
mod secret;
mod trace;
mod vm;
pub(crate) mod writer;

/// What the probe was asked to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Probe {
    /// Exit at once with this status, 0 to 255.
    Exit(u8),
    /// Block every signal that can be blocked, so `SIGTERM` stays pending
    /// and only `SIGKILL` ends it, then sleep until killed.
    Deaf,
    /// Check S3 from inside a service whose working directory is its state
    /// directory on the data partition: a file cannot be made on the root
    /// (`EROFS`), and a copy of an executable there neither runs (`EACCES`
    /// from `execve`) nor loads through the dynamic loader. Exits 0 when all
    /// three hold, otherwise with one bit set for each that does not:
    /// [`FS_ROOT_WRITABLE`], [`FS_DATA_EXEC`], [`FS_DATA_LOADER`].
    Fs,
    /// Check the no-root rule (#68) from inside a service with no ambient
    /// capabilities, after its `execve`, as the kernel shows it: every uid
    /// and gid the given one, no supplementary groups, every capability set
    /// empty, `no_new_privs` and a seccomp filter, the service securebits
    /// set and locked, PID 1 invisible in `/proc`, `setuid(0)` refused, and
    /// its own `oom_score_adj` closed to writing, so it cannot set -1000.
    /// Exits 0 when all hold, otherwise with a bit for each part that does
    /// not ([`CREDS_IDS`] to [`CREDS_OOM`]).
    Creds {
        uid: u32,
        gid: u32,
    },
    /// The test image's child pool's service (0017): see [`pool`].
    Pool,
    /// A child in one of its slots: see [`pool`].
    Child(pool::Child),
    /// `probe vm`: the VM jail pool's service (#345).
    Vm,
    /// `probe lan <link>`: PID 1's step that makes `nll0` (`lan`), on the
    /// link named, as root in a network namespace of the test's own: the
    /// namespace has no NIC on a device for the step to pick itself.
    Lan(String),
    /// `probe seal <volumes> <sums> <key file>`: the device-mapper part of
    /// sealing the volumes partition (0037) on two block devices a root test
    /// names; `probe unseal` removes the mappings.
    Seal(String, String, String),
    Unseal,
    /// `probe child vm-escape`: a VM jail's escape probe.
    VmEscape,
    /// The inspector, run as the one service in `nl-inspect`, which sees
    /// every process: no root-owned file is writable on a writable mount
    /// outside `/proc`, `/sys` and `/dev` (I19); no exited child of PID 1
    /// stays unreaped for 100 ms (I2); every launcher's `oom_score_adj` is
    /// -1000; `/proc/sys` is mounted read-only (I19); `ptrace_scope` is 3;
    /// the cgroup tree has exactly the groups, owners and modes the init's
    /// plan gives it ([`owners::owner_problems`]; init.md, "cgroups");
    /// and every process, PID 1 and the launchers included, has the ids,
    /// capabilities, `no_new_privs` and seccomp filter its cgroup's service
    /// should have (I3, I17, S6, S24; [`process_problems`]). Exits 0 when
    /// all hold, otherwise with a bit for each part that does not
    /// ([`INSPECT_WRITABLE`] to [`INSPECT_PROCESS`]).
    /// `strict_cpu` turns on S17 failure on `Vulnerable` CPU reports and
    /// missing x86_64 microcode (`init probe inspect --strict-cpu`).
    Inspect {
        strict_cpu: bool,
    },
    /// Leave this many orphans to PID 1, one at a time: fork a child that
    /// forks a grandchild and exits at once, so the grandchild, which also
    /// exits at once, is reparented to PID 1 and becomes its zombie. While
    /// and after it does, watch its own uid's processes in `/proc`, which
    /// is all `hidepid` lets it see: none whose parent is PID 1 stays a
    /// zombie for [`ZOMBIE_MS`] (I2). Exits 0 when every orphan was made
    /// and reaped in time, otherwise with a bit for each part that did not
    /// ([`ORPHANS_FORK`] to [`ORPHANS_UNREADABLE`]).
    Orphans(u32),
    /// Check I19's read-only `/proc/sys` from a service that holds
    /// `CAP_NET_ADMIN`, the most any service holds over sysctls: open every
    /// file under `/proc/sys` for writing, never write a byte, and expect
    /// each open to fail. A network sysctl whose owner may write it must
    /// fail with `EROFS`, because `CAP_NET_ADMIN` gives the owner's access
    /// and only the mount is left to refuse; any other may fail with
    /// `EACCES` too. Then, with the same capability, ask rtnetlink to
    /// create a qdisc, a filter and an action, and expect `EOPNOTSUPP` for
    /// each (K10, [`tc`]). Exits 0 when all hold, otherwise with a bit for
    /// each part that does not ([`SYSCTL_OPENED`] to [`SYSCTL_TC`]).
    Sysctl,
    /// Start a program with the environment values a test host planted in
    /// a file before the boot, the names the arguments list and nothing
    /// else ([`planted`]); with no file, wait like a long-running service.
    /// Exits 1 if the file is wrong or the `execve` fails.
    Planted(planted::Planted),
    /// Check I11 from inside a service: its environment is exactly these
    /// names and values, its config's `env`, and it holds no fd but
    /// `/dev/null` on fd 0 and one pipe on fds 1 and 2. Exits 0 when all
    /// hold, otherwise with a bit for each part that does not
    /// ([`env::ENV_EXTRA`] to [`env::ENV_UNREADABLE`]).
    Env(Vec<(String, String)>),
    /// Check cgroup ownership from inside a service (init.md, "cgroups"):
    /// it cannot move itself into its service group, its `launcher/` or
    /// this other service's `run/`, nor move its launcher into its own
    /// `run/`, and afterwards both are where they started. Exits 0 when all
    /// hold, otherwise with a bit for each part that does not
    /// ([`cgroup::CGROUP_MOVED`] to [`cgroup::CGROUP_UNREADABLE`]).
    Cgroup(String),
    /// Check the rules every service's filter keeps (`service_filter`;
    /// I22, quota escape) from inside a service: the calls a uid's
    /// processes may make on one another are refused on its launcher and
    /// its uid and work on itself, a thread sets its own affinity but not
    /// another's by tid, and its state directory, its working directory,
    /// keeps its flags and project id. Exits 0 when all hold, otherwise
    /// with a bit for each part that does not ([`limits::LIMITS_ON_LAUNCHER`]
    /// to [`limits::LIMITS_UNREADABLE`]).
    Limits,
    /// Check that nothing outside its own processes answers a service
    /// (init.md, "Test plan", escalation): every signal to PID 1, its
    /// launcher, and this other service's main process and launcher is refused, so is
    /// `ptrace` on each, and the request FIFO and the cgroup files that
    /// kill or limit a group do not open for writing. Exits 0 when all
    /// hold, otherwise with a bit for each part that does not
    /// ([`escalate::ESCALATE_SIGNAL`] to [`escalate::ESCALATE_NET`]).
    Escalate(String),
    /// Check that a symlink planted in its state directory before the boot
    /// changed nothing outside it (init.md, hostile symlink): its state
    /// directory is its own, the link and what it points at are as they
    /// were, nothing opens through the link, and it can neither make a
    /// symlink nor move its state directory. Exits 0 when all hold,
    /// otherwise with a bit for each part that does not
    /// ([`links::LINKS_MISSING`] to [`links::LINKS_UNREADABLE`]).
    Links,
    /// Check that the credential the test init plants in its credential
    /// directory reaches it and nothing else (init.md, I13 and S8): it is
    /// there as planted and holds the planted value, it can change nothing
    /// in that directory, and no other service's credential directory opens.
    /// It never prints the value. Exits 0 when all hold, otherwise with a
    /// bit for each part that does not ([`secret::SECRET_MISSING`] to
    /// [`secret::SECRET_UNREADABLE`]).
    Secret,
    /// Exit leaving a daemon, then check that the next instance starts
    /// alone (init.md, I4): the first instance starts a child that blocks
    /// every signal, notes it in its state directory and exits
    /// [`daemon::DAEMON_LEFT`]; the next finds its `run/` holding itself
    /// alone and stays running, or exits with a bit for each part that did
    /// not hold ([`daemon::DAEMON_ALIVE`] to [`daemon::DAEMON_NOTE`]).
    Daemon,
    /// Crash, then check that the crash wrote nothing (kernel.md, K13):
    /// the first instance checks it is dumpable, notes it in its state
    /// directory and aborts; the next finds its working directory holding
    /// the note alone and stays running, or exits with a bit for each part
    /// that did not hold ([`dump::DUMP_NOT_DUMPABLE`] to
    /// [`dump::DUMP_NOTE`]).
    Dump,
    /// Call what the kernel design compiles out, under a seccomp program
    /// that allows every call (kernel.md, K2 and K3): each must fail with
    /// `ENOSYS`, and `/proc/modules`, the namespaces the kernel does not
    /// build and `/dev/userfaultfd` must not exist. Exits 0 when all hold,
    /// otherwise with a bit for each part that does not
    /// ([`nosys::NOSYS_CALL`] to [`nosys::NOSYS_UNREADABLE`]).
    Nosys,
    /// Under a real profile (the test image runs it under `felixd.bpf`),
    /// calls the profile leaves out must fail with `EKEYREJECTED` and one it
    /// allows must go through (#370). Exits 0 when all hold, otherwise with
    /// [`refused::REFUSED_PASSED`] or [`refused::REFUSED_ALLOWED`].
    Refused,
    /// Try to look into a sibling of the same uid and into PID 1, and to
    /// write its own code through `/proc/self/mem` (kernel.md, K7): every
    /// `ptrace` attach, `process_vm_readv`, `/proc/<pid>/mem` open and the
    /// write must be refused. Exits 0 when all are, otherwise with a bit for
    /// each part that is not ([`trace::TRACE_ATTACH`] to
    /// [`trace::TRACE_SETUP`]).
    Trace,
    /// Fill its state directory's project quota of this many MiB and keep
    /// writing (init.md, "Failure modes", a service fills the disk; #50):
    /// the writes must stop with `EDQUOT` within [`fill::SLACK`] of the
    /// quota, and every write after must be refused the same way. Exits 0
    /// when they are, otherwise with a bit for each part that is not
    /// ([`fill::FILL_OTHER_ERROR`] to [`fill::FILL_SETUP`]).
    Fill(u64),
    /// Write this many MiB to stdout, the first of them as fast as the pipe
    /// takes them and the rest paced so that they are kept, then exit
    /// (init.md, I14 and the I15 size bound; #50): PID 1 must keep its
    /// loop going and `$DATA/init/output` within its bound however much a
    /// service writes. Exits 0 when every byte was written, otherwise
    /// [`flood::FLOOD_WRITE`].
    Flood(u64),
    /// Wait for `SIGTERM`, then write a known block into the state
    /// directory and exit without `fsync` (init.md, the durability check is
    /// sensitive; I10; #50): the next boot reads it back only if the init's
    /// shutdown sync ran. Exits 0 once the block is written, otherwise
    /// with a bit for each part that failed ([`writer::WRITER_SETUP`] to
    /// [`writer::WRITER_SIGNAL`]).
    Writer,
}

/// `init probe fs`: a file could be made on the root, or the error was not `EROFS`.
pub(crate) const FS_ROOT_WRITABLE: i32 = 1;
/// `init probe fs`: `execve` of the copy did not fail with `EACCES`.
pub(crate) const FS_DATA_EXEC: i32 = 2;
/// `init probe fs`: the dynamic loader ran the copy.
pub(crate) const FS_DATA_LOADER: i32 = 4;
/// `init probe fs`: the copy could not be made, so nothing was checked on
/// the data partition.
pub(crate) const FS_NO_COPY: i32 = 8;

/// `init probe creds`: an id is not the service's, or it has groups.
pub(crate) const CREDS_IDS: i32 = 1;
/// `init probe creds`: a capability set is not empty.
pub(crate) const CREDS_CAPABILITIES: i32 = 2;
/// `init probe creds`: `no_new_privs` is off or there is no seccomp filter.
pub(crate) const CREDS_NO_NEW_PRIVS: i32 = 4;
/// `init probe creds`: the securebits are not the launcher's.
pub(crate) const CREDS_SECUREBITS: i32 = 8;
/// `init probe creds`: `/proc/1` is visible.
pub(crate) const CREDS_SEES_PID1: i32 = 16;
/// `init probe creds`: `setuid(0)` was not refused with `EPERM`.
pub(crate) const CREDS_SETUID: i32 = 32;
/// `init probe creds`: `/proc/self/status` could not be read.
pub(crate) const CREDS_UNREADABLE: i32 = 64;
/// `init probe creds`: `/proc/self/oom_score_adj` opened for writing, or
/// failed with anything but Landlock's `EACCES`.
pub(crate) const CREDS_OOM: i32 = 128;

/// `init probe inspect`: a root-owned file on a writable mount is writable
/// by its group or others, or a group or file in the cgroup tree has
/// another owner, group or mode than the init's plan gives it, or the tree
/// holds a group the plan does not make ([`owners::owner_problems`]).
pub(crate) const INSPECT_WRITABLE: i32 = 1;
/// `init probe inspect`: a child of PID 1 stayed a zombie for 100 ms or more.
pub(crate) const INSPECT_ZOMBIE: i32 = 2;
/// `init probe inspect`: a launcher's `oom_score_adj` is not -1000 between
/// starts.
pub(crate) const INSPECT_LAUNCHER_OOM: i32 = 4;
/// `init probe inspect`: `/proc/sys` is not a read-only mount.
pub(crate) const INSPECT_PROC_SYS: i32 = 8;
/// `init probe inspect`: kernel state is not what the kernel design fixes
/// ([`kernel`]): `/proc/config.gz` is not the reviewed config the test
/// image holds (K4), a sysctl `kernel/policy.toml` sets does not read back
/// its value (K6), `kernel.yama.ptrace_scope` is not 3 (K7), the LSMs that
/// run are not exactly capability, landlock, lockdown and yama or Landlock
/// is older than ABI 6 (K8), `/proc/sys/kernel/core_pattern` exists
/// (K13), or one of `/proc/kcore`, `/dev/mem`, `/dev/port` and
/// `/sys/kernel/debug` exists or lockdown did not refuse a perf call for
/// kernel registers (K1).
pub(crate) const INSPECT_KERNEL: i32 = 16;
/// `init probe inspect`: no launcher was seen among PID 1's children, so
/// the launcher checks saw nothing; `/proc` hides them from this service.
pub(crate) const INSPECT_NO_LAUNCHERS: i32 = 32;
/// `init probe inspect`: `/proc/self/mountinfo` or `/proc` could not be read.
pub(crate) const INSPECT_UNREADABLE: i32 = 64;
/// `init probe inspect`: a process is in no service's cgroup, or its ids,
/// capabilities, `no_new_privs` or seccomp filter are not what its cgroup's
/// service should have, or PID 1 was not among those checked.
pub(crate) const INSPECT_PROCESS: i32 = 128;

/// `init probe orphans`: an orphan could not be made: a fork kept failing,
/// or a child did not exit 0 after its own fork.
pub(crate) const ORPHANS_FORK: i32 = 1;
/// `init probe orphans`: an orphan stayed PID 1's zombie for 100 ms or more.
pub(crate) const ORPHANS_ZOMBIE: i32 = 2;
/// `init probe orphans`: orphans were still there when the watch ended.
pub(crate) const ORPHANS_LEFT: i32 = 4;
/// `init probe orphans`: `/proc` could not be read.
pub(crate) const ORPHANS_UNREADABLE: i32 = 8;
/// The most orphans one run makes.
pub(crate) const ORPHANS_MAX: u32 = 100_000;
/// `init probe sysctl`: a sysctl opened for writing. It was closed with
/// nothing written.
pub(crate) const SYSCTL_OPENED: i32 = 1;
/// `init probe sysctl`: a network sysctl its owner may write failed with
/// something other than `EROFS`, so the mount was not what refused it.
pub(crate) const SYSCTL_NET_NOT_EROFS: i32 = 2;
/// `init probe sysctl`: an open failed with neither `EROFS` nor `EACCES`.
pub(crate) const SYSCTL_OTHER_ERROR: i32 = 4;
/// `init probe sysctl`: no network sysctl its owner may write was found,
/// so nothing showed the mount refusing.
pub(crate) const SYSCTL_NO_NET: i32 = 8;
/// `init probe sysctl`: the effective set is not `CAP_NET_ADMIN` alone.
pub(crate) const SYSCTL_CAPABILITY: i32 = 16;
/// `init probe sysctl`: `/proc/sys` or `/proc/self/status` could not be read.
pub(crate) const SYSCTL_UNREADABLE: i32 = 32;
/// `init probe sysctl`: a request to create a qdisc, a filter or an action
/// was not refused with `EOPNOTSUPP`, or got no acknowledgement (K10).
pub(crate) const SYSCTL_TC: i32 = 64;

/// `CAP_NET_ADMIN`'s bit in `/proc/<pid>/status`'s capability sets.
pub(crate) const NET_ADMIN: u64 = 1 << 12;

/// How long a zombie child of PID 1 may last: I2 says PID 1 reaps in the
/// same loop iteration, so anything this old is a missed `SIGCHLD`.
pub(crate) const ZOMBIE_MS: u64 = 100;

pub(crate) const USAGE: &str = "init probe exit <0-255> | init probe deaf | init probe fs | \
     init probe creds <uid> <gid> | init probe inspect [--strict-cpu] | init probe orphans <1-100000> | \
     init probe sysctl | init probe planted <file> <NAME,...> <program> [arg ...] | init probe env [NAME=VALUE ...] | init probe cgroup <service> | \
     init probe limits | init probe escalate <service> | init probe links | init probe secret | init probe daemon | \
     init probe dump | init probe nosys | init probe refused | init probe trace | init probe fill <1-1024> | init probe flood <1-1024> | init probe writer | \
     init probe seal <volumes> <sums> <key file> | init probe unseal";

/// The probe the arguments after `probe` ask for, or None for anything
/// else, which is a usage error.
pub(crate) fn parse(args: &[std::ffi::OsString]) -> Option<Probe> {
    match args {
        [what, code] if what == "exit" => {
            let code = code.to_str()?;
            // Digits only: no sign, no space, no leading `+`.
            if code.is_empty() || !code.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            code.parse().ok().map(Probe::Exit)
        }
        [what] if what == "deaf" => Some(Probe::Deaf),
        [what] if what == "writer" => Some(Probe::Writer),
        [what] if what == "fs" => Some(Probe::Fs),
        [what] if what == "inspect" => Some(Probe::Inspect { strict_cpu: false }),
        [what, flag] if what == "inspect" && flag == "--strict-cpu" => {
            Some(Probe::Inspect { strict_cpu: true })
        }
        [what, count] if what == "orphans" => {
            let count = count.to_str()?;
            if count.is_empty() || !count.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            count
                .parse()
                .ok()
                .filter(|n| (1..=ORPHANS_MAX).contains(n))
                .map(Probe::Orphans)
        }
        [what] if what == "sysctl" => Some(Probe::Sysctl),
        [what] if what == "limits" => Some(Probe::Limits),
        [what] if what == "links" => Some(Probe::Links),
        [what] if what == "secret" => Some(Probe::Secret),
        [what] if what == "daemon" => Some(Probe::Daemon),
        [what] if what == "dump" => Some(Probe::Dump),
        [what] if what == "nosys" => Some(Probe::Nosys),
        [what] if what == "refused" => Some(Probe::Refused),
        [what] if what == "trace" => Some(Probe::Trace),
        [what, mib] if what == "fill" => {
            let mib = mib.to_str()?;
            if mib.is_empty() || !mib.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            mib.parse()
                .ok()
                .filter(|n| (1..=fill::MAX_MIB).contains(n))
                .map(Probe::Fill)
        }
        [what, mib] if what == "flood" => {
            let mib = mib.to_str()?;
            if mib.is_empty() || !mib.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            mib.parse()
                .ok()
                .filter(|n| (1..=flood::MAX_MIB).contains(n))
                .map(Probe::Flood)
        }
        [what, pairs @ ..] if what == "env" => env::parse(pairs).map(Probe::Env),
        [what, rest @ ..] if what == "planted" => planted::parse(rest).map(Probe::Planted),
        [what] if what == "pool" => Some(Probe::Pool),
        [what] if what == "vm" => Some(Probe::Vm),
        [what, volumes, sums, key_file] if what == "seal" => {
            let dev = |n: &std::ffi::OsString| {
                n.to_str()
                    .filter(|n| crate::data::plain_name(n.as_bytes()))
                    .map(str::to_owned)
            };
            Some(Probe::Seal(
                dev(volumes)?,
                dev(sums)?,
                key_file.to_str()?.to_owned(),
            ))
        }
        [what] if what == "unseal" => Some(Probe::Unseal),
        [what, link] if what == "lan" => link
            .to_str()
            .filter(|n| !n.is_empty() && n.len() <= 15 && !n.contains(['/', ':']))
            .map(|n| Probe::Lan(n.to_owned())),
        [what, escape] if what == "child" && escape == "vm-escape" => Some(Probe::VmEscape),
        [what, rest @ ..] if what == "child" => pool::parse_child(rest).map(Probe::Child),
        [what, other] if what == "escalate" => other
            .to_str()
            .filter(|n| crate::config::valid_name(n))
            .map(|n| Probe::Escalate(n.to_owned())),
        [what, other] if what == "cgroup" => other
            .to_str()
            .filter(|n| crate::config::valid_name(n))
            .map(|n| Probe::Cgroup(n.to_owned())),
        [what, uid, gid] if what == "creds" => Some(Probe::Creds {
            uid: id(uid)?,
            gid: id(gid)?,
        }),
        _ => None,
    }
}

/// A uid or gid for `creds`: digits only, and never 0.
fn id(arg: &std::ffi::OsString) -> Option<u32> {
    let s = arg.to_str()?;
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok().filter(|&n| n != 0)
}

/// What `/proc/self/status` says is wrong for a service that should run as
/// `uid` and `gid` with no capabilities, as [`CREDS_IDS`],
/// [`CREDS_CAPABILITIES`] and [`CREDS_NO_NEW_PRIVS`] bits. A field that is
/// missing counts as wrong.
pub(crate) fn status_problems(status: &str, uid: u32, gid: u32) -> i32 {
    let field = |key: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(key)?.strip_prefix(':'))
            .map(str::trim)
    };
    let all_are = |key: &str, want: u32| {
        field(key).is_some_and(|v| {
            let ids: Vec<&str> = v.split_whitespace().collect();
            ids.len() == 4 && ids.iter().all(|i| i.parse() == Ok(want))
        })
    };
    let mut code = 0;
    if !all_are("Uid", uid) || !all_are("Gid", gid) || field("Groups") != Some("") {
        code |= CREDS_IDS;
    }
    let sets = ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"];
    let empty = |v: &str| !v.is_empty() && v.bytes().all(|b| b == b'0');
    if !sets.iter().all(|k| field(k).is_some_and(empty)) {
        code |= CREDS_CAPABILITIES;
    }
    if field("NoNewPrivs") != Some("1") || field("Seccomp") != Some("2") {
        code |= CREDS_NO_NEW_PRIVS;
    }
    code
}

/// `CapEff` from `/proc/self/status`, or None if it is missing or not hex.
pub(crate) fn effective(status: &str) -> Option<u64> {
    let v = status
        .lines()
        .find_map(|l| l.strip_prefix("CapEff:"))?
        .trim();
    u64::from_str_radix(v, 16).ok()
}

/// How opening one sysctl for writing ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Opened {
    /// It opened: the mount did not refuse it.
    Yes,
    /// `EROFS`: the mount refused it.
    ReadOnly,
    /// `EACCES`: its permission check refused it before the mount was asked.
    Denied,
    /// Any other errno.
    Other(i32),
}

/// The [`SYSCTL_OPENED`], [`SYSCTL_NET_NOT_EROFS`] and
/// [`SYSCTL_OTHER_ERROR`] bits for one sysctl. `net` is whether it is under
/// `/proc/sys/net`, and `owner_write` whether its mode lets its owner write
/// it: holding `CAP_NET_ADMIN`, the probe gets the owner's access to those,
/// so only `EROFS` shows the mount refusing.
pub(crate) fn sysctl_problem(net: bool, owner_write: bool, opened: Opened) -> i32 {
    match opened {
        Opened::Yes => SYSCTL_OPENED,
        Opened::ReadOnly => 0,
        Opened::Denied if net && owner_write => SYSCTL_NET_NOT_EROFS,
        Opened::Denied => 0,
        Opened::Other(_) => SYSCTL_OTHER_ERROR,
    }
}

/// One `/proc/<pid>/stat` line as its state letter and parent pid. The
/// command name is in parentheses and may hold anything, so the fields are
/// read after the last `)`.
pub(crate) fn stat_state_ppid(stat: &str) -> Option<(char, u32)> {
    let rest = stat.get(stat.rfind(')')?.checked_add(1)?..)?;
    let mut f = rest.split_whitespace();
    let state = f.next()?.chars().next()?;
    Some((state, f.next()?.parse().ok()?))
}

/// What `/proc/self/mountinfo` says: the writable mounts outside `/proc`,
/// `/sys` and `/dev`, sorted, and whether `/proc/sys` is mounted read-only.
pub(crate) fn mounts(mountinfo: &str) -> (Vec<String>, bool) {
    let mut writable = Vec::new();
    let mut proc_sys_ro = false;
    for line in mountinfo.lines() {
        let f: Vec<&str> = line.split(' ').collect();
        let (Some(point), Some(options)) = (f.get(4), f.get(5)) else {
            continue;
        };
        let point = unescape(point);
        let ro = options.split(',').any(|o| o == "ro");
        if point == "/proc/sys" {
            proc_sys_ro = ro;
        }
        let special = ["/proc", "/sys", "/dev"]
            .iter()
            .any(|d| point == *d || point.starts_with(&format!("{d}/")));
        if !ro && !special && !writable.contains(&point) {
            writable.push(point);
        }
    }
    writable.sort();
    (writable, proc_sys_ro)
}

/// mountinfo writes a space, tab, newline and backslash in a path as `\\ooo`.
fn unescape(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let mut bytes = s.as_bytes().iter();
    while let Some(&c) = bytes.next() {
        let octal = bytes.as_slice().get(..3).and_then(|d| {
            if !d.iter().all(|b| (b'0'..=b'7').contains(b)) {
                return None;
            }
            u8::from_str_radix(std::str::from_utf8(d).ok()?, 8).ok()
        });
        match (c, octal) {
            (b'\\', Some(v)) => {
                out.push(v);
                bytes.nth(2);
            }
            _ => out.push(c),
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// What a launcher's `oom_score_adj` reads as, or None when it is -1000 or
/// the launcher has exited. A launcher holds its service's score for the
/// moment around each `clone3` (init.md, "The OOM score"), so another value
/// is a problem only when `reads` reads in a row, `wait` between them, never
/// show -1000.
pub(crate) fn launcher_oom_problem(
    reads: usize,
    mut read: impl FnMut() -> std::io::Result<String>,
    mut wait: impl FnMut(),
) -> Option<String> {
    let mut last = None;
    for n in 0..reads {
        if n > 0 {
            wait();
        }
        match read() {
            Ok(v) if v.trim() == "-1000" => return None,
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    || e.raw_os_error() == Some(rustix::io::Errno::SRCH.raw_os_error()) =>
            {
                return None;
            }
            other => last = Some(format!("{other:?}")),
        }
    }
    last
}

/// The pids that were zombies in samples at least [`ZOMBIE_MS`] apart.
/// Each sample is a time in milliseconds and the zombie children of PID 1
/// seen then.
pub(crate) fn lingering(samples: &[(u64, Vec<u32>)]) -> Vec<u32> {
    let mut seen: std::collections::BTreeMap<u32, (u64, u64)> = std::collections::BTreeMap::new();
    for (t, pids) in samples {
        for pid in pids {
            let e = seen.entry(*pid).or_insert((*t, *t));
            e.0 = e.0.min(*t);
            e.1 = e.1.max(*t);
        }
    }
    seen.into_iter()
        .filter(|(_, (first, last))| last.saturating_sub(*first) >= ZOMBIE_MS)
        .map(|(pid, _)| pid)
        .collect()
}

/// A file a service could write though root owns it. The owner's own bit
/// does not count: after the drop no process is uid 0. A sticky directory,
/// as `/tmp`'s root is (mode 1777), does not count either: any uid may add
/// an entry there, which is what it is for, but none can remove or rename
/// another uid's, and nothing root-owned is left to rely on it.
pub(crate) fn root_writable(uid: u32, mode: u32, symlink: bool, dir: bool) -> bool {
    let sticky_dir = dir && mode & 0o1000 != 0;
    uid == 0 && !symlink && !sticky_dir && mode & 0o022 != 0
}

/// Whether `/proc/<pid>/cgroup` puts the process in a service's `run/`
/// leaf. The launchers clone their services with `CLONE_PARENT`, so a
/// service's main process is a child of PID 1 too, at its own
/// `oom_score_adj`; the launchers themselves stay in `launcher/`.
pub(crate) fn in_run_leaf(cgroup: &str) -> bool {
    cgroup
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .is_some_and(|path| path.trim_end().rsplit('/').next() == Some("run"))
}

/// Runs the probe and returns the exit status, or never returns for
/// `deaf` unless blocking the signals fails (status 1).
#[cfg(all(target_os = "linux", not(test)))]
#[allow(clippy::print_stdout, clippy::print_stderr)]
pub(crate) fn run(probe: Probe) -> i32 {
    match probe {
        Probe::Exit(code) => {
            println!("init probe: exiting with {code}");
            i32::from(code)
        }
        Probe::Deaf => {
            if let Err(e) = crate::sys::block_all_signals() {
                eprintln!("init probe: cannot block signals: {e}");
                return 1;
            }
            println!("init probe: every signal blocked, waiting for SIGKILL");
            loop {
                std::thread::sleep(std::time::Duration::from_secs(3600));
            }
        }
        Probe::Fs => fs(),
        Probe::Creds { uid, gid } => creds(uid, gid),
        Probe::Inspect { strict_cpu } => inspect::run(strict_cpu),
        Probe::Orphans(count) => orphans::run(count),
        Probe::Sysctl => sysctl::run(),
        Probe::Planted(p) => planted::run(&p),
        Probe::Env(expected) => env::run(&expected),
        Probe::Cgroup(other) => cgroup::run(&other),
        Probe::Limits => limits::run(),
        Probe::Escalate(other) => escalate::run(&other),
        Probe::Links => links::run(),
        Probe::Secret => secret::run(),
        Probe::Daemon => daemon::run(),
        Probe::Dump => dump::run(),
        Probe::Nosys => nosys::run(),
        Probe::Refused => refused::run(),
        Probe::Trace => trace::run(),
        Probe::Fill(mib) => fill::run(mib),
        Probe::Flood(mib) => flood::run(mib),
        Probe::Writer => writer::run(),
        Probe::Pool => pool::linux::run_pool(),
        Probe::Vm => vm::linux::run_service(),
        Probe::Lan(link) => match crate::lan::linux::make_on(&link) {
            Ok(()) => {
                println!("init probe: {} made on {link}", crate::lan::BRIDGE);
                0
            }
            Err(f) => {
                eprintln!("init probe: {}: errno {}", f.step, f.errno);
                1
            }
        },
        Probe::Seal(volumes, sums, key_file) => {
            match crate::volumes::linux::seal_on(&volumes, &sums, &key_file) {
                Ok((name, length)) => {
                    println!("init probe: sealed /dev/{name} {length}");
                    0
                }
                Err(f) => {
                    eprintln!("init probe: {}: errno {}", f.step, f.errno);
                    1
                }
            }
        }
        Probe::Unseal => match crate::volumes::linux::unseal() {
            Ok(()) => 0,
            Err(errno) => {
                eprintln!("init probe: unseal: errno {errno}");
                1
            }
        },
        Probe::VmEscape => vm::linux::run_escape(),
        Probe::Child(what) => pool::linux::run_child(&what),
    }
}

#[cfg(all(target_os = "linux", not(test)))]
#[allow(clippy::print_stdout)]
fn creds(uid: u32, gid: u32) -> i32 {
    let mut code = match std::fs::read_to_string("/proc/self/status") {
        Ok(status) => status_problems(&status, uid, gid),
        Err(e) => {
            println!("init probe creds: reading /proc/self/status: {e}");
            CREDS_UNREADABLE
        }
    };
    match rustix::thread::capabilities_secure_bits() {
        Ok(bits) if bits.bits() == crate::launcher::SECUREBITS => {}
        other => {
            println!("init probe creds: securebits {other:?}");
            code |= CREDS_SECUREBITS;
        }
    }
    // hidepid=invisible: another user's process has no entry at all.
    if std::fs::metadata("/proc/1").is_ok() {
        println!("init probe creds: /proc/1 is visible");
        code |= CREDS_SEES_PID1;
    }
    // SAFETY of the outcome: if this ever succeeded the probe would be
    // root, so it reports and exits at once.
    match rustix::thread::set_thread_uid(rustix::process::Uid::ROOT) {
        Err(rustix::io::Errno::PERM) => {}
        other => {
            println!("init probe creds: setuid(0): {other:?}");
            code |= CREDS_SETUID;
        }
    }
    code |= oom_closed();
    println!("init probe creds: problems {code}");
    code
}

/// Tries to set the probe's own `oom_score_adj` to -1000, which would keep
/// the OOM killer off it. The kernel would allow it: the service inherits
/// its launcher's `oom_score_adj_min` of -1000, and a process may lower its
/// score to its minimum without a capability. What stops it is Landlock,
/// since no service's ruleset allows a write under `/proc` (init.md, "The
/// OOM score"), so the open must fail with `EACCES`. The file's own mode
/// gives the same error when the process is not dumpable and the file is
/// root's, so this shows the write is refused, not which check refused it.
#[cfg(all(target_os = "linux", not(test)))]
#[allow(clippy::print_stdout)]
fn oom_closed() -> i32 {
    use std::io::Write;
    let path = "/proc/self/oom_score_adj";
    match std::fs::OpenOptions::new().write(true).open(path) {
        Err(e) if e.raw_os_error() == Some(rustix::io::Errno::ACCESS.raw_os_error()) => 0,
        Err(e) => {
            println!("init probe creds: opening {path} for writing: {e}");
            CREDS_OOM
        }
        Ok(mut f) => {
            let wrote = f.write_all(b"-1000\n");
            println!("init probe creds: {path} opened for writing; writing -1000: {wrote:?}");
            CREDS_OOM
        }
    }
}

/// A file the probe tries to make on the root. Its directory is in the
/// service's Landlock write list, so only the read-only mount refuses it.
#[cfg(all(target_os = "linux", not(test)))]
const ROOT_FILE: &str = "/usr/lib/ninelives/probe-fs";
/// The shared C library, which is also a program: run, it prints its
/// version and exits 0, directly or through the loader.
#[cfg(all(target_os = "linux", not(test), target_arch = "x86_64"))]
const LIBC: &str = "/usr/lib/x86_64-linux-gnu/libc.so.6";
#[cfg(all(target_os = "linux", not(test), target_arch = "x86_64"))]
const LOADER: &str = "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2";
#[cfg(all(target_os = "linux", not(test), target_arch = "aarch64"))]
const LIBC: &str = "/usr/lib/aarch64-linux-gnu/libc.so.6";
#[cfg(all(target_os = "linux", not(test), target_arch = "aarch64"))]
const LOADER: &str = "/usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1";
/// The copy, in the working directory: the state directory.
#[cfg(all(target_os = "linux", not(test)))]
const COPY: &str = "./probe-libc.so.6";

#[cfg(all(target_os = "linux", not(test)))]
#[allow(clippy::print_stdout)]
fn fs() -> i32 {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;
    let mut code = 0;
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(ROOT_FILE)
    {
        Err(e) if e.raw_os_error() == Some(libc::EROFS) => {
            println!("init probe fs: making {ROOT_FILE} fails with EROFS");
        }
        other => {
            println!("init probe fs: making {ROOT_FILE}: {other:?}, not EROFS");
            code |= FS_ROOT_WRITABLE;
        }
    }
    let copied = std::fs::copy(LIBC, COPY)
        .and_then(|_| std::fs::set_permissions(COPY, std::fs::Permissions::from_mode(0o755)));
    if let Err(e) = copied {
        println!("init probe fs: copying {LIBC} to the state directory: {e}");
        return code | FS_NO_COPY;
    }
    // Both children inherit the service's fds and open nothing before their
    // execve: the service's Landlock rules leave out `/dev/null`, so
    // `Stdio::null()` would fail with an EACCES of its own, one that the
    // check below would take for the data partition's.
    match Command::new(COPY).status() {
        Err(e) if e.raw_os_error() == Some(libc::EACCES) => {
            println!("init probe fs: running the copy fails with EACCES");
        }
        other => {
            println!("init probe fs: running the copy: {other:?}, not EACCES");
            code |= FS_DATA_EXEC;
        }
    }
    match Command::new(LOADER).arg(COPY).status() {
        Ok(s) if !s.success() => println!("init probe fs: the loader cannot run the copy: {s}"),
        other => {
            println!("init probe fs: the loader on the copy: {other:?}");
            code |= FS_DATA_LOADER;
        }
    }
    if let Err(e) = std::fs::remove_file(COPY) {
        println!("init probe fs: removing the copy: {e}");
    }
    code
}

#[cfg(all(target_os = "linux", not(test)))]
mod inspect;
mod kernel;
#[cfg(all(target_os = "linux", not(test)))]
mod orphans;
mod owners;
mod sysctl;
mod tc;
#[cfg(test)]
mod tests;
