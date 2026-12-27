//! A launcher's life after its fork: the system calls behind
//! [`super::drop_privilege`], its report to PID 1, and its wait.
//!
//! A launcher drops, builds its service's sandbox, enters its own, reports
//! and then serves PID 1's starts ([`crate::start::linux::serve`]) until
//! PID 1's end closes. From its own sandbox on it makes only the calls its
//! filter allows itself, so it uses `sendmsg`, not `send`.

use std::io::IoSlice;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, IntoRawFd, OwnedFd};

use rustix::fs::{Mode, OFlags, open};
use rustix::io::{Errno, fcntl_dupfd_cloexec, write};
use rustix::net::{SendAncillaryBuffer, SendFlags, sendmsg};
use rustix::process::{DumpableBehavior, Gid, Uid, set_dumpable_behavior};
use rustix::thread::{
    CapabilitiesSecureBits, CapabilitySet, CapabilitySets, capability_is_in_bounding_set,
    remove_capability_from_bounding_set, set_capabilities, set_capabilities_secure_bits,
    set_no_new_privs, set_thread_groups, set_thread_res_gid, set_thread_res_uid,
};

use super::{Ids, LauncherOps, SECUREBITS, Step, gaps, ids, set_up, slot_ids};
use crate::cgroups;
use crate::config::Service;
use crate::config::pool::Pool;
use crate::launch::{self, Up};
use crate::machine::Failure;
use crate::privilege::State;
use crate::privilege::linux::{every_capability, in_set, read_back};
use crate::sandbox::linux::{Built, apply_own, build, build_slot};
use crate::start::linux::{Launcher, serve};
use crate::sys;

/// The files a launcher opens before its drop, for its starts. It also
/// holds `/dev/null` as its fd 0 and its service's output pipe as fds 1 and
/// 2, or the kernel console as all three for the `console` service, which
/// every child inherits as its stdio, so nothing else it opens can take
/// those numbers.
struct Files {
    /// The service's `run/` group, for `CLONE_INTO_CGROUP`.
    run: OwnedFd,
    /// Its own `oom_score_adj`, written around each `clone3`.
    oom: OwnedFd,
    /// A slot's launcher's own files (0017).
    slot: Option<SlotFiles>,
}

/// What a slot's launcher opens while still root, beside [`Files`]: its
/// slot's `run/cgroup.kill`, which is the service's to write once dropped,
/// and `run/cgroup.events`, to empty `run/` after each child before the
/// slot is free again; and its output pipe again, as a description of its
/// own it can make non-blocking, since the children share fd 1's.
pub(crate) struct SlotFiles {
    pub(crate) kill: OwnedFd,
    pub(crate) events: OwnedFd,
    pub(crate) out: OwnedFd,
}

/// What a launcher starts: its service, or the children of one slot of its
/// service's pool (0017).
enum Target<'a> {
    Service(&'a Service),
    Slot {
        service: &'a Service,
        pool: &'a Pool,
        slot: u32,
        /// The slot's directory, absolute, if the pool gives it one.
        state: Option<String>,
    },
}

impl Target<'_> {
    fn ids(&self) -> Result<Ids, &'static str> {
        match self {
            Target::Service(service) => ids(service),
            Target::Slot { pool, slot, .. } => slot_ids(pool, *slot),
        }
    }

    fn group(&self) -> String {
        match self {
            Target::Service(service) => cgroups::group(&service.name),
            Target::Slot { service, slot, .. } => cgroups::slot(&service.name, *slot),
        }
    }

    fn console(&self) -> bool {
        match self {
            Target::Service(service) => service.console,
            Target::Slot { .. } => false,
        }
    }

    fn build(&self) -> Result<Built, Errno> {
        match self {
            Target::Service(service) => build(service),
            Target::Slot { pool, state, .. } => build_slot(pool, state.as_deref()),
        }
    }
}

struct Linux<'a> {
    /// Its end of the socketpair, which it keeps.
    socket: u32,
    /// Other fds it keeps through `close_fds`: a pool's service's launcher
    /// holds its slots' sockets.
    keep: Vec<u32>,
    /// The write end of its service's output pipe, until it is on fds 1
    /// and 2.
    output: u32,
    /// The join's launcher: the config partition is its fd 3, kept through
    /// `close_fds` and without close-on-exec, for the join (init.md, "The
    /// join's config partition fd").
    config: bool,
    /// Its group under `cgroups::MOUNT`: the service's, or the slot's.
    group: String,
    target: Target<'a>,
    files: Option<Files>,
    /// Built, then applied to itself, and held for the starts.
    sandbox: Option<Built>,
    /// The test image's throwaway launchers (`fault::FailAt`): the one
    /// step this launcher is to fail, without making its call.
    #[cfg(feature = "test-image")]
    fail: Option<crate::fault::FailAt>,
}

/// What a launcher serves: its service, the data partition's mount, under
/// which the service's state directory is, and whether boot found the
/// service's `env_unless` file, so every start leaves its names out.
#[derive(Clone, Copy)]
pub(crate) struct Serves<'a> {
    pub(crate) service: &'a Service,
    pub(crate) data: &'a str,
    pub(crate) unless: bool,
}

/// The forked child's whole life. Never returns: it must not run any of
/// PID 1's code after the fork. `config` is the config partition, which
/// only the join's launcher is given, and only on a first boot.
pub(crate) fn run(
    socket: OwnedFd,
    output: OwnedFd,
    config: Option<BorrowedFd<'_>>,
    slots: Vec<OwnedFd>,
    serves: Serves<'_>,
    #[cfg(feature = "test-image")] fail: Option<crate::fault::FailAt>,
) -> ! {
    let Serves {
        service,
        data,
        unless,
    } = serves;
    // The parent's hook writes to PID 1's console fd, which this process
    // closes; the number may later name one of its own files.
    std::panic::set_hook(Box::new(|_| {}));
    // Above 2, so the child's stdio cannot be the socket, and fds 1 and 2
    // are free for the output pipe. Above 3 too when there is a config
    // partition, which goes on 3.
    let lowest = if config.is_some() { ABOVE_CONFIG } else { 3 };
    let (Ok(high), Ok(output_high)) = (
        fcntl_dupfd_cloexec(&socket, lowest),
        fcntl_dupfd_cloexec(&output, lowest),
    ) else {
        sys::exit_now(1)
    };
    drop(socket);
    drop(output);
    let socket = high;
    let output = output_high;
    // Onto fd 3 through a copy above it, since `dup3` refuses an fd onto
    // itself and PID 1's copy may already be 3. Not close-on-exec: the
    // launcher keeps it through `close_fds` and every child it starts keeps
    // it through its own close-on-exec range, so the join has it as fd 3.
    if let Some(config) = config {
        let Ok(copy) = fcntl_dupfd_cloexec(config, ABOVE_CONFIG) else {
            sys::exit_now(1)
        };
        if sys::dup3(copy.as_raw_fd(), CONFIG_FD).is_err() {
            sys::exit_now(1);
        }
    }
    // Its slots' sockets, above the rest, kept for its life.
    let mut held = Vec::with_capacity(slots.len());
    for slot in slots {
        let Ok(high) = fcntl_dupfd_cloexec(&slot, lowest) else {
            sys::exit_now(1)
        };
        held.push(high);
    }
    let slots = held;
    let raw = |fd: &OwnedFd| u32::try_from(fd.as_raw_fd()).unwrap_or(u32::MAX);
    let target = Target::Service(service);
    let mut ops = Linux {
        socket: raw(&socket),
        keep: slots.iter().map(raw).collect(),
        output: raw(&output),
        config: config.is_some(),
        group: target.group(),
        target,
        files: None,
        sandbox: None,
        #[cfg(feature = "test-image")]
        fail,
    };
    let started = start(&mut ops);
    #[cfg(feature = "test-image")]
    let dropped = started.as_ref().ok().copied();
    let up = match started {
        Ok(_) => Up::Up,
        Err(Failure { step, errno }) => Up::Failed { step, errno },
    };
    // On fds 1 and 2 now, or the launcher is about to exit.
    drop(output);
    // The test image's fault hook: from its own sandbox, as it serves every
    // start, it tries what its filter and its drop deny, and reports what
    // each got, with its drop's read-back and the fds it holds, before
    // `up` (I20, S24).
    #[cfg(feature = "test-image")]
    if let Some(dropped) = dropped {
        // Every fd it means to hold above its stdio, counted after the
        // attempts so the one socket an allowed attempt could make, closed
        // at once, is gone (I20).
        let attempts = crate::fault::run_launcher();
        let mut held = vec![ops.socket];
        held.extend(&ops.keep);
        if ops.config {
            held.push(CONFIG_FD.cast_unsigned());
        }
        if let Some(files) = &ops.files {
            held.extend([&files.run, &files.oom].map(&raw));
        }
        if let Some(sandbox) = &ops.sandbox {
            held.push(raw(&sandbox.ruleset));
        }
        let fds = crate::fault::launcher_fds(&held);
        let faults = launch::encode_faults(&attempts, &dropped, fds);
        if sendmsg(
            &socket,
            &[IoSlice::new(&faults)],
            &mut SendAncillaryBuffer::default(),
            SendFlags::empty(),
        )
        .is_err()
        {
            sys::exit_now(1);
        }
    }
    let message = launch::encode_up(up);
    let sent = sendmsg(
        &socket,
        &[IoSlice::new(&message)],
        &mut SendAncillaryBuffer::default(),
        SendFlags::empty(),
    );
    if up != Up::Up || sent.is_err() {
        sys::exit_now(1);
    }
    let (Some(files), Some(sandbox), Ok(ids)) = (&ops.files, &ops.sandbox, ids(service)) else {
        sys::exit_now(1)
    };
    if let Some(pool) = &service.children {
        crate::slot::linux::serve_pool(
            &Launcher {
                socket: &socket,
                service,
                data,
                run: &files.run,
                oom: &files.oom,
                sandbox,
                capabilities: ids.capabilities,
                config: ops.config,
                unless,
            },
            pool,
            slots,
        )
    }
    serve(&Launcher {
        socket: &socket,
        service,
        data,
        run: &files.run,
        oom: &files.oom,
        sandbox,
        capabilities: ids.capabilities,
        config: ops.config,
        unless,
    })
}

/// A slot launcher's whole life (0017), forked by PID 1 before its drop
/// like a service's launcher: into the slot's `launcher/` group, the same
/// drop to the slot's uid and the pool's group with no capability, the
/// pool's sandbox for itself, then `up` on its socket and the slot's
/// starts until the socket closes. Its stdio is the service's output pipe,
/// which every child it starts inherits. Never returns.
pub(crate) fn run_slot(
    socket: OwnedFd,
    output: OwnedFd,
    service: &Service,
    pool: &Pool,
    slot: u32,
    data: &str,
) -> ! {
    std::panic::set_hook(Box::new(|_| {}));
    let (Ok(socket), Ok(output)) = (
        fcntl_dupfd_cloexec(&socket, 3),
        fcntl_dupfd_cloexec(&output, 3),
    ) else {
        sys::exit_now(1)
    };
    let state = pool
        .state_quota
        .map(|_| format!("{data}/{}/{}/{slot}", crate::data::CHILDREN, service.name));
    let raw = |fd: &OwnedFd| u32::try_from(fd.as_raw_fd()).unwrap_or(u32::MAX);
    let target = Target::Slot {
        service,
        pool,
        slot,
        state: state.clone(),
    };
    let mut ops = Linux {
        socket: raw(&socket),
        keep: Vec::new(),
        output: raw(&output),
        config: false,
        group: target.group(),
        target,
        files: None,
        sandbox: None,
        #[cfg(feature = "test-image")]
        fail: None,
    };
    let up = match start(&mut ops) {
        Ok(_) => Up::Up,
        Err(Failure { step, errno }) => Up::Failed { step, errno },
    };
    drop(output);
    let message = launch::encode_up(up);
    let sent = sendmsg(
        &socket,
        &[IoSlice::new(&message)],
        &mut SendAncillaryBuffer::default(),
        SendFlags::empty(),
    );
    if up != Up::Up || sent.is_err() {
        sys::exit_now(1);
    }
    let (Some(files), Some(sandbox)) = (&ops.files, &ops.sandbox) else {
        sys::exit_now(1)
    };
    let Some(own) = &files.slot else {
        sys::exit_now(1)
    };
    crate::slot::linux::serve_slot(&crate::slot::linux::SlotLauncher {
        socket: &socket,
        pool,
        slot,
        run: &files.run,
        oom: &files.oom,
        files: own,
        sandbox,
        state: state.as_deref(),
    })
}

/// The config partition's fd in the join's launcher and in the join.
const CONFIG_FD: i32 = 3;
/// The lowest fd the join's launcher moves its socket and pipe to.
const ABOVE_CONFIG: i32 = 4;

fn start(ops: &mut Linux<'_>) -> Result<State, Failure> {
    // EINVAL: the config asked for what a launcher never does.
    let ids = ops.target.ids().map_err(|step| Failure {
        step,
        errno: Errno::INVAL.raw_os_error(),
    })?;
    join_group(&ops.group).map_err(|e| Failure {
        step: "launcher: cgroup",
        errno: e.raw_os_error(),
    })?;
    set_up(ops, ids)
}

/// Into `<service>/launcher` before anything else, so its drop and every
/// process it starts are counted against its service.
fn join_group(group: &str) -> Result<(), Errno> {
    let path = format!("{}/{group}/launcher/cgroup.procs", cgroups::MOUNT);
    let fd = open(
        path,
        OFlags::WRONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )?;
    write_all(&fd, b"0")
}

/// One write of the whole value, as a kernel file needs.
fn write_all(fd: impl AsFd, value: &[u8]) -> Result<(), Errno> {
    if write(fd, value)? == value.len() {
        Ok(())
    } else {
        Err(Errno::IO)
    }
}

impl LauncherOps for Linux<'_> {
    fn apply(&mut self, step: Step, ids: Ids) -> Result<(), i32> {
        #[cfg(feature = "test-image")]
        if self.fail == Some(crate::fault::FailAt::Step(step)) {
            return Err(crate::fault::STEP_FAILED);
        }
        self.step(step, ids).map_err(Errno::raw_os_error)
    }

    fn read_back(&mut self) -> Result<State, i32> {
        #[cfg(feature = "test-image")]
        if self.fail == Some(crate::fault::FailAt::ReadBack) {
            return Err(crate::fault::STEP_FAILED);
        }
        read_back().map_err(Errno::raw_os_error)
    }
}

impl Linux<'_> {
    fn step(&mut self, step: Step, ids: Ids) -> Result<(), Errno> {
        match step {
            Step::CloseFds => self.close_fds(),
            Step::OpenFiles => {
                self.files = Some(self.open_files()?);
                Ok(())
            }
            Step::OomScore => {
                let files = self.files.as_ref().ok_or(Errno::BADF)?;
                write_all(&files.oom, b"-1000")
            }
            Step::Securebits => {
                set_capabilities_secure_bits(CapabilitiesSecureBits::from_bits_retain(SECUREBITS))
            }
            Step::BoundingSet => {
                for cap in every_capability() {
                    if cap.bits() & ids.capabilities == 0
                        && in_set(capability_is_in_bounding_set(cap))?
                    {
                        remove_capability_from_bounding_set(cap)?;
                    }
                }
                Ok(())
            }
            Step::Groups => {
                let groups: Vec<Gid> = ids
                    .groups
                    .iter()
                    .take(ids.ngroups)
                    .map(|g| Gid::from_raw(*g))
                    .collect();
                set_thread_groups(&groups)
            }
            Step::Gid => {
                let gid = Gid::from_raw(ids.gid);
                set_thread_res_gid(gid, gid, gid)
            }
            Step::Uid => {
                let uid = Uid::from_raw(ids.uid);
                set_thread_res_uid(uid, uid, uid)
            }
            Step::Capabilities => {
                let caps = CapabilitySet::from_bits_retain(ids.capabilities);
                set_capabilities(
                    None,
                    CapabilitySets {
                        effective: CapabilitySet::empty(),
                        permitted: caps,
                        inheritable: caps,
                    },
                )
            }
            Step::Dumpable => set_dumpable_behavior(DumpableBehavior::NotDumpable),
            Step::NoNewPrivs => set_no_new_privs(true),
            Step::BuildSandbox => {
                self.sandbox = Some(self.target.build()?);
                Ok(())
            }
            Step::OwnSandbox => apply_own(self.sandbox.as_ref().ok_or(Errno::BADF)?),
        }
    }

    /// Every fd but the socket, the output pipe's write end and, for the
    /// join's launcher, the config partition: the console, `/dev/kmsg`, the
    /// power buttons, other launchers' sockets and pipes, and whatever else
    /// PID 1 held.
    fn close_fds(&self) -> Result<(), Errno> {
        let io = |e: std::io::Error| Errno::from_io_error(&e).unwrap_or(Errno::IO);
        let mut kept = vec![self.socket, self.output];
        kept.extend(&self.keep);
        if self.config {
            kept.push(CONFIG_FD.cast_unsigned());
        }
        for (first, last) in gaps(&kept) {
            sys::close_range(first, last).map_err(io)?;
        }
        Ok(())
    }

    fn open_files(&self) -> Result<Files, Errno> {
        // fds 0 to 2 are free after `close_fds`, and the socket, the pipe
        // and the config partition are above them, so this open takes
        // exactly 0. None of the
        // three is close-on-exec, and each is kept for the launcher's life.
        // The console service (the development image's serial shell)
        // gets the kernel console as all three instead, opened here while
        // the launcher is still root; `O_NOCTTY`, so the launcher itself
        // never takes it as a controlling terminal. Its output pipe stays
        // held above 2, unused.
        let (stdin, out) = if self.target.console() {
            ("/dev/console", None)
        } else {
            ("/dev/null", Some(self.output))
        };
        let zero = open(
            stdin,
            OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NOCTTY,
            Mode::empty(),
        )?;
        if zero.as_raw_fd() != 0 {
            return Err(Errno::BADF);
        }
        let _ = zero.into_raw_fd();
        let io = |e: std::io::Error| Errno::from_io_error(&e).unwrap_or(Errno::IO);
        let output = match out {
            Some(fd) => i32::try_from(fd).map_err(|_| Errno::BADF)?,
            None => 0,
        };
        sys::dup3(output, 1).map_err(io)?;
        sys::dup3(output, 2).map_err(io)?;
        let run = open(
            format!("{}/{}/run", cgroups::MOUNT, self.group),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )?;
        let oom = open(
            "/proc/self/oom_score_adj",
            OFlags::WRONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let slot = match self.target {
            Target::Slot { .. } => {
                let file = |name: &str, flags: OFlags| {
                    open(
                        format!("{}/{}/run/{name}", cgroups::MOUNT, self.group),
                        flags | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                        Mode::empty(),
                    )
                };
                Some(SlotFiles {
                    kill: file("cgroup.kill", OFlags::WRONLY)?,
                    events: file("cgroup.events", OFlags::RDONLY)?,
                    // A pipe opened through /proc is a new open file
                    // description, so O_NONBLOCK here is not the children's.
                    out: open(
                        "/proc/self/fd/1",
                        OFlags::WRONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
                        Mode::empty(),
                    )?,
                })
            }
            Target::Service(_) => None,
        };
        Ok(Files { run, oom, slot })
    }
}
