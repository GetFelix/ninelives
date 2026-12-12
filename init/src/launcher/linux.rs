//! A launcher's life after its fork: the system calls behind
//! [`super::drop_privilege`], its report to PID 1, and its wait.
//!
//! A launcher drops, builds its service's sandbox, enters its own, reports
//! and then serves PID 1's starts ([`crate::start::linux::serve`]) until
//! PID 1's end closes. From its own sandbox on it makes only the calls its
//! filter allows itself, so it uses `sendmsg`, not `send`.

use std::io::IoSlice;
use std::os::fd::{AsFd, AsRawFd, IntoRawFd, OwnedFd};

use rustix::fs::{Mode, OFlags, open};
use rustix::io::{Errno, fcntl_dupfd_cloexec, write};
use rustix::net::{SendAncillaryBuffer, SendFlags, sendmsg};
use rustix::process::{DumpableBehavior, Gid, Uid, set_dumpable_behavior};
use rustix::thread::{
    CapabilitiesSecureBits, CapabilitySet, CapabilitySets, capability_is_in_bounding_set,
    remove_capability_from_bounding_set, set_capabilities, set_capabilities_secure_bits,
    set_no_new_privs, set_thread_groups, set_thread_res_gid, set_thread_res_uid,
};

use super::{Ids, LauncherOps, SECUREBITS, Step, ids, set_up};
use crate::cgroups;
use crate::config::Service;
use crate::launch::{self, Up};
use crate::machine::Failure;
use crate::privilege::State;
use crate::privilege::linux::{every_capability, in_set, read_back};
use crate::sandbox::linux::{Built, apply_own, build};
use crate::start::linux::{Launcher, serve};
use crate::sys;

/// The files a launcher opens before its drop, for its starts. It also
/// holds `/dev/null` as its fds 0, 1 and 2, which every child inherits as
/// its stdio, so nothing else it opens can take those numbers.
struct Files {
    /// The service's `run/` group, for `CLONE_INTO_CGROUP`.
    run: OwnedFd,
    /// Its own `oom_score_adj`, written around each `clone3`.
    oom: OwnedFd,
}

struct Linux<'a> {
    /// Its end of the socketpair, the one fd it keeps.
    socket: u32,
    /// The service's group under `cgroups::MOUNT`.
    group: String,
    service: &'a Service,
    files: Option<Files>,
    /// Built, then applied to itself, and held for the starts.
    sandbox: Option<Built>,
}

/// The forked child's whole life. Never returns: it must not run any of
/// PID 1's code after the fork.
pub(crate) fn run(socket: OwnedFd, service: &Service, data: &str) -> ! {
    // The parent's hook writes to PID 1's console fd, which this process
    // closes; the number may later name one of its own files.
    std::panic::set_hook(Box::new(|_| {}));
    // Above 2, so the child's stdio cannot be the socket.
    let Ok(high) = fcntl_dupfd_cloexec(&socket, 3) else {
        sys::exit_now(1)
    };
    drop(socket);
    let socket = high;
    let mut ops = Linux {
        socket: u32::try_from(socket.as_raw_fd()).unwrap_or(u32::MAX),
        group: cgroups::group(&service.name),
        service,
        files: None,
        sandbox: None,
    };
    let up = match start(&mut ops, service) {
        Ok(_) => Up::Up,
        Err(Failure { step, errno }) => Up::Failed { step, errno },
    };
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
    serve(&Launcher {
        socket: &socket,
        service,
        data,
        run: &files.run,
        oom: &files.oom,
        sandbox,
        capabilities: ids.capabilities,
    })
}

fn start(ops: &mut Linux<'_>, service: &Service) -> Result<State, Failure> {
    // EINVAL: the config asked for what a launcher never does.
    let ids = ids(service).map_err(|step| Failure {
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
        self.step(step, ids).map_err(Errno::raw_os_error)
    }

    fn read_back(&mut self) -> Result<State, i32> {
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
            Step::Groups => set_thread_groups(&[]),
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
                self.sandbox = Some(build(self.service)?);
                Ok(())
            }
            Step::OwnSandbox => apply_own(self.sandbox.as_ref().ok_or(Errno::BADF)?),
        }
    }

    /// Every fd but the socket: the console, `/dev/kmsg`, the power
    /// buttons, other launchers' sockets and whatever else PID 1 held.
    fn close_fds(&self) -> Result<(), Errno> {
        let io = |e: std::io::Error| Errno::from_io_error(&e).unwrap_or(Errno::IO);
        if let Some(below) = self.socket.checked_sub(1) {
            sys::close_range(0, below).map_err(io)?;
        }
        if let Some(above) = self.socket.checked_add(1) {
            sys::close_range(above, u32::MAX).map_err(io)?;
        }
        Ok(())
    }

    fn open_files(&self) -> Result<Files, Errno> {
        // fds 0 to 2 are free after `close_fds` and the socket is above
        // them, so these three opens take exactly 0, 1 and 2. Not
        // close-on-exec, and kept for the launcher's life.
        for want in 0..=2 {
            let null = open("/dev/null", OFlags::RDWR | OFlags::NOFOLLOW, Mode::empty())?;
            if null.as_raw_fd() != want {
                return Err(Errno::BADF);
            }
            let _ = null.into_raw_fd();
        }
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
        Ok(Files { run, oom })
    }
}
