//! A launcher's life after its fork: the system calls behind
//! [`super::drop_privilege`], its report to PID 1, and its wait.
//!
//! Until launchers start services (#48) a launcher drops, builds its
//! service's sandbox, enters its own, reports and then holds: it refuses
//! every message and exits when PID 1's end closes. From its own sandbox on
//! it makes only the calls its filter allows itself (`sendmsg`, `recvmsg`,
//! `exit_group`), not `send` or `recv`, which are other system calls.

use std::os::fd::{AsFd, AsRawFd, OwnedFd};

use rustix::fs::{Mode, OFlags, open};
use rustix::io::{Errno, write};
use std::io::{IoSlice, IoSliceMut};

use rustix::net::{
    RecvAncillaryBuffer, RecvFlags, SendAncillaryBuffer, SendFlags, recvmsg, sendmsg,
};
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
use crate::sys;

/// The files a launcher opens before its drop, for its starts.
struct Files {
    /// The service's stdin.
    _null: OwnedFd,
    /// The service's `run/` group, for `CLONE_INTO_CGROUP`.
    _run: OwnedFd,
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
pub(crate) fn run(socket: OwnedFd, service: &Service) -> ! {
    // The parent's hook writes to PID 1's console fd, which this process
    // closes; the number may later name one of its own files.
    std::panic::set_hook(Box::new(|_| {}));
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
    hold(&socket)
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

/// Waits for PID 1's end to close. Until the start loop exists it can do
/// nothing with a message, so any message ends it too.
fn hold(socket: &OwnedFd) -> ! {
    let mut byte = [0u8; 1];
    loop {
        let read = recvmsg(
            socket,
            &mut [IoSliceMut::new(&mut byte)],
            &mut RecvAncillaryBuffer::default(),
            RecvFlags::empty(),
        );
        match read {
            Err(Errno::INTR) => {}
            Ok(msg) if msg.bytes == 0 => sys::exit_now(0),
            Ok(_) | Err(_) => sys::exit_now(1),
        }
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
        let null = open(
            "/dev/null",
            OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )?;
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
        Ok(Files {
            _null: null,
            _run: run,
            oom,
        })
    }
}
