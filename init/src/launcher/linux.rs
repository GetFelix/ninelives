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

use super::{Ids, LauncherOps, SECUREBITS, Step, gaps, ids, set_up};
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
/// holds `/dev/null` as its fd 0 and its service's output pipe as fds 1 and
/// 2, or the kernel console as all three for the `console` service, which
/// every child inherits as its stdio, so nothing else it opens can take
/// those numbers.
struct Files {
    /// The service's `run/` group, for `CLONE_INTO_CGROUP`.
    run: OwnedFd,
    /// Its own `oom_score_adj`, written around each `clone3`.
    oom: OwnedFd,
}

struct Linux<'a> {
    /// Its end of the socketpair, which it keeps.
    socket: u32,
    /// The write end of its service's output pipe, until it is on fds 1
    /// and 2.
    output: u32,
    /// The service's group under `cgroups::MOUNT`.
    group: String,
    service: &'a Service,
    files: Option<Files>,
    /// Built, then applied to itself, and held for the starts.
    sandbox: Option<Built>,
    /// The test image's throwaway launchers (`fault::FailAt`): the one
    /// step this launcher is to fail, without making its call.
    #[cfg(feature = "test-image")]
    fail: Option<crate::fault::FailAt>,
}

/// The forked child's whole life. Never returns: it must not run any of
/// PID 1's code after the fork.
pub(crate) fn run(
    socket: OwnedFd,
    output: OwnedFd,
    service: &Service,
    data: &str,
    #[cfg(feature = "test-image")] fail: Option<crate::fault::FailAt>,
) -> ! {
    // The parent's hook writes to PID 1's console fd, which this process
    // closes; the number may later name one of its own files.
    std::panic::set_hook(Box::new(|_| {}));
    // Above 2, so the child's stdio cannot be the socket, and fds 1 and 2
    // are free for the output pipe.
    let (Ok(high), Ok(output_high)) = (
        fcntl_dupfd_cloexec(&socket, 3),
        fcntl_dupfd_cloexec(&output, 3),
    ) else {
        sys::exit_now(1)
    };
    drop(socket);
    drop(output);
    let socket = high;
    let output = output_high;
    let raw = |fd: &OwnedFd| u32::try_from(fd.as_raw_fd()).unwrap_or(u32::MAX);
    let mut ops = Linux {
        socket: raw(&socket),
        output: raw(&output),
        group: cgroups::group(&service.name),
        service,
        files: None,
        sandbox: None,
        #[cfg(feature = "test-image")]
        fail,
    };
    let started = start(&mut ops, service);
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

    /// Every fd but the socket and the output pipe's write end: the
    /// console, `/dev/kmsg`, the power buttons, other launchers' sockets and
    /// pipes, and whatever else PID 1 held.
    fn close_fds(&self) -> Result<(), Errno> {
        let io = |e: std::io::Error| Errno::from_io_error(&e).unwrap_or(Errno::IO);
        for (first, last) in gaps(self.socket, self.output) {
            sys::close_range(first, last).map_err(io)?;
        }
        Ok(())
    }

    fn open_files(&self) -> Result<Files, Errno> {
        // fds 0 to 2 are free after `close_fds`, and the socket and the
        // pipe are above them, so this open takes exactly 0. None of the
        // three is close-on-exec, and each is kept for the launcher's life.
        // The console service (the development image's serial shell)
        // gets the kernel console as all three instead, opened here while
        // the launcher is still root; `O_NOCTTY`, so the launcher itself
        // never takes it as a controlling terminal. Its output pipe stays
        // held above 2, unused.
        let (stdin, out) = if self.service.console {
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
        Ok(Files { run, oom })
    }
}
