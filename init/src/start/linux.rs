//! A launcher's loop once it is up: it waits for PID 1's messages and
//! starts one instance per accepted `start` (init.md, "Starting a
//! service"). From here on it is inside its own sandbox, so it makes only
//! the calls the launcher's filter allows itself.

use std::io::{IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};

use rustix::io::{Errno, read, write};
use rustix::net::{
    RecvAncillaryBuffer, RecvFlags, ReturnFlags, SendAncillaryBuffer, SendAncillaryMessage,
    SendFlags, recvmsg, sendmsg,
};
use rustix::pipe::{PipeFlags, pipe_with};
use rustix::process::{Resource, Rlimit, chdir, getrlimit, ioctl_tiocsctty, setrlimit, setsid};
use rustix::thread::{CapabilitySet, configure_capability_in_ambient_set};

use super::{
    Accepted, ChildOps, Exec, FAILURE_LEN, Heard, Limit, READY, Starts, encode_failure, exec,
    heard, set_up_child,
};
use crate::brokers;
use crate::config::Service;
use crate::firewall::Scope;
use crate::launch::{self, MAX_DATAGRAM, Reply, Step, Value};
use crate::sandbox::linux::Built;
use crate::sys::{self, Argv, Cloned};

/// A pool service's end of its pool socket (0017; init.md, "Child pools"):
/// its stdin, which a service can take without `unsafe`.
pub(crate) const POOL_FD: i32 = 0;

/// What a launcher holds for its starts.
pub(crate) struct Launcher<'a> {
    pub(crate) socket: &'a OwnedFd,
    pub(crate) service: &'a Service,
    pub(crate) data: &'a str,
    /// The service's `run/` group, for `CLONE_INTO_CGROUP`.
    pub(crate) run: &'a OwnedFd,
    /// Its own `oom_score_adj`.
    pub(crate) oom: &'a OwnedFd,
    pub(crate) sandbox: &'a Built,
    /// The service's `ambient` list as a capability mask.
    pub(crate) capabilities: u64,
    /// It holds the config partition on fd 3 for the join, which every
    /// child keeps across `execve`.
    pub(crate) config: bool,
    /// Boot found the service's `env_unless` file: every start leaves its
    /// `drop` names out of the child's environment.
    pub(crate) unless: bool,
}

/// A child that reported `ready` and waits for `go`.
pub(crate) struct Waiting {
    generation: u64,
    /// The launcher's end of the child's `go` pipe.
    go: OwnedFd,
    /// The read end of the child's close-on-exec error pipe.
    errors: OwnedFd,
}

/// Serves `start` and `go` until PID 1's end closes, then exits. A message
/// that is not exactly what the order allows means PID 1 is broken or
/// compromised: the launcher exits rather than guess, and a waiting child
/// sees its `go` pipe close and exits too. A newer `start` drops the
/// waiting child's pipes the same way before it clones the next one.
pub(crate) fn serve(launcher: &Launcher<'_>) -> ! {
    let mut pid1 = Pid1::default();
    let mut buffer = vec![0u8; MAX_DATAGRAM];
    loop {
        let len = match receive(launcher.socket, &mut buffer) {
            Ok(0) => sys::exit_now(0),
            Ok(len) => len,
            Err(Errno::INTR) => continue,
            Err(_) => sys::exit_now(1),
        };
        let Some(bytes) = buffer.get(..len) else {
            sys::exit_now(1)
        };
        if pid1.command(launcher, bytes, None).is_err() {
            sys::exit_now(1);
        }
    }
}

/// Where a launcher stands with PID 1: the starts it accepted and the
/// child that waits for `go`.
#[derive(Default)]
pub(crate) struct Pid1 {
    starts: Starts,
    waiting: Option<Waiting>,
}

/// PID 1 sent what the order does not allow, or the reply did not go: the
/// launcher must exit.
#[derive(Debug)]
pub(crate) struct Broken;

impl Pid1 {
    /// One message from PID 1, answered. `pool` is the service's end of a
    /// new pool socket, for a `start` of a pool's service (0017), which the
    /// child gets as fd 0.
    pub(crate) fn command(
        &mut self,
        launcher: &Launcher<'_>,
        bytes: &[u8],
        pool: Option<&OwnedFd>,
    ) -> Result<Option<u64>, Broken> {
        let command = launch::decode_command(bytes).map_err(|_| Broken)?;
        let accepted = self
            .starts
            .accept(
                &command,
                &launcher.service.join_env,
                launcher.service.phase == 0,
            )
            .map_err(|_| Broken)?;
        let (sent, started) = match accepted {
            Accepted::Start {
                generation,
                values,
                scope,
            } => {
                // Closing its go pipe makes a still-waiting child exit.
                self.waiting = None;
                match start(launcher, generation, values, scope, pool) {
                    Started::Ready(child, pidfd) => {
                        self.starts.ready(generation);
                        self.waiting = Some(child);
                        (
                            send(launcher.socket, Reply::Ready { generation }, Some(&pidfd)),
                            Some(generation),
                        )
                    }
                    Started::Failed { step, errno } => {
                        (failed(launcher.socket, generation, step, errno), None)
                    }
                }
            }
            Accepted::Go { generation } => match self.waiting.take() {
                Some(child) if child.generation == generation => (go(launcher.socket, child), None),
                _ => return Err(Broken),
            },
        };
        sent.map_err(|_| Broken)?;
        Ok(started)
    }
}

pub(crate) enum Started {
    Ready(Waiting, OwnedFd),
    Failed { step: Step, errno: i32 },
}

/// One `recvmsg`. A message cut short, or one carrying fds or other
/// ancillary data, is refused: PID 1 sends neither.
pub(crate) fn receive(socket: &OwnedFd, buffer: &mut [u8]) -> Result<usize, Errno> {
    let msg = recvmsg(
        socket,
        &mut [IoSliceMut::new(buffer)],
        &mut RecvAncillaryBuffer::default(),
        RecvFlags::CMSG_CLOEXEC,
    )?;
    if msg
        .flags
        .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC)
    {
        return Err(Errno::MSGSIZE);
    }
    Ok(msg.bytes)
}

fn send(socket: &OwnedFd, reply: Reply, pidfd: Option<&OwnedFd>) -> Result<(), Errno> {
    let message = launch::encode_reply(reply);
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    let fds;
    if let Some(pidfd) = pidfd {
        fds = [pidfd.as_fd()];
        if !control.push(SendAncillaryMessage::ScmRights(&fds)) {
            return Err(Errno::NOBUFS);
        }
    }
    let sent = sendmsg(
        socket,
        &[IoSlice::new(&message)],
        &mut control,
        SendFlags::empty(),
    )?;
    if sent == message.len() {
        Ok(())
    } else {
        Err(Errno::MSGSIZE)
    }
}

fn failed(socket: &OwnedFd, generation: u64, step: Step, errno: i32) -> Result<(), Errno> {
    send(
        socket,
        Reply::SetupFailed {
            generation,
            step,
            errno,
        },
        None,
    )
}

/// `go`: let the child `execve`, then wait for its pipe to close, which
/// means `execve` worked, or for the record that says it did not.
fn go(socket: &OwnedFd, child: Waiting) -> Result<(), Errno> {
    let Waiting {
        generation,
        go,
        errors,
    } = child;
    // A child killed meanwhile has closed its end: no error to report,
    // PID 1 sees the exit.
    let _ = write(&go, &[1]);
    drop(go);
    // The pipe closes at a successful `execve`, being close-on-exec, or
    // when the child is gone. Either way PID 1 hears once more, so it can
    // tell an `execve` failure from the program's own exit.
    match heard(&read_record(&errors)) {
        Heard::Closed | Heard::Ready => send(socket, Reply::Started { generation }, None),
        Heard::Failed { step, errno } => failed(socket, generation, step, errno),
    }
}

/// Reads one record from the child's pipe: up to [`FAILURE_LEN`] bytes, or
/// end of file.
fn read_record(errors: &OwnedFd) -> Vec<u8> {
    let mut record = [0u8; FAILURE_LEN];
    loop {
        match read(errors, &mut record) {
            Ok(n) => return record.get(..n).map(<[u8]>::to_vec).unwrap_or_default(),
            Err(Errno::INTR) => {}
            Err(_) => return Vec::new(),
        }
    }
}

/// Everything before `ready`: build the child's arguments, clone it into
/// the service's `run/` group at the service's OOM score, and wait for its
/// setup.
pub(crate) fn start(
    launcher: &Launcher<'_>,
    generation: u64,
    values: &[Value<'_>],
    scope: Option<Scope>,
    pool: Option<&OwnedFd>,
) -> Started {
    let fail = |step: Step, e: Errno| Started::Failed {
        step,
        errno: e.raw_os_error(),
    };
    // Newer storage brokers than the join's, if the service's helper has
    // left any.
    let kept = launcher
        .service
        .brokers_file
        .as_deref()
        .and_then(brokers::linux::kept);
    let values = &brokers::over(values, kept.as_deref().and_then(brokers::list));
    // A NUL or an unknown limit, which `init check` refuses already.
    let Some(built) = exec(
        launcher.service,
        launcher.data,
        values,
        scope,
        launcher.unless,
    ) else {
        return fail(Step::Execve, Errno::INVAL);
    };
    let (errors, errors_child) = match pipe_with(PipeFlags::CLOEXEC) {
        Ok(pair) => pair,
        Err(e) => return fail(Step::Clone3, e),
    };
    let (go_child, go) = match pipe_with(PipeFlags::CLOEXEC) {
        Ok(pair) => pair,
        Err(e) => return fail(Step::Clone3, e),
    };
    let argv = Argv::new(built.argv.clone());
    let env = Argv::new(built.env.clone());
    let score = launcher.service.oom_score_adj.to_string();
    if let Err(e) = write_all(launcher.oom, score.as_bytes()) {
        return fail(Step::OomScore, e);
    }
    let cloned = sys::clone_into(launcher.run);
    // Unkillable again at once, whatever the clone did. Without -1000 the
    // launcher could be picked over its service, so it must not go on.
    if write_all(launcher.oom, b"-1000").is_err() {
        sys::exit_now(1);
    }
    let pidfd = match cloned {
        Ok(Cloned::Child) => {
            // The launcher's ends. Holding the go pipe's write end would
            // keep the child's read from ever seeing the launcher close it.
            drop(go);
            drop(errors);
            child(&mut Child {
                exec: &built,
                argv: &argv,
                env: &env,
                errors: &errors_child,
                go: &go_child,
                sandbox: launcher.sandbox,
                capabilities: launcher.capabilities,
                console: launcher.service.console,
                config: launcher.config,
                pool,
            })
        }
        Ok(Cloned::Parent(pidfd)) => pidfd,
        Err(e) => {
            let errno = Errno::from_io_error(&e).unwrap_or(Errno::IO);
            return fail(Step::Clone3, errno);
        }
    };
    // Only the child holds these now, so its exit is an end of file here.
    drop(errors_child);
    drop(go_child);
    match heard(&read_record(&errors)) {
        Heard::Ready => Started::Ready(
            Waiting {
                generation,
                go,
                errors,
            },
            pidfd,
        ),
        Heard::Failed { step, errno } => Started::Failed { step, errno },
        Heard::Closed => Started::Failed {
            step: Step::Exited,
            errno: 0,
        },
    }
}

fn write_all(fd: impl AsFd, value: &[u8]) -> Result<(), Errno> {
    if write(fd, value)? == value.len() {
        Ok(())
    } else {
        Err(Errno::IO)
    }
}

/// What the child holds, all built before the clone.
struct Child<'a> {
    exec: &'a Exec,
    argv: &'a Argv,
    env: &'a Argv,
    errors: &'a OwnedFd,
    go: &'a OwnedFd,
    sandbox: &'a Built,
    capabilities: u64,
    /// Its stdio is the kernel console (the `console` service).
    console: bool,
    /// Its fd 3 is the config partition, kept across `execve`.
    config: bool,
    /// Its service's end of the pool socket (0017), which goes on fd 0 in
    /// place of `/dev/null`.
    pool: Option<&'a OwnedFd>,
}

/// The child's whole life. Never returns: it must not run the launcher's
/// code. Any failure is written to the error pipe, then `_exit(127)`.
fn child(c: &mut Child<'_>) -> ! {
    if let Err((step, errno)) = set_up_child(c) {
        report(c.errors, step, errno);
    }
    if write(c.errors, &[READY]) != Ok(1) {
        sys::exit_now(127);
    }
    let mut byte = [0u8; 1];
    loop {
        match read(c.go, &mut byte) {
            Ok(1) => break,
            Err(Errno::INTR) => {}
            // End of file: PID 1 or the launcher gave up on this start.
            _ => sys::exit_now(127),
        }
    }
    let e = sys::execve(&c.exec.path, c.argv, c.env);
    report(
        c.errors,
        Step::Execve,
        e.raw_os_error().unwrap_or(Errno::IO.raw_os_error()),
    )
}

fn report(errors: &OwnedFd, step: Step, errno: i32) -> ! {
    let _ = write(errors, &encode_failure(step, errno));
    sys::exit_now(127)
}

impl ChildOps for Child<'_> {
    fn apply(&mut self, step: Step) -> Result<(), i32> {
        self.step(step).map_err(Errno::raw_os_error)
    }
}

impl Child<'_> {
    fn step(&self, step: Step) -> Result<(), Errno> {
        let io = |e: std::io::Error| Errno::from_io_error(&e).unwrap_or(Errno::IO);
        match step {
            Step::Signals => sys::reset_signals().map_err(io),
            Step::Setsid => setsid().map(drop),
            // The launcher's fds, without close-on-exec: 0 is /dev/null, 1
            // and 2 the service's output pipe. stderr is made stdout's
            // copy, so both reach PID 1 through the one pipe. For the
            // console service all three are the console, which the child,
            // a new session's leader since `Setsid`, takes as its
            // controlling terminal, so the shell gets Ctrl-C and job
            // control.
            Step::Stdio => {
                sys::dup3(1, 2).map_err(io)?;
                if self.console {
                    ioctl_tiocsctty(std::io::stdin().as_fd())?;
                }
                Ok(())
            }
            // Close-on-exec, not closed: the ruleset, the program and the
            // error pipe are still needed until `execve`. Above fd 3 for
            // the join, whose fd 3 is the config partition.
            Step::CloseRange => {
                if let Some(pool) = self.pool {
                    sys::dup3(pool.as_raw_fd(), POOL_FD).map_err(io)?;
                }
                sys::cloexec_from(if self.config { 4 } else { 3 }).map_err(io)
            }
            Step::Chdir => chdir(self.exec.dir.as_c_str()),
            Step::Rlimits => {
                for &(limit, soft) in &self.exec.rlimits {
                    let resource = resource(limit);
                    let hard = getrlimit(resource).maximum;
                    setrlimit(
                        resource,
                        Rlimit {
                            current: Some(soft),
                            maximum: hard,
                        },
                    )?;
                }
                Ok(())
            }
            Step::Capabilities => {
                for bit in 0..64u32 {
                    let cap = 1u64.checked_shl(bit).unwrap_or(0);
                    if self.capabilities & cap != 0 {
                        configure_capability_in_ambient_set(
                            CapabilitySet::from_bits_retain(cap),
                            true,
                        )?;
                    }
                }
                Ok(())
            }
            Step::Landlock => sys::landlock_restrict_self(&self.sandbox.ruleset).map_err(io),
            Step::Seccomp => sys::seccomp_filter(&self.sandbox.program).map_err(io),
            Step::OomScore | Step::Clone3 | Step::Execve | Step::Exited => Err(Errno::INVAL),
        }
    }
}

pub(crate) fn resource(limit: Limit) -> Resource {
    match limit {
        Limit::Nofile => Resource::Nofile,
        Limit::Nproc => Resource::Nproc,
        Limit::Memlock => Resource::Memlock,
        Limit::Core => Resource::Core,
        Limit::Stack => Resource::Stack,
        Limit::Fsize => Resource::Fsize,
    }
}
