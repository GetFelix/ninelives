//! PID 1's side of each service's launcher (init.md, "Launchers"): the
//! socket, the checks on a `ready`'s pidfd, the main process, and the
//! service's `run/` group. `link` decides the order of what the machine
//! hears; this file does the system calls.
//!
//! A launcher runs at its service's uid, so everything it says is checked
//! (S10): bounded messages, at most one fd, a pidfd that must name a live
//! child of PID 1 in the service's own `run/` group. A launcher that breaks
//! a rule is treated as lost; it can fail only its own service.

use std::io::IoSliceMut;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};

use rustix::fs::{Mode, OFlags, open};
use rustix::io::{Errno, pread, write};
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendFlags, recvmsg,
};
use rustix::process::{
    Pid, Signal, WaitId, WaitIdOptions, WaitStatus, kill_process, pidfd_send_signal, waitid,
};
use rustix::rand::{GetRandomFlags, getrandom};
use rustix::system::{RebootCommand, reboot};

use crate::boot::Launcher;
use crate::cgroups;
use crate::firewall::Scope;
use crate::launch;
use crate::link::{self, Heard, Link};
use crate::output::{self, Chunk, Held};
use crate::privilege::{self, linux::Raised};
use crate::record::{MachineState, Record};
use crate::select::JoinEnv;
use crate::service::{Action, Event};

/// Room for any reply: the largest, `setup_failed`, is a header and a few
/// bytes. A longer message is cut and refused.
const REPLY_BYTES: usize = 64;

/// One service, as the host sees it.
pub(crate) struct Unit {
    /// As `init.toml` names it, for its records.
    name: &'static str,
    link: Link,
    /// The launcher's pid until it is reaped.
    launcher: Option<Pid>,
    /// PID 1's end of the launcher's socket, until the launcher is lost.
    socket: Option<OwnedFd>,
    /// `run/cgroup.events`, polled for `populated`.
    events: Option<OwnedFd>,
    /// `run/cgroup.kill`, which PID 1 owns after the drop.
    kill: Option<OwnedFd>,
    /// Its pool's slots' `run/cgroup.kill`, opened before the drop (0017).
    children: Vec<OwnedFd>,
    /// `run/cgroup.procs`, read to check a `ready`'s pid.
    procs: String,
    /// The instance's main process, from the time PID 1 sent `go` until it
    /// is reaped.
    main: Option<(Pid, OwnedFd)>,
    /// PID 1 owes the machine one `Emptied` for the current instance.
    armed: bool,
    /// Its `join_env` list, in the config's order.
    join_env: &'static [String],
    /// The values for that list, once `$DATA/join/env` has been read.
    values: Vec<(String, String)>,
    /// The scope its `start` carries: the phase 0 firewall's only.
    scope: Option<Scope>,
    /// The read end of its output pipe, until the write end has closed.
    output: Option<OwnedFd>,
    held: Held,
}

impl Unit {
    /// The service `name`, which takes the values `join_env` names, with
    /// its launcher if it started. The group's files are opened now, after
    /// the drop, as PID 1's own uid.
    pub(crate) fn new(
        name: &'static str,
        join_env: &'static [String],
        launcher: Option<Launcher>,
    ) -> Unit {
        let run = format!("{}/{}/run", cgroups::MOUNT, cgroups::group(name));
        let file = |name: &str, flags: OFlags| {
            open(
                format!("{run}/{name}").as_str(),
                flags | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::empty(),
            )
            .ok()
        };
        let (pid, socket, output, children) = match launcher {
            Some(l) => (Some(l.pid), Some(l.socket), Some(l.output), l.children),
            None => (None, None, None, Vec::new()),
        };
        Unit {
            name,
            link: Link::new(),
            launcher: pid,
            socket,
            events: file("cgroup.events", OFlags::RDONLY),
            kill: file("cgroup.kill", OFlags::WRONLY),
            children,
            procs: format!("{run}/cgroup.procs"),
            main: None,
            armed: false,
            join_env,
            values: Vec::new(),
            scope: None,
            output,
            held: Held::default(),
        }
    }

    /// The same unit, whose `start` carries `scope`: phase 0's.
    pub(crate) fn with_scope(mut self, scope: Scope) -> Unit {
        self.scope = Some(scope);
        self
    }

    /// The instance's main process and its pidfd, from `go` until it is
    /// reaped.
    pub(crate) fn main(&self) -> Option<(Pid, &OwnedFd)> {
        self.main.as_ref().map(|(pid, fd)| (*pid, fd))
    }

    /// Takes its values from the join's checked env. A name the env does
    /// not give leaves the unit without values, so it never sends a start.
    pub(crate) fn give(&mut self, env: &JoinEnv) {
        self.values = self
            .join_env
            .iter()
            .filter_map(|name| env.get(name).map(|v| (name.clone(), v.clone())))
            .collect();
    }

    pub(crate) fn socket(&self) -> Option<&OwnedFd> {
        self.socket.as_ref()
    }

    pub(crate) fn events(&self) -> Option<&OwnedFd> {
        self.events.as_ref()
    }

    /// As `init.toml` names it.
    pub(crate) fn name(&self) -> &'static str {
        self.name
    }

    /// What is held of its output, for the worker, if `room` takes it.
    pub(crate) fn take_output(&mut self, room: usize) -> Option<Chunk> {
        self.held.take(room)
    }

    /// The output pipe's read end, while the pipe can still give anything.
    pub(crate) fn output(&self) -> Option<&OwnedFd> {
        self.output.as_ref()
    }

    /// The output pipe is readable or has hung up: reads what it can. The
    /// first time output is dropped it returns a record of that, once,
    /// because the service is writing faster than PID 1 can keep it.
    pub(crate) fn drain(&mut self, machine: MachineState) -> Option<Record> {
        let pipe = self.output.as_ref()?;
        let drained = output::linux::drain(pipe, &mut self.held);
        if drained.closed {
            self.output = None;
        }
        drained.first_loss.then(|| Record {
            service: Some(self.name),
            step: Some("output"),
            result: Some("held output full"),
            ..Record::new(machine)
        })
    }

    /// Carries out the machine's action and returns what it must hear at
    /// once.
    pub(crate) fn act(&mut self, action: Action) -> Vec<Event> {
        match action {
            Action::Start => self.start(),
            Action::Term => {
                if let Some((_, pidfd)) = &self.main {
                    // A process that has exited but is not reaped yet takes
                    // the signal harmlessly; its exit comes with SIGCHLD.
                    signal(pidfd, Signal::TERM);
                }
                Vec::new()
            }
            Action::Kill => {
                if let Some(fd) = &self.kill {
                    let _ = write(fd, b"1");
                }
                let mut events = self.link.kill();
                // An empty group sends no notification, so check now: the
                // machine waits for `Emptied` after every kill (I4).
                match self.populated() {
                    Some(false) => {
                        self.armed = false;
                        events.push(Event::Emptied { random: random() });
                    }
                    _ => self.armed = true,
                }
                events
            }
            // The machine records these itself.
            Action::Report(_) => Vec::new(),
            Action::KillChildren => {
                for fd in &self.children {
                    let _ = write(fd, b"1");
                }
                Vec::new()
            }
            Action::Release => {
                // Not `lose`: nothing broke, so no kill and no event. The
                // launcher's exit is reaped as one PID 1 no longer holds.
                self.socket = None;
                Vec::new()
            }
        }
    }

    fn start(&mut self) -> Vec<Event> {
        self.armed = false;
        let Some(socket) = &self.socket else {
            return self.link.lost();
        };
        let Some(generation) = self.link.start() else {
            return self.lose();
        };
        // `phases` starts a service with a `join_env` list only once the
        // env has been read; were its values missing anyway, the launcher
        // would refuse the start, so it is lost here instead.
        if self.values.len() != self.join_env.len() {
            return self.lose();
        }
        let values: Vec<(&str, &str)> = self
            .values
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .collect();
        let sent = launch::encode_start_with(generation, &values, self.scope)
            .map_err(|_| Errno::INVAL)
            .and_then(|m| send(socket, &m));
        match sent {
            Ok(()) => Vec::new(),
            Err(_) => self.lose(),
        }
    }

    /// The socket is readable or has hung up.
    pub(crate) fn heard(&mut self) -> Vec<Event> {
        let Some(socket) = &self.socket else {
            return Vec::new();
        };
        let mut buf = [0u8; REPLY_BYTES];
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = RecvAncillaryBuffer::new(&mut space);
        let received = recvmsg(
            socket,
            &mut [IoSliceMut::new(&mut buf)],
            &mut control,
            RecvFlags::CMSG_CLOEXEC | RecvFlags::DONTWAIT,
        );
        let msg = match received {
            Ok(msg) => msg,
            Err(Errno::AGAIN | Errno::INTR) => return Vec::new(),
            Err(_) => return self.lose(),
        };
        // Every fd that came is taken here, so the ones refused are closed.
        let mut fds = Vec::new();
        let mut other = false;
        for message in control.drain() {
            match message {
                RecvAncillaryMessage::ScmRights(got) => fds.extend(got),
                _ => other = true,
            }
        }
        if msg.bytes == 0 {
            // The launcher exited.
            return self.lose();
        }
        let cut = msg
            .flags
            .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC);
        if cut || other || fds.len() > 1 {
            return self.lose();
        }
        let Some(Ok(reply)) = buf.get(..msg.bytes).map(launch::decode_reply) else {
            return self.lose();
        };
        let pidfd = fds.pop();
        match self.link.reply(reply, pidfd.is_some()) {
            Heard::Check(generation) => match pidfd.and_then(|fd| self.check(fd)) {
                Some((pid, pidfd)) if send(socket, &launch::encode_go(generation)).is_ok() => {
                    self.link.went(generation);
                    self.main = Some((pid, pidfd));
                    self.armed = true;
                    Vec::new()
                }
                _ => self.lose(),
            },
            Heard::Events(events) => events,
            Heard::Stale => Vec::new(),
            Heard::Broken => self.lose(),
        }
    }

    /// The pid a `ready`'s pidfd names, if it is a live child of PID 1 in
    /// this service's `run/` group. Only then does PID 1 send `go`.
    fn check(&self, pidfd: OwnedFd) -> Option<(Pid, OwnedFd)> {
        let fdinfo = format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd());
        let pid = link::fdinfo_pid(&std::fs::read_to_string(fdinfo).ok()?)?;
        // Not reaped and not exited, and PID 1's child: `waitid` on another
        // process's child fails with ECHILD.
        let options = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
        match waitid(WaitId::PidFd(pidfd.as_fd()), options) {
            Ok(None) => {}
            _ => return None,
        }
        let procs = std::fs::read_to_string(&self.procs).ok()?;
        if !link::procs_contain(&procs, pid) {
            return None;
        }
        Some((Pid::from_raw(pid)?, pidfd))
    }

    /// The launcher broke a rule or went away: PID 1 stops listening to it
    /// and ends it, and the machine hears that it is lost.
    fn lose(&mut self) -> Vec<Event> {
        if self.socket.take().is_some()
            && let Some(pid) = self.launcher
        {
            // At the service's uid, so this needs CAP_KILL. Its exit is
            // reaped by the loop.
            let _ =
                privilege::linux::raised(privilege::CAP_KILL, || kill_process(pid, Signal::KILL))
                    .map_err(fail_closed);
        }
        self.link.lost()
    }

    /// `run/cgroup.events` changed.
    pub(crate) fn changed(&mut self) -> Vec<Event> {
        if self.populated() == Some(false) && self.armed {
            self.armed = false;
            return self.link.instance(Event::Emptied { random: random() });
        }
        Vec::new()
    }

    fn populated(&self) -> Option<bool> {
        let fd = self.events.as_ref()?;
        let mut buf = [0u8; 128];
        let n = pread(fd, &mut buf, 0).ok()?;
        link::populated(std::str::from_utf8(buf.get(..n)?).ok()?)
    }

    /// A reaped child, if it is this service's: what the machine hears.
    pub(crate) fn reaped(&mut self, pid: Pid, status: WaitStatus) -> Option<Vec<Event>> {
        if self.launcher == Some(pid) {
            self.launcher = None;
            return Some(if self.socket.take().is_some() {
                self.link.lost()
            } else {
                Vec::new()
            });
        }
        if self.main.as_ref().is_some_and(|(p, _)| *p == pid) {
            self.main = None;
            let exit = link::exit(status.exit_status(), status.terminating_signal());
            return Some(exit.map_or_else(Vec::new, |e| self.link.instance(Event::Exited(e))));
        }
        None
    }
}

/// One message to the launcher. Never blocks: a launcher that stops reading
/// fills its socket, and PID 1 must not wait on it (I14).
fn send(socket: &OwnedFd, message: &[u8]) -> Result<(), Errno> {
    let sent = rustix::net::send(socket, message, SendFlags::DONTWAIT | SendFlags::NOSIGNAL)?;
    if sent == message.len() {
        Ok(())
    } else {
        Err(Errno::MSGSIZE)
    }
}

/// A signal to a main process, with `CAP_KILL` raised for the call: the
/// service runs at its own uid.
fn signal(pidfd: &OwnedFd, sig: Signal) {
    let _ = privilege::linux::raised(privilege::CAP_KILL, || pidfd_send_signal(pidfd, sig))
        .map_err(fail_closed);
}

/// `CAP_KILL` could not be lowered again after a signal: PID 1 would run on
/// able to signal any process. As with a failed lower around `reboot(2)`,
/// it powers off instead (I17).
fn fail_closed(raised: Raised) {
    if let Raised::Lower = raised {
        let _ =
            privilege::linux::raised(privilege::CAP_SYS_BOOT, || reboot(RebootCommand::PowerOff));
    }
}

/// The jitter for a restart's backoff. A failed read only makes restarts
/// less spread out.
fn random() -> u32 {
    let mut bytes = [0u8; 4];
    let _ = getrandom(&mut bytes, GetRandomFlags::NONBLOCK);
    u32::from_ne_bytes(bytes)
}
