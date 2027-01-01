//! A child pool's two loops (0017): a slot's launcher, which starts one
//! child at a time in its slot, and its service's launcher's relay between
//! the service's pool socket and the slots' sockets. Both run inside their
//! own sandboxes, so each makes only the calls its filter allows itself.

use std::io::{IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};

use rustix::event::{PollFd, PollFlags, poll};
use rustix::fs::{FileType, fstat, major, minor};
use rustix::io::{Errno, fcntl_dupfd_cloexec, read, write};
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
    SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketFlags, SocketType, recvmsg,
    sendmsg, socketpair, sockopt,
};
use rustix::pipe::{PipeFlags, pipe_with};
use rustix::process::{Rlimit, WaitId, WaitIdOptions, setrlimit, setsid, waitid};

use super::{
    Exec, FAILURE_LEN, Note, Step, encode_failure, exec, first_unplaced, heard, note, start_fd,
};
use crate::config::pool::{MAX_FDS, Pool};
use crate::launcher::linux::SlotFiles;
use crate::relay::{
    self, Exit, FdInfo, Heard, MAX_MESSAGE, Reason, Reply, Request, Slots, check_fds, check_start,
};
use crate::sandbox::linux::Built;
use crate::start::linux::{Launcher, Pid1, receive, resource};
use crate::sys::{self, Argv, Cloned};

/// The control space for [`MAX_FDS`] fds, with room for one more so a
/// start with too many is seen whole and refused, not cut.
const FD_SPACE: usize = rustix::cmsg_space!(ScmRights(MAX_FDS + 1));

/// A datagram and the fds that came with it. A datagram cut short, or
/// with its control cut, is refused: a sender that follows the layouts
/// never sends either.
fn receive_with_fds(socket: &OwnedFd, buffer: &mut [u8]) -> Result<(usize, Vec<OwnedFd>), Errno> {
    let mut space = [MaybeUninit::uninit(); FD_SPACE];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let msg = recvmsg(
        socket,
        &mut [IoSliceMut::new(buffer)],
        &mut control,
        RecvFlags::CMSG_CLOEXEC,
    )?;
    let mut fds = Vec::new();
    for message in control.drain() {
        if let RecvAncillaryMessage::ScmRights(received) = message {
            fds.extend(received);
        }
    }
    if msg
        .flags
        .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC)
    {
        return Err(Errno::MSGSIZE);
    }
    Ok((msg.bytes, fds))
}

fn send_with_fds(socket: &OwnedFd, message: &[u8], fds: &[BorrowedFd<'_>]) -> Result<(), Errno> {
    let mut space = [MaybeUninit::uninit(); FD_SPACE];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !fds.is_empty() && !control.push(SendAncillaryMessage::ScmRights(fds)) {
        return Err(Errno::NOBUFS);
    }
    let sent = sendmsg(
        socket,
        &[IoSlice::new(message)],
        &mut control,
        SendFlags::empty(),
    )?;
    if sent == message.len() {
        Ok(())
    } else {
        Err(Errno::MSGSIZE)
    }
}

fn send_reply(socket: &OwnedFd, reply: &Reply, fd: Option<&OwnedFd>) -> Result<(), Errno> {
    let fds: Vec<BorrowedFd<'_>> = fd.map(AsFd::as_fd).into_iter().collect();
    send_with_fds(socket, &relay::encode_reply(reply), &fds)
}

/// What `fstat` and `SO_DOMAIN` say of an fd a start passes.
fn fd_info(fd: &OwnedFd) -> Result<FdInfo, Errno> {
    let stat = fstat(fd)?;
    Ok(match FileType::from_raw_mode(stat.st_mode) {
        FileType::BlockDevice => FdInfo::Block,
        FileType::RegularFile => FdInfo::File,
        FileType::CharacterDevice => FdInfo::Char {
            major: major(stat.st_rdev),
            minor: minor(stat.st_rdev),
        },
        FileType::Socket => FdInfo::Socket {
            domain: i32::from(sockopt::socket_domain(fd)?.as_raw()),
        },
        _ => FdInfo::Other,
    })
}

// ------------------------------------------------- the service's launcher

/// The pool service's launcher's loop (0017, "Starting a child"): PID 1's
/// starts as in [`crate::start::linux::serve`], each with a new pool socket
/// the service gets as its stdin, fd 0, and on that socket the service's requests,
/// checked here and passed to the slot's launcher, whose answers go back.
/// PID 1's end closing ends it, as for any launcher.
pub(crate) fn serve_pool(launcher: &Launcher<'_>, pool: &Pool, slots: Vec<OwnedFd>) -> ! {
    let mut pid1 = Pid1::default();
    let mut state = Slots::new(pool.count);
    // A slot's socket, until its launcher is lost.
    let mut slots: Vec<Option<OwnedFd>> = slots.into_iter().map(Some).collect();
    // The launcher's end of the current instance's pool socket.
    let mut service: Option<OwnedFd> = None;
    let mut buffer = vec![0u8; MAX_MESSAGE];
    loop {
        let mut fds = Vec::with_capacity(slots.len().saturating_add(2));
        fds.push(PollFd::new(launcher.socket, PollFlags::IN));
        if let Some(s) = &service {
            fds.push(PollFd::new(s, PollFlags::IN));
        }
        let mut which = Vec::with_capacity(slots.len());
        for (i, slot) in slots.iter().enumerate() {
            if let Some(s) = slot {
                fds.push(PollFd::new(s, PollFlags::IN));
                which.push(i);
            }
        }
        match poll(&mut fds, None) {
            Ok(_) => {}
            Err(Errno::INTR) => continue,
            Err(_) => sys::exit_now(1),
        }
        let ready: Vec<bool> = fds.iter().map(|f| !f.revents().is_empty()).collect();
        drop(fds);
        let mut ready = ready.into_iter();

        // PID 1.
        if ready.next() == Some(true) {
            let len = match receive(launcher.socket, &mut buffer) {
                Ok(0) => sys::exit_now(0),
                Ok(len) => len,
                Err(Errno::INTR) => continue,
                Err(_) => sys::exit_now(1),
            };
            let Some(bytes) = buffer.get(..len) else {
                sys::exit_now(1)
            };
            // Each start gets a new pool socket, so an instance that is
            // gone leaves nothing a new one could be confused by. The
            // service's end is the child's only.
            let Ok((ours, theirs)) = socketpair(
                AddressFamily::UNIX,
                SocketType::SEQPACKET,
                SocketFlags::CLOEXEC,
                None,
            ) else {
                sys::exit_now(1)
            };
            match pid1.command(launcher, bytes, Some(&theirs)) {
                Ok(Some(_)) => {
                    // The first thing the new instance reads.
                    state.connect();
                    let first = Reply::Slots { busy: state.busy() };
                    if send_reply(&ours, &first, None).is_ok() {
                        service = Some(ours);
                    }
                }
                Ok(None) => {}
                Err(_) => sys::exit_now(1),
            }
            drop(theirs);
            continue;
        }

        // The service.
        if service.is_some() && ready.next() == Some(true) {
            if let Some(s) = &service {
                match receive_with_fds(s, &mut buffer) {
                    // The instance has gone or closed its end.
                    Ok((0, _)) | Err(_) => service = None,
                    Ok((len, fds)) => {
                        let request = buffer.get(..len).map(relay::decode_request);
                        match request {
                            Some(Ok(request)) => {
                                if from_service(s, pool, &mut state, &slots, request, fds).is_err()
                                {
                                    service = None;
                                }
                            }
                            // A service that breaks the layout is cut off.
                            _ => service = None,
                        }
                    }
                }
            }
            continue;
        }

        // A slot.
        for (i, is_ready) in which.into_iter().zip(ready) {
            if !is_ready {
                continue;
            }
            let Ok(index) = u16::try_from(i) else {
                continue;
            };
            let heard = slots
                .get(i)
                .and_then(Option::as_ref)
                .map(|s| receive_with_fds(s, &mut buffer));
            let reply = match heard {
                Some(Ok((len, mut fds))) if len > 0 => buffer
                    .get(..len)
                    .and_then(|b| relay::decode_reply(b).ok())
                    .and_then(|reply| state.heard(index, &reply).map(|h| (reply, h)))
                    .map(|(reply, heard)| (reply, heard, fds.pop(), fds.is_empty())),
                _ => None,
            };
            match reply {
                // Only `started` carries an fd, and exactly one.
                Some((reply, heard, pidfd, true))
                    if matches!(reply, Reply::Started { .. }) == pidfd.is_some() =>
                {
                    let sent = match (heard, &service) {
                        (Heard::Forward, Some(s)) => send_reply(s, &reply, pidfd.as_ref()),
                        (Heard::Resend, Some(s)) => {
                            send_reply(s, &Reply::Slots { busy: state.busy() }, None)
                        }
                        _ => Ok(()),
                    };
                    if sent.is_err() {
                        service = None;
                    }
                }
                // Lost: an end of file, a broken layout, an answer out of
                // turn or an fd where none belongs. The slot is out of use
                // for the rest of the boot.
                _ => {
                    if let Some(slot) = slots.get_mut(i) {
                        *slot = None;
                    }
                    let mut answers: Vec<Reply> = Vec::new();
                    if let Some(id) = state.lose(index) {
                        answers.push(Reply::Refused {
                            id,
                            reason: Reason::Lost,
                            errno: 0,
                        });
                    }
                    for _ in 0..state.lose_resets(index) {
                        answers.push(Reply::Reset {
                            slot: index,
                            refused: Some((Reason::Lost, 0)),
                        });
                    }
                    for answer in &answers {
                        if let Some(s) = &service
                            && send_reply(s, answer, None).is_err()
                        {
                            service = None;
                        }
                    }
                }
            }
        }
    }
}

/// One request from the service: checked here against the pool, the slot
/// and each fd's kind, then passed to the slot's launcher, or refused.
fn from_service(
    service: &OwnedFd,
    pool: &Pool,
    state: &mut Slots,
    slots: &[Option<OwnedFd>],
    request: Request<'_>,
    fds: Vec<OwnedFd>,
) -> Result<(), Errno> {
    match request {
        Request::Start { id, slot, args } => {
            let checked = check_start(pool, slot, &args, fds.len())
                .and_then(|()| {
                    let infos = fds
                        .iter()
                        .map(fd_info)
                        .collect::<Result<Vec<_>, _>>()
                        .map_err(|_| Reason::FdKind)?;
                    check_fds(pool, &infos)
                })
                .and_then(|()| {
                    slots
                        .get(usize::from(slot))
                        .and_then(Option::as_ref)
                        .ok_or(Reason::Lost)
                })
                .and_then(|socket| state.take(slot, id).map(|()| socket));
            let refused = |reason: Reason, errno: i32| Reply::Refused { id, reason, errno };
            match checked {
                Err(reason) => send_reply(service, &refused(reason, 0), None),
                Ok(socket) => {
                    let message = relay::encode_start(id, slot, &args).ok_or(Errno::MSGSIZE)?;
                    let borrowed: Vec<BorrowedFd<'_>> = fds.iter().map(AsFd::as_fd).collect();
                    match send_with_fds(socket, &message, &borrowed) {
                        Ok(()) => Ok(()),
                        // The slot's launcher is gone; its end of file
                        // marks the slot lost on the next round.
                        Err(e) => {
                            let _ = state.heard(slot, &refused(Reason::Setup, e.raw_os_error()));
                            send_reply(service, &refused(Reason::Setup, e.raw_os_error()), None)
                        }
                    }
                }
            }
        }
        // Every `reset` is answered. Only a free slot is emptied: one that
        // is busy, lost or unknown is refused here, and an emptied one is
        // answered by its launcher, after which a `start` there finds the
        // directory empty (the slot's socket keeps the order).
        Request::Reset { slot } => {
            let checked = if fds.is_empty() {
                state.reset(slot)
            } else {
                Err(Reason::FdKind)
            };
            match (
                checked,
                slots.get(usize::from(slot)).and_then(Option::as_ref),
            ) {
                (Err(reason), _) => send_reply(
                    service,
                    &Reply::Reset {
                        slot,
                        refused: Some((reason, 0)),
                    },
                    None,
                ),
                // A send that fails means the slot's launcher is gone; its
                // end of file refuses this `reset` `lost`.
                (Ok(()), Some(socket)) => {
                    let _ = send_with_fds(socket, &relay::encode_reset(slot), &[]);
                    Ok(())
                }
                (Ok(()), None) => {
                    let _ = state.lose_resets(slot);
                    send_reply(
                        service,
                        &Reply::Reset {
                            slot,
                            refused: Some((Reason::Lost, 0)),
                        },
                        None,
                    )
                }
            }
        }
    }
}

// ------------------------------------------------------ a slot's launcher

/// What a slot's launcher holds for its starts.
pub(crate) struct SlotLauncher<'a> {
    pub(crate) socket: &'a OwnedFd,
    pub(crate) pool: &'a Pool,
    pub(crate) slot: u32,
    /// The slot's `run/` group, for `CLONE_INTO_CGROUP`.
    pub(crate) run: &'a OwnedFd,
    /// Its own `oom_score_adj`, written around each `clone3`.
    pub(crate) oom: &'a OwnedFd,
    /// Its slot's `run/cgroup.kill` and `cgroup.events`, and its own
    /// non-blocking description of the output pipe.
    pub(crate) files: &'a SlotFiles,
    pub(crate) sandbox: &'a Built,
    /// The slot's directory, if the pool gives it one.
    pub(crate) state: Option<&'a str>,
}

/// The slot's loop: one child at a time, started on `start` and reaped
/// through its pidfd, and the slot's directory emptied on `reset`. The
/// socket closing ends it; a child still running is left to its group.
pub(crate) fn serve_slot(l: &SlotLauncher<'_>) -> ! {
    let mut child: Option<OwnedFd> = None;
    let mut buffer = vec![0u8; MAX_MESSAGE];
    let Ok(slot) = u16::try_from(l.slot) else {
        sys::exit_now(1)
    };
    loop {
        let mut fds = vec![PollFd::new(l.socket, PollFlags::IN)];
        if let Some(c) = &child {
            fds.push(PollFd::new(c, PollFlags::IN));
        }
        match poll(&mut fds, None) {
            Ok(_) => {}
            Err(Errno::INTR) => continue,
            Err(_) => sys::exit_now(1),
        }
        let socket_ready = fds.first().is_some_and(|f| !f.revents().is_empty());
        let child_ready = fds.get(1).is_some_and(|f| !f.revents().is_empty());
        drop(fds);

        if child_ready && let Some(pidfd) = child.take() {
            let exit = match waitid(WaitId::PidFd(pidfd.as_fd()), WaitIdOptions::EXITED) {
                Ok(Some(status)) => match (status.exit_status(), status.terminating_signal()) {
                    (Some(code), _) => Exit::Code(code),
                    (None, Some(signal)) => Exit::Signal(signal),
                    (None, None) => Exit::Code(-1),
                },
                // Not yet: wait on it again.
                Ok(None) => {
                    child = Some(pidfd);
                    continue;
                }
                Err(_) => sys::exit_now(1),
            };
            // Whatever the child left running goes too, before the slot is
            // free: nothing of one tenant may share the uid with the next.
            // A group that will not empty keeps the slot out of use.
            if clear_run(l.files).is_err() {
                sys::exit_now(1);
            }
            let line = match exit {
                Exit::Code(c) => Note::Exited(c),
                Exit::Signal(s) => Note::Killed(s),
            };
            say(l, note(l.slot, line));
            if send_reply(l.socket, &Reply::Exited { slot, exit }, None).is_err() {
                sys::exit_now(1);
            }
        }
        if !socket_ready {
            continue;
        }
        let (len, fds) = match receive_with_fds(l.socket, &mut buffer) {
            Ok((0, _)) => sys::exit_now(0),
            Ok(got) => got,
            Err(Errno::INTR) => continue,
            Err(_) => sys::exit_now(1),
        };
        // The service's launcher checked it; a message that breaks the
        // layout means that launcher is broken, so this one stops.
        let Some(Ok(request)) = buffer.get(..len).map(relay::decode_request) else {
            sys::exit_now(1)
        };
        match request {
            Request::Start { id, slot: s, args } => {
                let refused = |reason: Reason, errno: i32| Reply::Refused { id, reason, errno };
                let checked = (|| {
                    if s != slot {
                        return Err(Reason::NoSlot);
                    }
                    if child.is_some() {
                        return Err(Reason::Busy);
                    }
                    check_start(l.pool, s, &args, fds.len())?;
                    let infos = fds
                        .iter()
                        .map(fd_info)
                        .collect::<Result<Vec<_>, _>>()
                        .map_err(|_| Reason::FdKind)?;
                    check_fds(l.pool, &infos)
                })();
                let sent = match checked {
                    Err(reason) => send_reply(l.socket, &refused(reason, 0), None),
                    Ok(()) => match start(l, &args, &fds) {
                        Ok(pidfd) => {
                            say(l, note(l.slot, Note::Started));
                            let sent =
                                send_reply(l.socket, &Reply::Started { id, slot }, Some(&pidfd));
                            child = Some(pidfd);
                            sent
                        }
                        Err(errno) => {
                            say(l, note(l.slot, Note::Refused(errno)));
                            send_reply(l.socket, &refused(Reason::Setup, errno), None)
                        }
                    },
                };
                drop(fds);
                if sent.is_err() {
                    sys::exit_now(1);
                }
            }
            Request::Reset { slot: s } => {
                let refused = if s != slot {
                    Some((Reason::NoSlot, 0))
                } else if child.is_some() {
                    Some((Reason::Busy, 0))
                } else if !fds.is_empty() {
                    Some((Reason::FdKind, 0))
                } else {
                    match l.state.map(super::empty::empty) {
                        None | Some(Ok(())) => None,
                        Some(Err(e)) => Some((Reason::Reset, e.raw_os_error())),
                    }
                };
                drop(fds);
                if refused.is_none() && l.state.is_some() {
                    say(l, note(l.slot, Note::Reset));
                }
                let sent = send_reply(l.socket, &Reply::Reset { slot: s, refused }, None);
                // A slot that cannot be emptied must not change hands: the
                // launcher stops after its answer, and its service's
                // launcher marks the slot lost.
                if sent.is_err() || matches!(refused, Some((Reason::Reset, _))) {
                    sys::exit_now(1);
                }
            }
        }
    }
}

/// One line on the service's output, which PID 1 records as the
/// service's. Lost if the pipe is full: the reply is what counts, and the
/// launcher's own description of the pipe is non-blocking.
fn say(l: &SlotLauncher<'_>, line: String) {
    let _ = write(&l.files.out, line.as_bytes());
}

/// Kills everything in the slot's `run/` group and waits until it is
/// empty, killing again each second while it is not. An error leaves the
/// slot out of use.
fn clear_run(files: &SlotFiles) -> Result<(), Errno> {
    loop {
        if !populated(&files.events)? {
            return Ok(());
        }
        write_all(&files.kill, b"1")?;
        let mut fds = [PollFd::new(&files.events, PollFlags::PRI)];
        // A second, then kill again: what forked during the kill goes too.
        let wait = rustix::time::Timespec {
            tv_sec: 1,
            tv_nsec: 0,
        };
        match poll(&mut fds, Some(&wait)) {
            Ok(_) | Err(Errno::INTR) => {}
            Err(e) => return Err(e),
        }
    }
}

/// Whether `cgroup.events` says `populated 1`.
fn populated(events: &OwnedFd) -> Result<bool, Errno> {
    let mut buf = [0u8; 256];
    let n = rustix::io::pread(events, &mut buf, 0)?;
    let text = std::str::from_utf8(buf.get(..n).unwrap_or_default()).map_err(|_| Errno::INVAL)?;
    crate::link::populated(text).ok_or(Errno::INVAL)
}

/// Starts one child: clones it into the slot's `run/` group at the pool's
/// OOM score, and waits for its pipe to close at `execve` or to carry the
/// step that failed. Its pidfd, or the errno.
fn start(l: &SlotLauncher<'_>, args: &[&[u8]], fds: &[OwnedFd]) -> Result<OwnedFd, i32> {
    let errno = |e: Errno| e.raw_os_error();
    let built = exec(l.pool, args).ok_or(Errno::INVAL.raw_os_error())?;
    let argv = Argv::new(built.argv.clone());
    let env = Argv::new(built.env.clone());
    let (errors, errors_child) = pipe_with(PipeFlags::CLOEXEC).map_err(errno)?;
    let score = built.oom_score_adj.to_string();
    write_all(l.oom, score.as_bytes()).map_err(errno)?;
    // Its own child, not PID 1's, so it can reap it through the pidfd.
    let cloned = sys::clone_child(Some(l.run.as_fd()));
    if write_all(l.oom, b"-1000").is_err() {
        sys::exit_now(1);
    }
    let pidfd = match cloned {
        Ok(Cloned::Child) => {
            drop(errors);
            child(&built, &argv, &env, fds, &errors_child, l.sandbox)
        }
        Ok(Cloned::Parent(pidfd)) => pidfd,
        Err(e) => return Err(Errno::from_io_error(&e).unwrap_or(Errno::IO).raw_os_error()),
    };
    drop(errors_child);
    let mut record = [0u8; FAILURE_LEN];
    let got = loop {
        match read(&errors, &mut record) {
            Ok(n) => break n,
            Err(Errno::INTR) => {}
            Err(e) => return Err(e.raw_os_error()),
        }
    };
    match heard(record.get(..got).unwrap_or_default()) {
        None => Ok(pidfd),
        Some((_, errno)) => {
            // It has exited or is about to; reap it so the slot is free.
            let _ = waitid(WaitId::PidFd(pidfd.as_fd()), WaitIdOptions::EXITED);
            Err(errno)
        }
    }
}

fn write_all(fd: impl AsFd, value: &[u8]) -> Result<(), Errno> {
    if write(fd, value)? == value.len() {
        Ok(())
    } else {
        Err(Errno::IO)
    }
}

/// The child's whole life. Never returns: any failure is written to the
/// error pipe, then `_exit(127)`.
fn child(
    built: &Exec,
    argv: &Argv,
    env: &Argv,
    fds: &[OwnedFd],
    errors: &OwnedFd,
    sandbox: &Built,
) -> ! {
    // Everything the child still needs, and every start fd, above where
    // the start fds go, so moving them onto 0 and 3 upward overwrites
    // nothing it uses: the error pipe and the ruleset may sit at any low
    // number.
    let count = i32::try_from(fds.len()).unwrap_or(i32::MAX);
    let above = 3i32.saturating_add(count);
    let Ok(errors) = fcntl_dupfd_cloexec(errors, above) else {
        sys::exit_now(127)
    };
    let fail = |step: Step, errno: i32| -> ! {
        let _ = write(&errors, &encode_failure(step, errno));
        sys::exit_now(127)
    };
    let io = |e: std::io::Error| e.raw_os_error().unwrap_or(libc::EIO);
    let ruleset = match fcntl_dupfd_cloexec(&sandbox.ruleset, above) {
        Ok(r) => r,
        Err(e) => fail(Step::Fds, e.raw_os_error()),
    };
    let mut high = Vec::with_capacity(fds.len());
    for fd in fds {
        match fcntl_dupfd_cloexec(fd, above) {
            Ok(h) => high.push(h),
            Err(e) => fail(Step::Fds, e.raw_os_error()),
        }
    }
    if let Err(e) = sys::reset_signals() {
        fail(Step::Signals, io(e));
    }
    if let Err(e) = setsid() {
        fail(Step::Setsid, e.raw_os_error());
    }
    // Give each child's process group a fresh core-scheduling cookie so
    // sibling slots (e.g. two VMs) and host services never share an SMT core
    // (T56, #347). Kernels without CONFIG_SCHED_CORE return EINVAL/ENOSYS, and
    // kernels with CONFIG_SCHED_CORE on non-SMT CPUs return ENODEV.
    if let Err(e) = sys::sched_core_create() {
        let err = io(e);
        if !super::sched_core_unsupported(err) {
            fail(Step::SchedCore, err);
        }
    }
    if let Err(e) = sys::dup3(1, 2) {
        fail(Step::Stdio, io(e));
    }
    for (i, h) in high.iter().enumerate() {
        if let Err(e) = sys::dup3(h.as_raw_fd(), start_fd(i)) {
            fail(Step::Fds, io(e));
        }
    }
    drop(high);
    // The error pipe, the ruleset and every other fd above the start's are
    // close-on-exec already; this catches any that is not, from just past
    // the last fd placed.
    let first = u32::try_from(first_unplaced(fds.len())).unwrap_or(u32::MAX);
    if let Err(e) = sys::cloexec_from(first) {
        fail(Step::CloseRange, io(e));
    }
    // Hard and soft both, so a child cannot raise its own past the pool's.
    for &(limit, value) in &built.rlimits {
        if let Err(e) = setrlimit(
            resource(limit),
            Rlimit {
                current: Some(value),
                maximum: Some(value),
            },
        ) {
            fail(Step::Rlimits, e.raw_os_error());
        }
    }
    if let Err(e) = sys::landlock_restrict_self(&ruleset) {
        fail(Step::Landlock, io(e));
    }
    if let Err(e) = sys::seccomp_filter(&sandbox.program) {
        fail(Step::Seccomp, io(e));
    }
    let e = sys::execve(&built.path, argv, env);
    fail(Step::Execve, io(e))
}
