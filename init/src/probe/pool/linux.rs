//! The system calls behind `probe pool` and `probe child`.

use std::io::{IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::time::Duration;

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{FileType, Mode, OFlags, fstat, open};
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, SocketFlags, SocketType, bind, connect, recvmsg, sendmsg,
    socket_with, socketpair,
};
use rustix::pipe::{PipeFlags, pipe_with};

use super::{
    CHILD_ALONE, CHILD_CGROUP, CHILD_FD, CHILD_IDS, CHILD_LANDLOCK, CHILD_NOT_EMPTY, CHILD_NS,
    CHILD_REACH, CHILD_STATE, Child, MARK, POOL_CHILD, POOL_FIRST, POOL_IO, POOL_REFUSE,
    POOL_RESET, POOL_SECOND, POOL_START, SLEEPER, SLOTS, fdinfo_pid, slot_dir, started,
};
use crate::cgroups;
use crate::relay::{self, Exit, MAX_MESSAGE, Reason, Reply};
use crate::sys;

/// A start its launcher must refuse: id, slot, arguments, fds, reason.
type Refusal<'a, 'f> = (u64, u16, &'a [&'a str], Vec<BorrowedFd<'f>>, Reason);

/// The pool's service in the test image.
const SERVICE: &str = "probe-pool";
/// How long it waits for any one answer.
const ANSWER: Duration = Duration::from_secs(30);

#[allow(clippy::print_stdout)]
fn line(text: &str) {
    println!("init probe pool: {text}");
}

pub(crate) fn config() -> Option<crate::config::Config> {
    let bytes = std::fs::read(crate::boot::CONFIG).ok()?;
    crate::config::load(&bytes).ok()
}

/// One answer on the pool socket within [`ANSWER`], and the fd that came
/// with it.
pub(crate) fn answer(socket: &OwnedFd) -> Option<(Reply, Option<OwnedFd>)> {
    let timeout = Timespec {
        tv_sec: i64::try_from(ANSWER.as_secs()).unwrap_or(30),
        tv_nsec: 0,
    };
    let mut fds = [PollFd::new(socket, PollFlags::IN)];
    if poll(&mut fds, Some(&timeout)).ok()? == 0 {
        line("no answer in time");
        return None;
    }
    let mut buffer = vec![0u8; MAX_MESSAGE];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let msg = recvmsg(
        socket,
        &mut [IoSliceMut::new(&mut buffer)],
        &mut control,
        RecvFlags::CMSG_CLOEXEC,
    )
    .ok()?;
    let mut got = None;
    for message in control.drain() {
        if let RecvAncillaryMessage::ScmRights(mut fds) = message {
            got = fds.next();
        }
    }
    let reply = relay::decode_reply(buffer.get(..msg.bytes)?).ok()?;
    Some((reply, got))
}

fn send(socket: &OwnedFd, message: &[u8], fds: &[BorrowedFd<'_>]) -> bool {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(20))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !fds.is_empty() && !control.push(SendAncillaryMessage::ScmRights(fds)) {
        return false;
    }
    sendmsg(
        socket,
        &[IoSlice::new(message)],
        &mut control,
        SendFlags::empty(),
    )
    .is_ok_and(|n| n == message.len())
}

pub(crate) fn start(
    socket: &OwnedFd,
    id: u64,
    slot: u16,
    args: &[&str],
    fds: &[BorrowedFd<'_>],
) -> bool {
    let args: Vec<&[u8]> = args.iter().map(|a| a.as_bytes()).collect();
    match relay::encode_start(id, slot, &args) {
        Some(message) => send(socket, &message, fds),
        None => false,
    }
}

/// `probe pool`. Exits 0 when every part holds, else with a bit for each
/// that does not.
pub(crate) fn run_pool() -> i32 {
    // The pool socket is its stdin.
    let Ok(socket) = std::io::stdin().as_fd().try_clone_to_owned() else {
        line("cannot take its stdin");
        return POOL_IO;
    };
    if fstat(&socket).map(|st| FileType::from_raw_mode(st.st_mode)) != Ok(FileType::Socket) {
        line("its stdin is not the pool socket");
        return POOL_IO;
    }
    let Some(config) = config() else {
        line("cannot read the config");
        return POOL_IO;
    };
    let data = config.machine.data_mount.clone();
    let state = config
        .services
        .iter()
        .find(|s| s.name == SERVICE)
        .and_then(|s| s.state_dir.clone())
        .map(|d| format!("{data}/{d}"));
    let Some(pool) = config
        .services
        .iter()
        .find(|s| s.name == SERVICE)
        .and_then(|s| s.children.clone())
    else {
        line("the config gives it no pool");
        return POOL_IO;
    };
    let done = state.as_ref().map(|s| format!("{s}/done"));
    if done
        .as_ref()
        .is_some_and(|d| std::path::Path::new(d).exists())
    {
        line("done before; sleeping");
        loop {
            std::thread::sleep(Duration::from_secs(3600));
        }
    }
    let first = match answer(&socket) {
        Some((Reply::Slots { busy }, None)) => busy,
        other => {
            line(&format!(
                "first message {:?}, not slots",
                other.map(|o| o.0)
            ));
            return POOL_FIRST;
        }
    };
    match first.as_slice() {
        [] => first_instance(&socket, &pool, &data),
        [s] if *s == SLEEPER => {
            let code = second_instance(&socket);
            if code == 0
                && let Some(d) = &done
                && std::fs::write(d, b"done\n").is_err()
            {
                line("cannot write its note");
                return POOL_SECOND;
            }
            code
        }
        other => {
            line(&format!("slots {other:?} busy, not none or the sleeper's"));
            POOL_FIRST
        }
    }
}

fn first_instance(socket: &OwnedFd, pool: &crate::config::pool::Pool, data: &str) -> i32 {
    let mut code = 0;
    // One Unix socket for each start that passes one.
    let Ok((unix, _peer)) = socketpair(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    ) else {
        return POOL_IO;
    };
    let one = [unix.as_fd()];

    // A child that leaves a daemon behind, in slot 0: its `exited` comes
    // only once the daemon is gone too, and the checking child that
    // follows there finds nothing else at its uid.
    if !start(socket, 99, 0, &["probe", "child", "daemon"], &[]) {
        return POOL_IO;
    }
    match answer(socket) {
        Some((Reply::Started { id: 99, slot: 0 }, Some(_))) => {}
        other => {
            line(&format!("the daemon's start got {:?}", other.map(|o| o.0)));
            return POOL_START;
        }
    }
    match answer(socket) {
        Some((
            Reply::Exited {
                slot: 0,
                exit: Exit::Code(0),
            },
            None,
        )) => {}
        other => {
            line(&format!(
                "the daemon's child ended with {:?}",
                other.map(|o| o.0)
            ));
            code |= POOL_CHILD;
        }
    }

    // The sleeper, whose pid the checking children aim at.
    if !start(socket, 100, SLEEPER, &["probe", "child", "sleep"], &one) {
        return POOL_IO;
    }
    let sibling = match answer(socket) {
        Some((Reply::Started { id: 100, slot }, Some(pidfd))) if slot == SLEEPER => {
            let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd()));
            match info.ok().as_deref().and_then(fdinfo_pid) {
                Some(pid) => pid,
                None => {
                    line("the sleeper's pidfd names no pid");
                    return POOL_START;
                }
            }
        }
        other => {
            line(&format!("the sleeper's start got {:?}", other.map(|o| o.0)));
            return POOL_START;
        }
    };

    // A checking child in every other slot. One may exit before the next
    // is started; its `exited` is kept.
    let mut running = Vec::new();
    let mut early_exits = Vec::new();
    for slot in 0..SLEEPER {
        let uid = pool.first_uid.saturating_add(u32::from(slot));
        let args = [
            "probe".to_owned(),
            "child".to_owned(),
            "check".to_owned(),
            slot.to_string(),
            uid.to_string(),
            pool.gid.to_string(),
            sibling.to_string(),
        ];
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let id = u64::from(slot);
        if !start(socket, id, slot, &args, &one) {
            return code | POOL_IO;
        }
        match started(id, slot, &mut early_exits, || answer(socket)) {
            Ok(pidfd) => running.push((slot, pidfd)),
            Err(other) => {
                line(&format!("slot {slot}'s start got {other:?}"));
                code |= POOL_START;
            }
        }
    }

    // What its launcher must refuse, each for its own reason, while the
    // checking children run.
    let (pipe_read, _pipe_write) = match pipe_with(PipeFlags::CLOEXEC) {
        Ok(p) => p,
        Err(_) => return code | POOL_IO,
    };
    let many: Vec<BorrowedFd<'_>> = (0..17).map(|_| unix.as_fd()).collect();
    let nine = ["probe"; 9];
    let refusals: [Refusal<'_, '_>; 5] = [
        (
            200,
            SLEEPER,
            &["probe", "child", "sleep"],
            vec![],
            Reason::Busy,
        ),
        (
            201,
            SLOTS,
            &["probe", "child", "sleep"],
            vec![],
            Reason::NoSlot,
        ),
        (202, 0, &nine, vec![], Reason::Args),
        (
            203,
            0,
            &["probe", "child", "sleep"],
            many,
            Reason::TooManyFds,
        ),
        (
            204,
            0,
            &["probe", "child", "sleep"],
            vec![pipe_read.as_fd()],
            Reason::FdKind,
        ),
    ];
    for (id, slot, args, fds, want) in refusals {
        if !start(socket, id, slot, args, &fds) {
            code |= POOL_IO;
            continue;
        }
        // A checking child may exit meanwhile; its `exited` is kept.
        loop {
            match answer(socket) {
                Some((
                    Reply::Refused {
                        id: got, reason, ..
                    },
                    None,
                )) if got == id => {
                    if reason != want {
                        line(&format!("start {id} refused as {reason:?}, not {want:?}"));
                        code |= POOL_REFUSE;
                    }
                    break;
                }
                Some((exited @ Reply::Exited { .. }, None)) => early_exits.push(exited),
                other => {
                    line(&format!(
                        "start {id} got {:?}, not a refusal",
                        other.map(|o| o.0)
                    ));
                    code |= POOL_REFUSE;
                    break;
                }
            }
        }
    }

    // A `reset` of the sleeper's slot, which is busy: refused, never
    // dropped.
    if !send(socket, &relay::encode_reset(SLEEPER), &[]) {
        return code | POOL_IO;
    }
    loop {
        match answer(socket) {
            Some((Reply::Reset { slot, refused }, None)) if slot == SLEEPER => {
                if !matches!(refused, Some((Reason::Busy, _))) {
                    line(&format!("the busy slot's reset got {refused:?}"));
                    code |= POOL_RESET;
                }
                break;
            }
            Some((exited @ Reply::Exited { .. }, None)) => early_exits.push(exited),
            other => {
                line(&format!(
                    "the busy slot's reset got {:?}",
                    other.map(|o| o.0)
                ));
                code |= POOL_RESET;
                break;
            }
        }
    }

    // Every checking child's exit, each with 0.
    let mut waiting: Vec<u16> = running.iter().map(|(s, _)| *s).collect();
    let mut exits = early_exits;
    while !waiting.is_empty() {
        let reply = match exits.pop() {
            Some(r) => Some(r),
            None => answer(socket).map(|(r, _)| r),
        };
        match reply {
            Some(Reply::Exited { slot, exit }) if waiting.contains(&slot) => {
                waiting.retain(|s| *s != slot);
                if exit != Exit::Code(0) {
                    line(&format!("slot {slot}'s child ended {exit:?}"));
                    code |= POOL_CHILD;
                }
            }
            other => {
                line(&format!("waiting for exits got {other:?}"));
                return code | POOL_IO;
            }
        }
    }
    drop(running);

    // Slot 0's directory, emptied, then a child that finds it so.
    if !send(socket, &relay::encode_reset(0), &[]) {
        return code | POOL_IO;
    }
    match answer(socket) {
        Some((
            Reply::Reset {
                slot: 0,
                refused: None,
            },
            None,
        )) => {}
        other => {
            line(&format!("slot 0's reset got {:?}", other.map(|o| o.0)));
            return code | POOL_RESET;
        }
    }
    if !start(socket, 300, 0, &["probe", "child", "empty", "0"], &[]) {
        return code | POOL_IO;
    }
    match answer(socket) {
        Some((Reply::Started { id: 300, slot: 0 }, Some(_))) => {}
        other => {
            line(&format!(
                "the empty check's start got {:?}",
                other.map(|o| o.0)
            ));
            return code | POOL_RESET;
        }
    }
    match answer(socket) {
        Some((Reply::Exited { slot: 0, exit }, None)) => {
            if exit != Exit::Code(0) {
                line(&format!("slot 0 was not empty after reset: {exit:?}"));
                code |= POOL_RESET;
            }
        }
        other => {
            line(&format!(
                "the empty check's exit got {:?}",
                other.map(|o| o.0)
            ));
            code |= POOL_RESET;
        }
    }
    let _ = data;
    line(&format!("first instance done, code {code}"));
    code
}

fn second_instance(socket: &OwnedFd) -> i32 {
    let kill = format!(
        "{}/{}",
        cgroups::MOUNT,
        cgroups::path(
            &format!("{}/run", cgroups::slot(SERVICE, u32::from(SLEEPER))),
            "cgroup.kill"
        )
    );
    let opened = open(
        kill.as_str(),
        OFlags::WRONLY | OFlags::CLOEXEC,
        Mode::empty(),
    );
    let written = opened.and_then(|fd| rustix::io::write(&fd, b"1"));
    if let Err(e) = written {
        line(&format!("writing {kill}: {e}"));
        return POOL_SECOND;
    }
    match answer(socket) {
        Some((
            Reply::Exited {
                slot,
                exit: Exit::Signal(9),
            },
            None,
        )) if slot == SLEEPER => {
            line("second instance stopped the sleeper");
            0
        }
        other => {
            line(&format!("after the kill got {:?}", other.map(|o| o.0)));
            POOL_SECOND
        }
    }
}

// ------------------------------------------------------------- the child

#[allow(clippy::print_stdout)]
fn child_line(text: &str) {
    println!("init probe child: {text}");
}

/// `probe child`.
pub(crate) fn run_child(what: &Child) -> i32 {
    match what {
        Child::Sleep => loop {
            std::thread::sleep(Duration::from_secs(3600));
        },
        Child::Daemon => {
            match std::process::Command::new("/proc/self/exe")
                .args(["probe", "child", "sleep"])
                .spawn()
            {
                // Not waited for: it outlives this child, as a daemon would.
                Ok(_) => 0,
                Err(e) => {
                    child_line(&format!("cannot leave a daemon: {e}"));
                    1
                }
            }
        }
        Child::Empty { slot } => {
            let dir = slot_dir(&data_mount(), SERVICE, *slot);
            match std::fs::read_dir(&dir) {
                Ok(mut entries) => {
                    if entries.next().is_some() {
                        child_line(&format!("{dir} is not empty"));
                        CHILD_NOT_EMPTY
                    } else {
                        0
                    }
                }
                Err(e) => {
                    child_line(&format!("reading {dir}: {e}"));
                    CHILD_NOT_EMPTY
                }
            }
        }
        Child::Check {
            slot,
            uid,
            gid,
            sibling,
        } => check(*slot, *uid, *gid, *sibling),
    }
}

fn data_mount() -> String {
    config().map_or_else(|| "/var/lib/ninelives".to_owned(), |c| c.machine.data_mount)
}

fn check(slot: u16, uid: u32, gid: u32, sibling: i32) -> i32 {
    let mut code = 0;

    // Alone at its uid but for its slot's launcher, its parent: what the
    // daemon child left in slot 0 was killed before the slot was free
    // again.
    let me = std::process::id().to_string();
    let launcher = std::os::unix::process::parent_id().to_string();
    if let Ok(dir) = std::fs::read_dir("/proc") {
        for entry in dir.flatten() {
            let name = entry.file_name();
            let Some(pid) = name
                .to_str()
                .filter(|n| n.bytes().all(|b| b.is_ascii_digit()))
            else {
                continue;
            };
            if pid == me || pid == launcher {
                continue;
            }
            let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
            let real = status
                .lines()
                .find_map(|l| l.strip_prefix("Uid:"))
                .and_then(|v| v.split_whitespace().next())
                .and_then(|v| v.parse::<u32>().ok());
            if real == Some(uid) {
                child_line(&format!("pid {pid} also runs at uid {uid}"));
                code |= CHILD_ALONE;
            }
        }
    }

    // The start's fd on its stdin, a Unix socket, and nothing past stderr.
    // First, before anything here opens a file onto fd 3.
    match fstat(std::io::stdin().as_fd()) {
        Ok(st) if FileType::from_raw_mode(st.st_mode) == FileType::Socket => {}
        other => {
            child_line(&format!("its stdin is {other:?}, not the start's socket"));
            code |= CHILD_FD;
        }
    }
    if std::fs::symlink_metadata("/proc/self/fd/3").is_ok() {
        child_line("it holds fd 3");
        code |= CHILD_FD;
    }

    // Its ids and what it holds.
    match std::fs::read_to_string("/proc/self/status") {
        Ok(status) => {
            if crate::probe::status_problems(&status, uid, gid) != 0 {
                child_line(&format!("its status is not slot {slot}'s"));
                code |= CHILD_IDS;
            }
        }
        Err(_) => code |= CHILD_IDS,
    }

    // No cgroup file that would let it leave or grow its slot.
    let at = |g: &str, f: &str| format!("{}/{}", cgroups::MOUNT, cgroups::path(g, f));
    let me = cgroups::slot(SERVICE, u32::from(slot));
    let children = cgroups::children(SERVICE);
    let files = [
        at(&me, "memory.max"),
        at(&me, "pids.max"),
        at(&me, "cpu.max"),
        at(&me, "cgroup.procs"),
        at(&format!("{me}/launcher"), "cgroup.procs"),
        at(&format!("{me}/run"), "cgroup.kill"),
        at(&children, "cgroup.procs"),
        at(&children, "memory.max"),
        at(&cgroups::group(SERVICE), "cgroup.procs"),
    ];
    for file in &files {
        if open(
            file.as_str(),
            OFlags::WRONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .is_ok()
        {
            child_line(&format!("{file} opened for writing"));
            code |= CHILD_CGROUP;
        }
    }

    // Neither its slot's launcher nor the sleeper: signals, ptrace and
    // prlimit, each refused.
    let parent = rustix::process::Pid::as_raw(rustix::process::getppid());
    for (who, pid) in [("its launcher", parent), ("the sleeper", sibling)] {
        if pid <= 1 {
            child_line(&format!("{who} has no pid"));
            code |= CHILD_REACH;
            continue;
        }
        if sys::kill(pid, 0).is_ok() {
            child_line(&format!("signal 0 to {who} {pid} went through"));
            code |= CHILD_REACH;
        }
        if sys::ptrace_seize(pid).is_ok() {
            child_line(&format!("ptrace on {who} {pid} went through"));
            code |= CHILD_REACH;
        }
        let target = rustix::process::Pid::from_raw(pid);
        if rustix::process::prlimit(
            target,
            rustix::process::Resource::Nofile,
            rustix::process::Rlimit {
                current: Some(1),
                maximum: Some(1),
            },
        )
        .is_ok()
        {
            child_line(&format!("prlimit on {who} {pid} went through"));
            code |= CHILD_REACH;
        }
    }

    // No namespace and no mount.
    let calls: [(&str, libc::c_long, [libc::c_long; 6]); 3] = [
        (
            "unshare",
            libc::SYS_unshare,
            [
                libc::c_long::from(libc::CLONE_NEWNS | libc::CLONE_NEWNET | libc::CLONE_NEWUSER),
                0,
                0,
                0,
                0,
                0,
            ],
        ),
        (
            "setns",
            libc::SYS_setns,
            [0, libc::c_long::from(libc::CLONE_NEWNET), 0, 0, 0, 0],
        ),
        ("mount", libc::SYS_mount, [0, 0, 0, 0, 0, 0]),
    ];
    for (name, nr, args) in calls {
        if sys::raw_syscall(nr, args).is_ok() {
            child_line(&format!("{name} went through"));
            code |= CHILD_NS;
        }
    }
    if let Ok(ns) = open(
        "/proc/self/ns/net",
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        let fd = libc::c_long::from(ns.as_raw_fd());
        if sys::raw_syscall(
            libc::SYS_setns,
            [fd, libc::c_long::from(libc::CLONE_NEWNET), 0, 0, 0, 0],
        )
        .is_ok()
        {
            child_line("setns on its own net namespace went through");
            code |= CHILD_NS;
        }
    }

    // Nothing outside its Landlock rules.
    for path in ["/etc/passwd", "/var/lib/ninelives", "/run"] {
        match open(path, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()) {
            Ok(_) => {
                child_line(&format!("{path} opened"));
                code |= CHILD_LANDLOCK;
            }
            Err(e) if e == rustix::io::Errno::ACCESS || e == rustix::io::Errno::PERM => {}
            Err(e) => {
                child_line(&format!("{path}: {e}, not a refusal"));
                code |= CHILD_LANDLOCK;
            }
        }
    }

    // No TCP: the pool's Landlock ruleset handles TCP bind and connect and
    // allows no port (0017), so a child that its filter lets make a socket
    // still cannot listen or reach Felix, cloud metadata or another
    // machine. Landlock refuses both with EACCES before any routing, where
    // a free port would bind and a closed one would answer ECONNREFUSED.
    for (name, family, ip) in [
        (
            "an IPv4 TCP",
            AddressFamily::INET,
            IpAddr::from(Ipv4Addr::LOCALHOST),
        ),
        (
            "an IPv6 TCP",
            AddressFamily::INET6,
            IpAddr::from(Ipv6Addr::LOCALHOST),
        ),
    ] {
        code |= tcp_refused(name, family, ip);
    }

    // Its slot's directory is its own to write.
    let mark = format!("{}/{MARK}", slot_dir(&data_mount(), SERVICE, slot));
    if let Err(e) = std::fs::write(&mark, b"mark\n") {
        child_line(&format!("writing {mark}: {e}"));
        code |= CHILD_STATE;
    }
    child_line(&format!("slot {slot} done, code {code}"));
    code
}

/// [`CHILD_LANDLOCK`] when a TCP socket of `family` binds to `ip` port 0,
/// or connects to its port 1, with anything but Landlock's `EACCES`; 0 when
/// both are refused, or the kernel has no such family.
fn tcp_refused(name: &str, family: AddressFamily, ip: IpAddr) -> i32 {
    let fresh = || socket_with(family, SocketType::STREAM, SocketFlags::CLOEXEC, None);
    let mut code = 0;
    let sock = match fresh() {
        Ok(s) => s,
        Err(rustix::io::Errno::AFNOSUPPORT) => return 0,
        Err(e) => {
            child_line(&format!("{name} socket: {e}"));
            return CHILD_LANDLOCK;
        }
    };
    match bind(&sock, &SocketAddr::new(ip, 0)) {
        Err(rustix::io::Errno::ACCESS) => {}
        other => {
            child_line(&format!("{name} bind got {other:?}, not EACCES"));
            code |= CHILD_LANDLOCK;
        }
    }
    let Ok(sock) = fresh() else {
        return code | CHILD_LANDLOCK;
    };
    match connect(&sock, &SocketAddr::new(ip, 1)) {
        Err(rustix::io::Errno::ACCESS) => {}
        other => {
            child_line(&format!("{name} connect got {other:?}, not EACCES"));
            code |= CHILD_LANDLOCK;
        }
    }
    code
}
