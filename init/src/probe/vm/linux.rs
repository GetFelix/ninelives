//! The system calls behind `probe vm` and `probe child vm-escape`.

use std::os::fd::AsFd;
use std::time::Duration;

use rustix::fs::{FileType, Mode, OFlags, fstat, open};
use rustix::net::{AddressFamily, SocketFlags, SocketType, socket, socketpair};
use rustix::process::{Pid, WaitOptions, waitpid};

use super::{
    ESCAPE_FD, ESCAPE_NS, ESCAPE_PATH, ESCAPE_PIDS, ESCAPE_SOCKET, ESCAPE_WRITE, PIDS_MAX, SERVICE,
    VM_CHILD, VM_IO, VM_LIMIT, filtered, pids_held, refused, refused_paths,
};
use crate::cgroups;
use crate::probe::pool::linux::{answer, config, start};
use crate::relay::{Exit, Reply};
use crate::sys::{self, Forked};

#[allow(clippy::print_stdout)]
fn line(text: &str) {
    println!("init probe vm: {text}");
}

#[allow(clippy::print_stdout)]
fn child_line(text: &str) {
    println!("init probe child vm-escape: {text}");
}

fn errno(e: rustix::io::Errno) -> i32 {
    e.raw_os_error()
}

pub(crate) fn run_service() -> i32 {
    let Ok(socket) = std::io::stdin().as_fd().try_clone_to_owned() else {
        line("cannot take its stdin");
        return VM_IO;
    };
    let Some(config) = config() else {
        line("cannot read the config");
        return VM_IO;
    };
    let done = config
        .services
        .iter()
        .find(|s| s.name == SERVICE)
        .and_then(|s| s.state_dir.clone())
        .map(|d| format!("{}/{d}/done", config.machine.data_mount));
    if done
        .as_ref()
        .is_some_and(|d| std::path::Path::new(d).exists())
    {
        line("done before; sleeping");
        loop {
            std::thread::sleep(Duration::from_secs(3600));
        }
    }
    match answer(&socket) {
        Some((Reply::Slots { busy }, None)) if busy.is_empty() => {}
        other => {
            line(&format!(
                "first message {:?}, not slots with none busy",
                other.map(|o| o.0)
            ));
            return VM_IO;
        }
    }
    // The slot's limit, which the service sets before each start (0017).
    let pids = format!(
        "{}/{}",
        cgroups::MOUNT,
        cgroups::path(&cgroups::slot(SERVICE, 0), "pids.max")
    );
    if let Err(e) = std::fs::write(&pids, format!("{PIDS_MAX}\n")) {
        line(&format!("writing {pids}: {e}"));
        return VM_LIMIT;
    }
    // A Unix socket on its stdin, as a VM's console arrives.
    let Ok((console, _peer)) = socketpair(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    ) else {
        return VM_IO;
    };
    if !start(
        &socket,
        1,
        0,
        &["probe", "child", "vm-escape"],
        &[console.as_fd()],
    ) {
        return VM_IO;
    }
    match answer(&socket) {
        Some((Reply::Started { id: 1, slot: 0 }, Some(_))) => {}
        other => {
            line(&format!("the start got {:?}", other.map(|o| o.0)));
            return VM_CHILD;
        }
    }
    let code = match answer(&socket) {
        Some((
            Reply::Exited {
                slot: 0,
                exit: Exit::Code(0),
            },
            None,
        )) => 0,
        other => {
            line(&format!("the child ended {:?}", other.map(|o| o.0)));
            VM_CHILD
        }
    };
    if code == 0
        && let Some(d) = &done
        && std::fs::write(d, b"done\n").is_err()
    {
        line("cannot write its note");
        return VM_IO;
    }
    line(&format!("done, code {code}"));
    code
}

pub(crate) fn run_escape() -> i32 {
    let mut code = 0;
    match fstat(std::io::stdin().as_fd()) {
        Ok(st) if FileType::from_raw_mode(st.st_mode) == FileType::Socket => {}
        other => {
            child_line(&format!("its stdin is {other:?}, not the start's socket"));
            code |= ESCAPE_FD;
        }
    }

    // Read and execute under /usr; nothing else opens.
    if open(
        "/usr/lib/ninelives/init",
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .is_err()
    {
        child_line("its own program did not open under /usr");
        code |= ESCAPE_PATH;
    }
    let data = config().map_or_else(|| "/var/lib/ninelives".to_owned(), |c| c.machine.data_mount);
    for path in refused_paths(&data) {
        let got = open(
            path.as_str(),
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map(drop)
        .map_err(errno);
        if !refused(got) {
            child_line(&format!("WRONG: {path} opened for reading"));
            code |= ESCAPE_PATH;
        }
    }
    for path in [
        "/usr/lib/ninelives/planted",
        "/tmp/planted",
        "/dev/shm/planted",
    ] {
        let got = open(
            path,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map(drop)
        .map_err(errno);
        if !refused(got) {
            child_line(&format!("WRONG: {path} made for writing"));
            code |= ESCAPE_WRITE;
        }
    }

    // No socket of any family: the console is passed, and a guest that
    // escapes cannot reach Felix's ports, cloud metadata or another VM.
    for (name, family, kind) in [
        ("inet stream", AddressFamily::INET, SocketType::STREAM),
        ("inet6 datagram", AddressFamily::INET6, SocketType::DGRAM),
        ("unix stream", AddressFamily::UNIX, SocketType::STREAM),
        ("netlink", AddressFamily::NETLINK, SocketType::RAW),
    ] {
        let got = socket(family, kind, None).map(drop).map_err(errno);
        if !filtered(got) {
            child_line(&format!("WRONG: a {name} socket got {got:?}"));
            code |= ESCAPE_SOCKET;
        }
    }
    let pair = socketpair(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )
    .map(drop)
    .map_err(errno);
    if !filtered(pair) {
        child_line(&format!("WRONG: a socket pair got {pair:?}"));
        code |= ESCAPE_SOCKET;
    }

    // No namespace, no mount and no ptrace. The last asks to be traced by
    // its parent, which nothing but a filter refuses.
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
        ("mount", libc::SYS_mount, [0, 0, 0, 0, 0, 0]),
        (
            "ptrace",
            libc::SYS_ptrace,
            [libc::c_long::from(libc::PTRACE_TRACEME), 0, 0, 0, 0, 0],
        ),
    ];
    for (name, nr, args) in calls {
        let got = sys::raw_syscall(nr, args)
            .map(drop)
            .map_err(|e| e.raw_os_error().unwrap_or(0));
        if !filtered(got) {
            child_line(&format!("WRONG: {name} got {got:?}"));
            code |= ESCAPE_NS;
        }
    }

    // Its slot's pids.max: fork until a fork fails, each child sleeping
    // through the forks after it.
    let mut forked = Vec::new();
    let next = loop {
        if forked.len() > 16 {
            break Ok(());
        }
        match sys::fork() {
            // Alive long enough for the forks after it to count it, then
            // gone by itself: the profile has no kill.
            Ok(Forked::Child) => {
                std::thread::sleep(Duration::from_secs(2));
                sys::exit_now(0)
            }
            Ok(Forked::Parent(pid)) => forked.push(pid),
            Err(e) => break Err(e.raw_os_error().unwrap_or(0)),
        }
    };
    let count = u32::try_from(forked.len()).unwrap_or(u32::MAX);
    for pid in &forked {
        let _ = waitpid(Pid::from_raw(*pid), WaitOptions::empty());
    }
    if !pids_held(count, next) {
        child_line(&format!(
            "WRONG: {count} forks went through, then {next:?}, under pids.max {PIDS_MAX}"
        ));
        code |= ESCAPE_PIDS;
    }

    child_line(&format!("problems {code}"));
    code
}
