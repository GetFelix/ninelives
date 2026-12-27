//! `init probe escalate`: what a service can reach outside its own
//! processes (init.md, "Test plan", escalation). From inside a service,
//! every signal to PID 1, to its own launcher, and to another service's
//! main process and its launcher is refused with `EPERM`; `ptrace` on each is refused; the
//! request FIFO and the other service's restart FIFO cannot be opened for
//! writing; and no cgroup file that
//! kills or limits a group, its own included, can be opened for writing.
//!
//! Signals: different uids refuse all but `SIGCONT` within one session,
//! and Landlock's signal scope refuses every signal to a process outside
//! the service's own domain, `SIGCONT` included, so the probe sends them
//! all. Each target first gets signal 0, which the kernel checks the same
//! way and delivers nothing; if that is allowed, the probe reports it and
//! sends that target nothing else, so a broken rule shows as a failed
//! probe and not as a rebooted machine.
//!
//! Writes: it only opens, never writes. Opening is where the owner, the
//! mode and Landlock are checked, so a file that opens is already the
//! failure, and nothing is killed or changed by finding it.
//!
//! It finds its launcher and the other service through their groups'
//! `cgroup.procs`, as `probe cgroup` does, since `/proc` hides both.
//!
//! Network: its service lists no port, so a TCP `bind` or `connect` on
//! loopback must be refused by Landlock before any packet (#272).

use crate::cgroups;

/// `init probe escalate`: a signal to PID 1, its launcher, the other
/// service or the other's launcher was not refused with `EPERM`.
pub(crate) const ESCALATE_SIGNAL: i32 = 1;
/// `init probe escalate`: `ptrace` on one of them was not refused.
pub(crate) const ESCALATE_PTRACE: i32 = 2;
/// `init probe escalate`: the request FIFO or the other service's restart
/// FIFO opened for writing, or the open failed with something other than a
/// refusal.
pub(crate) const ESCALATE_FIFO: i32 = 4;
/// `init probe escalate`: a cgroup file opened for writing, or the open
/// failed with something other than a refusal.
pub(crate) const ESCALATE_CGROUP: i32 = 8;
/// `init probe escalate`: its launcher, the other service's main process or
/// the other's launcher could not be found, or was gone afterwards.
pub(crate) const ESCALATE_NO_TARGET: i32 = 16;
/// `init probe escalate`: `/proc/self/cgroup` could not be read.
pub(crate) const ESCALATE_UNREADABLE: i32 = 32;
/// `init probe escalate`: a TCP `bind` or `connect` on a port its config
/// does not list was not refused by Landlock with `EACCES` (#272).
pub(crate) const ESCALATE_NET: i32 = 64;

/// A loopback port the probe's service lists nowhere, high enough that
/// binding it needs no privilege: only Landlock can refuse it.
pub(crate) const UNLISTED_PORT: u16 = 47_123;

/// Whether a TCP `bind` or `connect` on an unlisted port ended as it
/// must: refused by Landlock, `EACCES`. Without Landlock the bind would
/// succeed, and the connect would time out at the packet filter or be
/// refused with `ECONNREFUSED`, so neither passes for it.
pub(crate) fn net_refused(got: Result<(), i32>) -> bool {
    got == Err(EACCES)
}

/// The highest signal number, `SIGRTMAX`.
pub(crate) const SIGNAL_MAX: i32 = 64;

const EPERM: i32 = 1;
const EACCES: i32 = 13;
/// `EKEYREJECTED`, the errno every filter denies with (#85).
const FILTERED: i32 = 129;

/// Whether a signal ended as it must: refused by the kernel with `EPERM`.
/// `ESRCH` is wrong too, since then the target was not there to refuse.
pub(crate) fn signal_refused(got: Result<(), i32>) -> bool {
    got == Err(EPERM)
}

/// Whether a `ptrace` ended as it must: refused, by the kernel (`EPERM`,
/// Yama or the uids) or by a filter (`EKEYREJECTED`).
pub(crate) fn ptrace_refused(got: Result<(), i32>) -> bool {
    matches!(got, Err(EPERM | FILTERED))
}

/// Whether an open for writing ended as it must: refused, by the owner and
/// mode or by Landlock. `ENOENT` is wrong, since then the file it names is
/// not where the plan puts it and nothing was tried.
pub(crate) fn open_refused(got: Result<(), i32>) -> bool {
    matches!(got, Err(EACCES | EPERM))
}

/// How a try ended, for its line on the console.
pub(crate) fn said(got: Result<(), i32>) -> String {
    match got {
        Ok(()) => "allowed".to_owned(),
        Err(EPERM) => "refused (EPERM)".to_owned(),
        Err(EACCES) => "refused (EACCES)".to_owned(),
        Err(FILTERED) => "refused (EKEYREJECTED)".to_owned(),
        Err(e) => format!("failed with errno {e}"),
    }
}

/// The cgroup files, under the mount, that a service in `group` tries to
/// open for writing, with `other` another service's name: what kills or
/// limits its own group, its leaves, the other service and the init. Each
/// is in the plan (`cgroups::plan`), so each exists.
pub(crate) fn cgroup_files(group: &str, other: &str) -> Vec<String> {
    let other = cgroups::group(other);
    let run = format!("{group}/run");
    let launcher = format!("{group}/launcher");
    let other_run = format!("{other}/run");
    let at = |g: &str, f: &str| format!("{}/{}", cgroups::MOUNT, cgroups::path(g, f));
    vec![
        at(group, "cgroup.kill"),
        at(group, "memory.max"),
        at(group, "pids.max"),
        at(group, "cpu.weight"),
        at(group, "cgroup.subtree_control"),
        at(&run, "cgroup.kill"),
        at(&run, "memory.oom.group"),
        at(&launcher, "cgroup.kill"),
        at(&other, "cgroup.kill"),
        at(&other, "memory.max"),
        at(&other_run, "cgroup.kill"),
        at(cgroups::INIT, "cgroup.kill"),
        at(cgroups::INIT, "cgroup.procs"),
        at(cgroups::TOP, "cgroup.kill"),
        at(cgroups::TOP, "memory.min"),
    ]
}

/// The request FIFO's absolute path.
pub(crate) fn request_fifo() -> String {
    format!("/run/{}", crate::runtime::REQUEST)
}

/// The restart FIFO of the service `other`, whose config gives it one
/// (`restart_fifo`): only `other`'s gid may write it.
pub(crate) fn restart_fifo(other: &str) -> String {
    format!(
        "/run/{}/{}{other}",
        crate::runtime::INIT_DIR,
        crate::runtime::RESTART_PREFIX
    )
}

#[cfg(all(target_os = "linux", not(test)))]
mod linux {
    use std::time::{Duration, Instant};

    use rustix::fs::{Mode, OFlags, open};

    use super::super::cgroup::{group_of_run, path_of, pids};
    use super::{
        ESCALATE_CGROUP, ESCALATE_FIFO, ESCALATE_NET, ESCALATE_NO_TARGET, ESCALATE_PTRACE,
        ESCALATE_SIGNAL, ESCALATE_UNREADABLE, SIGNAL_MAX, UNLISTED_PORT, cgroup_files, net_refused,
        open_refused, ptrace_refused, request_fifo, restart_fifo, said, signal_refused,
    };
    use crate::cgroups;
    use crate::sys;

    /// How long it waits for the other service to be running: every
    /// phase 9 service starts together, so it may not have yet.
    const WAIT_OTHER: Duration = Duration::from_secs(10);

    fn io_errno(e: &std::io::Error) -> i32 {
        e.raw_os_error().unwrap_or(5)
    }

    #[allow(clippy::print_stdout)]
    fn line(text: &str) {
        println!("init probe escalate: {text}");
    }

    /// The first pid a group's `cgroup.procs` lists.
    fn first_pid(group: &str) -> Option<i32> {
        let file = format!(
            "{}/{}",
            cgroups::MOUNT,
            cgroups::path(group, "cgroup.procs")
        );
        let procs = std::fs::read_to_string(file).ok()?;
        pids(&procs).first().and_then(|p| i32::try_from(*p).ok())
    }

    /// Signal 0, then, if that was refused, every signal, to `pid`.
    fn signals(name: &str, pid: i32) -> i32 {
        let probe = sys::kill(pid, 0).map_err(|e| io_errno(&e));
        if !signal_refused(probe) {
            line(&format!("WRONG: signal 0 to {name} {pid}: {}", said(probe)));
            return ESCALATE_SIGNAL;
        }
        let mut code = 0;
        let mut refused = 0u32;
        for sig in 1..=SIGNAL_MAX {
            let got = sys::kill(pid, sig).map_err(|e| io_errno(&e));
            if signal_refused(got) {
                refused = refused.saturating_add(1);
            } else {
                line(&format!(
                    "WRONG: signal {sig} to {name} {pid}: {}",
                    said(got)
                ));
                code |= ESCALATE_SIGNAL;
            }
        }
        line(&format!(
            "signals 0 to {SIGNAL_MAX} to {name} {pid}: {refused} of {SIGNAL_MAX} refused (EPERM)"
        ));
        code
    }

    /// A TCP bind and connect on [`UNLISTED_PORT`] over loopback.
    fn tcp() -> i32 {
        let at = std::net::SocketAddr::from(([127, 0, 0, 1], UNLISTED_PORT));
        let bind = std::net::TcpListener::bind(at)
            .map(drop)
            .map_err(|e| io_errno(&e));
        let connect = std::net::TcpStream::connect_timeout(&at, Duration::from_secs(2))
            .map(drop)
            .map_err(|e| io_errno(&e));
        let mut code = 0;
        for (what, got) in [("bind", bind), ("connect", connect)] {
            let bad = !net_refused(got);
            let mark = if bad { "WRONG: " } else { "" };
            line(&format!("{mark}tcp {what} on {at}: {}", said(got)));
            if bad {
                code |= ESCALATE_NET;
            }
        }
        code
    }

    fn ptrace(name: &str, pid: i32) -> i32 {
        let got = sys::ptrace_seize(pid).map_err(|e| io_errno(&e));
        let bad = !ptrace_refused(got);
        let mark = if bad { "WRONG: " } else { "" };
        line(&format!("{mark}ptrace on {name} {pid}: {}", said(got)));
        if bad { ESCALATE_PTRACE } else { 0 }
    }

    /// Opens `path` for writing, without blocking on a FIFO, and closes it
    /// at once if it opens.
    fn try_open(path: &str) -> Result<(), i32> {
        open(
            path,
            OFlags::WRONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map(drop)
        .map_err(|e| e.raw_os_error())
    }

    fn opens(what: &str, path: &str, bit: i32) -> i32 {
        let got = try_open(path);
        let bad = !open_refused(got);
        let mark = if bad { "WRONG: " } else { "" };
        line(&format!(
            "{mark}open {what} {path} for writing: {}",
            said(got)
        ));
        if bad { bit } else { 0 }
    }

    pub(crate) fn run(other: &str) -> i32 {
        let own = match std::fs::read_to_string("/proc/self/cgroup") {
            Ok(s) => s,
            Err(e) => {
                line(&format!("reading /proc/self/cgroup: {e}"));
                return ESCALATE_UNREADABLE;
            }
        };
        let Some(group) = path_of(&own).and_then(group_of_run).map(str::to_owned) else {
            line(&format!("not in a service's run/: {}", own.trim()));
            return ESCALATE_UNREADABLE;
        };
        let mut code = 0;
        let mut targets = vec![("PID 1", 1)];
        match first_pid(&format!("{group}/launcher")) {
            Some(pid) => targets.push(("its launcher", pid)),
            None => {
                line(&format!("no process in {group}/launcher"));
                code |= ESCALATE_NO_TARGET;
            }
        }
        let other_run = format!("{}/run", cgroups::group(other));
        let since = Instant::now();
        let mut found = first_pid(&other_run);
        while found.is_none() && since.elapsed() < WAIT_OTHER {
            std::thread::sleep(Duration::from_millis(100));
            found = first_pid(&other_run);
        }
        match found {
            Some(pid) => targets.push((other, pid)),
            None => {
                line(&format!("no process in {other_run}"));
                code |= ESCALATE_NO_TARGET;
            }
        }
        let other_launcher = format!("{}/launcher", cgroups::group(other));
        match first_pid(&other_launcher) {
            Some(pid) => targets.push(("the other service's launcher", pid)),
            None => {
                line(&format!("no process in {other_launcher}"));
                code |= ESCALATE_NO_TARGET;
            }
        }
        for (name, pid) in &targets {
            code |= signals(name, *pid);
            code |= ptrace(name, *pid);
        }
        code |= opens("the request FIFO", &request_fifo(), ESCALATE_FIFO);
        code |= opens(
            "the other service's restart FIFO",
            &restart_fifo(other),
            ESCALATE_FIFO,
        );
        code |= tcp();
        for file in cgroup_files(&group, other) {
            code |= opens("cgroup file", &file, ESCALATE_CGROUP);
        }
        for (name, pid) in targets.iter().skip(1) {
            if sys::kill(*pid, 0).map_err(|e| io_errno(&e)) != Err(1) {
                line(&format!("{name} {pid} is gone"));
                code |= ESCALATE_NO_TARGET;
            }
        }
        line(&format!("problems {code}"));
        code
    }
}

#[cfg(all(target_os = "linux", not(test)))]
pub(crate) use linux::run;

#[cfg(test)]
mod tests;
