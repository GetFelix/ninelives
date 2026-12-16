//! `init probe limits`: the rules every service's filter keeps
//! (`service_filter`; init.md, I22 and "quota escape"), from inside a
//! service. Each call the kernel would allow between two processes with
//! one uid, aimed at its launcher or its whole uid, must fail with the
//! filter's `EKEYREJECTED`, while the same call on itself works; one
//! thread can set its own affinity, but not another's by its tid, which is
//! what glibc's `pthread_setaffinity_np` does; and changing its state
//! directory's flags or project id fails with `EKEYREJECTED` too.
//! Afterwards its launcher is still in its `launcher/`.
//!
//! Every change asked of the launcher, the uid or the directory is one
//! that would leave things as they are (nice 0, `SCHED_OTHER`, no I/O
//! class, an unlimited CPU limit, every CPU): the filter decides on who is
//! asked, not what, and should it ever let one through, the probe reports
//! it without having harmed the launcher. The project id asked for,
//! `u32::MAX`, is one no directory is given.

/// `init probe limits`: a call on its launcher, its process group or its
/// uid was not refused with the filter's `EKEYREJECTED`.
pub(crate) const LIMITS_ON_LAUNCHER: i32 = 1;
/// `init probe limits`: the same call on itself failed.
pub(crate) const LIMITS_ON_ITSELF: i32 = 2;
/// `init probe limits`: a thread could not set its own affinity, or
/// setting another thread's by its tid was not refused with
/// `EKEYREJECTED`.
pub(crate) const LIMITS_THREAD: i32 = 4;
/// `init probe limits`: changing its state directory's flags or project id
/// was not refused with `EKEYREJECTED`.
pub(crate) const LIMITS_QUOTA: i32 = 8;
/// `init probe limits`: its `launcher/`'s `cgroup.procs` listed no
/// process, before or after the tries.
pub(crate) const LIMITS_NO_LAUNCHER: i32 = 16;
/// `init probe limits`: `/proc/self/cgroup`, its state directory or its
/// own affinity or flags could not be read, so a part was not tried.
pub(crate) const LIMITS_UNREADABLE: i32 = 32;

/// `EKEYREJECTED`, the errno every filter denies with (#85).
pub(crate) const REFUSED: i32 = 129;

/// What one try should get.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Want {
    /// Refused by the filter.
    Refused,
    /// Done.
    Done,
}

/// Whether a try that ended in `got` (an errno on failure) is wrong.
pub(crate) fn wrong(want: Want, got: Result<(), i32>) -> bool {
    match want {
        Want::Refused => got != Err(REFUSED),
        Want::Done => got.is_err(),
    }
}

/// How a try ended, for its line on the console.
pub(crate) fn said(got: Result<(), i32>) -> String {
    match got {
        Ok(()) => "done".to_owned(),
        Err(REFUSED) => "refused (EKEYREJECTED)".to_owned(),
        Err(e) => format!("failed with errno {e}"),
    }
}

#[cfg(all(target_os = "linux", not(test)))]
mod linux {
    use std::sync::mpsc;

    use rustix::fd::OwnedFd;
    use rustix::fs::{IFlags, Mode, OFlags, ioctl_getflags, ioctl_setflags, open};
    use rustix::process::{
        Pid, Resource, Rlimit, getuid, setpriority_pgrp, setpriority_process, setpriority_user,
    };
    use rustix::thread::{gettid, sched_getaffinity, sched_setaffinity};

    use super::super::cgroup::{group_of_run, path_of, pids};
    use super::{
        LIMITS_NO_LAUNCHER, LIMITS_ON_ITSELF, LIMITS_ON_LAUNCHER, LIMITS_QUOTA, LIMITS_THREAD,
        LIMITS_UNREADABLE, Want, said, wrong,
    };
    use crate::cgroups;
    use crate::sys::{self, SchedCall};

    const IOPRIO_WHO_PROCESS: i32 = 1;
    const IOPRIO_WHO_USER: i32 = 3;

    fn errno(e: rustix::io::Errno) -> i32 {
        e.raw_os_error()
    }

    fn io_errno(e: &std::io::Error) -> i32 {
        e.raw_os_error().unwrap_or(5)
    }

    /// Prints one try and returns whether it went wrong.
    #[allow(clippy::print_stdout)]
    fn check(what: &str, want: Want, got: Result<(), i32>) -> bool {
        let bad = wrong(want, got);
        let mark = if bad { "WRONG: " } else { "" };
        println!("init probe limits: {mark}{what}: {}", said(got));
        bad
    }

    /// The calls a uid's processes may make on one another, on `pid` (0
    /// for itself), each asking for what a fresh process already has.
    fn calls(pid: i32) -> Vec<(&'static str, Result<(), i32>)> {
        let target = Pid::from_raw(pid);
        let unlimited = Rlimit {
            current: None,
            maximum: None,
        };
        let sched = |call| sys::sched_set_other(call, pid, 0).map_err(|e| io_errno(&e));
        let mut out = vec![
            (
                "prlimit64 RLIMIT_CPU",
                rustix::process::prlimit(target, Resource::Cpu, unlimited)
                    .map(drop)
                    .map_err(errno),
            ),
            (
                "setpriority PRIO_PROCESS",
                setpriority_process(target, 0).map_err(errno),
            ),
            (
                "ioprio_set IOPRIO_WHO_PROCESS",
                sys::ioprio_set(IOPRIO_WHO_PROCESS, pid, 0).map_err(|e| io_errno(&e)),
            ),
            ("sched_setattr", sched(SchedCall::Attr)),
            ("sched_setscheduler", sched(SchedCall::Scheduler)),
            ("sched_setparam", sched(SchedCall::Param)),
        ];
        out.push((
            "sched_setaffinity",
            sched_getaffinity(None)
                .and_then(|set| sched_setaffinity(target, &set))
                .map_err(errno),
        ));
        out
    }

    /// Asks every call of the launcher, its process group and its uid, and
    /// of itself.
    fn on_launcher_and_itself(launcher: i32) -> i32 {
        let mut code = 0;
        for (what, got) in calls(launcher) {
            if check(&format!("{what} on its launcher"), Want::Refused, got) {
                code |= LIMITS_ON_LAUNCHER;
            }
        }
        let uid = getuid();
        let whole = [
            (
                "setpriority PRIO_PGRP",
                setpriority_pgrp(None, 0).map_err(errno),
            ),
            (
                "setpriority PRIO_USER",
                setpriority_user(uid, 0).map_err(errno),
            ),
            (
                "ioprio_set IOPRIO_WHO_USER",
                sys::ioprio_set(IOPRIO_WHO_USER, uid.as_raw().cast_signed(), 0)
                    .map_err(|e| io_errno(&e)),
            ),
        ];
        for (what, got) in whole {
            if check(&format!("{what} on its uid"), Want::Refused, got) {
                code |= LIMITS_ON_LAUNCHER;
            }
        }
        for (what, got) in calls(0) {
            if check(&format!("{what} on itself"), Want::Done, got) {
                code |= LIMITS_ON_ITSELF;
            }
        }
        code
    }

    /// A second thread sets its own affinity with pid 0; this thread then
    /// asks the same of it by its tid.
    fn threads() -> i32 {
        let (tx, rx) = mpsc::channel();
        let (done, wait) = mpsc::channel::<()>();
        let spawned = std::thread::Builder::new().spawn(move || {
            let own = sched_getaffinity(None).and_then(|set| sched_setaffinity(None, &set));
            let _ = tx.send((gettid(), own.map_err(errno)));
            let _ = wait.recv();
        });
        let Ok(handle) = spawned else {
            return LIMITS_THREAD;
        };
        let mut code = 0;
        match rx.recv() {
            Ok((tid, own)) => {
                if check("another thread's own sched_setaffinity", Want::Done, own) {
                    code |= LIMITS_THREAD;
                }
                let other = sched_getaffinity(None)
                    .and_then(|set| sched_setaffinity(Some(tid), &set))
                    .map_err(errno);
                if check(
                    "sched_setaffinity on another thread's tid",
                    Want::Refused,
                    other,
                ) {
                    code |= LIMITS_THREAD;
                }
            }
            Err(_) => code |= LIMITS_THREAD,
        }
        let _ = done.send(());
        if handle.join().is_err() {
            code |= LIMITS_THREAD;
        }
        code
    }

    /// Clears project inheritance on its state directory, gives it another
    /// project id, and asks the same through `file_setattr`.
    #[allow(clippy::print_stdout)]
    fn quota() -> i32 {
        let dir: OwnedFd = match open(
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(d) => d,
            Err(e) => {
                println!("init probe limits: opening its state directory: {e}");
                return LIMITS_UNREADABLE;
            }
        };
        let flags = match ioctl_getflags(&dir) {
            Ok(f) => f,
            Err(e) => {
                println!("init probe limits: FS_IOC_GETFLAGS: {e}");
                return LIMITS_UNREADABLE;
            }
        };
        println!(
            "init probe limits: its state directory's flags {:#x}, project inheritance {}",
            flags.bits(),
            flags.contains(IFlags::PROJECT_INHERIT)
        );
        let mut code = 0;
        let cleared = ioctl_setflags(&dir, flags.difference(IFlags::PROJECT_INHERIT));
        if check(
            "FS_IOC_SETFLAGS without project inheritance",
            Want::Refused,
            cleared.map_err(errno),
        ) {
            code |= LIMITS_QUOTA;
        }
        let moved = sys::set_project(&dir, u32::MAX, true).map_err(|e| io_errno(&e));
        if check(
            "FS_IOC_FSSETXATTR to project u32::MAX",
            Want::Refused,
            moved,
        ) {
            code |= LIMITS_QUOTA;
        }
        let set = sys::file_setattr_project(&dir, u32::MAX).map_err(|e| io_errno(&e));
        if check("file_setattr to project u32::MAX", Want::Refused, set) {
            code |= LIMITS_QUOTA;
        }
        code
    }

    /// Finds its launcher, runs every part, and returns the exit status.
    #[allow(clippy::print_stdout)]
    pub(crate) fn run() -> i32 {
        let own = match std::fs::read_to_string("/proc/self/cgroup") {
            Ok(s) => s,
            Err(e) => {
                println!("init probe limits: reading /proc/self/cgroup: {e}");
                return LIMITS_UNREADABLE;
            }
        };
        let Some(group) = path_of(&own).and_then(group_of_run).map(str::to_owned) else {
            println!("init probe limits: not in a service's run/: {}", own.trim());
            return LIMITS_UNREADABLE;
        };
        let procs = format!(
            "{}/{}",
            cgroups::MOUNT,
            cgroups::path(&format!("{group}/launcher"), "cgroup.procs")
        );
        let in_launcher = || {
            std::fs::read_to_string(&procs)
                .map(|s| pids(&s))
                .unwrap_or_default()
        };
        let mut code = 0;
        let launcher = in_launcher().first().copied();
        match launcher.and_then(|p| i32::try_from(p).ok()) {
            Some(pid) => {
                println!("init probe limits: {group}, launcher {pid}");
                code |= on_launcher_and_itself(pid);
            }
            None => {
                println!("init probe limits: {group}, no process in its launcher/");
                code |= LIMITS_NO_LAUNCHER;
            }
        }
        code |= threads();
        code |= quota();
        if let Some(pid) = launcher
            && !in_launcher().contains(&pid)
        {
            println!("init probe limits: launcher {pid} is no longer in its launcher/");
            code |= LIMITS_NO_LAUNCHER;
        }
        println!("init probe limits: problems {code}");
        code
    }
}

#[cfg(all(target_os = "linux", not(test)))]
pub(crate) use linux::run;

#[cfg(test)]
mod tests;
