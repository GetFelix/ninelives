//! `init probe daemon`: a service that exits leaving a daemon behind
//! (init.md, I4 and "Test plan"). Its first instance starts a child that
//! blocks every signal and sleeps, the daemon, makes sure the daemon is in
//! its own `run/`, notes it in its state directory and exits
//! [`DAEMON_LEFT`]. The init must then kill what is left in `run/` and start
//! the next instance only once that group reports `populated 0`. So the
//! second instance, first thing, reads its `run/`'s `cgroup.procs`: it must
//! list this instance alone. It notes what it found and, if all held, stays
//! running until the shutdown stops it; otherwise it exits with a bit for
//! each part that did not hold, and every later instance exits the same.
//!
//! The note carries the boot id, so a note from an earlier boot of the same
//! disk counts as none.

/// The first instance's exit, after it has left its daemon: the one exit
/// the boot test expects of this service before the stop.
pub(crate) const DAEMON_LEFT: i32 = 3;
/// `init probe daemon`: its `run/` held another process when this instance
/// started, so it started beside what the last one left.
pub(crate) const DAEMON_ALIVE: i32 = 8;
/// `init probe daemon`: the first instance could not start its daemon, or
/// did not find it in its own `run/`.
pub(crate) const DAEMON_NOT_LEFT: i32 = 16;
/// `init probe daemon`: its boot id, cgroup or `cgroup.procs` could not be
/// read.
pub(crate) const DAEMON_UNREADABLE: i32 = 32;
/// `init probe daemon`: its note could not be written.
pub(crate) const DAEMON_NOTE: i32 = 64;

/// Its note's name in its state directory, its working directory.
pub(crate) const NOTE: &str = "daemon";

/// What the note says, for this boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Note {
    /// No note for this boot: this is the first instance.
    Fresh,
    /// The first instance left a daemon with this pid.
    Left(u32),
    /// An instance has checked, and this is what it found.
    Checked(i32),
}

/// The note in `text`, for the boot `boot_id`. A note from another boot,
/// or one that does not parse, is [`Note::Fresh`].
pub(crate) fn parse(text: &str, boot_id: &str) -> Note {
    let mut words = text.split_whitespace();
    if words.next() != Some(boot_id.trim()) {
        return Note::Fresh;
    }
    let note = match (words.next(), words.next().map(str::parse::<i64>)) {
        (Some("left"), Some(Ok(pid))) => u32::try_from(pid).ok().map(Note::Left),
        (Some("checked"), Some(Ok(code))) => i32::try_from(code).ok().map(Note::Checked),
        _ => None,
    };
    match (note, words.next()) {
        (Some(note), None) => note,
        _ => Note::Fresh,
    }
}

/// The note's text for `note` in the boot `boot_id`.
pub(crate) fn text(note: Note, boot_id: &str) -> String {
    let boot_id = boot_id.trim();
    match note {
        Note::Fresh => String::new(),
        Note::Left(pid) => format!("{boot_id} left {pid}\n"),
        Note::Checked(code) => format!("{boot_id} checked {code}\n"),
    }
}

/// Whether a `cgroup.procs` lists `pid` and nothing else.
pub(crate) fn alone(procs: &str, pid: u32) -> bool {
    super::cgroup::pids(procs) == [pid]
}

/// Whether a `cgroup.procs` lists both `pid` and `daemon`.
pub(crate) fn holds_both(procs: &str, pid: u32, daemon: u32) -> bool {
    let pids = super::cgroup::pids(procs);
    pids.contains(&pid) && pids.contains(&daemon)
}

#[cfg(all(target_os = "linux", not(test)))]
mod linux {
    use std::process::Command;

    use super::{
        DAEMON_ALIVE, DAEMON_LEFT, DAEMON_NOT_LEFT, DAEMON_NOTE, DAEMON_UNREADABLE, NOTE, Note,
        alone, holds_both, parse, text,
    };
    use crate::cgroups;

    #[allow(clippy::print_stdout)]
    fn line(text: &str) {
        println!("init probe daemon: {text}");
    }

    /// Its own `run/`'s `cgroup.procs`.
    fn procs() -> Result<String, String> {
        let own = std::fs::read_to_string("/proc/self/cgroup")
            .map_err(|e| format!("reading /proc/self/cgroup: {e}"))?;
        let path = super::super::cgroup::path_of(&own)
            .ok_or_else(|| "no one cgroup v2 path in /proc/self/cgroup".to_owned())?;
        let file = format!("{}/{path}/cgroup.procs", cgroups::MOUNT);
        std::fs::read_to_string(&file).map_err(|e| format!("reading {file}: {e}"))
    }

    /// Writes the note with write-and-rename, so a kill never leaves half.
    fn write(note: Note, boot_id: &str) -> i32 {
        let tmp = format!("{NOTE}.tmp");
        let wrote =
            std::fs::write(&tmp, text(note, boot_id)).and_then(|()| std::fs::rename(&tmp, NOTE));
        match wrote {
            Ok(()) => 0,
            Err(e) => {
                line(&format!("WRONG: writing its note: {e}"));
                DAEMON_NOTE
            }
        }
    }

    /// The first instance: start the daemon, see it in `run/`, note it.
    fn leave(boot_id: &str) -> i32 {
        let me = std::process::id();
        let exe = std::env::args_os()
            .next()
            .unwrap_or_else(|| "/usr/lib/ninelives/init".into());
        // The daemon inherits the service's fds and opens nothing before its
        // execve: the service's Landlock rules leave out `/dev/null`, so
        // `Stdio::null()` would fail the spawn with EACCES.
        let daemon = match Command::new(exe).args(["probe", "deaf"]).spawn() {
            Ok(child) => child.id(),
            Err(e) => {
                line(&format!("WRONG: starting its daemon: {e}"));
                return DAEMON_NOT_LEFT | write(Note::Checked(DAEMON_NOT_LEFT), boot_id);
            }
        };
        match procs() {
            Ok(p) if holds_both(&p, me, daemon) => {}
            Ok(p) => {
                line(&format!(
                    "WRONG: its run/ lists {:?}, not it and its daemon",
                    super::super::cgroup::pids(&p)
                ));
                return DAEMON_NOT_LEFT | write(Note::Checked(DAEMON_NOT_LEFT), boot_id);
            }
            Err(e) => {
                line(&format!("WRONG: {e}"));
                return DAEMON_UNREADABLE | write(Note::Checked(DAEMON_UNREADABLE), boot_id);
            }
        }
        let code = write(Note::Left(daemon), boot_id);
        if code != 0 {
            return code;
        }
        line(&format!(
            "left daemon {daemon} in its run/, exiting {DAEMON_LEFT}"
        ));
        DAEMON_LEFT
    }

    /// The next instance: its `run/` must hold it alone.
    fn check(daemon: u32, boot_id: &str) -> i32 {
        let me = std::process::id();
        let code = match procs() {
            Ok(p) if alone(&p, me) => {
                line(&format!(
                    "daemon {daemon} is gone and its run/ holds it alone"
                ));
                0
            }
            Ok(p) => {
                line(&format!(
                    "WRONG: its run/ lists {:?} as it starts; daemon {daemon} was left",
                    super::super::cgroup::pids(&p)
                ));
                DAEMON_ALIVE
            }
            Err(e) => {
                line(&format!("WRONG: {e}"));
                DAEMON_UNREADABLE
            }
        };
        code | write(Note::Checked(code), boot_id)
    }

    fn stay() -> ! {
        line("checked; running until stopped");
        loop {
            std::thread::sleep(std::time::Duration::from_secs(3600));
        }
    }

    pub(crate) fn run() -> i32 {
        let boot_id = match std::fs::read_to_string("/proc/sys/kernel/random/boot_id") {
            Ok(id) => id,
            Err(e) => {
                line(&format!("WRONG: reading its boot id: {e}"));
                return DAEMON_UNREADABLE;
            }
        };
        let note = std::fs::read_to_string(NOTE).map_or(Note::Fresh, |t| parse(&t, &boot_id));
        let code = match note {
            Note::Fresh => leave(&boot_id),
            Note::Left(daemon) => check(daemon, &boot_id),
            Note::Checked(code) => code,
        };
        if code == 0 {
            stay();
        }
        line(&format!("exiting {code}"));
        code
    }
}

#[cfg(all(target_os = "linux", not(test)))]
pub(crate) use linux::run;

#[cfg(test)]
mod tests;
