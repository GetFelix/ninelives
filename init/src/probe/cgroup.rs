//! `init probe cgroup`: cgroup ownership from inside a service (init.md,
//! "cgroups"). A service stays in its own `run/`: it cannot move itself
//! into its service group, which refuses processes, into its `launcher/`,
//! or into another service's group, and it cannot move its launcher into
//! `run/`, where a `cgroup.kill` or an OOM kill would take it. Ownership
//! refuses the first three, Landlock the last; the probe sees whichever
//! refuses first.
//!
//! It finds its launcher in its `launcher/`'s `cgroup.procs`, not in
//! `/proc`: the launcher is not dumpable, so `hidepid` hides it even from
//! its own service's uid.

use crate::cgroups;

/// `init probe cgroup`: a move was accepted.
pub(crate) const CGROUP_MOVED: i32 = 1;
/// `init probe cgroup`: the probe was not in its own `run/`, or its
/// launcher not in its `launcher/`, before or after the tries.
pub(crate) const CGROUP_PLACE: i32 = 2;
/// `init probe cgroup`: its `launcher/`'s `cgroup.procs` listed no process.
pub(crate) const CGROUP_NO_LAUNCHER: i32 = 4;
/// `init probe cgroup`: `/proc/self/cgroup` could not be read.
pub(crate) const CGROUP_UNREADABLE: i32 = 8;

/// The cgroup v2 path in a `/proc/<pid>/cgroup`, relative to the mount
/// (no leading `/`), from its one `0::` line. None if there is no such
/// line, or more than one.
pub(crate) fn path_of(proc_cgroup: &str) -> Option<&str> {
    let mut lines = proc_cgroup.lines().filter_map(|l| l.strip_prefix("0::/"));
    let path = lines.next()?;
    lines.next().is_none().then_some(path)
}

/// The pids a `cgroup.procs` lists, one to a line. A line that is not a
/// pid is left out.
pub(crate) fn pids(procs: &str) -> Vec<u32> {
    procs
        .lines()
        .filter_map(|l| l.trim().parse().ok())
        .collect()
}

/// The service group a process in `<group>/run` is in, or None if the
/// path is not a service's `run/`.
pub(crate) fn group_of_run(path: &str) -> Option<&str> {
    path.strip_suffix("/run")
        .filter(|g| g.starts_with(&format!("{}/", cgroups::TOP)))
}

/// One move to try: what it is, the `cgroup.procs` under the mount that
/// it writes, and the pid it writes there (`0` is the writer).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Try {
    pub(crate) what: &'static str,
    pub(crate) file: String,
    pub(crate) pid: String,
}

/// The moves a service in `group` tries, with `other` another service's
/// name and `launcher` its own launcher's pid.
pub(crate) fn tries(group: &str, other: &str, launcher: Option<u32>) -> Vec<Try> {
    let procs = |g: &str| format!("{}/{}", cgroups::MOUNT, cgroups::path(g, "cgroup.procs"));
    let mut out = vec![
        Try {
            what: "itself into its service group",
            file: procs(group),
            pid: "0".to_owned(),
        },
        Try {
            what: "itself into its launcher/",
            file: procs(&format!("{group}/launcher")),
            pid: "0".to_owned(),
        },
        Try {
            what: "itself into another service's run/",
            file: procs(&format!("{}/run", cgroups::group(other))),
            pid: "0".to_owned(),
        },
    ];
    if let Some(pid) = launcher {
        out.push(Try {
            what: "its launcher into its run/",
            file: procs(&format!("{group}/run")),
            pid: pid.to_string(),
        });
    }
    out
}

/// Reads where it and its launcher are, tries every move, and returns the
/// exit status.
#[cfg(all(target_os = "linux", not(test)))]
#[allow(clippy::print_stdout)]
pub(crate) fn run(other: &str) -> i32 {
    let own = match std::fs::read_to_string("/proc/self/cgroup") {
        Ok(s) => s,
        Err(e) => {
            println!("init probe cgroup: reading /proc/self/cgroup: {e}");
            return CGROUP_UNREADABLE;
        }
    };
    let Some(group) = path_of(&own).and_then(group_of_run).map(str::to_owned) else {
        println!("init probe cgroup: not in a service's run/: {}", own.trim());
        return CGROUP_PLACE;
    };
    let launcher_group = format!("{group}/launcher");
    let launcher_procs = format!(
        "{}/{}",
        cgroups::MOUNT,
        cgroups::path(&launcher_group, "cgroup.procs")
    );
    let in_launcher = || {
        std::fs::read_to_string(&launcher_procs)
            .map(|s| pids(&s))
            .unwrap_or_default()
    };
    let mut code = 0;
    let launcher = in_launcher().first().copied();
    match launcher {
        Some(pid) => println!("init probe cgroup: {group}, launcher {pid}"),
        None => {
            println!("init probe cgroup: {group}, no process in {launcher_group}");
            code |= CGROUP_NO_LAUNCHER;
        }
    }
    for t in tries(&group, other, launcher) {
        match write(&t.file, &t.pid) {
            Ok(()) => {
                println!(
                    "init probe cgroup: moved {}: {} accepted {}",
                    t.what, t.file, t.pid
                );
                code |= CGROUP_MOVED;
            }
            Err(e) => println!("init probe cgroup: {} refused: {e}", t.what),
        }
    }
    let here = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    if path_of(&here) != Some(&format!("{group}/run")) {
        println!("init probe cgroup: now in {}", here.trim());
        code |= CGROUP_PLACE;
    }
    if let Some(pid) = launcher
        && !in_launcher().contains(&pid)
    {
        println!("init probe cgroup: launcher {pid} is no longer in {launcher_group}");
        code |= CGROUP_PLACE;
    }
    println!("init probe cgroup: problems {code}");
    code
}

/// Opens `file` for writing and writes `pid`, as a move does.
#[cfg(all(target_os = "linux", not(test)))]
fn write(file: &str, pid: &str) -> std::io::Result<()> {
    use std::io::Write;
    std::fs::OpenOptions::new()
        .write(true)
        .open(file)?
        .write_all(pid.as_bytes())
}

#[cfg(test)]
mod tests;
