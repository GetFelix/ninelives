//! The inspector's checks on the live machine ([`super::Probe::Inspect`]).
//! The parsing is in the parent module, where it is unit tested; this part
//! only reads `/proc` and walks the writable mounts.

use std::collections::BTreeSet;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::{
    INSPECT_LAUNCHER_OOM, INSPECT_NO_LAUNCHERS, INSPECT_PROC_SYS, INSPECT_PTRACE,
    INSPECT_ROOT_WRITABLE, INSPECT_UNREADABLE, INSPECT_ZOMBIE, lingering, mounts, root_writable,
    stat_state_ppid,
};

/// How long the zombie watch runs, and how often it looks: well over
/// [`super::ZOMBIE_MS`], at a tenth of it.
const WATCH: Duration = Duration::from_secs(2);
const EVERY: Duration = Duration::from_millis(10);
/// The most paths the walk looks at, so a full data partition cannot keep
/// it going. Reaching it counts as unreadable: the walk was not finished.
const MAX_ENTRIES: usize = 200_000;
/// The most offending paths printed.
const SHOW: usize = 20;

#[allow(clippy::print_stdout)]
pub(super) fn run() -> i32 {
    let mut code = 0;
    match std::fs::read_to_string("/proc/self/mountinfo") {
        Ok(info) => {
            let (writable, proc_sys_ro) = mounts(&info);
            if !proc_sys_ro {
                println!("init probe inspect: /proc/sys is not mounted read-only");
                code |= INSPECT_PROC_SYS;
            }
            for m in &writable {
                code |= walk(Path::new(m));
            }
        }
        Err(e) => {
            println!("init probe inspect: reading /proc/self/mountinfo: {e}");
            code |= INSPECT_UNREADABLE;
        }
    }
    match std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope") {
        Ok(v) if v.trim() == "3" => {}
        other => {
            println!("init probe inspect: ptrace_scope {other:?}, not 3");
            code |= INSPECT_PTRACE;
        }
    }
    code | children()
}

/// Watches PID 1's children: none stays a zombie, and every live one, a
/// launcher, has `oom_score_adj` -1000.
#[allow(clippy::print_stdout)]
fn children() -> i32 {
    let mut code = 0;
    let start = Instant::now();
    let mut samples = Vec::new();
    let mut launchers = BTreeSet::new();
    while start.elapsed() < WATCH {
        match children_of_pid1() {
            Ok(kids) => {
                let ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                samples.push((ms, kids.iter().filter(|k| k.1).map(|k| k.0).collect()));
                launchers.extend(kids.iter().filter(|k| !k.1).map(|k| k.0));
            }
            Err(e) => {
                println!("init probe inspect: reading /proc: {e}");
                return code | INSPECT_UNREADABLE;
            }
        }
        std::thread::sleep(EVERY);
    }
    let late = lingering(&samples);
    if !late.is_empty() {
        println!("init probe inspect: children of PID 1 left unreaped: {late:?}");
        code |= INSPECT_ZOMBIE;
    }
    if launchers.is_empty() {
        println!("init probe inspect: no child of PID 1 is visible");
        code |= INSPECT_NO_LAUNCHERS;
    }
    for pid in &launchers {
        match std::fs::read_to_string(format!("/proc/{pid}/oom_score_adj")) {
            Ok(v) if v.trim() == "-1000" => {}
            // It has exited since: launchers of `once` services do.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            other => {
                println!("init probe inspect: launcher {pid} oom_score_adj {other:?}");
                code |= INSPECT_LAUNCHER_OOM;
            }
        }
    }
    println!(
        "init probe inspect: {} launchers, {} samples",
        launchers.len(),
        samples.len()
    );
    code
}

/// Every child of PID 1 now, with whether it is a zombie.
fn children_of_pid1() -> std::io::Result<Vec<(u32, bool)>> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir("/proc")? {
        let entry = entry?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        // A process that exited between the listing and the read is gone.
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            continue;
        };
        if let Some((state, 1)) = stat_state_ppid(&stat) {
            out.push((pid, state == 'Z'));
        }
    }
    Ok(out)
}

/// Walks one writable mount without leaving it or following links, and
/// returns [`INSPECT_ROOT_WRITABLE`] for any root-owned path its group or
/// others can write. A directory this service cannot read belongs to
/// another service's uid and is skipped, and counted.
#[allow(clippy::print_stdout)]
fn walk(mount: &Path) -> i32 {
    let dev = match std::fs::symlink_metadata(mount) {
        Ok(m) => m.dev(),
        Err(e) => {
            println!("init probe inspect: {}: {e}", mount.display());
            return INSPECT_UNREADABLE;
        }
    };
    let mut code = 0;
    let (mut seen, mut bad, mut skipped) = (0_usize, 0_usize, 0_usize);
    let mut todo: Vec<PathBuf> = vec![mount.to_path_buf()];
    while let Some(path) = todo.pop() {
        seen = seen.saturating_add(1);
        if seen > MAX_ENTRIES {
            println!(
                "init probe inspect: {}: stopped after {MAX_ENTRIES} paths",
                mount.display()
            );
            code |= INSPECT_UNREADABLE;
            break;
        }
        let Ok(md) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if md.dev() != dev {
            continue;
        }
        if root_writable(md.uid(), md.mode() & 0o7777, md.file_type().is_symlink()) {
            if bad < SHOW {
                println!(
                    "init probe inspect: root-owned and writable: {} mode {:o}",
                    path.display(),
                    md.mode() & 0o7777
                );
            }
            bad = bad.saturating_add(1);
            code |= INSPECT_ROOT_WRITABLE;
        }
        if md.is_dir() {
            match std::fs::read_dir(&path) {
                Ok(entries) => todo.extend(entries.flatten().map(|e| e.path())),
                Err(_) => skipped = skipped.saturating_add(1),
            }
        }
    }
    println!(
        "init probe inspect: {}: {seen} paths, {bad} root-owned and writable, {skipped} directories unreadable",
        mount.display()
    );
    code
}
