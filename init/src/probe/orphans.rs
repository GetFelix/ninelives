//! The orphan maker ([`super::Probe::Orphans`]). The parsing and the
//! zombie arithmetic are in the parent module, where they are unit tested;
//! this part forks and reads `/proc`.

use std::time::{Duration, Instant};

use rustix::process::{Pid, WaitOptions, waitpid};

use super::{
    ORPHANS_FORK, ORPHANS_LEFT, ORPHANS_UNREADABLE, ORPHANS_ZOMBIE, lingering, stat_state_ppid,
};
use crate::sys::{self, Forked};

/// How often the watch looks: a tenth of [`super::ZOMBIE_MS`].
const EVERY: Duration = Duration::from_millis(10);
/// How long a fork may keep failing, as it does while the service's
/// `pids_max` is full of zombies PID 1 has not reaped yet, before the
/// probe gives up on the rest. A PID 1 that reaps never makes it wait this
/// long.
const STALL: Duration = Duration::from_secs(10);
/// The middle child's exit code when its fork of the orphan failed.
const MIDDLE_FORK_FAILED: i32 = 1;
/// How long the watch waits after the last orphan for PID 1 to reap them all.
const DRAIN: Duration = Duration::from_secs(10);

#[allow(clippy::print_stdout)]
pub(super) fn run(count: u32) -> i32 {
    let start = Instant::now();
    let mut watch = Watch::new(start);
    let mut code = 0;
    let mut made: u32 = 0;
    let mut stalled_since = None;
    while made < count {
        code |= watch.look();
        match sys::fork() {
            Ok(Forked::Child) => middle(),
            Ok(Forked::Parent(pid)) => {
                let status = Pid::from_raw(pid).and_then(|pid| {
                    match waitpid(Some(pid), WaitOptions::empty()) {
                        Ok(Some((_, status))) => status.exit_status(),
                        _ => None,
                    }
                });
                match status {
                    Some(0) => {
                        stalled_since = None;
                        made = made.saturating_add(1);
                    }
                    // The middle child's own fork failed: the same full
                    // `pids_max` the probe's fork waits out below.
                    Some(MIDDLE_FORK_FAILED) => {
                        if stalled(&mut stalled_since) {
                            println!(
                                "init probe orphans: the middle fork failed for {STALL:?} after {made}"
                            );
                            code |= ORPHANS_FORK;
                            break;
                        }
                    }
                    _ => {
                        println!("init probe orphans: orphan {made} was not made");
                        code |= ORPHANS_FORK;
                        break;
                    }
                }
            }
            Err(e) => {
                if stalled(&mut stalled_since) {
                    println!("init probe orphans: fork failed for {STALL:?} after {made}: {e}");
                    code |= ORPHANS_FORK;
                    break;
                }
            }
        }
    }
    let end = Instant::now();
    loop {
        let (left, look) = watch.sample();
        code |= look;
        if left == 0 || look != 0 {
            break;
        }
        if end.elapsed() > DRAIN {
            println!("init probe orphans: {left} orphans left {DRAIN:?} after the last");
            code |= ORPHANS_LEFT;
            break;
        }
        std::thread::sleep(EVERY);
    }
    let late = lingering(&watch.samples);
    if !late.is_empty() {
        println!(
            "init probe orphans: {} orphans stayed PID 1's zombies: {:?}",
            late.len(),
            late.get(..20).unwrap_or(&late)
        );
        code |= ORPHANS_ZOMBIE;
    }
    println!(
        "init probe orphans: {made} made in {} ms, {} samples",
        start.elapsed().as_millis(),
        watch.samples.len()
    );
    code
}

/// A fork that keeps failing: true once it has failed for longer than
/// [`STALL`], otherwise a short sleep before the next try.
fn stalled(since: &mut Option<Instant>) -> bool {
    let first = *since.get_or_insert_with(Instant::now);
    if first.elapsed() > STALL {
        return true;
    }
    std::thread::sleep(Duration::from_millis(1));
    false
}

/// In the forked child: fork the orphan, which exits at once, and exit
/// without waiting for it, so the kernel gives it to PID 1. Never returns.
/// Its fork fails the same way the probe's does while the group is full,
/// and says so with [`MIDDLE_FORK_FAILED`] so the probe tries again.
fn middle() -> ! {
    match sys::fork() {
        Ok(Forked::Child) => sys::exit_now(0),
        Ok(Forked::Parent(_)) => sys::exit_now(0),
        Err(_) => sys::exit_now(MIDDLE_FORK_FAILED),
    }
}

/// The samples of PID 1's zombie children this service can see.
struct Watch {
    start: Instant,
    last: Option<Instant>,
    samples: Vec<(u64, Vec<u32>)>,
}

impl Watch {
    fn new(start: Instant) -> Watch {
        Watch {
            start,
            last: None,
            samples: Vec::new(),
        }
    }

    /// Takes a sample if the last was [`EVERY`] ago or more.
    fn look(&mut self) -> i32 {
        if self.last.is_some_and(|t| t.elapsed() < EVERY) {
            return 0;
        }
        self.sample().1
    }

    /// Takes a sample: how many children of PID 1 it saw, and
    /// [`ORPHANS_UNREADABLE`] if `/proc` could not be read.
    #[allow(clippy::print_stdout)]
    fn sample(&mut self) -> (usize, i32) {
        self.last = Some(Instant::now());
        let ms = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
        match orphans() {
            Ok((all, zombies)) => {
                self.samples.push((ms, zombies));
                (all, 0)
            }
            Err(e) => {
                println!("init probe orphans: reading /proc: {e}");
                (0, ORPHANS_UNREADABLE)
            }
        }
    }
}

/// The children of PID 1 that `/proc` shows this service, which with
/// `hidepid` are its own uid's: how many, and which are zombies. Its own
/// main process is PID 1's child too, through the launcher's
/// `CLONE_PARENT`, and is left out.
fn orphans() -> std::io::Result<(usize, Vec<u32>)> {
    let me = std::process::id();
    let mut all = 0usize;
    let mut zombies = Vec::new();
    for entry in std::fs::read_dir("/proc")? {
        let entry = entry?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        if pid == me {
            continue;
        }
        // Reaped between the listing and the read.
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            continue;
        };
        if let Some((state, 1)) = stat_state_ppid(&stat) {
            all = all.saturating_add(1);
            if state == 'Z' {
                zombies.push(pid);
            }
        }
    }
    Ok((all, zombies))
}
