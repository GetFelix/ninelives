//! Runs one phase 0 service in early boot, as root, before the drop and
//! before the loop exists: its own small loop over the launcher's socket
//! and the main process's pidfd, bounded by `DEADLINE`. It reads the
//! service's output pipe too, so the loader never blocks on a full pipe.

use rustix::event::{PollFd, PollFlags, poll};
use rustix::process::{WaitOptions, waitpid};

use super::{DEADLINE, Ended, NO_LAUNCHER, TIMED_OUT, heard};
use crate::boot::Launcher;
use crate::clock;
use crate::config::Service;
use crate::console::Console;
use crate::firewall::Scope;
use crate::host::Unit;
use crate::record::MachineState;
use crate::service::{Action, Event};
use crate::watchdog::linux::Watchdog;

/// Starts `service` through its launcher with `scope` and waits for it to
/// exit. The launcher's socket closes when this returns, so it exits.
pub(crate) fn run(
    service: &'static Service,
    launcher: Launcher,
    scope: Scope,
    console: &mut Console,
    mut watchdog: Option<&mut Watchdog>,
) -> Result<(), Ended> {
    let mut unit = Unit::new(&service.name, &[], Some(launcher)).with_scope(scope);
    let deadline = clock::monotonic().saturating_add(DEADLINE);
    if let Some(done) = first(unit.act(Action::Start)) {
        return done;
    }
    loop {
        // Phase 0 can take `DEADLINE`, longer than a watchdog timeout, so
        // its wait pets the watchdog and wakes for the next pet.
        if let Some(w) = watchdog.as_deref_mut() {
            w.pet(console, MachineState::Booting);
        }
        let left = deadline.saturating_sub(clock::monotonic());
        if left.is_zero() {
            // The group's kill takes the loader and anything it started;
            // the loop reaps what is left once it runs.
            unit.act(Action::Kill);
            return Err(TIMED_OUT.into());
        }
        let main_pid = unit.main().map(|(pid, _)| pid);
        let (socket_ready, main_ready, output_ready) = {
            let main = unit.main();
            let mut fds = Vec::with_capacity(3);
            if let Some(socket) = unit.socket() {
                fds.push(PollFd::new(socket, PollFlags::IN));
            }
            let has_socket = !fds.is_empty();
            if let Some((_, pidfd)) = main {
                fds.push(PollFd::new(pidfd, PollFlags::IN));
            }
            if fds.is_empty() {
                // Neither a launcher nor a process: nothing can answer.
                return Err(NO_LAUNCHER.into());
            }
            let has_output = unit.output().is_some();
            if let Some(output) = unit.output() {
                fds.push(PollFd::new(output, PollFlags::IN));
            }
            let sleep = watchdog.as_deref().map_or(left, |w| w.bound(Some(left)));
            if poll(&mut fds, Some(&clock::to_timespec(sleep))).is_err() {
                continue;
            }
            let mut ready = fds.iter().map(|f| !f.revents().is_empty());
            let socket = has_socket && ready.next().unwrap_or(false);
            let main = main.is_some() && ready.next().unwrap_or(false);
            let output = has_output && ready.next().unwrap_or(false);
            (socket, main, output)
        };
        if output_ready && let Some(record) = unit.drain(MachineState::Booting) {
            console.write(&record);
        }
        let mut events = Vec::new();
        if socket_ready {
            events.extend(unit.heard());
        }
        if main_ready && let Some(pid) = main_pid {
            // Only this child: the other services' launchers are left to
            // the loop, which counts them when they exit.
            if let Ok(Some((_, status))) = waitpid(Some(pid), WaitOptions::NOHANG) {
                events.extend(unit.reaped(pid, status).unwrap_or_default());
            }
        }
        if let Some(done) = first(events) {
            return done;
        }
    }
}

/// The first event that ends phase 0, if any.
fn first(events: Vec<Event>) -> Option<Result<(), Ended>> {
    events.into_iter().find_map(heard)
}
