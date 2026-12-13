//! PID 1's side of one launcher (init.md, "Launchers"): which generation it
//! started last, what it waits to hear, and the order in which the
//! service's events reach the machine. Pure, so the order is tested without
//! a socket; `host` reads the socket, checks the child and sends `go`.
//!
//! A child's exit and its `run/` group emptying can reach PID 1 before the
//! launcher says why, because the launcher relays what the child wrote
//! before it exited. So while a start is unresolved those events are held,
//! and released after the launcher's answer: the machine sees a setup
//! failure as one, not as a program that exited 127 or vanished.

use crate::launch::{self, Reply};
use crate::service::{self, Event, Step};

/// Where the latest start stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// Nothing started, or the last start is resolved.
    Idle,
    /// `start` sent; waiting for `ready` or `setup_failed`.
    Starting(u64),
    /// `go` sent; waiting for `started` or `setup_failed`.
    Going(u64),
}

/// What to do with a reply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Heard {
    /// The child is ready: check it and send `go` for this generation, then
    /// call `went`, or treat the launcher as broken.
    Check(u64),
    /// These events, in order, for the machine.
    Events(Vec<Event>),
    /// A late answer for a start PID 1 has given up on.
    Stale,
    /// Not an answer this launcher may give now: PID 1 stops trusting it.
    Broken,
}

#[derive(Debug)]
pub(crate) struct Link {
    /// The last generation sent; `up` was 0.
    generation: u64,
    stage: Stage,
    /// The instance's events that came before the launcher's answer.
    held: Vec<Event>,
    /// An `execve` failure was answered before the child's exit was
    /// reaped: that exit is the failure's own, so the machine does not
    /// hear it.
    drop_exit: bool,
}

impl Default for Link {
    fn default() -> Link {
        Link::new()
    }
}

impl Link {
    pub(crate) fn new() -> Link {
        Link {
            generation: 0,
            stage: Stage::Idle,
            held: Vec::new(),
            drop_exit: false,
        }
    }

    /// A new start: its generation, or `None` once they run out, which no
    /// machine reaches.
    pub(crate) fn start(&mut self) -> Option<u64> {
        let generation = self.generation.checked_add(1)?;
        self.generation = generation;
        self.stage = Stage::Starting(generation);
        self.held.clear();
        self.drop_exit = false;
        Some(generation)
    }

    /// `go` went out for this generation.
    pub(crate) fn went(&mut self, generation: u64) {
        if self.stage == Stage::Starting(generation) {
            self.stage = Stage::Going(generation);
        }
    }

    /// A reply read from the socket. Only `ready` may carry the pidfd, so
    /// `with_fd` says whether one came.
    pub(crate) fn reply(&mut self, reply: Reply, with_fd: bool) -> Heard {
        let generation = reply.generation();
        // An answer for an earlier start, or for this one after PID 1 gave
        // up on it. A stale `ready`'s pidfd is simply closed.
        let given_up = self.stage == Stage::Idle && generation == self.generation;
        if generation > 0 && (generation < self.generation || given_up) {
            return Heard::Stale;
        }
        match (self.stage, reply) {
            (Stage::Starting(g), Reply::Ready { .. }) if g == generation && with_fd => {
                Heard::Check(g)
            }
            (Stage::Starting(g), Reply::SetupFailed { step, errno, .. }) if g == generation => {
                self.stage = Stage::Idle;
                let mut events = vec![Event::SetupFailed {
                    step: setup_step(step),
                    errno,
                }];
                events.append(&mut self.held);
                Heard::Events(events)
            }
            (Stage::Going(g), Reply::SetupFailed { step, errno, .. }) if g == generation => {
                self.stage = Stage::Idle;
                let mut events = vec![Event::SetupFailed {
                    step: setup_step(step),
                    errno,
                }];
                // Its exit is the failure's own; the group emptying ends it.
                self.drop_exit = !self.held.iter().any(|e| matches!(e, Event::Exited(_)));
                events.extend(
                    self.held
                        .drain(..)
                        .filter(|e| !matches!(e, Event::Exited(_))),
                );
                Heard::Events(events)
            }
            (Stage::Going(g), Reply::Started { .. }) if g == generation && !with_fd => {
                self.stage = Stage::Idle;
                let mut events = vec![Event::Ready];
                events.append(&mut self.held);
                Heard::Events(events)
            }
            _ => Heard::Broken,
        }
    }

    /// An event about the instance itself: its exit or its group emptying.
    /// Held while the launcher has yet to answer, otherwise passed on.
    pub(crate) fn instance(&mut self, event: Event) -> Vec<Event> {
        if self.drop_exit && matches!(event, Event::Exited(_)) {
            self.drop_exit = false;
            Vec::new()
        } else if self.stage == Stage::Idle {
            vec![event]
        } else {
            self.held.push(event);
            Vec::new()
        }
    }

    /// PID 1 kills the instance: whatever the launcher still owes no longer
    /// matters, so what was held goes on now, and a late answer is stale.
    pub(crate) fn kill(&mut self) -> Vec<Event> {
        self.stage = Stage::Idle;
        std::mem::take(&mut self.held)
    }

    /// The launcher is gone: the machine hears that first, then what was
    /// held.
    pub(crate) fn lost(&mut self) -> Vec<Event> {
        self.stage = Stage::Idle;
        let mut events = vec![Event::LauncherLost];
        events.append(&mut self.held);
        events
    }
}

/// The step a launcher names, as the service's record and its restart
/// policy see it.
pub(crate) fn setup_step(step: launch::Step) -> Step {
    match step {
        launch::Step::Clone3 => Step::Clone,
        launch::Step::Capabilities => Step::Ambient,
        launch::Step::Landlock => Step::Landlock,
        launch::Step::Seccomp => Step::Seccomp,
        launch::Step::Execve => Step::Execve,
        _ => Step::Other,
    }
}

/// The pid in a pidfd's `/proc/self/fdinfo` entry: its `Pid:` line, which
/// is -1 once the process is reaped and 0 if it is in another pid
/// namespace. Only a positive pid is one PID 1 can check.
pub(crate) fn fdinfo_pid(text: &str) -> Option<i32> {
    let value = text.lines().find_map(|l| l.strip_prefix("Pid:"))?;
    value.trim().parse().ok().filter(|&pid: &i32| pid > 0)
}

/// Whether `cgroup.procs` lists this pid.
pub(crate) fn procs_contain(text: &str, pid: i32) -> bool {
    text.lines().any(|l| l.trim().parse() == Ok(pid))
}

/// `populated` in a `cgroup.events` file, or `None` if it has no such line.
pub(crate) fn populated(text: &str) -> Option<bool> {
    match text
        .lines()
        .find_map(|l| l.strip_prefix("populated "))?
        .trim()
    {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

/// A reaped child's status as the machine sees it.
pub(crate) fn exit(code: Option<i32>, signal: Option<i32>) -> Option<service::Exit> {
    match (code, signal) {
        (Some(code), _) => Some(service::Exit::Code(code)),
        (None, Some(signal)) => Some(service::Exit::Signal(signal)),
        (None, None) => None,
    }
}

#[cfg(test)]
mod tests;
