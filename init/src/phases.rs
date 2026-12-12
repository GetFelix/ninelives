//! The services of one boot in their phases (init.md, "Starting a service"
//! and "Ordered shutdown"): which phase starts when (I6), which phase stops
//! when, and the kill at a phase's latest time under a platform budget (I8).
//! Each service's own life is `service::Service`; this only orders them.
//!
//! Pure, like `machine`, which owns one per boot. Until the boot reads the
//! services from `init.toml` (the rest of #48) it is always empty.

#![cfg_attr(not(test), allow(dead_code))]

use std::time::Duration;

use crate::config::Kind;
use crate::service::{self, Service, latest_starts};

/// One service that runs on this machine, this boot. The machine picks
/// them from the config by role and, for `first_boot` services, by whether
/// this is the first boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Spec {
    /// Its name in `init.toml`. The config lives as long as the boot.
    pub(crate) name: &'static str,
    pub(crate) phase: u8,
    pub(crate) kind: Kind,
    pub(crate) stop_timeout_s: u32,
    pub(crate) run_timeout_s: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Event {
    /// An event for the service at this index of the specs.
    Service(usize, service::Event),
    /// The ordered shutdown begins.
    Stop,
    /// The loop woke up; deadlines are checked against the time.
    Tick,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Action {
    /// An action for the service at this index of the specs.
    Service(usize, service::Action),
    /// Every service is down after a stop: the final steps may begin.
    AllDown,
}

#[derive(Debug)]
struct Shutdown {
    /// Each phase that had a service up at the request, with its latest
    /// `SIGTERM`, lowest phase first.
    latest: Vec<(u8, Option<Duration>)>,
    /// The phase being stopped now; `None` once every phase is down.
    current: Option<u8>,
    all_down_sent: bool,
}

#[derive(Debug)]
pub(crate) struct Phases {
    specs: Vec<Spec>,
    services: Vec<Service>,
    budget_s: u32,
    /// The highest phase whose services have been started.
    started: Option<u8>,
    shutdown: Option<Shutdown>,
}

impl Phases {
    /// `budget_s` is the platform's stop budget; 0 means none.
    pub(crate) fn new(specs: Vec<Spec>, budget_s: u32) -> Phases {
        let services = specs
            .iter()
            .map(|s| Service::new(s.kind, s.stop_timeout_s, s.run_timeout_s))
            .collect();
        Phases {
            specs,
            services,
            budget_s,
            started: None,
            shutdown: None,
        }
    }

    /// Start the lowest phase, and any after it that it already lets start.
    pub(crate) fn start(&mut self, now: Duration) -> Vec<Action> {
        let mut actions = Vec::new();
        self.advance(now, &mut actions);
        actions
    }

    pub(crate) fn handle(&mut self, now: Duration, event: Event) -> Vec<Action> {
        let mut actions = Vec::new();
        match event {
            Event::Service(index, event) => self.send(index, now, event, &mut actions),
            Event::Stop => self.begin_stop(now, &mut actions),
            Event::Tick => {
                for index in 0..self.services.len() {
                    self.send(index, now, service::Event::Tick, &mut actions);
                }
            }
        }
        if self.shutdown.is_some() {
            self.stop_step(now, &mut actions);
        } else {
            self.advance(now, &mut actions);
        }
        actions
    }

    /// When the loop must wake up even if nothing happens.
    /// The name of the service at this index of the specs.
    pub(crate) fn name(&self, index: usize) -> &'static str {
        self.specs.get(index).map_or("?", |s| s.name)
    }

    pub(crate) fn next_deadline(&self) -> Option<Duration> {
        let services = self.services.iter().filter_map(Service::next_deadline);
        let latest = self
            .shutdown
            .iter()
            .flat_map(|s| s.latest.iter().map(move |(p, t)| (s.current, *p, *t)))
            .filter(|(current, p, _)| current.is_some_and(|c| *p < c))
            .filter_map(|(_, _, t)| t);
        services.chain(latest).min()
    }

    fn send(
        &mut self,
        index: usize,
        now: Duration,
        event: service::Event,
        actions: &mut Vec<Action>,
    ) {
        if let Some(service) = self.services.get_mut(index) {
            let done = service.handle(now, event);
            actions.extend(done.into_iter().map(|a| Action::Service(index, a)));
        }
    }

    fn indices_in(&self, phase: u8) -> Vec<usize> {
        self.specs
            .iter()
            .enumerate()
            .filter(|(_, s)| s.phase == phase)
            .map(|(i, _)| i)
            .collect()
    }

    /// The lowest phase above `after`, or the lowest of all.
    fn next_phase(&self, after: Option<u8>) -> Option<u8> {
        self.specs
            .iter()
            .map(|s| s.phase)
            .filter(|p| after.is_none_or(|a| *p > a))
            .min()
    }

    /// Start each phase whose earlier phases all let it start (I6).
    fn advance(&mut self, now: Duration, actions: &mut Vec<Action>) {
        loop {
            if let Some(current) = self.started {
                let ready = self
                    .indices_in(current)
                    .iter()
                    .filter_map(|i| self.services.get(*i))
                    .all(Service::lets_next_phase_start);
                if !ready {
                    return;
                }
            }
            let Some(next) = self.next_phase(self.started) else {
                return;
            };
            self.started = Some(next);
            for index in self.indices_in(next) {
                if let Some(service) = self.services.get_mut(index) {
                    let done = service.start(now);
                    actions.extend(done.into_iter().map(|a| Action::Service(index, a)));
                }
            }
        }
    }

    fn up_phases(&self) -> Vec<(u8, u32)> {
        self.specs
            .iter()
            .zip(&self.services)
            .filter(|(_, s)| !s.is_down())
            .map(|(spec, _)| (spec.phase, spec.stop_timeout_s))
            .collect()
    }

    fn begin_stop(&mut self, now: Duration, actions: &mut Vec<Action>) {
        if self.shutdown.is_some() {
            return;
        }
        // Nothing starts or restarts after this (I7); services that are up
        // keep running until their phase's turn.
        for (index, service) in self.services.iter_mut().enumerate() {
            let done = service.hold();
            actions.extend(done.into_iter().map(|a| Action::Service(index, a)));
        }
        let up = self.up_phases();
        let latest = latest_starts(now, self.budget_s, &up);
        let current = latest.last().map(|(p, _)| *p);
        self.shutdown = Some(Shutdown {
            latest,
            current,
            all_down_sent: false,
        });
        if let Some(phase) = current {
            self.stop_phase(phase, now, service::Event::Stop, actions);
        }
    }

    fn stop_phase(
        &mut self,
        phase: u8,
        now: Duration,
        event: service::Event,
        actions: &mut Vec<Action>,
    ) {
        for index in self.indices_in(phase) {
            self.send(index, now, event, actions);
        }
    }

    fn phase_down(&self, phase: u8) -> bool {
        self.indices_in(phase)
            .iter()
            .filter_map(|i| self.services.get(*i))
            .all(Service::is_down)
    }

    /// Move the shutdown down the phases: phase p gets `SIGTERM` when every
    /// later phase is down, or at `latest(p)`, when anything still up in a
    /// later phase is killed (I8).
    fn stop_step(&mut self, now: Duration, actions: &mut Vec<Action>) {
        loop {
            let Some(shutdown) = self.shutdown.as_ref() else {
                return;
            };
            let Some(current) = shutdown.current else {
                if !shutdown.all_down_sent && self.services.iter().all(Service::is_down) {
                    actions.push(Action::AllDown);
                    if let Some(s) = self.shutdown.as_mut() {
                        s.all_down_sent = true;
                    }
                }
                return;
            };
            let below = shutdown
                .latest
                .iter()
                .rev()
                .find(|(p, _)| *p < current)
                .copied();
            let late = below.is_some_and(|(_, t)| t.is_some_and(|t| now >= t));
            if !self.phase_down(current) && !late {
                return;
            }
            if late {
                // Everything above the next phase is killed now.
                let above: Vec<u8> = shutdown
                    .latest
                    .iter()
                    .map(|(p, _)| *p)
                    .filter(|p| below.is_some_and(|(b, _)| *p > b))
                    .collect();
                for phase in above {
                    self.stop_phase(phase, now, service::Event::Kill, actions);
                }
            }
            let next = below.map(|(p, _)| p);
            if let Some(s) = self.shutdown.as_mut() {
                s.current = next;
            }
            if let Some(phase) = next {
                self.stop_phase(phase, now, service::Event::Stop, actions);
            }
        }
    }
}

#[cfg(test)]
mod tests;
