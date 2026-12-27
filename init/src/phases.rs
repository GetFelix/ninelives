//! The services of one boot in their phases (init.md, "Starting a service"
//! and "Ordered shutdown"): which phase starts when (I6), which phase stops
//! when, and the kill at a phase's latest time under a platform budget (I8).
//! Each service's own life is `service::Service`; this only orders them.
//!
//! On first boot it also holds back every phase above the join's until the
//! role the join wrote has been read, and then drops the role-gated services
//! that are not for it (I24). A service with a `join_env` list starts only
//! once `$DATA/join/env` has been read and checked; when it cannot be, every
//! such service is dropped (I12).
//!
//! Pure, like `machine`, which owns one per boot; `select` picks the
//! services from `init.toml`.

use std::time::Duration;

use crate::config::{self, ALL_ROLES, Kind};
use crate::provisioning;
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
    /// The roles it runs on, as `init.toml` gives them.
    pub(crate) roles: &'static [config::Role],
    /// It takes values from `$DATA/join/env`.
    pub(crate) join_env: bool,
    /// A lost launcher reboots the machine, within I23's limit.
    pub(crate) reboot_on_loss: bool,
    /// It has a pool of children (0017).
    pub(crate) children: bool,
    /// It holds a certificate the join writes: it renews one, or another
    /// service renews its (T69's clock policy).
    pub(crate) holds_certificate: bool,
    /// The family whose restart FIFO restarts it (`restart_fifo`), if any.
    pub(crate) restart_fifo: Option<&'static str>,
    /// It runs on first boot only: the join.
    pub(crate) first_boot: bool,
    /// Where a `config_partition` service writes its provisioning block,
    /// and the block's header; `None` for every other service.
    pub(crate) provisions: Option<provisioning::Provisions>,
}

impl Spec {
    /// Whether it runs on fewer than every role, so needs the role.
    pub(crate) fn role_gated(&self) -> bool {
        ALL_ROLES.iter().any(|r| !self.roles.contains(r))
    }
}

/// Where the machine's role stands for this boot's services.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role {
    /// Nothing waits on it: it was read before phase 0, or no service needs
    /// it. The specs are already the ones for this machine.
    Settled,
    /// First boot: the join, in this phase, writes the role. No phase above
    /// it starts until the role has been read and every role-gated service
    /// not for it dropped.
    AfterJoin(u8),
    /// It was needed and missing or invalid, for this reason. The specs hold
    /// no role-gated service; the reason is reported when the phases start.
    Missing(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Event {
    /// An event for the service at this index of the specs.
    Service(usize, service::Event),
    /// The role, read after the join exited 0, or why it could not be.
    Role(Result<config::Role, &'static str>),
    /// `$DATA/join/env`, read and checked with the role, or why it could not
    /// be. It comes before `Role`.
    Env(Result<(), &'static str>),
    /// A byte on the restart FIFO of this family (`restart_fifo`).
    Restart(&'static str),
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
    /// The join's phase is done: read `$DATA/join/role` and answer with
    /// `Event::Role`.
    ReadRole,
    /// No role-gated service runs this boot, for this reason.
    NoRole(&'static str),
    /// No service with a `join_env` list runs this boot, for this reason.
    NoEnv(&'static str),
    /// A restart request for this family found no service of it this boot.
    NoRestartTarget(&'static str),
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
    role: Role,
    /// Whether `ReadRole` has been sent.
    asked_role: bool,
    /// Why `$DATA/join/env` could not be used, found before the phases
    /// start; reported when they do.
    no_env: Option<&'static str>,
    /// Services left out once the role was known; they never start.
    dropped: Vec<bool>,
    /// The highest phase whose services have been started.
    started: Option<u8>,
    shutdown: Option<Shutdown>,
    /// Whether each provisioning partition holder's launcher has been
    /// released, by index.
    released: Vec<bool>,
}

impl Phases {
    /// `budget_s` is the platform's stop budget; 0 means none.
    pub(crate) fn new(specs: Vec<Spec>, budget_s: u32) -> Phases {
        let services = specs
            .iter()
            .map(|s| Service::new(s.kind, s.stop_timeout_s, s.run_timeout_s))
            .collect();
        let dropped = vec![false; specs.len()];
        let released = vec![false; specs.len()];
        Phases {
            specs,
            services,
            budget_s,
            role: Role::Settled,
            asked_role: false,
            no_env: None,
            dropped,
            started: None,
            shutdown: None,
            released,
        }
    }

    /// The same phases with the role where it stands at boot.
    pub(crate) fn with_role(mut self, role: Role) -> Phases {
        self.role = role;
        self
    }

    /// The same phases with `$DATA/join/env` as it was read at boot: an
    /// error drops every service with a `join_env` list when they start.
    pub(crate) fn with_env(mut self, env: Result<(), &'static str>) -> Phases {
        self.no_env = env.err();
        self
    }

    /// Start the lowest phase, and any after it that it already lets start.
    pub(crate) fn start(&mut self, now: Duration) -> Vec<Action> {
        let mut actions = Vec::new();
        if let Some(why) = self.no_env.take() {
            self.drop_join_env(why, &mut actions);
        }
        if let Role::Missing(why) = self.role {
            actions.push(Action::NoRole(why));
            self.role = Role::Settled;
        }
        self.advance(now, &mut actions);
        actions
    }

    pub(crate) fn handle(&mut self, now: Duration, event: Event) -> Vec<Action> {
        let mut actions = Vec::new();
        match event {
            Event::Service(index, event) => self.send(index, now, event, &mut actions),
            Event::Role(role) => self.settle_role(role, &mut actions),
            Event::Env(Err(why)) => {
                // Only the read the role's answer comes with counts.
                if matches!(self.role, Role::AfterJoin(_)) && self.asked_role {
                    self.drop_join_env(why, &mut actions);
                }
            }
            Event::Env(Ok(())) => {}
            Event::Restart(family) => self.restart(family, now, &mut actions),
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

    /// The name of the service at this index of the specs.
    pub(crate) fn name(&self, index: usize) -> &'static str {
        self.specs.get(index).map_or("?", |s| s.name)
    }

    /// Whether the service at `index` reboots the machine when its
    /// launcher is lost (I23).
    pub(crate) fn reboots_on_loss(&self, index: usize) -> bool {
        self.specs.get(index).is_some_and(|s| s.reboot_on_loss)
    }

    /// Whether the service at `index` has a pool of children.
    pub(crate) fn has_children(&self, index: usize) -> bool {
        self.specs.get(index).is_some_and(|s| s.children)
    }

    /// Whether the service at `index` holds a certificate.
    pub(crate) fn holds_certificate(&self, index: usize) -> bool {
        self.specs.get(index).is_some_and(|s| s.holds_certificate)
    }

    /// The index of the service named `name`, if it runs this boot.
    pub(crate) fn index_of(&self, name: &str) -> Option<usize> {
        self.specs.iter().position(|s| s.name == name)
    }

    /// Whether the service at `index` is the join.
    pub(crate) fn is_join(&self, index: usize) -> bool {
        self.specs.get(index).is_some_and(|s| s.first_boot)
    }

    /// Where the service at `index` writes its block, if it is a
    /// `config_partition` service.
    pub(crate) fn provisions(&self, index: usize) -> Option<provisioning::Provisions> {
        self.specs.get(index).and_then(|s| s.provisions)
    }

    /// Whether the service at `index` holds a provisioning partition when
    /// boot opened it: the join, or a `config_partition` service.
    fn holds_config_partition(&self, index: usize) -> bool {
        self.specs
            .get(index)
            .is_some_and(|s| s.first_boot || s.provisions.is_some())
    }

    /// When the loop must wake up even if nothing happens.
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
        let holder = self.holds_config_partition(index);
        if let Some(service) = self.services.get_mut(index) {
            let done = service.handle(now, event);
            actions.extend(done.into_iter().map(|a| Action::Service(index, a)));
            // The join, or a `config_partition` service, has exited 0 and
            // its group is empty: its launcher, the only holder of its
            // partition after PID 1, is let go, once.
            if holder
                && service.done()
                && let Some(released) = self.released.get_mut(index)
                && !*released
            {
                *released = true;
                actions.push(Action::Service(index, service::Action::Release));
            }
        }
    }

    /// A restart request goes to each service of the family that runs this
    /// boot. Role variants never share a role, so once the role is known
    /// that is one service; before it, none of them has started, and each
    /// ignores it.
    fn restart(&mut self, family: &'static str, now: Duration, actions: &mut Vec<Action>) {
        let targets: Vec<usize> = self
            .specs
            .iter()
            .zip(&self.dropped)
            .enumerate()
            .filter(|(_, (s, dropped))| s.restart_fifo == Some(family) && !**dropped)
            .map(|(i, _)| i)
            .collect();
        if targets.is_empty() {
            actions.push(Action::NoRestartTarget(family));
        }
        for index in targets {
            self.send(index, now, service::Event::Restart, actions);
        }
    }

    /// Drop every role-gated service that is not for this role, or all of
    /// them when there is none. Only an answer to `ReadRole` counts.
    fn settle_role(&mut self, role: Result<config::Role, &'static str>, actions: &mut Vec<Action>) {
        if !matches!(self.role, Role::AfterJoin(_)) || !self.asked_role {
            return;
        }
        // Only ever adds to what is dropped: the env, read first, may have
        // dropped a service this role would run.
        for (spec, dropped) in self.specs.iter().zip(self.dropped.iter_mut()) {
            if spec.role_gated() && !role.is_ok_and(|r| spec.roles.contains(&r)) {
                *dropped = true;
            }
        }
        if let Err(why) = role {
            actions.push(Action::NoRole(why));
        }
        self.role = Role::Settled;
    }

    /// Drop every service with a `join_env` list, for this reason. None of
    /// them has started: each is after the join, or the phases have not
    /// begun.
    fn drop_join_env(&mut self, why: &'static str, actions: &mut Vec<Action>) {
        let mut any = false;
        for (spec, dropped) in self.specs.iter().zip(self.dropped.iter_mut()) {
            if spec.join_env && !*dropped {
                *dropped = true;
                any = true;
            }
        }
        if any {
            actions.push(Action::NoEnv(why));
        }
    }

    fn indices_in(&self, phase: u8) -> Vec<usize> {
        self.specs
            .iter()
            .zip(&self.dropped)
            .enumerate()
            .filter(|(_, (s, dropped))| s.phase == phase && !**dropped)
            .map(|(i, _)| i)
            .collect()
    }

    /// The lowest phase above `after`, or the lowest of all.
    fn next_phase(&self, after: Option<u8>) -> Option<u8> {
        self.specs
            .iter()
            .zip(&self.dropped)
            .filter(|(_, dropped)| !**dropped)
            .map(|(s, _)| s.phase)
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
            if let Role::AfterJoin(join) = self.role
                && next > join
            {
                if !self.asked_role {
                    self.asked_role = true;
                    actions.push(Action::ReadRole);
                }
                return;
            }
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
