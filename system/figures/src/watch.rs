//! The `alerts` workload: rules, reports and its alarm in, and what starts, goes
//! on and is over out.
//!
//! A machine that is off sends nothing, so what is quiet is looked at when the
//! alarm goes off, which is set to the moment at which the next one would count
//! as quiet.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::history::Reporters;
use crate::notify::{
    AlertRule, MAX_TARGETS, NotificationTarget, RULE_DELETE, RULE_SET, TARGET_DELETE, TARGET_SET,
    TargetPolicy,
};
use crate::place::{self, Changed, Unreadable, Vm, Vms, segment};
use crate::report::{MAX_AGO_MS, Refused};
use crate::rules::{Event, Kind, Rule, State, Together, Watch};
use crate::{Figure, Figures, is_name};

/// The stream of admission's decisions.
pub const DECISIONS: &str = "wl.admission.out";
/// The rules that are watched at most. Each is held against every report.
pub const MAX_RULES: usize = 1000;
/// The alerts that a message names at most. It says how many more there were.
const IN_A_MESSAGE: usize = 100;
/// A machine that said nothing for as long is no longer one of the cluster.
/// What it was told for is over then.
const FORGET_MS: u64 = 30 * 24 * 3_600_000;
/// Reports older than this, when the alarm goes off, are behind.
const BEHIND_MS: u64 = MAX_AGO_MS;
/// How long the alarm waits for them.
const WAIT_MS: u64 = 30_000;

/// What a step writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Out {
    /// A record of the output, by the key of the alert.
    Alert { key: String, value: String },
    /// An entry of the list of what is wrong now, or its end.
    Firing { key: String, value: Option<String> },
    /// What there is to tell a target.
    Message { tell: String, value: String },
    /// When the alarm is to go off, in place of the time set before.
    Alarm(u64),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Set {
    /// Who asked for it.
    owner: String,
    rule: Rule,
    /// By what it is about: `node/core-2` or `vm/shop`.
    states: BTreeMap<String, State>,
}

/// The state of the workload.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Alerts {
    rules: BTreeMap<String, Set>,
    targets: BTreeMap<String, NotificationTarget>,
    vms: Vms,
    reporters: Reporters,
    /// The end of the last span that a machine or a VM reported, or since when
    /// the VM is there.
    heard: BTreeMap<String, u64>,
    /// The time of the newest report.
    newest: u64,
    /// It was behind when the alarm went off, with this as its newest.
    behind: Option<u64>,
    /// The alarm is set to look again after an outage, and nothing moves it.
    waits: bool,
    together: Together<String>,
    alarm: Option<u64>,
}

impl Alerts {
    /// A record of `vm-placement`'s output, appended at `at_ms`.
    pub fn placed(&mut self, key: &[u8], value: &[u8], at_ms: u64) -> Result<Vec<Out>, Unreadable> {
        let changed = self.vms.take(key, value)?;
        let mut out = Vec::new();
        let gone = match &changed {
            Some(Changed::Gone { name, .. }) => Some(name),
            Some(Changed::Made { name, before }) if before.is_some() => Some(name),
            _ => None,
        };
        if let Some(name) = gone {
            self.gone(&about_vm(name), at_ms, &mut out);
        }
        if let Some(Changed::Made { name, .. }) = &changed {
            self.hear(&about_vm(name), at_ms, at_ms, &mut out);
        }
        Ok(self.set_alarm(out))
    }

    /// A decision of admission's, appended at `at_ms`. Only an accepted request
    /// about an alert rule or notification target changes anything.
    pub fn decided(&mut self, raw: &[u8], at_ms: u64) -> Result<Vec<Out>, Unreadable> {
        self.decided_with_policy(raw, at_ms, TargetPolicy::strict())
    }

    /// As [`Alerts::decided`], with an explicit [`TargetPolicy`] (used by tests
    /// targeting ephemeral loopback servers).
    pub fn decided_with_policy(
        &mut self,
        raw: &[u8],
        at_ms: u64,
        policy: TargetPolicy,
    ) -> Result<Vec<Out>, Unreadable> {
        let value: Value = serde_json::from_slice(raw).map_err(|_| Unreadable)?;
        let text = |key: &str| value.get(key).and_then(Value::as_str);
        if value.get("format").and_then(Value::as_u64) != Some(1) {
            return Err(Unreadable);
        }
        if text("outcome") != Some("granted") {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        match text("type") {
            Some("ninelives:alert/set@1") => {
                let name = text("key").ok_or(Unreadable)?;
                let owner = text("requester").ok_or(Unreadable)?;
                let body = value.get("body").unwrap_or(&Value::Null);
                self.set(name, owner, body, at_ms, &mut out);
            }
            Some(RULE_SET) => {
                let name = text("key").ok_or(Unreadable)?;
                let owner = text("requester").ok_or(Unreadable)?;
                let body = value.get("body").unwrap_or(&Value::Null);
                self.set_typed_rule(name, owner, body, at_ms, &mut out);
            }
            Some("ninelives:alert/delete@1") | Some(RULE_DELETE) => {
                let name = text("key").ok_or(Unreadable)?;
                if let Some(set) = self.rules.remove(name) {
                    self.end(name, set, at_ms, &mut out);
                }
            }
            Some(TARGET_SET) => {
                let name = text("key").ok_or(Unreadable)?;
                let owner = text("requester").ok_or(Unreadable)?;
                let body = value.get("body").unwrap_or(&Value::Null);
                self.set_target(name, owner, body, policy, &mut out);
            }
            Some(TARGET_DELETE) => {
                let name = text("key").ok_or(Unreadable)?;
                self.targets.remove(name);
            }
            _ => return Ok(Vec::new()),
        }
        Ok(self.set_alarm(out))
    }

    /// Looks up a configured notification target by name.
    pub fn target(&self, id: &str) -> Option<&NotificationTarget> {
        self.targets.get(id)
    }

    /// All configured notification targets by name.
    pub fn targets(&self) -> &BTreeMap<String, NotificationTarget> {
        &self.targets
    }

    fn set(&mut self, name: &str, owner: &str, body: &Value, at_ms: u64, out: &mut Vec<Out>) {
        let parsed = Rule::read(body).map_err(|no| no.word());
        self.install_rule(name, owner, parsed, at_ms, out);
    }

    fn set_typed_rule(
        &mut self,
        name: &str,
        owner: &str,
        body: &Value,
        at_ms: u64,
        out: &mut Vec<Out>,
    ) {
        let parsed = AlertRule::read(body)
            .and_then(|r| r.to_rule())
            .map_err(|no| no.word());
        self.install_rule(name, owner, parsed, at_ms, out);
    }

    fn install_rule(
        &mut self,
        name: &str,
        owner: &str,
        parsed: Result<Rule, &'static str>,
        at_ms: u64,
        out: &mut Vec<Out>,
    ) {
        let known = self.rules.contains_key(name);
        let rule = match parsed {
            Ok(_) if !is_name(name) => Err("bad_name"),
            Ok(_) if !known && self.rules.len() >= MAX_RULES => Err("too_many"),
            Ok(rule) => Ok(rule),
            Err(no) => Err(no),
        };
        let rule = match rule {
            Ok(rule) => rule,
            Err(no) => {
                // Admission checks the same, so this is for one that didn't.
                let mut said = Map::new();
                said.insert("format".to_owned(), 1.into());
                said.insert("event".to_owned(), "refused".into());
                said.insert("rule".to_owned(), name.into());
                said.insert("reason".to_owned(), no.into());
                out.push(Out::Alert {
                    key: format!("{}/{name}", segment(owner)),
                    value: Value::from(said).to_string(),
                });
                return;
            }
        };
        let same = |set: &Set| set.rule == rule && set.owner == owner;
        if self.rules.get(name).is_some_and(same) {
            return;
        }
        if let Some(before) = self.rules.remove(name) {
            self.end(name, before, at_ms, out);
        }
        let mut set = Set {
            owner: owner.to_owned(),
            rule,
            states: BTreeMap::new(),
        };
        if set.rule.watch == Watch::Quiet {
            for (about, last) in &self.heard {
                if covers(&set, about, &self.vms) {
                    let mut state = State::default();
                    state.heard(*last);
                    set.states.insert(about.clone(), state);
                }
            }
        }
        self.rules.insert(name.to_owned(), set);
    }

    fn set_target(
        &mut self,
        name: &str,
        owner: &str,
        body: &Value,
        policy: TargetPolicy,
        out: &mut Vec<Out>,
    ) {
        let known = self.targets.contains_key(name);
        let parsed = match NotificationTarget::read(body, policy) {
            Ok(_) if !is_name(name) => Err("bad_name"),
            Ok(_) if !known && self.targets.len() >= MAX_TARGETS => Err("too_many"),
            Ok(target) => Ok(target),
            Err(no) => Err(no.word()),
        };
        match parsed {
            Ok(target) => {
                self.targets.insert(name.to_owned(), target);
            }
            Err(no) => {
                let mut said = Map::new();
                said.insert("format".to_owned(), 1.into());
                said.insert("event".to_owned(), "refused".into());
                said.insert("target".to_owned(), name.into());
                said.insert("reason".to_owned(), no.into());
                out.push(Out::Alert {
                    key: format!("{}/target/{name}", segment(owner)),
                    value: Value::from(said).to_string(),
                });
            }
        }
    }

    /// A record of `inputs.figures` that `publisher` appended at `at_ms`, where
    /// `issuer` names the machines.
    pub fn reported(
        &mut self,
        raw: &[u8],
        issuer: &str,
        publisher: &str,
        at_ms: u64,
    ) -> Result<Vec<Out>, Refused> {
        let vms = &self.vms;
        let placed = |machine: &str, vm: &str| vms.on(machine, vm);
        let Some(report) = self.reporters.take(raw, issuer, publisher, at_ms, placed)? else {
            return Ok(Vec::new());
        };
        self.newest = self.newest.max(at_ms);
        let ended = report.ended(at_ms);
        let mut out = Vec::new();
        let node = (
            place::node(&report.machine),
            &report.node,
            Some(&report.services),
        );
        let vms = report.vms.iter().map(|(name, f)| (about_vm(name), f, None));
        for (about, figures, services) in std::iter::once(node).chain(vms) {
            self.hear(&about, ended, at_ms, &mut out);
            self.hold(
                &about,
                figures,
                services,
                report.span_ms,
                ended,
                at_ms,
                &mut out,
            );
        }
        Ok(self.set_alarm(out))
    }

    /// The state for a person: each rule with how many alerts it has now, whose
    /// list is an output, and the machines and VMs that were heard.
    pub fn inspect(&self) -> Value {
        let rules = self.rules.iter().map(|(name, set)| {
            let firing = set.states.values().filter(|s| s.firing().is_some());
            let rule = json!({"owner": set.owner, "rule": set.rule, "firing": firing.count()});
            (name.clone(), rule)
        });
        let rules: Map<String, Value> = rules.collect();
        let targets: Map<String, Value> = self
            .targets
            .iter()
            .map(|(name, target)| (name.clone(), target.to_body()))
            .collect();
        json!({
            "format": 1,
            "rules": rules,
            "targets": targets,
            "heard": self.heard,
            "alarm": self.alarm,
        })
    }

    /// The alarm went off at `now_ms`.
    pub fn fired(&mut self, now_ms: u64) -> Vec<Out> {
        self.alarm = None;
        self.waits = false;
        // After an outage of this workload the alarm goes off at once, before
        // the reports of that time are read, and every machine would be quiet.
        // So it waits for as long as there are reports to read.
        if self.newest.saturating_add(BEHIND_MS) < now_ms && self.behind != Some(self.newest) {
            self.behind = Some(self.newest);
            self.waits = true;
            let again = now_ms.saturating_add(WAIT_MS);
            self.alarm = Some(again);
            return vec![Out::Alarm(again)];
        }
        let mut out = Vec::new();
        let forget = now_ms.saturating_sub(FORGET_MS);
        let lost = self.heard.iter().filter(|(about, last)| {
            // A VM is there until it is deleted.
            about.starts_with("node/") && **last < forget
        });
        let lost: Vec<String> = lost.map(|(about, _)| about.clone()).collect();
        for about in lost {
            self.gone(&about, now_ms, &mut out);
        }
        for (name, set) in &mut self.rules {
            if set.rule.watch != Watch::Quiet {
                continue;
            }
            for (about, state) in &mut set.states {
                if let Some(event) = state.look(&set.rule, now_ms) {
                    let quiet = self.heard.get(about);
                    let quiet = quiet.map(|last| now_ms.saturating_sub(*last) / 1000);
                    let said = Said::new(name, &set.owner, &set.rule, about, quiet, now_ms);
                    said.event(event, &mut self.together, &mut out);
                }
            }
        }
        for (tell, mut alerts) in self.together.take(now_ms) {
            let more = alerts.len().saturating_sub(IN_A_MESSAGE);
            alerts.truncate(IN_A_MESSAGE);
            let alerts = alerts.iter().map(|a| serde_json::from_str(a));
            let mut message = Map::new();
            message.insert("format".to_owned(), 1.into());
            message.insert("at".to_owned(), now_ms.into());
            message.insert(
                "alerts".to_owned(),
                alerts.filter_map(Result::<Value, _>::ok).collect(),
            );
            if more != 0 {
                message.insert("more".to_owned(), more.into());
            }
            out.push(Out::Message {
                tell,
                value: Value::from(message).to_string(),
            });
        }
        self.set_alarm(out)
    }

    /// There was a report about it, or it was made.
    fn hear(&mut self, about: &str, ended_ms: u64, now_ms: u64, out: &mut Vec<Out>) {
        match self.heard.get_mut(about) {
            Some(last) => *last = ended_ms.max(*last),
            None => {
                self.heard.insert(about.to_owned(), ended_ms);
            }
        }
        for (name, set) in &mut self.rules {
            if set.rule.watch != Watch::Quiet || !covers(set, about, &self.vms) {
                continue;
            }
            let state = set.states.entry(about.to_owned()).or_default();
            if let Some(event) = state.heard(ended_ms) {
                let said = Said::new(name, &set.owner, &set.rule, about, None, now_ms);
                said.event(event, &mut self.together, out);
            }
        }
    }

    /// Holds the rules about figures and service metrics against a report.
    #[allow(clippy::too_many_arguments)]
    fn hold(
        &mut self,
        about: &str,
        figures: &Figures,
        services: Option<&BTreeMap<String, BTreeMap<String, u64>>>,
        span_ms: u64,
        ended_ms: u64,
        now_ms: u64,
        out: &mut Vec<Out>,
    ) {
        for (name, set) in &mut self.rules {
            let value = match set.rule.watch {
                Watch::Figure(figure) => {
                    if !covers(set, about, &self.vms) {
                        continue;
                    }
                    figures.get(figure)
                }
                Watch::Service(service_figure) => {
                    if !covers(set, about, &self.vms) {
                        continue;
                    }
                    services.and_then(|s| service_figure.extract(s))
                }
                Watch::Quiet => continue,
            };
            let state = set.states.entry(about.to_owned()).or_default();
            if let Some(event) = state.report(&set.rule, ended_ms, span_ms, value) {
                let said = Said::new(name, &set.owner, &set.rule, about, value, now_ms);
                said.event(event, &mut self.together, out);
            }
        }
    }

    /// A machine or a VM is no more.
    fn gone(&mut self, about: &str, now_ms: u64, out: &mut Vec<Out>) {
        self.heard.remove(about);
        for (name, set) in &mut self.rules {
            let state = set.states.remove(about);
            if let Some(event) = state.and_then(|state| state.gone(now_ms)) {
                let said = Said::new(name, &set.owner, &set.rule, about, None, now_ms);
                said.event(event, &mut self.together, out);
            }
        }
    }

    /// A rule is no more, or another now.
    fn end(&mut self, name: &str, set: Set, now_ms: u64, out: &mut Vec<Out>) {
        for (about, state) in set.states {
            if let Some(event) = state.gone(now_ms) {
                let said = Said::new(name, &set.owner, &set.rule, &about, None, now_ms);
                said.event(event, &mut self.together, out);
            }
        }
    }

    /// Sets the alarm if something is due before it goes off. One that goes off
    /// too early finds nothing to do and is set anew, which is cheaper than to
    /// move it with every report. While it waits after an outage, what is due
    /// is due by what was heard before it, so the alarm stays where it is.
    fn set_alarm(&mut self, mut out: Vec<Out>) -> Vec<Out> {
        if self.waits {
            return out;
        }
        let quiet = self.rules.values().flat_map(|set| {
            let quiet = set.rule.watch == Watch::Quiet;
            let states = set.states.values().filter(move |_| quiet);
            states.filter_map(|state| state.alarm(&set.rule))
        });
        let next = quiet.chain(self.together.alarm()).min();
        if let Some(next) = next
            && self.alarm.is_none_or(|alarm| next < alarm)
        {
            self.alarm = Some(next);
            out.push(Out::Alarm(next));
        }
        out
    }
}

/// How a VM is called in an alert. Its owner is the rule's.
fn about_vm(name: &str) -> String {
    format!("vm/{name}")
}

/// Whether a rule is about it. One about VMs is about its owner's only (F2).
fn covers(set: &Set, about: &str, vms: &Vms) -> bool {
    let owns = |vm: &Vm| vm.owner == set.owner;
    match about.split_once('/') {
        Some(("node", name)) => set.rule.covers(Kind::Node, name),
        Some(("vm", name)) => set.rule.covers(Kind::Vm, name) && vms.get(name).is_some_and(owns),
        _ => false,
    }
}

/// What is said of one alert.
struct Said<'a> {
    name: &'a str,
    owner: &'a str,
    rule: &'a Rule,
    about: &'a str,
    /// The figure's value, or for how many seconds it is quiet.
    value: Option<u64>,
    now_ms: u64,
}

impl<'a> Said<'a> {
    fn new(
        name: &'a str,
        owner: &'a str,
        rule: &'a Rule,
        about: &'a str,
        value: Option<u64>,
        now_ms: u64,
    ) -> Said<'a> {
        Said {
            name,
            owner,
            rule,
            about,
            value,
            now_ms,
        }
    }

    fn event(self, event: Event, together: &mut Together<String>, out: &mut Vec<Out>) {
        let (word, since, until) = match event {
            Event::Start { since_ms } => ("start", since_ms, None),
            Event::Again { since_ms } => ("again", since_ms, None),
            Event::End { since_ms, until_ms } => ("end", since_ms, Some(until_ms)),
        };
        let mut said = Map::new();
        let mut put = |key: &str, value: Value| said.insert(key.to_owned(), value);
        put("format", 1.into());
        put("event", word.into());
        put("rule", self.name.into());
        put("of", self.about.into());
        put(
            "figure",
            match self.rule.watch {
                Watch::Figure(figure) => Figure::name(figure).into(),
                Watch::Quiet => "quiet".into(),
                Watch::Service(sf) => sf.name().into(),
            },
        );
        if self.rule.below {
            put("below", self.rule.above.into());
        } else {
            put("above", self.rule.above.into());
        }
        put("since", since.into());
        if let Some(until) = until {
            put("until", until.into());
        }
        if let Some(value) = self.value {
            put("value", value.into());
        }
        put("at", self.now_ms.into());
        let value = Value::from(said).to_string();
        // An owner first, so that a grant on the prefix is one owner's.
        let key = format!("{}/{}/{}", segment(self.owner), self.name, self.about);
        let firing = match event {
            Event::Start { .. } => Some(Some(value.clone())),
            Event::Again { .. } => None,
            Event::End { .. } => Some(None),
        };
        if let Some(firing) = firing {
            out.push(Out::Firing {
                key: key.clone(),
                value: firing,
            });
        }
        together.add(&self.rule.tell, self.now_ms, value.clone());
        out.push(Out::Alert { key, value });
    }
}
