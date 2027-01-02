//! When an alert starts and when it is over.
//!
//! A rule is held against each report as it comes, for each machine or VM that
//! it is about. It takes the report's own time and no clock, so the page that
//! shows a rule before it is sent runs the same code over the last day's
//! minutes ([`preview`]).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{Figure, is_name};

/// With nothing known for longer than this, what was about to start or to end
/// starts over: nobody can say that it went on.
const GAP_MS: u64 = 60_000;
/// How long the first alert for a target waits for others.
pub const TOGETHER_MS: u64 = 30_000;
const MAX_FOR_S: u64 = 86_400;
/// The soonest and the latest that a lasting alert is told again.
const AGAIN_S: std::ops::RangeInclusive<u64> = 600..=604_800;

/// Maximum threshold for service counters and expiry windows (1 year in seconds
/// for credential countdowns, or any non-negative count below `u64::MAX`).
const MAX_EXPIRY_S: u64 = 365 * 86_400;

/// A service-level telemetry metric extracted from a machine's `services` map
/// in `inputs.figures`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServiceFigure {
    /// Felix control-plane under-replicated shards (`controlplane.under_replicated`).
    ControlPlaneUnderReplicated,
    /// Felix control-plane shards without Raft majority (`controlplane.without_majority`).
    ControlPlaneWithoutMajority,
    /// Felix control-plane unplaceable shards (`controlplane.unplaceable`).
    ControlPlaneUnplaceable,
    /// Felix broker mean fsync latency in milliseconds (`sync_ms_sum / sync_count`).
    BrokerSyncMs,
    /// Felix broker storage errors (`broker.storage_errors`).
    BrokerStorageErrors,
    /// Felix broker fsync failures (`broker.sync_failures`).
    BrokerSyncFailures,
    /// Seconds until the Felix broker credential expires (`broker.credential_s`, fires below).
    BrokerCredentialS,
    /// `felixd` workload failures (`felixd.failures`).
    FelixdFailures,
    /// `felixd` determinism divergences (`felixd.divergences`).
    FelixdDivergences,
    /// `felixd` workloads needing operator attention (`felixd.needs_operator`).
    FelixdNeedsOperator,
    /// Seconds until the `felixd` node token expires (`felixd.token_s`, fires below).
    FelixdTokenS,
    /// Seconds until the `felixd-system` node token expires (`felixd-system.token_s`, fires below).
    FelixdSystemTokenS,
}

impl ServiceFigure {
    /// Parses a service figure name from an alert rule body.
    pub fn named(name: &str) -> Option<ServiceFigure> {
        match name {
            "controlplane.under_replicated" => Some(Self::ControlPlaneUnderReplicated),
            "controlplane.without_majority" => Some(Self::ControlPlaneWithoutMajority),
            "controlplane.unplaceable" => Some(Self::ControlPlaneUnplaceable),
            "broker.sync_ms" => Some(Self::BrokerSyncMs),
            "broker.storage_errors" => Some(Self::BrokerStorageErrors),
            "broker.sync_failures" => Some(Self::BrokerSyncFailures),
            "broker.credential_s" => Some(Self::BrokerCredentialS),
            "felixd.failures" => Some(Self::FelixdFailures),
            "felixd.divergences" => Some(Self::FelixdDivergences),
            "felixd.needs_operator" => Some(Self::FelixdNeedsOperator),
            "felixd.token_s" => Some(Self::FelixdTokenS),
            "felixd-system.token_s" => Some(Self::FelixdSystemTokenS),
            _ => None,
        }
    }

    /// Canonical name written in alert outputs.
    pub fn name(self) -> &'static str {
        match self {
            Self::ControlPlaneUnderReplicated => "controlplane.under_replicated",
            Self::ControlPlaneWithoutMajority => "controlplane.without_majority",
            Self::ControlPlaneUnplaceable => "controlplane.unplaceable",
            Self::BrokerSyncMs => "broker.sync_ms",
            Self::BrokerStorageErrors => "broker.storage_errors",
            Self::BrokerSyncFailures => "broker.sync_failures",
            Self::BrokerCredentialS => "broker.credential_s",
            Self::FelixdFailures => "felixd.failures",
            Self::FelixdDivergences => "felixd.divergences",
            Self::FelixdNeedsOperator => "felixd.needs_operator",
            Self::FelixdTokenS => "felixd.token_s",
            Self::FelixdSystemTokenS => "felixd-system.token_s",
        }
    }

    /// True when the rule fires as the value drops below the threshold (e.g.,
    /// seconds remaining until a certificate or token expires).
    pub fn fires_below(self) -> bool {
        matches!(
            self,
            Self::BrokerCredentialS | Self::FelixdTokenS | Self::FelixdSystemTokenS
        )
    }

    /// Extracts the current reading from a node report's `services` map,
    /// returning `None` when absent or not applicable (F3: missing is never 0).
    pub fn extract(self, services: &BTreeMap<String, BTreeMap<String, u64>>) -> Option<u64> {
        let get = |svc: &str, key: &str| services.get(svc)?.get(key).copied();
        match self {
            Self::ControlPlaneUnderReplicated => get("controlplane", "under_replicated"),
            Self::ControlPlaneWithoutMajority => get("controlplane", "without_majority"),
            Self::ControlPlaneUnplaceable => get("controlplane", "unplaceable"),
            Self::BrokerSyncMs => {
                let broker = services.get("broker")?;
                let count = *broker.get("sync_count")?;
                let sum = broker.get("sync_ms_sum").copied().unwrap_or(0);
                sum.checked_div(count)
            }
            Self::BrokerStorageErrors => get("broker", "storage_errors"),
            Self::BrokerSyncFailures => get("broker", "sync_failures"),
            Self::BrokerCredentialS => get("broker", "credential_s"),
            Self::FelixdFailures => get("felixd", "failures"),
            Self::FelixdDivergences => get("felixd", "divergences"),
            Self::FelixdNeedsOperator => get("felixd", "needs_operator"),
            Self::FelixdTokenS => get("felixd", "token_s"),
            Self::FelixdSystemTokenS => get("felixd-system", "token_s"),
        }
    }
}

/// What a rule watches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Watch {
    Figure(Figure),
    /// Seconds since the last report.
    Quiet,
    /// A Felix or `felixd` service metric on a machine.
    Service(ServiceFigure),
}

/// Machines or VMs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Kind {
    Node,
    Vm,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub kind: Kind,
    /// The one it is about, or none for all there are.
    pub name: Option<String>,
    pub watch: Watch,
    pub above: u64,
    /// When true, fires when the reading is strictly below [`Rule::above`]
    /// (used for expiry countdown metrics like `broker.credential_s`).
    #[serde(default)]
    pub below: bool,
    /// When true, boundary values equal to [`Rule::above`] also match (`>=` or `<=`).
    #[serde(default)]
    pub inclusive: bool,
    pub for_ms: u64,
    pub tell: String,
    pub again_ms: Option<u64>,
}

/// Why a rule was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// A field that isn't known, or one of another type.
    Fields,
    Of,
    Figure,
    Above,
    For,
    Again,
    Tell,
}

impl Refused {
    /// The reason in the decision about it.
    pub fn word(self) -> &'static str {
        match self {
            Refused::Fields => "bad_fields",
            Refused::Of => "bad_of",
            Refused::Figure => "bad_figure",
            Refused::Above => "bad_above",
            Refused::For => "bad_for",
            Refused::Again => "bad_again",
            Refused::Tell => "bad_tell",
        }
    }
}

impl Rule {
    /// Reads the body of an `ninelives:alert/set@1` request.
    pub fn read(body: &Value) -> Result<Rule, Refused> {
        let body = body.as_object().ok_or(Refused::Fields)?;
        const FIELDS: [&str; 7] = ["of", "figure", "above", "below", "for_s", "tell", "again_s"];
        if body.keys().any(|k| !FIELDS.contains(&k.as_str())) {
            return Err(Refused::Fields);
        }
        let text = |key: &str, no: Refused| body.get(key).and_then(Value::as_str).ok_or(no);
        let number = |key: &str, no: Refused| match body.get(key) {
            None => Ok(None),
            Some(v) => v.as_u64().map(Some).ok_or(no),
        };
        let (kind, name) = match text("of", Refused::Of)?.split_once('/') {
            Some(("node", name)) => (Kind::Node, name),
            Some(("vm", name)) => (Kind::Vm, name),
            _ => return Err(Refused::Of),
        };
        if name != "*" && !is_name(name) {
            return Err(Refused::Of);
        }
        let watch = match text("figure", Refused::Figure)? {
            "quiet" => Watch::Quiet,
            other => {
                if let Some(figure) = Figure::named(other) {
                    Watch::Figure(figure)
                } else if let Some(service) = ServiceFigure::named(other) {
                    Watch::Service(service)
                } else {
                    return Err(Refused::Figure);
                }
            }
        };
        // Service metrics exist only on machines, never VMs.
        if matches!(watch, Watch::Service(_)) && kind != Kind::Node {
            return Err(Refused::Of);
        }
        let above_val = number("above", Refused::Above)?;
        let below_val = number("below", Refused::Above)?;
        let (above, below) = match watch {
            Watch::Service(sf) if sf.fires_below() => {
                if above_val.is_some() {
                    return Err(Refused::Above);
                }
                let threshold = below_val.ok_or(Refused::Above)?;
                if !(1..=MAX_EXPIRY_S).contains(&threshold) {
                    return Err(Refused::Above);
                }
                (threshold, true)
            }
            _ => {
                if below_val.is_some() {
                    return Err(Refused::Above);
                }
                let threshold = above_val.ok_or(Refused::Above)?;
                let ok = match watch {
                    // Nothing is over the most there can be.
                    Watch::Figure(figure) => threshold < figure.max(),
                    // A machine reports every 10 seconds, and a report may wait for 60.
                    Watch::Quiet => (30..=MAX_FOR_S).contains(&threshold),
                    Watch::Service(_) => threshold < u64::MAX,
                };
                if !ok {
                    return Err(Refused::Above);
                }
                (threshold, false)
            }
        };
        let for_s = number("for_s", Refused::For)?.unwrap_or(0);
        // How long it was quiet is `above` already.
        if for_s > MAX_FOR_S || (watch == Watch::Quiet && for_s != 0) {
            return Err(Refused::For);
        }
        let again_s = number("again_s", Refused::Again)?;
        if again_s.is_some_and(|s| !AGAIN_S.contains(&s)) {
            return Err(Refused::Again);
        }
        let tell = text("tell", Refused::Tell)?;
        if !is_name(tell) {
            return Err(Refused::Tell);
        }
        Ok(Rule {
            kind,
            name: (name != "*").then(|| name.to_owned()),
            watch,
            above,
            below,
            inclusive: false,
            for_ms: for_s.saturating_mul(1000),
            tell: tell.to_owned(),
            again_ms: again_s.map(|s| s.saturating_mul(1000)),
        })
    }

    pub fn covers(&self, kind: Kind, name: &str) -> bool {
        self.kind == kind && self.name.as_ref().is_none_or(|n| n == name)
    }
}

/// What there is to tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Event {
    /// It has been over the limit for long enough, since then.
    Start { since_ms: u64 },
    /// It still is.
    Again { since_ms: u64 },
    /// It has been under the limit for as long, since `until_ms`.
    End { since_ms: u64, until_ms: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
enum At {
    #[default]
    Under,
    /// Over the limit, not for long enough yet.
    Rising(u64),
    /// Told, and over since.
    Firing(u64),
    /// Told, and under the limit since the second, not for long enough yet.
    Falling(u64, u64),
}

/// One rule about one machine or VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct State {
    at: At,
    /// The end of the last span that said something.
    last: Option<u64>,
    told: u64,
}

impl State {
    /// Whether it is on the list of what is wrong now, and since when.
    pub fn firing(&self) -> Option<u64> {
        match self.at {
            At::Firing(since) | At::Falling(since, _) => Some(since),
            At::Under | At::Rising(_) => None,
        }
    }

    /// Holds a rule about a figure against the `span_ms` that ended at
    /// `ended_ms`. A figure that couldn't be read says nothing (F3), and a
    /// span from before the last one neither.
    pub fn report(
        &mut self,
        rule: &Rule,
        ended_ms: u64,
        span_ms: u64,
        value: Option<u64>,
    ) -> Option<Event> {
        let value = value?;
        if self.last.is_some_and(|last| ended_ms <= last) {
            return None;
        }
        let start = ended_ms.saturating_sub(span_ms);
        let gap = self
            .last
            .is_some_and(|last| start > last.saturating_add(GAP_MS));
        self.last = Some(ended_ms);
        if gap {
            self.at = match self.at {
                At::Rising(_) => At::Under,
                At::Falling(since, _) => At::Firing(since),
                other => other,
            };
        }
        let over = match (rule.below, rule.inclusive) {
            (false, false) => value > rule.above,
            (false, true) => value >= rule.above,
            (true, false) => value < rule.above,
            (true, true) => value <= rule.above,
        };
        let long = |since: u64| ended_ms.saturating_sub(since) >= rule.for_ms;
        match (self.at, over) {
            (At::Under, false) => None,
            (At::Under, true) => self.rise(start, ended_ms, long(start)),
            (At::Rising(since), true) => self.rise(since, ended_ms, long(since)),
            (At::Rising(_), false) => {
                self.at = At::Under;
                None
            }
            (At::Firing(since) | At::Falling(since, _), true) => {
                self.at = At::Firing(since);
                self.again(rule, since, ended_ms)
            }
            (At::Firing(since), false) => self.fall(rule, since, start, ended_ms, long(start)),
            (At::Falling(since, under), false) => {
                self.fall(rule, since, under, ended_ms, long(under))
            }
        }
    }

    fn rise(&mut self, since_ms: u64, now: u64, long: bool) -> Option<Event> {
        if !long {
            self.at = At::Rising(since_ms);
            return None;
        }
        self.at = At::Firing(since_ms);
        self.told = now;
        Some(Event::Start { since_ms })
    }

    fn fall(&mut self, rule: &Rule, since: u64, under: u64, now: u64, long: bool) -> Option<Event> {
        if !long {
            self.at = At::Falling(since, under);
            return self.again(rule, since, now);
        }
        self.at = At::Under;
        Some(Event::End {
            since_ms: since,
            until_ms: under,
        })
    }

    fn again(&mut self, rule: &Rule, since_ms: u64, now: u64) -> Option<Event> {
        let after = rule.again_ms?;
        if now < self.told.saturating_add(after) {
            return None;
        }
        self.told = now;
        Some(Event::Again { since_ms })
    }

    /// For a rule about `quiet`: there was a report, whose span ended then.
    /// For a machine that never sent one, that is when it was made.
    pub fn heard(&mut self, ended_ms: u64) -> Option<Event> {
        let last = self.last.map_or(ended_ms, |last| last.max(ended_ms));
        self.last = Some(last);
        let since_ms = self.firing()?;
        if last <= since_ms {
            return None;
        }
        self.at = At::Under;
        Some(Event::End {
            since_ms,
            until_ms: last,
        })
    }

    /// For a rule about `quiet`: when it has to be looked at next if nothing
    /// is heard, which is what the alarm is set to.
    pub fn alarm(&self, rule: &Rule) -> Option<u64> {
        if self.firing().is_some() {
            return Some(self.told.saturating_add(rule.again_ms?));
        }
        Some(self.last?.saturating_add(rule.above.saturating_mul(1000)))
    }

    /// For a rule about `quiet`: the time is `now_ms`.
    pub fn look(&mut self, rule: &Rule, now_ms: u64) -> Option<Event> {
        if now_ms < self.alarm(rule)? {
            return None;
        }
        if let Some(since) = self.firing() {
            return self.again(rule, since, now_ms);
        }
        let since_ms = self.last?;
        self.at = At::Firing(since_ms);
        self.told = now_ms;
        Some(Event::Start { since_ms })
    }

    /// The rule, or what it is about, is gone. What was told as started is
    /// told as over.
    pub fn gone(self, now_ms: u64) -> Option<Event> {
        Some(Event::End {
            since_ms: self.firing()?,
            until_ms: now_ms,
        })
    }
}

/// Events that wait to go out, so that what starts together is one message for
/// each target. A switch that fails would otherwise send one for every machine
/// behind it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Together<T> {
    waiting: BTreeMap<String, (u64, Vec<T>)>,
}

impl<T> Default for Together<T> {
    fn default() -> Self {
        Together {
            waiting: BTreeMap::new(),
        }
    }
}

impl<T> Together<T> {
    pub fn add(&mut self, target: &str, now_ms: u64, event: T) {
        let due = now_ms.saturating_add(TOGETHER_MS);
        let (_, events) = self
            .waiting
            .entry(target.to_owned())
            .or_insert_with(|| (due, Vec::new()));
        events.push(event);
    }

    /// When the next message is to go, which is what the alarm is set to.
    pub fn alarm(&self) -> Option<u64> {
        self.waiting.values().map(|(due, _)| *due).min()
    }

    /// The messages that are to go by now: a target, and what to tell it.
    pub fn take(&mut self, now_ms: u64) -> Vec<(String, Vec<T>)> {
        self.waiting
            .extract_if(.., |_, (due, _)| *due <= now_ms)
            .map(|(target, (_, events))| (target, events))
            .collect()
    }
}

/// When a rule would have gone off, over the minutes of one machine or VM:
/// the end of each step, and its value if there was one. An alert that isn't
/// over has no end.
///
/// A minute's average stands in for its reports, so a peak shorter than one
/// may be missed.
pub fn preview(
    rule: &Rule,
    step_ms: u64,
    steps: impl IntoIterator<Item = (u64, Option<u64>)>,
) -> Vec<(u64, Option<u64>)> {
    let mut state = State::default();
    let mut out: Vec<(u64, Option<u64>)> = Vec::new();
    for (ended, value) in steps {
        let event = match (rule.watch, value) {
            (Watch::Figure(_) | Watch::Service(_), value) => {
                state.report(rule, ended, step_ms, value)
            }
            (Watch::Quiet, Some(_)) => state.heard(ended),
            (Watch::Quiet, None) => state.look(rule, ended),
        };
        match event {
            Some(Event::Start { since_ms }) => out.push((since_ms, None)),
            Some(Event::End { until_ms, .. }) => {
                if let Some(last) = out.last_mut() {
                    last.1 = Some(until_ms);
                }
            }
            Some(Event::Again { .. }) | None => {}
        }
    }
    out
}
