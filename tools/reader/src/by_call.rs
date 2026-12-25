//! What-if, call by call ([trying-updates.md], #553): the inputs, questions
//! and answers of each call to a workload put together over felixd's what-if,
//! and whether another version decided it the same.
//!
//! A person thinks in calls, and one call is many inputs: it comes in, its
//! program asks somebody, the answer is another input. Which input belongs to
//! which call is read off the log, with no help from the program:
//!
//! - a call's own input starts it, and the same call sent again belongs to it;
//! - an answer belongs to the call whose step asked for it;
//! - a record whose key is `<caller>/<id>` belongs to that call, or to the one
//!   whose step made the call that the key names, such as what a person said
//!   to a question;
//! - everything else belongs to none.
//!
//! [trying-updates.md]: ../../../docs/components/trying-updates.md

use std::collections::{BTreeMap, BTreeSet, HashMap};

use felixd_core::check::Produced;
use felixd_core::output::OutputHeader;
use felixd_core::whatif::{ChangedInput, Decisions, WhatIf};
use serde_json::Value;

/// The output name of answers, and the kind of an effect that calls another
/// workload (felixd's `calls`, GetFelix/felixd#457). felixd-core has both once
/// a release takes calls.
const ANSWER: &str = "answer";
const CALL_KIND: &str = "felixd:workload/call@0.1.0";
/// The longest head of a call that is looked at. One is far shorter.
const MAX_HEAD: usize = 64 << 10;

/// What of an input that the workload was given says which call it belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Given {
    /// Its place on the step stream, which numbers the decisions.
    at: u64,
    of: Of,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Of {
    Call {
        caller: String,
        head: Head,
    },
    /// The answer to the request with this header.
    Answer(OutputHeader),
    /// A record with a key that may name a call.
    Key(String),
    Nobody,
}

impl Given {
    /// A record at `at`, with its key and who published it, as the broker
    /// recorded.
    pub fn record(at: u64, publisher: Option<&str>, key: Option<&[u8]>, payload: &[u8]) -> Given {
        let of = match (publisher, Head::read(payload)) {
            (Some(publisher), Some(head)) => Of::Call {
                caller: format!("p/{}", segment(publisher)),
                head,
            },
            _ => match key.and_then(|key| std::str::from_utf8(key).ok()) {
                Some(key) => Of::Key(key.to_owned()),
                None => Of::Nobody,
            },
        };
        Given { at, of }
    }

    /// The answer to an effect.
    pub fn answer(at: u64, request: OutputHeader) -> Given {
        let of = Of::Answer(request);
        Given { at, of }
    }
}

/// Whether the new version says that a step for one key touches only that
/// key's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Keys {
    /// It says nothing, so a step may rest on every one before it.
    Together,
    Apart,
}

/// How the new version decided a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Verdict {
    /// Byte for byte.
    Same,
    /// The same answer, records and requests, in another order.
    SameAnotherWay,
    Different,
    /// It asked something that nobody answered then, or follows a call that
    /// did. Never counted as one of the others (U2).
    CantTell,
    /// The new version refused an input that the old one took.
    Failed,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Same => "same",
            Verdict::SameAnotherWay => "same_another_way",
            Verdict::Different => "different",
            Verdict::CantTell => "cant_tell",
            Verdict::Failed => "failed",
        }
    }
}

/// One call, over all its inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    /// Who sent it: `p/` and a principal.
    pub caller: String,
    pub id: String,
    pub what: String,
    pub key: Option<String>,
    /// The step stream's places of its inputs, its own first.
    pub inputs: Vec<u64>,
    /// It was sent this many more times.
    pub again: u64,
    /// What the recorded version decided over them, and what the new one did.
    pub recorded: Vec<Produced>,
    pub candidate: Vec<Produced>,
    pub verdict: Verdict,
}

/// Whether a decision is a call's answer.
pub fn is_answer(decision: &Produced) -> bool {
    matches!(decision, Produced::Output { name, .. } if name == ANSWER)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ByCall {
    /// In the order they came.
    pub calls: Vec<Call>,
    /// Inputs that belong to no call, and how many of them were decided
    /// differently.
    pub between: u64,
    pub between_changed: u64,
    /// Calls that came before the comparison began, which are left out.
    pub earlier: u64,
}

impl ByCall {
    pub fn count(&self, verdict: Verdict) -> usize {
        self.calls.iter().filter(|c| c.verdict == verdict).count()
    }
}

/// Puts the inputs together into calls, those that came at `from` or later.
///
/// `report` is the what-if over the same inputs, and has to begin where the new
/// version's state did: one that begins later doesn't say what was missing
/// before.
pub fn gather(
    workload: &str,
    inputs: &[Given],
    recorded: &Decisions,
    report: &WhatIf,
    from: u64,
    keys: Keys,
) -> ByCall {
    let changed: BTreeMap<u64, &ChangedInput> = report
        .changed
        .iter()
        .map(|input| (input.input_offset, input))
        .collect();
    let mut found = ByCall::default();
    // By caller and id: a call as it came, and one that a step here made of
    // another workload.
    let mut known: HashMap<String, usize> = HashMap::new();
    let mut owners: BTreeMap<u64, usize> = BTreeMap::new();
    for input in inputs {
        if !(report.from..report.end).contains(&input.at) {
            continue;
        }
        let was: Vec<Produced> = recorded.at(input.at).map(|(_, p)| p.clone()).collect();
        let differs = changed.get(&input.at);
        let now = differs.map_or_else(|| was.clone(), |changes| apply(recorded, changes));
        let Some(owner) = owner(input, &mut found.calls, &mut known, &owners) else {
            if input.at >= from {
                let changed = u64::from(differs.is_some());
                found.between = found.between.saturating_add(1);
                found.between_changed = found.between_changed.saturating_add(changed);
            }
            continue;
        };
        owners.insert(input.at, owner);
        for id in was.iter().chain(&now).filter_map(asked) {
            known
                .entry(name(&format!("w/{workload}"), &id))
                .or_insert(owner);
        }
        if let Some(call) = found.calls.get_mut(owner) {
            call.inputs.push(input.at);
            call.recorded.extend(was);
            call.candidate.extend(now);
        }
    }
    let gaps = Gaps::of(report, keys, &owners, &found.calls);
    for call in &mut found.calls {
        call.verdict = if gaps.reach(call) {
            Verdict::CantTell
        } else {
            verdict(call)
        };
    }
    let all = found.calls.len();
    found
        .calls
        .retain(|call| call.inputs.first() >= Some(&from));
    let left = all.saturating_sub(found.calls.len());
    found.earlier = u64::try_from(left).unwrap_or(u64::MAX);
    found
}

/// The call that an input belongs to, begun if it is one.
fn owner(
    input: &Given,
    calls: &mut Vec<Call>,
    known: &mut HashMap<String, usize>,
    owners: &BTreeMap<u64, usize>,
) -> Option<usize> {
    let (caller, head) = match &input.of {
        Of::Call { caller, head } => (caller, head),
        Of::Answer(request) => return owners.get(&request.input_offset).copied(),
        Of::Key(key) => return known.get(key).copied(),
        Of::Nobody => return None,
    };
    let key = name(caller, &head.id);
    if let Some(&owner) = known.get(&key) {
        if let Some(call) = calls.get_mut(owner) {
            call.again = call.again.saturating_add(1);
        }
        return Some(owner);
    }
    let owner = calls.len();
    known.insert(key, owner);
    calls.push(Call {
        caller: caller.clone(),
        id: head.id.clone(),
        what: head.what.clone(),
        key: head.key.clone(),
        inputs: Vec::new(),
        again: 0,
        recorded: Vec::new(),
        candidate: Vec::new(),
        verdict: Verdict::Same,
    });
    Some(owner)
}

fn name(caller: &str, id: &str) -> String {
    format!("{caller}/{id}")
}

/// One part of a key, as felixd writes it.
fn segment(text: &str) -> String {
    text.replace('%', "%25").replace('/', "%2F")
}

/// What the new version decided for an input that differs: the recorded
/// decisions with the changes made, by their places.
fn apply(recorded: &Decisions, input: &ChangedInput) -> Vec<Produced> {
    let mut all: BTreeMap<u32, &Produced> = recorded.at(input.input_offset).collect();
    for change in &input.changes {
        match &change.candidate {
            Some(decision) => all.insert(change.index, decision),
            None => all.remove(&change.index),
        };
    }
    all.into_values().cloned().collect()
}

/// The id of the call that a request makes of another workload.
fn asked(decision: &Produced) -> Option<String> {
    match decision {
        Produced::Request { kind, body, .. } if kind == CALL_KIND => {
            Head::read(body).map(|head| head.id)
        }
        _ => None,
    }
}

/// What is read of a call's head: 4 bytes of length, JSON, then the body.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Head {
    id: String,
    what: String,
    key: Option<String>,
}

impl Head {
    fn read(record: &[u8]) -> Option<Head> {
        let (length, rest) = record.split_first_chunk::<4>()?;
        let length = usize::try_from(u32::from_be_bytes(*length)).ok()?;
        let head = rest.get(..length).filter(|head| head.len() <= MAX_HEAD)?;
        let head: Value = serde_json::from_slice(head).ok()?;
        let text = |key: &str| head.get(key).and_then(Value::as_str).map(str::to_owned);
        if head.get("call").and_then(Value::as_u64) != Some(1) {
            return None;
        }
        Some(Head {
            id: text("id")?,
            what: text("what")?,
            key: text("key"),
        })
    }
}

/// Where the new version asked something that nobody answered then.
///
/// A recorded answer that it never asked for is no gap: every answer that it
/// does rest on was given.
struct Gaps {
    /// The inputs whose steps asked, for each call that did.
    own: BTreeSet<u64>,
    /// The first gap that every later step may rest on.
    all: Option<u64>,
    /// The first gap for one key alone.
    by_key: HashMap<String, u64>,
}

impl Gaps {
    fn of(report: &WhatIf, keys: Keys, owners: &BTreeMap<u64, usize>, calls: &[Call]) -> Gaps {
        let mut gaps = Gaps {
            own: report.unanswered.iter().map(|h| h.input_offset).collect(),
            all: None,
            by_key: HashMap::new(),
        };
        for &at in &gaps.own {
            let call = owners.get(&at).and_then(|&owner| calls.get(owner));
            match call.and_then(|call| call.key.as_ref()) {
                // In order, so the first one stays.
                Some(key) if keys == Keys::Apart => {
                    gaps.by_key.entry(key.clone()).or_insert(at);
                }
                _ => gaps.all = gaps.all.or(Some(at)),
            }
        }
        gaps
    }

    fn reach(&self, call: &Call) -> bool {
        let before = |gap: Option<&u64>| {
            gap.is_some_and(|gap| call.inputs.last().is_some_and(|last| gap < last))
        };
        let by_key = match &call.key {
            Some(key) => before(self.by_key.get(key)),
            // Without a key it may rest on any of them.
            None => before(self.by_key.values().min()),
        };
        call.inputs.iter().any(|at| self.own.contains(at)) || before(self.all.as_ref()) || by_key
    }
}

/// How a call that rests on recorded answers alone was decided.
fn verdict(call: &Call) -> Verdict {
    let refused = |decisions: &[Produced]| {
        let one = |d: &&Produced| matches!(d, Produced::Rejection { .. });
        decisions.iter().filter(one).count()
    };
    if call.recorded == call.candidate {
        Verdict::Same
    } else if refused(&call.candidate) > refused(&call.recorded) {
        Verdict::Failed
    } else if sorted(&call.recorded) == sorted(&call.candidate) {
        Verdict::SameAnotherWay
    } else {
        Verdict::Different
    }
}

/// The decisions in an order that depends on what they are and not on when they
/// were made.
fn sorted(decisions: &[Produced]) -> Vec<&Produced> {
    type Parts<'a> = (
        u8,
        &'a [u8],
        Option<&'a [u8]>,
        &'a [u8],
        u32,
        [Option<&'a str>; 3],
        bool,
    );
    fn parts(decision: &Produced) -> Parts<'_> {
        match decision {
            Produced::Output { name, key, payload } => (
                0,
                name.as_bytes(),
                key.as_deref(),
                payload,
                0,
                [None; 3],
                false,
            ),
            Produced::Rejection { code, detail } => (1, &[], None, detail, *code, [None; 3], false),
            Produced::Request {
                kind,
                credential,
                body,
                held,
                target,
                key,
            } => {
                let rest = [credential.as_deref(), target.as_deref(), key.as_deref()];
                (2, kind.as_bytes(), None, body, 0, rest, *held)
            }
        }
    }
    let mut all: Vec<&Produced> = decisions.iter().collect();
    all.sort_by(|a, b| parts(a).cmp(&parts(b)));
    all
}

#[cfg(test)]
mod tests;
