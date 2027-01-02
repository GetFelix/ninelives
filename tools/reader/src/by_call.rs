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

/// Four-way summary counts over a call-level comparison (trying-updates.md, #553).
///
/// `cant_tell` (calls that asked something new / unreplayed, or follow one for
/// the same key) is never merged into `same` or `changed` (U2).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub total: usize,
    /// Decided identically (including `same_another_way`).
    pub same: usize,
    /// Subset of `same` whose decisions matched in another order.
    pub same_another_way: usize,
    /// Decided differently, resting solely on recorded answers.
    pub changed: usize,
    /// Asked something new / unreplayed, or follows a call that did (U2).
    pub cant_tell: usize,
    /// New version refused an input that the old version accepted.
    pub failed: usize,
}

impl Counts {
    pub fn add(&mut self, other: Counts) {
        self.total = self.total.saturating_add(other.total);
        self.same = self.same.saturating_add(other.same);
        self.same_another_way = self.same_another_way.saturating_add(other.same_another_way);
        self.changed = self.changed.saturating_add(other.changed);
        self.cant_tell = self.cant_tell.saturating_add(other.cant_tell);
        self.failed = self.failed.saturating_add(other.failed);
    }
}

/// Where the comparison stops being exact: the first input whose step asked a
/// question that nobody answered in the recorded log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Divergence {
    /// Step stream offset of the first unanswered request.
    pub first_unanswered_input: u64,
    /// Call id that made the unanswered request, if it belonged to a call.
    pub call_id: Option<String>,
    /// Key of that call (relevant when `keys_apart` isolates divergence per key).
    pub key: Option<String>,
    /// Whether the module kept keys apart so other keys stayed exact.
    pub keys_apart: bool,
    /// Total calls in the reported range marked `CantTell`.
    pub affected_calls: usize,
}

/// Calls that differ in the exact same way on one JSON field of their answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldDiffGroup {
    pub field: String,
    pub before: String,
    pub after: String,
    pub call_ids: Vec<String>,
}

/// A call's decisions split into its three parts for side-by-side comparison:
/// its answer, the records it wrote, and the questions it asked of others.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CallParts<'a> {
    pub answers: Vec<&'a Produced>,
    pub records: Vec<&'a Produced>,
    pub requests: Vec<&'a Produced>,
    pub rejections: Vec<&'a Produced>,
}

impl Call {
    /// Splits `decisions` into answers, records, outgoing requests, and rejections.
    pub fn split(decisions: &[Produced]) -> CallParts<'_> {
        let mut parts = CallParts::default();
        for decision in decisions {
            match decision {
                Produced::Output { name, .. } if name == ANSWER => parts.answers.push(decision),
                Produced::Output { .. } => parts.records.push(decision),
                Produced::Request { .. } => parts.requests.push(decision),
                Produced::Rejection { .. } => parts.rejections.push(decision),
            }
        }
        parts
    }

    pub fn recorded_parts(&self) -> CallParts<'_> {
        Call::split(&self.recorded)
    }

    pub fn candidate_parts(&self) -> CallParts<'_> {
        Call::split(&self.candidate)
    }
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
    /// Where comparison stopped being exact (first unanswered question), if any.
    pub divergence: Option<Divergence>,
}

impl ByCall {
    pub fn count(&self, verdict: Verdict) -> usize {
        self.calls.iter().filter(|c| c.verdict == verdict).count()
    }

    /// The four-way call counts (`same`, `changed`, `cant_tell`, `failed`),
    /// plus `same_another_way`.
    pub fn counts(&self) -> Counts {
        let same_exact = self.count(Verdict::Same);
        let same_another_way = self.count(Verdict::SameAnotherWay);
        Counts {
            total: self.calls.len(),
            same: same_exact.saturating_add(same_another_way),
            same_another_way,
            changed: self.count(Verdict::Different),
            cant_tell: self.count(Verdict::CantTell),
            failed: self.count(Verdict::Failed),
        }
    }

    /// Groups differing calls when the same JSON answer field changed from the
    /// same `before` value to the same `after` value (sorted largest group first).
    pub fn grouped_diffs(&self) -> Vec<FieldDiffGroup> {
        let mut groups: BTreeMap<(String, String, String), Vec<String>> = BTreeMap::new();
        for call in &self.calls {
            if call.verdict != Verdict::Different {
                continue;
            }
            let rec_obj = answer_json_object(&call.recorded);
            let cand_obj = answer_json_object(&call.candidate);
            let (Some(before), Some(after)) = (rec_obj, cand_obj) else {
                continue;
            };
            let mut fields: BTreeSet<&String> = before.keys().collect();
            fields.extend(after.keys());
            for field in fields {
                if before.get(field) != after.get(field) {
                    let b = format_json_field(before.get(field));
                    let a = format_json_field(after.get(field));
                    groups
                        .entry((field.clone(), b, a))
                        .or_default()
                        .push(call.id.clone());
                }
            }
        }
        let mut out: Vec<FieldDiffGroup> = groups
            .into_iter()
            .map(|((field, before, after), call_ids)| FieldDiffGroup {
                field,
                before,
                after,
                call_ids,
            })
            .collect();
        out.sort_by(|a, b| {
            b.call_ids
                .len()
                .cmp(&a.call_ids.len())
                .then_with(|| a.field.cmp(&b.field))
                .then_with(|| a.before.cmp(&b.before))
                .then_with(|| a.after.cmp(&b.after))
        });
        out
    }
}

fn answer_json_object(decisions: &[Produced]) -> Option<serde_json::Map<String, Value>> {
    let answer = decisions.iter().find(|d| is_answer(d))?;
    let Produced::Output { payload, .. } = answer else {
        return None;
    };
    serde_json::from_slice(payload).ok()
}

fn format_json_field(value: Option<&Value>) -> String {
    match value {
        None => "nothing".to_owned(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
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
    let first_gap = gaps.own.first().copied().map(|first_unanswered_input| {
        let call = owners
            .get(&first_unanswered_input)
            .and_then(|&idx| found.calls.get(idx));
        (
            first_unanswered_input,
            call.map(|c| c.id.clone()),
            call.and_then(|c| c.key.clone()),
        )
    });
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
    let affected_calls = found.count(Verdict::CantTell);
    found.divergence = first_gap.map(|(first_unanswered_input, call_id, key)| Divergence {
        first_unanswered_input,
        call_id,
        key,
        keys_apart: keys == Keys::Apart,
        affected_calls,
    });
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
