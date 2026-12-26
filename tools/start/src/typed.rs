//! One typed request on `sys.intake` of the namespace NineLives' controllers
//! run in, admission's decision, and the controller's answer to it: what
//! `fx volume` and `fx network` send, and mission control's pages can.
//!
//! The forms are felixd's (records.md, "Requests and decisions"): a request
//! is `{"format": 2, "type", "key", "if"?, "body"}`, and admission's decision
//! is an output named `out` on `wl.admission.out`, `granted` with the type,
//! key and body, or `rejected` with a `reason`, a `detail` for people and,
//! where a type's rule said no, a `word` for programs. A granted request
//! about a VM or a volume is `vm-placement`'s to carry out, one about a
//! network the address controller's, one about a VM's backups the backup
//! controller's; each answers on its own output stream under the name
//! `answers`, keyed by the decision's offset (vm-placement.md and
//! guest-leases.md, "Outputs"; vm-backup.md, "As built: the controller's
//! workload"), with an `outcome` and, when it refused, a `word` and a
//! `reason`. The backup controller says no by its outcome alone (`no_vm`,
//! `too_many`, `invalid`), which is read here as a refusal with that word.
//!
//! Admission, `vm-placement` and the address controller all run in
//! [`CONTROL`] (0019), so the request is published there and every record is
//! read there. felixd-core at the release this crate pins knows no typed
//! request or `granted` decision, so both are read as JSON here.

use std::time::Duration;

use anyhow::{Context, Result};
use felixd_core::{names, output};
use ninelives_reader::error::said;
use ninelives_reader::path::StreamRef;
use ninelives_reader::walk::{self, Log};
use serde_json::{Map, Value, json};
use tokio::time::Instant;

use crate::ask::{Stopped, Unpublished, publish_at_tail, wait_for};
use crate::writes::Requests;

/// The namespace the controllers, and the admission that decides for them,
/// run in (0019).
pub const CONTROL: &str = ninelives_reader::resources::SYSTEM;

/// The format of a typed request.
const FORMAT: u64 = 2;

/// The name of the output a controller answers under.
pub const ANSWERS: &str = "answers";

/// The pause between looks for a controller's stream that isn't there yet.
const POLL: Duration = Duration::from_millis(200);

/// The name of admission's decisions among its outputs.
const DECISIONS: &str = "out";

/// One typed request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// Such as `ninelives:volume/create@1`.
    pub kind: String,
    /// What it is about: the volume's, network's or VM's name.
    pub key: String,
    /// The `request` of the latest decision about `key` that the request was
    /// made from. Admission refuses it as `changed_since` when a later one
    /// was accepted.
    pub seen: Option<u64>,
    pub body: Value,
}

impl Request {
    /// The request as it is published.
    pub fn encode(&self) -> Vec<u8> {
        let mut fields = Map::new();
        fields.insert("format".to_owned(), FORMAT.into());
        fields.insert("type".to_owned(), self.kind.as_str().into());
        fields.insert("key".to_owned(), self.key.as_str().into());
        if let Some(seen) = self.seen {
            fields.insert("if".to_owned(), seen.into());
        }
        fields.insert("body".to_owned(), self.body.clone());
        Value::Object(fields).to_string().into_bytes()
    }
}

/// The controller that carries out a request of type `kind`, and answers it:
/// `vm-placement` for VMs and volumes, `ipam` for networks, `vm-backup` for a
/// VM's backups. `None` for any other type.
pub fn controller(kind: &str) -> Option<&'static str> {
    let resource = kind.strip_prefix("ninelives:")?.split_once('/')?.0;
    match resource {
        "vm" | "volume" => Some("vm-placement"),
        "network" => Some("ipam"),
        "backup" => Some(BACKUP),
        _ => None,
    }
}

/// The backup controller (vm-backup.md).
const BACKUP: &str = "vm-backup";

/// The backup controller's outcomes that mean it did nothing, and why, for
/// people (`nl_vm_backup::workload`'s answers).
const BACKUP_REFUSALS: [(&str, &str); 3] = [
    (
        "no_vm",
        "the VM is on no machine, as vm-placement's records say, so there is nothing to back up",
    ),
    (
        "too_many",
        "the backup controller keeps at most 8,192 schedules, and this would be one more",
    ),
    (
        "invalid",
        "the backup controller does not read this request's key or body",
    ),
];

/// `answer` as `controller` meant it: the backup controller's outcomes that
/// mean no are a refusal with that word, as the other controllers' are. The
/// answer whole stays as written.
fn as_meant(controller: &str, mut answer: Answer) -> Answer {
    if controller != BACKUP {
        return answer;
    }
    let outcome = answer.outcome.as_str();
    if let Some((word, reason)) = BACKUP_REFUSALS.iter().find(|(w, _)| *w == outcome) {
        answer.word = Some((*word).to_owned());
        answer.reason = Some((*reason).to_owned());
        answer.outcome = "refused".to_owned();
    }
    answer
}

/// What a controller answered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    /// Its offset on the controller's output stream.
    pub at: u64,
    /// Such as `made`, `changed`, `deleting`, `written`, `asked` or `refused`. The backup
    /// controller's `no_vm`, `too_many` and `invalid` are `refused` here, with
    /// that word; [`Answer::json`] keeps what it wrote.
    pub outcome: String,
    /// When it refused: the word a program compares, such as `attached`.
    pub word: Option<String>,
    /// When it refused: why, for people.
    pub reason: Option<String>,
    /// The answer whole, with what this build does not read.
    pub json: Value,
}

/// How a request was settled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Settled {
    /// Admission refused it, by its decision at `decision` on
    /// `wl.admission.out`.
    Refused {
        decision: u64,
        /// felixd's reason, such as `no_grant` or `refused`.
        reason: String,
        /// The type's rule's word, where it refused.
        word: Option<String>,
        detail: String,
    },
    /// Admission granted it at `decision`, and the controller answered, or
    /// did not within the wait.
    Granted {
        decision: u64,
        answer: Option<Answer>,
    },
}

/// Who answers, and where.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sent {
    /// The request's offset on `sys.intake` in [`CONTROL`].
    pub request: u64,
    /// The controller that answers it.
    pub controller: &'static str,
    pub settled: Settled,
}

/// Publishes `request` on `sys.intake` in [`CONTROL`] through `intake`, and
/// waits up to `wait` for admission's decision on `wl.admission.out`, and,
/// once granted, for the controller's answer, both read through `control`,
/// a reader of [`CONTROL`].
pub async fn send<L: Log, R: Requests>(
    control: &L,
    intake: &R,
    request: &Request,
    wait: Duration,
) -> Result<Sent, Stopped> {
    let Some(controller) = controller(&request.kind) else {
        return Err(Stopped::Unasked(anyhow::anyhow!(
            "no controller carries out {}",
            request.kind
        )));
    };
    let decisions = StreamRef::named(&names::output_stream(names::ADMISSION));
    let answers = StreamRef::named(&names::output_stream(controller));
    // Read before the request is published, so its decision and answer are
    // after both. A controller that has written nothing yet has no stream.
    let from_decisions = tail(control, &decisions)
        .await
        .map_err(Stopped::Unasked)?
        .unwrap_or(0);
    let from_answers = tail(control, &answers).await.map_err(Stopped::Unasked)?;
    let offset = publish_at_tail(
        names::INTAKE,
        &decisions.name,
        request.encode(),
        async |payload, expected| intake.publish_typed(payload, expected).await,
    )
    .await
    .map_err(|unpublished| match unpublished {
        Unpublished::Not(why) => Stopped::Unasked(why),
        Unpublished::Maybe { asked_at, why } => Stopped::MayHaveAsked { asked_at, why },
    })?;
    let unsettled = |why| Stopped::Unsettled {
        request: offset,
        why,
    };
    let deadline = Instant::now()
        .checked_add(wait)
        .context("the clock is at its end")
        .map_err(unsettled)?;
    let found = wait_for(control, &decisions, from_decisions, deadline, |payload| {
        decision(payload, offset)
    })
    .await
    .map_err(unsettled)?;
    let Some((decided, decision_at)) = found else {
        return Err(unsettled(anyhow::anyhow!(
            "admission in {CONTROL} has not decided the request at sys.intake:{offset} within {} \
             seconds; is it running, and does its felixd take typed requests?",
            wait.as_secs()
        )));
    };
    let settled = match decided {
        Decided::Rejected {
            reason,
            word,
            detail,
        } => Settled::Refused {
            decision: decision_at,
            reason,
            word,
            detail,
        },
        Decided::Granted => {
            let key = decision_at.to_string();
            let found = answered(control, &answers, from_answers, deadline, &key)
                .await
                .map_err(unsettled)?;
            Settled::Granted {
                decision: decision_at,
                answer: found.map(|(mut answer, at)| {
                    answer.at = at;
                    as_meant(controller, answer)
                }),
            }
        }
    };
    Ok(Sent {
        request: offset,
        controller,
        settled,
    })
}

/// Where `stream` ends, or `None` when Felix knows no such stream, as of a
/// controller that has written nothing yet.
async fn tail<L: Log>(log: &L, stream: &StreamRef) -> Result<Option<u64>> {
    walk::known_tail(log, stream)
        .await
        .map_err(said)
        .with_context(|| format!("read where {} ends", stream.name))
}

/// The controller's answer keyed `key` on `answers`, from `from`, waiting
/// until `deadline`. A stream that wasn't there before the request was
/// published is waited for too, from its first record.
async fn answered<L: Log>(
    log: &L,
    answers: &StreamRef,
    from: Option<u64>,
    deadline: Instant,
    key: &str,
) -> Result<Option<(Answer, u64)>> {
    let from = match from {
        Some(from) => from,
        None => loop {
            if tail(log, answers).await?.is_some() {
                break 0;
            }
            if Instant::now() >= deadline {
                return Ok(None);
            }
            tokio::time::sleep(POLL).await;
        },
    };
    wait_for(log, answers, from, deadline, |payload| answer(payload, key)).await
}

/// What admission decided, read.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Decided {
    Granted,
    Rejected {
        reason: String,
        word: Option<String>,
        detail: String,
    },
}

/// The output's name, key and JSON payload, if `record` is an output.
fn addressed(record: &[u8]) -> Option<(String, Option<Vec<u8>>, Value)> {
    let Ok(output::Record::Output(_, addressed)) = output::decode(record) else {
        return None;
    };
    let value = serde_json::from_slice(addressed.payload).ok()?;
    let key = addressed.key.map(<[u8]>::to_vec);
    Some((addressed.name.to_owned(), key, value))
}

fn text(value: &Value, field: &str) -> Option<String> {
    value.get(field)?.as_str().map(str::to_owned)
}

/// Admission's decision about the request at `request`, if `record` is it.
/// Only the first decision that names a request is its own: those after it
/// are for its items.
fn decision(record: &[u8], request: u64) -> Option<Decided> {
    let (name, _, value) = addressed(record)?;
    if name != DECISIONS || value.get("format")?.as_u64()? != 1 {
        return None;
    }
    if value.get("request")?.as_u64()? != request {
        return None;
    }
    match value.get("outcome")?.as_str()? {
        "granted" => Some(Decided::Granted),
        "rejected" => Some(Decided::Rejected {
            reason: text(&value, "reason").unwrap_or_default(),
            word: text(&value, "word"),
            detail: text(&value, "detail").unwrap_or_default(),
        }),
        // A workload's own decision can't be about a typed request.
        _ => None,
    }
}

/// The controller's answer keyed `key`, if `record` is it.
fn answer(record: &[u8], key: &str) -> Option<Answer> {
    let (name, at, value) = addressed(record)?;
    if name != ANSWERS || at.as_deref() != Some(key.as_bytes()) {
        return None;
    }
    if value.get("format")?.as_u64()? != 1 {
        return None;
    }
    Some(Answer {
        at: 0,
        outcome: text(&value, "outcome")?,
        word: text(&value, "word"),
        reason: text(&value, "reason"),
        json: value,
    })
}

/// The request as `--json` shows it beside what came of it.
pub fn json_of(request: &Request) -> Value {
    let mut value = json!({"type": request.kind, "key": request.key, "body": request.body});
    if let (Some(seen), Some(fields)) = (request.seen, value.as_object_mut()) {
        fields.insert("if".to_owned(), seen.into());
    }
    value
}

#[cfg(test)]
mod tests;
