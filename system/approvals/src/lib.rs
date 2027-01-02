//! `approvals` (docs/components/models-and-people.md, #552 Pieces 1 & 2):
//! asks a person a question with options, waits as long as it takes, checks
//! their answer against the exact SHA-256 digest of what they saw, enforces
//! authorization and expiry, and maintains an immutable audit trail.
//!
//! Pure, deterministic state machine with zero I/O or wall-clock reads, so
//! every replay produces the exact same decisions and snapshots survive
//! restarts across every machine in the cluster (P1–P4).

#![deny(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

/// Call `what` for asking a person a question.
pub const ASK_WHAT: &str = "getfelix:approvals/ask@1";
/// Call `what` for answering an open question.
pub const SAY_WHAT: &str = "getfelix:approvals/say@1";
/// Call `what` for taking an open question back.
pub const WITHDRAW_WHAT: &str = "getfelix:approvals/withdraw@1";
/// View name holding open questions (`<workload>/waiting/<n>`).
pub const WAITING_VIEW: &str = "waiting";
/// Output stream name for answered/expired questions (`said`).
pub const SAID_OUTPUT: &str = "said";

const MAX_OPTIONS: usize = 16;
const MAX_FACTS: usize = 64;
const MAX_TITLE_BYTES: usize = 512;
const MAX_TEXT_BYTES: usize = 4_096;
const MAX_OPEN: usize = 4_096;
const MAX_AUDIT: usize = 10_000;

/// One selectable option on a question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionChoice {
    pub id: String,
    pub label: String,
}

/// Body of `getfelix:approvals/ask@1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AskRequest {
    pub title: String,
    pub facts: Vec<(String, String)>,
    pub options: Vec<OptionChoice>,
    /// Option id for which explanation text is requested/required.
    pub ask_for_text: Option<String>,
    /// Principal the question is about; may not self-approve unless policy allows.
    pub for_person: Option<String>,
    /// Optional deadline in microseconds since UNIX epoch.
    pub until: Option<u64>,
    /// Option id emitted when `until` passes with no answer (`by` is `None`).
    pub then: Option<String>,
}

impl AskRequest {
    pub fn decode(value: &Value) -> Result<AskRequest, AskError> {
        let Some(obj) = value.as_object() else {
            return Err(AskError::Invalid("body must be a JSON object".into()));
        };
        let title = obj
            .get("title")
            .and_then(Value::as_str)
            .ok_or_else(|| AskError::Invalid("missing \"title\"".into()))?
            .to_owned();
        let mut facts = Vec::new();
        if let Some(arr) = obj.get("facts") {
            let Some(rows) = arr.as_array() else {
                return Err(AskError::Invalid("\"facts\" must be an array".into()));
            };
            for row in rows {
                let Some(pair) = row.as_array() else {
                    return Err(AskError::Invalid("each fact must be [label, value]".into()));
                };
                let [k, v] = pair.as_slice() else {
                    return Err(AskError::Invalid("each fact must be [label, value]".into()));
                };
                let (Some(k), Some(v)) = (k.as_str(), v.as_str()) else {
                    return Err(AskError::Invalid(
                        "fact label and value must be strings".into(),
                    ));
                };
                facts.push((k.to_owned(), v.to_owned()));
            }
        }
        let Some(opt_arr) = obj.get("options").and_then(Value::as_array) else {
            return Err(AskError::Invalid("missing \"options\" array".into()));
        };
        let mut options = Vec::with_capacity(opt_arr.len());
        for opt in opt_arr {
            let Some(o) = opt.as_object() else {
                return Err(AskError::Invalid("each option must be an object".into()));
            };
            let id = o
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| AskError::Invalid("option missing \"id\"".into()))?
                .to_owned();
            let label = o
                .get("label")
                .and_then(Value::as_str)
                .ok_or_else(|| AskError::Invalid("option missing \"label\"".into()))?
                .to_owned();
            options.push(OptionChoice { id, label });
        }
        let ask_for_text = match obj.get("ask_for_text") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
            Some(Value::String(_)) => None,
            _ => {
                return Err(AskError::Invalid(
                    "\"ask_for_text\" must be a string or null".into(),
                ));
            }
        };
        let for_person = match obj.get("for") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
            Some(Value::String(_)) => None,
            _ => return Err(AskError::Invalid("\"for\" must be a string or null".into())),
        };
        let until = match obj.get("until") {
            None | Some(Value::Null) => None,
            Some(v) => Some(v.as_u64().ok_or_else(|| {
                AskError::Invalid("\"until\" must be an integer timestamp".into())
            })?),
        };
        let then = match obj.get("then") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
            Some(Value::String(_)) => None,
            _ => {
                return Err(AskError::Invalid(
                    "\"then\" must be a string or null".into(),
                ));
            }
        };
        Ok(AskRequest {
            title,
            facts,
            options,
            ask_for_text,
            for_person,
            until,
            then,
        })
    }

    pub fn encode(&self) -> Value {
        let facts: Vec<Value> = self.facts.iter().map(|(k, v)| json!([k, v])).collect();
        let options: Vec<Value> = self
            .options
            .iter()
            .map(|o| json!({"id": o.id, "label": o.label}))
            .collect();
        let mut map = Map::new();
        map.insert("title".to_owned(), json!(self.title));
        map.insert("facts".to_owned(), Value::Array(facts));
        map.insert("options".to_owned(), Value::Array(options));
        if let Some(t) = &self.ask_for_text {
            map.insert("ask_for_text".to_owned(), json!(t));
        }
        if let Some(f) = &self.for_person {
            map.insert("for".to_owned(), json!(f));
        }
        if let Some(u) = self.until {
            map.insert("until".to_owned(), json!(u));
        }
        if let Some(th) = &self.then {
            map.insert("then".to_owned(), json!(th));
        }
        Value::Object(map)
    }

    /// Computes the canonical SHA-256 digest (`sha256:<hex>`) of the question
    /// content as shown to the person (P3).
    pub fn canonical_digest(&self) -> String {
        // Fixed field-order JSON array guarantees deterministic bytes independent
        // of map key ordering or optional field omission.
        let facts: Vec<Value> = self.facts.iter().map(|(k, v)| json!([k, v])).collect();
        let options: Vec<Value> = self
            .options
            .iter()
            .map(|o| json!([o.id, o.label]))
            .collect();
        let canonical = json!([
            1,
            self.title,
            facts,
            options,
            self.ask_for_text,
            self.for_person,
            self.until,
            self.then,
        ]);
        let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
        sha256_hex(&bytes)
    }
}

/// Computes `sha256:<64-lowercase-hex>`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Body of `getfelix:approvals/say@1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SayRequest {
    pub n: u64,
    pub said: String,
    pub text: String,
    /// `sha256:...` digest of the question as the person saw it (P3).
    pub question: String,
}

impl SayRequest {
    pub fn decode(value: &Value) -> Result<SayRequest, String> {
        let Some(obj) = value.as_object() else {
            return Err("say body must be a JSON object".into());
        };
        let n = obj
            .get("n")
            .and_then(Value::as_u64)
            .filter(|&n| n > 0)
            .ok_or_else(|| "missing positive question number \"n\"".to_owned())?;
        let said = obj
            .get("said")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "missing option id \"said\"".to_owned())?
            .to_owned();
        let text = obj
            .get("text")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let question = obj
            .get("question")
            .and_then(Value::as_str)
            .filter(|s| s.starts_with("sha256:"))
            .ok_or_else(|| "missing \"question\" digest (sha256:...)".to_owned())?
            .to_owned();
        Ok(SayRequest {
            n,
            said,
            text,
            question,
        })
    }

    pub fn encode(&self) -> Value {
        json!({
            "n": self.n,
            "said": self.said,
            "text": self.text,
            "question": self.question,
        })
    }
}

/// Encodes a framed felixd call record (`4-byte BE head len || head JSON || body JSON`)
/// compatible with `by_call::Given::record`.
pub fn encode_call_record(
    call_id: &str,
    what: &str,
    key: Option<&str>,
    by: u64,
    body: &Value,
) -> Vec<u8> {
    let mut head = Map::new();
    head.insert("call".to_owned(), json!(1));
    head.insert("id".to_owned(), json!(call_id));
    head.insert("what".to_owned(), json!(what));
    if let Some(k) = key {
        head.insert("key".to_owned(), json!(k));
    }
    head.insert("by".to_owned(), json!(by));
    let head_bytes = serde_json::to_vec(&Value::Object(head)).unwrap_or_default();
    let body_bytes = serde_json::to_vec(body).unwrap_or_default();
    let len = u32::try_from(head_bytes.len())
        .unwrap_or(u32::MAX)
        .to_be_bytes();
    let mut out = Vec::with_capacity(
        4usize
            .saturating_add(head_bytes.len())
            .saturating_add(body_bytes.len()),
    );
    out.extend_from_slice(&len);
    out.extend_from_slice(&head_bytes);
    out.extend_from_slice(&body_bytes);
    out
}

/// An open question waiting for a person's answer (held in the `waiting` view).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    pub n: u64,
    pub caller: String,
    pub call_id: String,
    pub title: String,
    pub facts: Vec<(String, String)>,
    pub options: Vec<OptionChoice>,
    pub ask_for_text: Option<String>,
    pub for_person: Option<String>,
    pub until: Option<u64>,
    pub then: Option<String>,
    pub asked_at: u64,
    /// Canonical `sha256:...` digest of the question content (P3).
    pub digest: String,
}

impl Question {
    /// Recomputes the canonical digest from the question's fields.
    pub fn computed_digest(&self) -> String {
        AskRequest {
            title: self.title.clone(),
            facts: self.facts.clone(),
            options: self.options.clone(),
            ask_for_text: self.ask_for_text.clone(),
            for_person: self.for_person.clone(),
            until: self.until,
            then: self.then.clone(),
        }
        .canonical_digest()
    }

    /// Output key used on the `said` stream: `<caller>/<call_id>`.
    pub fn said_key(&self) -> String {
        format!("{}/{}", self.caller, self.call_id)
    }

    /// Encodes the question as JSON for the `waiting` view or snapshots.
    pub fn encode(&self) -> Value {
        let facts: Vec<Value> = self.facts.iter().map(|(k, v)| json!([k, v])).collect();
        let options: Vec<Value> = self
            .options
            .iter()
            .map(|o| json!({"id": o.id, "label": o.label}))
            .collect();
        json!({
            "n": self.n,
            "caller": self.caller,
            "call_id": self.call_id,
            "title": self.title,
            "facts": facts,
            "options": options,
            "ask_for_text": self.ask_for_text,
            "for": self.for_person,
            "until": self.until,
            "then": self.then,
            "asked_at": self.asked_at,
            "digest": self.digest,
        })
    }

    /// Decodes a [`Question`] from its view / snapshot JSON and verifies its
    /// digest matches the content.
    pub fn decode(value: &Value) -> Option<Question> {
        let obj = value.as_object()?;
        let ask = AskRequest::decode(value).ok()?;
        let n = obj.get("n")?.as_u64()?;
        let caller = obj.get("caller")?.as_str()?.to_owned();
        let call_id = obj.get("call_id")?.as_str()?.to_owned();
        let asked_at = obj.get("asked_at")?.as_u64()?;
        let computed = ask.canonical_digest();
        let digest = match obj.get("digest").and_then(Value::as_str) {
            Some(d) => {
                if d != computed {
                    return None;
                }
                d.to_owned()
            }
            None => computed,
        };
        Some(Question {
            n,
            caller,
            call_id,
            title: ask.title,
            facts: ask.facts,
            options: ask.options,
            ask_for_text: ask.ask_for_text,
            for_person: ask.for_person,
            until: ask.until,
            then: ask.then,
            asked_at,
            digest,
        })
    }
}

/// Output record written on the `said` stream when a question is answered or
/// expires.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Said {
    pub n: u64,
    pub caller: String,
    pub call_id: String,
    pub said: String,
    /// `Some(principal)` when answered by a person, `None` when expired (`then`).
    pub by: Option<String>,
    pub at: u64,
    pub text: String,
    /// Canonical `sha256:...` digest of the question (P3).
    pub question: String,
}

impl Said {
    pub fn output_key(&self) -> String {
        format!("{}/{}", self.caller, self.call_id)
    }

    pub fn encode(&self) -> Value {
        let mut map = Map::new();
        map.insert("n".to_owned(), json!(self.n));
        map.insert("said".to_owned(), json!(self.said));
        if let Some(by) = &self.by {
            map.insert("by".to_owned(), json!(by));
        }
        map.insert("at".to_owned(), json!(self.at));
        map.insert("text".to_owned(), json!(self.text));
        map.insert("question".to_owned(), json!(self.question));
        Value::Object(map)
    }
}

/// Who sent a `getfelix:approvals/say@1` call, as recorded by the platform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sender {
    /// A person who published directly to Felix: counts by principal name only,
    /// since groups are not on a direct broker record.
    DirectPerson(String),
    /// A person authenticated through the web gateway (`as` + `as_groups`).
    GatewayPerson {
        principal: String,
        groups: Vec<String>,
    },
    /// Another workload/program: ALWAYS refused, whatever the policy lists (P2).
    Program(String),
}

impl Sender {
    fn principal(&self) -> &str {
        match self {
            Sender::DirectPerson(p)
            | Sender::GatewayPerson { principal: p, .. }
            | Sender::Program(p) => p,
        }
    }
}

/// Who may answer questions for an app's `approvals` instance.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policy {
    pub people: BTreeSet<String>,
    pub groups: BTreeSet<String>,
    /// Whether the person named in `for` may answer their own question.
    pub allow_self: bool,
}

impl Policy {
    /// Parses a policy setting string such as:
    /// `p:okta|lena; p:okta|marco; group:finance-approvers; allow-self`
    pub fn parse(text: &str) -> Result<Policy, String> {
        let mut policy = Policy::default();
        for raw in text.split([';', ',']) {
            let part = raw.trim();
            if part.is_empty() {
                continue;
            }
            if part == "allow-self" {
                policy.allow_self = true;
            } else if let Some(group) = part.strip_prefix("group:") {
                if group.is_empty() {
                    return Err("empty group name after \"group:\"".into());
                }
                policy.groups.insert(group.to_owned());
            } else {
                policy.people.insert(part.to_owned());
            }
        }
        Ok(policy)
    }

    /// Checks whether `sender` is allowed to answer a question with `for_person` (P2).
    pub fn authorize(&self, sender: &Sender, for_person: Option<&str>) -> Result<String, SayError> {
        match sender {
            Sender::Program(_) => Err(SayError::ProgramMayNotAnswer),
            Sender::DirectPerson(principal) => {
                if !self.people.contains(principal) {
                    return Err(SayError::NotAuthorized);
                }
                if !self.allow_self && for_person == Some(principal.as_str()) {
                    return Err(SayError::SelfApprovalForbidden);
                }
                Ok(principal.clone())
            }
            Sender::GatewayPerson { principal, groups } => {
                let by_name = self.people.contains(principal);
                let by_group = groups.iter().any(|g| self.groups.contains(g));
                if !by_name && !by_group {
                    return Err(SayError::NotAuthorized);
                }
                if !self.allow_self && for_person == Some(principal.as_str()) {
                    return Err(SayError::SelfApprovalForbidden);
                }
                Ok(principal.clone())
            }
        }
    }
}

/// How a closed question ended (P1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CloseReason {
    Answered {
        by: String,
        said: String,
        text: String,
    },
    Expired {
        then: String,
    },
    Withdrawn {
        by_caller: String,
    },
}

/// Record of a question once closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosedQuestion {
    pub n: u64,
    pub caller: String,
    pub call_id: String,
    pub title: String,
    pub digest: String,
    pub closed_at: u64,
    pub reason: CloseReason,
}

/// Immutable audit trail entry recorded by [`Approvals`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    pub at: u64,
    pub n: u64,
    pub kind: String,
    pub actor: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AskError {
    Invalid(String),
    TooManyOpen,
}

impl fmt::Display for AskError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AskError::Invalid(why) => write!(f, "invalid question: {why}"),
            AskError::TooManyOpen => write!(f, "more than {MAX_OPEN} questions are already open"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SayError {
    UnknownQuestion(u64),
    AlreadyClosed {
        n: u64,
        closed_by: Option<String>,
        at: u64,
        said: Option<String>,
    },
    ProgramMayNotAnswer,
    NotAuthorized,
    SelfApprovalForbidden,
    DigestMismatch {
        expected: String,
        got: String,
    },
    InvalidOption(String),
    TextRequired(String),
    TextTooLong,
}

impl fmt::Display for SayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SayError::UnknownQuestion(n) => write!(f, "no question #{n}"),
            SayError::AlreadyClosed {
                n,
                closed_by: Some(by),
                said: Some(said),
                ..
            } => write!(f, "question #{n} was already answered ({said:?}) by {by}"),
            SayError::AlreadyClosed {
                n,
                closed_by: None,
                said: Some(said),
                ..
            } => write!(f, "question #{n} already expired ({said:?})"),
            SayError::AlreadyClosed { n, .. } => write!(f, "question #{n} is already closed"),
            SayError::ProgramMayNotAnswer => {
                f.write_str("a program may never answer an approval question")
            }
            SayError::NotAuthorized => f.write_str("you are not allowed to answer this question"),
            SayError::SelfApprovalForbidden => {
                f.write_str("you may not answer a question that is about you")
            }
            SayError::DigestMismatch { expected, got } => write!(
                f,
                "question digest mismatch: you saw {got}, current question is {expected}"
            ),
            SayError::InvalidOption(opt) => write!(f, "{opt:?} is not an option on this question"),
            SayError::TextRequired(opt) => {
                write!(f, "choosing {opt:?} requires an explanation text")
            }
            SayError::TextTooLong => write!(f, "explanation text exceeds {MAX_TEXT_BYTES} bytes"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WithdrawError {
    UnknownQuestion(u64),
    AlreadyClosed(u64),
    NotAsker,
}

impl fmt::Display for WithdrawError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WithdrawError::UnknownQuestion(n) => write!(f, "no question #{n}"),
            WithdrawError::AlreadyClosed(n) => write!(f, "question #{n} is already closed"),
            WithdrawError::NotAsker => {
                f.write_str("only the program that asked the question may withdraw it")
            }
        }
    }
}

/// Pure, deterministic `approvals` state machine.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Approvals {
    next_n: u64,
    open: BTreeMap<u64, Question>,
    closed: BTreeMap<u64, ClosedQuestion>,
    audit: Vec<AuditEvent>,
}

impl Approvals {
    pub fn new() -> Approvals {
        Approvals {
            next_n: 1,
            open: BTreeMap::new(),
            closed: BTreeMap::new(),
            audit: Vec::new(),
        }
    }

    /// Registers a new question and returns it with its assigned number and
    /// canonical `sha256:...` digest.
    pub fn ask(
        &mut self,
        caller: &str,
        call_id: &str,
        req: AskRequest,
        now: u64,
    ) -> Result<Question, AskError> {
        if self.open.len() >= MAX_OPEN {
            return Err(AskError::TooManyOpen);
        }
        validate_ask(&req)?;
        if self.next_n == 0 {
            self.next_n = 1;
        }
        let n = self.next_n;
        self.next_n = self.next_n.saturating_add(1);
        let digest = req.canonical_digest();
        let question = Question {
            n,
            caller: caller.to_owned(),
            call_id: call_id.to_owned(),
            title: req.title,
            facts: req.facts,
            options: req.options,
            ask_for_text: req.ask_for_text,
            for_person: req.for_person,
            until: req.until,
            then: req.then,
            asked_at: now,
            digest,
        };
        self.open.insert(n, question.clone());
        self.record_audit(
            now,
            n,
            "asked",
            caller,
            format!("title={:?} digest={}", question.title, question.digest),
        );
        Ok(question)
    }

    /// Processes a person's answer (`getfelix:approvals/say@1`), enforcing
    /// P1 (closed once), P2 (person-only authorization & self-approval guard),
    /// and P3 (SHA-256 digest match against what the person saw).
    pub fn say(
        &mut self,
        policy: &Policy,
        sender: &Sender,
        req: SayRequest,
        now: u64,
    ) -> Result<Said, SayError> {
        let n = req.n;
        if let Some(closed) = self.closed.get(&n) {
            let at = closed.closed_at;
            let (closed_by, said) = match &closed.reason {
                CloseReason::Answered { by, said, .. } => (Some(by.clone()), Some(said.clone())),
                CloseReason::Expired { then } => (None, Some(then.clone())),
                CloseReason::Withdrawn { by_caller } => (Some(by_caller.clone()), None),
            };
            self.record_audit(
                now,
                n,
                "refused",
                sender.principal(),
                "already_closed".to_owned(),
            );
            return Err(SayError::AlreadyClosed {
                n,
                closed_by,
                at,
                said,
            });
        }
        let Some(question) = self.open.get(&n).cloned() else {
            return Err(SayError::UnknownQuestion(n));
        };

        // P2: programs may never answer, and person must be authorized.
        let by = match policy.authorize(sender, question.for_person.as_deref()) {
            Ok(by) => by,
            Err(err) => {
                self.record_audit(now, n, "refused", sender.principal(), err.to_string());
                return Err(err);
            }
        };

        // P3: answer must match the exact canonical digest of the question seen.
        if req.question != question.digest {
            let err = SayError::DigestMismatch {
                expected: question.digest.clone(),
                got: req.question,
            };
            self.record_audit(now, n, "refused", &by, err.to_string());
            return Err(err);
        }

        // Option must exist on the question.
        if !question.options.iter().any(|o| o.id == req.said) {
            let err = SayError::InvalidOption(req.said);
            self.record_audit(now, n, "refused", &by, err.to_string());
            return Err(err);
        }
        if req.text.len() > MAX_TEXT_BYTES {
            self.record_audit(now, n, "refused", &by, "text_too_long".to_owned());
            return Err(SayError::TextTooLong);
        }
        if question.ask_for_text.as_deref() == Some(req.said.as_str()) && req.text.trim().is_empty()
        {
            let err = SayError::TextRequired(req.said);
            self.record_audit(now, n, "refused", &by, err.to_string());
            return Err(err);
        }

        // P1: close the question permanently.
        self.open.remove(&n);
        let closed = ClosedQuestion {
            n,
            caller: question.caller.clone(),
            call_id: question.call_id.clone(),
            title: question.title,
            digest: question.digest.clone(),
            closed_at: now,
            reason: CloseReason::Answered {
                by: by.clone(),
                said: req.said.clone(),
                text: req.text.clone(),
            },
        };
        self.closed.insert(n, closed);
        self.record_audit(
            now,
            n,
            "answered",
            &by,
            format!("said={:?} digest={}", req.said, question.digest),
        );

        Ok(Said {
            n,
            caller: question.caller,
            call_id: question.call_id,
            said: req.said,
            by: Some(by),
            at: now,
            text: req.text,
            question: question.digest,
        })
    }

    /// Withdraws an open question (`getfelix:approvals/withdraw@1`). Only the
    /// program that asked it may withdraw it (P1).
    pub fn withdraw(
        &mut self,
        caller: &str,
        n: u64,
        now: u64,
    ) -> Result<ClosedQuestion, WithdrawError> {
        if self.closed.contains_key(&n) {
            return Err(WithdrawError::AlreadyClosed(n));
        }
        let Some(question) = self.open.get(&n) else {
            return Err(WithdrawError::UnknownQuestion(n));
        };
        if question.caller != caller {
            self.record_audit(now, n, "refused", caller, "withdraw_not_asker".to_owned());
            return Err(WithdrawError::NotAsker);
        }
        let Some(question) = self.open.remove(&n) else {
            return Err(WithdrawError::UnknownQuestion(n));
        };
        let closed = ClosedQuestion {
            n,
            caller: question.caller,
            call_id: question.call_id,
            title: question.title,
            digest: question.digest,
            closed_at: now,
            reason: CloseReason::Withdrawn {
                by_caller: caller.to_owned(),
            },
        };
        self.closed.insert(n, closed.clone());
        self.record_audit(now, n, "withdrawn", caller, "withdrawn by asker".to_owned());
        Ok(closed)
    }

    /// Alarm handler: closes all open questions whose `until` timestamp has
    /// arrived (`until <= now`), emitting their `then` option with `by: None`.
    pub fn tick(&mut self, now: u64) -> Vec<Said> {
        let expired_ids: Vec<u64> = self
            .open
            .iter()
            .filter_map(|(&n, q)| q.until.filter(|&u| u <= now).map(|_| n))
            .collect();
        let mut emitted = Vec::with_capacity(expired_ids.len());
        for n in expired_ids {
            let Some(question) = self.open.remove(&n) else {
                continue;
            };
            let then = question
                .then
                .clone()
                .or_else(|| question.options.last().map(|o| o.id.clone()))
                .unwrap_or_else(|| "expired".to_owned());
            let closed = ClosedQuestion {
                n,
                caller: question.caller.clone(),
                call_id: question.call_id.clone(),
                title: question.title,
                digest: question.digest.clone(),
                closed_at: now,
                reason: CloseReason::Expired { then: then.clone() },
            };
            self.closed.insert(n, closed);
            self.record_audit(now, n, "expired", "alarm", format!("then={then:?}"));
            emitted.push(Said {
                n,
                caller: question.caller,
                call_id: question.call_id,
                said: then,
                by: None,
                at: now,
                text: String::new(),
                question: question.digest,
            });
        }
        emitted
    }

    /// Earliest expiry timestamp among open questions, for arming the alarm.
    pub fn next_alarm(&self) -> Option<u64> {
        self.open.values().filter_map(|q| q.until).min()
    }

    /// All currently waiting questions, ordered by question number.
    pub fn waiting(&self) -> Vec<&Question> {
        self.open.values().collect()
    }

    /// Looks up one open question by number.
    pub fn get_waiting(&self, n: u64) -> Option<&Question> {
        self.open.get(&n)
    }

    /// Looks up a closed question by number.
    pub fn get_closed(&self, n: u64) -> Option<&ClosedQuestion> {
        self.closed.get(&n)
    }

    /// All closed questions, newest first.
    pub fn closed_list(&self) -> Vec<&ClosedQuestion> {
        self.closed.values().rev().collect()
    }

    /// Immutable audit trail of all actions and refused attempts.
    pub fn audit_trail(&self) -> &[AuditEvent] {
        &self.audit
    }

    fn record_audit(&mut self, at: u64, n: u64, kind: &str, actor: &str, detail: String) {
        if self.audit.len() >= MAX_AUDIT {
            self.audit.remove(0);
        }
        self.audit.push(AuditEvent {
            at,
            n,
            kind: kind.to_owned(),
            actor: actor.to_owned(),
            detail,
        });
    }

    /// Serializes full state for snapshots (P4).
    pub fn state(&self) -> Value {
        let open: Vec<Value> = self.open.values().map(Question::encode).collect();
        let closed: Vec<Value> = self
            .closed
            .values()
            .map(|c| {
                let reason = match &c.reason {
                    CloseReason::Answered { by, said, text } => {
                        json!({"kind": "answered", "by": by, "said": said, "text": text})
                    }
                    CloseReason::Expired { then } => json!({"kind": "expired", "then": then}),
                    CloseReason::Withdrawn { by_caller } => {
                        json!({"kind": "withdrawn", "by_caller": by_caller})
                    }
                };
                json!({
                    "n": c.n,
                    "caller": c.caller,
                    "call_id": c.call_id,
                    "title": c.title,
                    "digest": c.digest,
                    "closed_at": c.closed_at,
                    "reason": reason,
                })
            })
            .collect();
        let audit: Vec<Value> = self
            .audit
            .iter()
            .map(|a| json!([a.at, a.n, a.kind, a.actor, a.detail]))
            .collect();
        json!({
            "format": 1,
            "next_n": self.next_n,
            "open": open,
            "closed": closed,
            "audit": audit,
        })
    }

    /// Restores full state from [`Approvals::state`] (P4).
    pub fn restore(state: &Value) -> Option<Approvals> {
        if state.get("format")?.as_u64()? != 1 {
            return None;
        }
        let next_n = state.get("next_n")?.as_u64()?;
        let mut open = BTreeMap::new();
        for item in state.get("open")?.as_array()? {
            let q = Question::decode(item)?;
            if open.insert(q.n, q).is_some() {
                return None;
            }
        }
        let mut closed = BTreeMap::new();
        for item in state.get("closed")?.as_array()? {
            let n = item.get("n")?.as_u64()?;
            let reason_obj = item.get("reason")?.as_object()?;
            let reason = match reason_obj.get("kind")?.as_str()? {
                "answered" => CloseReason::Answered {
                    by: reason_obj.get("by")?.as_str()?.to_owned(),
                    said: reason_obj.get("said")?.as_str()?.to_owned(),
                    text: reason_obj.get("text")?.as_str()?.to_owned(),
                },
                "expired" => CloseReason::Expired {
                    then: reason_obj.get("then")?.as_str()?.to_owned(),
                },
                "withdrawn" => CloseReason::Withdrawn {
                    by_caller: reason_obj.get("by_caller")?.as_str()?.to_owned(),
                },
                _ => return None,
            };
            let entry = ClosedQuestion {
                n,
                caller: item.get("caller")?.as_str()?.to_owned(),
                call_id: item.get("call_id")?.as_str()?.to_owned(),
                title: item.get("title")?.as_str()?.to_owned(),
                digest: item.get("digest")?.as_str()?.to_owned(),
                closed_at: item.get("closed_at")?.as_u64()?,
                reason,
            };
            if open.contains_key(&n) || closed.insert(n, entry).is_some() {
                return None;
            }
        }
        let mut audit = Vec::new();
        for item in state.get("audit")?.as_array()? {
            let [at, n, kind, actor, detail] = item.as_array()?.as_slice() else {
                return None;
            };
            audit.push(AuditEvent {
                at: at.as_u64()?,
                n: n.as_u64()?,
                kind: kind.as_str()?.to_owned(),
                actor: actor.as_str()?.to_owned(),
                detail: detail.as_str()?.to_owned(),
            });
        }
        Some(Approvals {
            next_n,
            open,
            closed,
            audit,
        })
    }
}

fn validate_ask(req: &AskRequest) -> Result<(), AskError> {
    if req.title.trim().is_empty() || req.title.len() > MAX_TITLE_BYTES {
        return Err(AskError::Invalid(format!(
            "title must be 1 to {MAX_TITLE_BYTES} bytes"
        )));
    }
    if req.facts.len() > MAX_FACTS {
        return Err(AskError::Invalid(format!("at most {MAX_FACTS} facts")));
    }
    if req.options.is_empty() || req.options.len() > MAX_OPTIONS {
        return Err(AskError::Invalid(format!(
            "must have 1 to {MAX_OPTIONS} options"
        )));
    }
    let mut ids = BTreeSet::new();
    for opt in &req.options {
        if opt.id.is_empty()
            || opt.id.len() > 64
            || !opt
                .id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return Err(AskError::Invalid(format!(
                "option id {:?} must be 1..=64 lowercase ASCII, digits, '-' or '_'",
                opt.id
            )));
        }
        if opt.label.trim().is_empty() {
            return Err(AskError::Invalid(format!(
                "option {:?} has an empty label",
                opt.id
            )));
        }
        if !ids.insert(opt.id.as_str()) {
            return Err(AskError::Invalid(format!(
                "duplicate option id {:?}",
                opt.id
            )));
        }
    }
    if let Some(ask_text) = &req.ask_for_text
        && !ids.contains(ask_text.as_str())
    {
        return Err(AskError::Invalid(format!(
            "ask_for_text {ask_text:?} is not one of the options"
        )));
    }
    match (req.until, &req.then) {
        (Some(_), Some(then)) => {
            if !ids.contains(then.as_str()) {
                return Err(AskError::Invalid(format!(
                    "then {then:?} is not one of the options"
                )));
            }
        }
        (Some(_), None) => {
            return Err(AskError::Invalid(
                "a question with \"until\" must name a \"then\" option".into(),
            ));
        }
        (None, Some(_)) => {
            return Err(AskError::Invalid(
                "\"then\" requires an \"until\" deadline".into(),
            ));
        }
        (None, None) => {}
    }
    Ok(())
}
