//! Requests and decisions (names.md, "Requests" and "Decisions").

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::Policy;
use crate::path::{BUILT_IN, Path, USERS, principal_of, segment_of};
use crate::target::Target;
use crate::tree::{Entry, MAX_ENTRY, MAX_NAMES, MAX_VIEW, ROOT_VIEW, Tree, entry_key, own_view};

/// The largest request read, in bytes (N8). A longer one is `unreadable`
/// without being parsed.
pub const MAX_REQUEST: usize = 4_096;

/// The stream requests are published on, in the system namespace.
pub const REQUESTS: &str = "sys.names.in";

/// The output every request gets.
pub const DECISION: &str = "decision";
/// The output an accepted request gets too.
pub const ENTRY: &str = "entry";

/// The request format this program reads.
const REQUEST_FORMAT: u32 = 1;
/// The decision format this program writes.
const DECISION_FORMAT: u32 = 1;

/// A request on `sys.names.in`. The requester is not in it: it is the
/// record's publisher, as the broker recorded it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    format: u32,
    op: Op,
    view: View,
    path: String,
    /// Read as any JSON so that a target of the wrong form is `bad_target`,
    /// not `unreadable`.
    #[serde(default)]
    target: Option<Value>,
}

/// What a request asks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Op {
    Bind,
    Unbind,
}

/// Which view a request changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum View {
    /// The requester's own view.
    Own,
    /// The root view, which every principal sees.
    Root,
}

/// The program's answer to one request, the payload of its `decision`
/// output, in the shape of admission's decisions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    pub format: u32,
    /// The `sys.names.in` offset of the request it answers.
    pub request: u64,
    /// Who published the request, as the broker recorded it. Absent when it
    /// recorded none, which is rejected as [`Reason::NoRequester`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requester: Option<String>,
    #[serde(flatten)]
    pub outcome: Outcome,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "lowercase")]
pub enum Outcome {
    Accepted,
    Rejected {
        reason: Reason,
        /// For people. Programs compare `reason`.
        detail: String,
    },
}

/// Why a request was rejected. The list is names.md's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// Not JSON of the request's form, of another format, or over 4 KiB.
    Unreadable,
    /// The broker recorded no publisher, or an empty one.
    NoRequester,
    /// The path is not a name's path, or its `/u/` segment does not decode,
    /// or the requester has no view of its own.
    BadPath,
    /// The target is missing or not of its form, or an unbind names one.
    BadTarget,
    /// A path under a built-in top-level segment (N1).
    BuiltIn,
    /// `/u/<p>/...` from anyone but `p`, or in the root view (N3).
    NotYours,
    /// The root view from anyone but an operator (N2).
    NotOperator,
    /// An unbind of a path not bound in that view.
    NotBound,
    /// Past a view's or the tree's names, or an entry over 1 KiB (N8).
    OverLimit,
}

impl Reason {
    /// The reason as a decision names it, such as `built_in`.
    pub fn word(self) -> &'static str {
        match self {
            Reason::Unreadable => "unreadable",
            Reason::NoRequester => "no_requester",
            Reason::BadPath => "bad_path",
            Reason::BadTarget => "bad_target",
            Reason::BuiltIn => "built_in",
            Reason::NotYours => "not_yours",
            Reason::NotOperator => "not_operator",
            Reason::NotBound => "not_bound",
            Reason::OverLimit => "over_limit",
        }
    }
}

/// A request as a client writes it, before it is published (names.md,
/// "Requests"). The requester is not in it: the broker records who
/// publishes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ask {
    pub op: Op,
    pub view: View,
    pub path: String,
    /// A bind's target; an unbind has none.
    pub target: Option<Target>,
}

/// A request's bytes, in names.md's field order.
#[derive(Serialize)]
struct Wire<'a> {
    format: u32,
    op: Op,
    view: View,
    path: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<&'a Target>,
}

impl Ask {
    /// A request to bind `path` to `target` in `view`.
    pub fn bind(view: View, path: &str, target: Target) -> Ask {
        Ask {
            op: Op::Bind,
            view,
            path: path.to_owned(),
            target: Some(target),
        }
    }

    /// A request to unbind `path` in `view`.
    pub fn unbind(view: View, path: &str) -> Ask {
        Ask {
            op: Op::Unbind,
            view,
            path: path.to_owned(),
            target: None,
        }
    }

    /// The checks of the program's that need neither the requester nor the
    /// tree, in its order: `bad_path`, `built_in`, `not_yours` for `/u/` in
    /// the root view, and `bad_target`. A request this refuses is rejected
    /// by the program whoever publishes it, so a client refuses it before
    /// publishing. The program may name an earlier reason that depends on
    /// the requester (`no_requester`; `bad_path` for an own view from a
    /// principal with no segment; another's `/u/`; `not_operator`), and
    /// decides the rest (`not_bound`, `over_limit`) from the tree.
    pub fn check(&self) -> Result<(), (Reason, String)> {
        let path = Path::parse(&self.path).map_err(|e| (Reason::BadPath, e))?;
        let top = path.top();
        let owner = if top == USERS {
            Some(users_owner(&path)?)
        } else {
            None
        };
        built_in(top)?;
        if let Some(owner) = owner
            && matches!(self.view, View::Root)
        {
            return Err(root_users(owner));
        }
        target_for(self.op, self.target.as_ref()).map(|_| ())
    }

    /// The request's bytes, as `sys.names.in` takes them: names.md's JSON,
    /// with no space, in its field order.
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        serde_json::to_vec(&Wire {
            format: REQUEST_FORMAT,
            op: self.op,
            view: self.view,
            path: &self.path,
            target: self.target.as_ref(),
        })
        .map_err(|e| format!("the request does not encode: {e}"))
    }
}

/// One output of a step: its name, key and payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Emitted {
    pub name: &'static str,
    pub key: Vec<u8>,
    pub payload: Vec<u8>,
}

/// What an accepted request changes.
enum Change {
    Bind {
        key: String,
        entry: Entry,
        payload: Vec<u8>,
    },
    Unbind {
        key: String,
    },
}

type Rejection = (Reason, String);

const NO_TARGET: &str = "an unbind names no target";
const A_TARGET: &str = "a bind names a target";

/// Decides the request at `offset` on `sys.names.in`, published by
/// `publisher` with `payload`, and applies it to `tree` if accepted. Returns
/// the step's outputs: the `decision`, keyed by `offset` in decimal, and for
/// an accepted request the `entry` after it (N5).
pub fn decide(
    policy: &Policy,
    tree: &mut Tree,
    offset: u64,
    publisher: Option<&str>,
    payload: &[u8],
) -> Vec<Emitted> {
    let requester = publisher.filter(|p| !p.is_empty());
    let judged = judge(policy, tree, requester, offset, payload);
    let (outcome, entry) = match judged {
        Ok(Change::Bind {
            key,
            entry,
            payload,
        }) => {
            let emitted = Emitted {
                name: ENTRY,
                key: key.clone().into_bytes(),
                payload,
            };
            tree.bind(key, entry);
            (Outcome::Accepted, Some(emitted))
        }
        Ok(Change::Unbind { key }) => {
            tree.unbind(&key);
            let emitted = Emitted {
                name: ENTRY,
                key: key.into_bytes(),
                payload: Vec::new(),
            };
            (Outcome::Accepted, Some(emitted))
        }
        Err((reason, detail)) => (Outcome::Rejected { reason, detail }, None),
    };
    let decision = Decision {
        format: DECISION_FORMAT,
        request: offset,
        requester: requester.map(str::to_owned),
        outcome,
    };
    let mut outputs = vec![Emitted {
        name: DECISION,
        key: offset.to_string().into_bytes(),
        payload: encode_decision(&decision),
    }];
    outputs.extend(entry);
    outputs
}

/// A decision's payload. Serializing one cannot fail (its fields are
/// strings, numbers and a tag); should it, the request is still answered.
fn encode_decision(decision: &Decision) -> Vec<u8> {
    serde_json::to_vec(decision).unwrap_or_else(|e| {
        format!(
            r#"{{"format":{DECISION_FORMAT},"request":{},"outcome":"rejected","reason":"unreadable","detail":{}}}"#,
            decision.request,
            Value::String(format!("the decision does not encode: {e}"))
        )
        .into_bytes()
    })
}

fn judge(
    policy: &Policy,
    tree: &Tree,
    requester: Option<&str>,
    offset: u64,
    payload: &[u8],
) -> Result<Change, Rejection> {
    if payload.len() > MAX_REQUEST {
        return Err((
            Reason::Unreadable,
            format!(
                "a request is at most {MAX_REQUEST} bytes, not {}",
                payload.len()
            ),
        ));
    }
    let request: Request = serde_json::from_slice(payload).map_err(|e| {
        (
            Reason::Unreadable,
            format!("the request does not decode: {e}"),
        )
    })?;
    if request.format != REQUEST_FORMAT {
        return Err((
            Reason::Unreadable,
            format!(
                "the request is of format {}, and this program reads {REQUEST_FORMAT}",
                request.format
            ),
        ));
    }
    let Some(requester) = requester else {
        return Err((
            Reason::NoRequester,
            "the broker recorded no publisher for the request".to_owned(),
        ));
    };
    let path = Path::parse(&request.path).map_err(|e| (Reason::BadPath, e))?;
    let view = view_key(request.view, requester)?;
    let top = path.top();
    let owner = if top == USERS {
        Some(users_owner(&path)?)
    } else {
        None
    };
    built_in(top)?;
    if let Some(owner) = owner {
        check_owner(owner, request.view, requester)?;
    } else if matches!(request.view, View::Root) && !policy.is_operator(requester) {
        return Err((
            Reason::NotOperator,
            "the root view takes binds from operators only".to_owned(),
        ));
    }
    let key = entry_key(&view, path.text);
    match request.op {
        Op::Unbind => {
            if request.target.is_some() {
                return Err((Reason::BadTarget, NO_TARGET.to_owned()));
            }
            if tree.get(&key).is_none() {
                return Err((
                    Reason::NotBound,
                    format!("{} is not bound in that view", path.text),
                ));
            }
            Ok(Change::Unbind { key })
        }
        Op::Bind => {
            let Some(value) = &request.target else {
                return Err((Reason::BadTarget, A_TARGET.to_owned()));
            };
            let target = Target::from_request(value).map_err(|e| (Reason::BadTarget, e))?;
            let entry = Entry {
                target,
                bound_by: requester.to_owned(),
                request: offset,
            };
            let payload = entry
                .encode()
                .map_err(|e| (Reason::BadTarget, format!("the entry does not encode: {e}")))?;
            let size = key.len().saturating_add(payload.len());
            if size > MAX_ENTRY {
                return Err((
                    Reason::OverLimit,
                    format!(
                        "an entry is at most {MAX_ENTRY} bytes with its key, and this one is {size}"
                    ),
                ));
            }
            if tree.get(&key).is_none() {
                if tree.view_len(&view) >= MAX_VIEW {
                    return Err((
                        Reason::OverLimit,
                        format!("a view holds at most {MAX_VIEW} names"),
                    ));
                }
                if tree.len() >= MAX_NAMES {
                    return Err((
                        Reason::OverLimit,
                        format!("the tree holds at most {MAX_NAMES} names"),
                    ));
                }
            }
            Ok(Change::Bind {
                key,
                entry,
                payload,
            })
        }
    }
}

/// The key prefix of the view a request names: `root`, or `u:` and the
/// requester written as a segment.
fn view_key(view: View, requester: &str) -> Result<String, Rejection> {
    match view {
        View::Root => Ok(ROOT_VIEW.to_owned()),
        View::Own => own_view(requester).ok_or_else(|| {
                (
                    Reason::BadPath,
                    "the requester, written as a segment, is not 1 to 64 bytes, so it has no view of its own"
                        .to_owned(),
                )
            }),
    }
}

/// The `<p>` of `/u/<p>/<name>...`, which must decode as a principal.
fn users_owner<'a>(path: &Path<'a>) -> Result<&'a str, Rejection> {
    let (Some(owner), Some(_)) = (path.segments.get(1), path.segments.get(2)) else {
        return Err((
            Reason::BadPath,
            "a name under /u/ is /u/<principal>/<name>".to_owned(),
        ));
    };
    if principal_of(owner).is_none() {
        return Err((
            Reason::BadPath,
            format!("{owner} does not decode as a principal written as a segment"),
        ));
    }
    Ok(owner)
}

/// A path under a built-in top-level segment is never bound (N1).
fn built_in(top: &str) -> Result<(), Rejection> {
    if BUILT_IN.contains(&top) {
        return Err((
            Reason::BuiltIn,
            format!("/{top} is computed, and no name is bound under it"),
        ));
    }
    Ok(())
}

/// A bind names exactly one target, checked for its form; an unbind names
/// none.
fn target_for(op: Op, target: Option<&Target>) -> Result<Option<&Target>, Rejection> {
    match (op, target) {
        (Op::Unbind, Some(_)) => Err((Reason::BadTarget, NO_TARGET.to_owned())),
        (Op::Unbind, None) => Ok(None),
        (Op::Bind, None) => Err((Reason::BadTarget, A_TARGET.to_owned())),
        (Op::Bind, Some(target)) => {
            target.check().map_err(|e| (Reason::BadTarget, e))?;
            Ok(Some(target))
        }
    }
}

fn root_users(owner: &str) -> Rejection {
    (
        Reason::NotYours,
        format!("/u/{owner}/ is bound only in its principal's own view"),
    )
}

/// `/u/<p>/...` is bound only by `p`, in its own view (N3).
fn check_owner(owner: &str, view: View, requester: &str) -> Result<(), Rejection> {
    if segment_of(requester).as_deref() != Some(owner) {
        return Err((
            Reason::NotYours,
            format!("/u/{owner}/ is bound only by the principal it names"),
        ));
    }
    if matches!(view, View::Root) {
        return Err(root_users(owner));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
