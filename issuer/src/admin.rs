//! Admin on the issuer's side (issuer.md, "Admin"): an operator's command,
//! on a connection whose client certificate is on the operator list.
//!
//! It serves the commands that keep the list itself (Operators, Remove
//! operator) and the ones that act on the registry alone: Revoke token,
//! Approve, Revoke node, Refuse serial and Store Raft token. Make token
//! answers `bad_request` until it is served.

use ninelives_join::der;
use ninelives_join::wire::admin::{Answer, Command, Outcome};
use ninelives_join::wire::{Message, Refusal};

use crate::entry::{Entry, OperatorChange};
use crate::join::{RETRY, Stop};
use crate::registry::{CommitError, Disk, Registry};
use crate::state::key_hash;

/// What happened, for the issuer's log line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Note {
    /// Answered, with the command's code, the operator's name and the
    /// outcome.
    Answered {
        /// The command's code on the wire.
        command: u8,
        /// Who sent it.
        operator: String,
        /// What came of it.
        outcome: Outcome,
    },
    /// Refused before any command ran, and why.
    Refused(Why),
}

/// Why an Admin was refused before its command ran.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// The client certificate does not read, or its key is not a listed
    /// operator's (or was removed): `token_refused`.
    Operator,
    /// A command this issuer does not serve yet: `bad_request`.
    NotServed,
    /// The registry could not be written: `retry`.
    Disk,
}

/// The refusal the wire carries for `why`.
#[must_use]
pub fn refusal(why: Why) -> Refusal {
    match why {
        Why::Operator => Refusal::TokenRefused,
        Why::NotServed => Refusal::BadRequest,
        Why::Disk => Refusal::Retry(RETRY),
    }
}

/// Answers `command` from the operator who presented `client`, at `now`
/// in milliseconds.
///
/// # Errors
///
/// The registry is poisoned: stop with exit 78.
pub fn admin<D: Disk>(
    registry: &mut Registry<D>,
    client: &[u8],
    command: &Command,
    now: u64,
) -> Result<(Message, Note), Stop> {
    let refused = |why| Ok((Message::Refused(refusal(why)), Note::Refused(why)));
    let Some((operator, expired)) = operator(registry, client, now) else {
        return refused(Why::Operator);
    };
    let outcome = if expired && !matches!(command, Command::Operators { .. }) {
        // A list that has run out still lets its operators send the next
        // one, and nothing else.
        Some(Outcome::Refused)
    } else {
        match run(registry, &operator, command, now)? {
            Run::Answer(outcome) => outcome,
            Run::NotServed => return refused(Why::NotServed),
        }
    };
    let Some(outcome) = outcome else {
        return refused(Why::Disk);
    };
    Ok((
        Message::AdminAnswer(Answer::bare(outcome)),
        Note::Answered {
            command: command.code(),
            operator,
            outcome,
        },
    ))
}

enum Run {
    /// The outcome, or `None` when the disk failed.
    Answer(Option<Outcome>),
    /// A command this issuer does not serve yet.
    NotServed,
}

/// Runs `command` for `operator`. Each command checks what it can before it
/// writes, so a missing token, node or serial answers `not found` and a
/// repeat of a revocation answers `done` with nothing written; anything
/// else the registry refuses answers `refused`.
fn run<D: Disk>(
    registry: &mut Registry<D>,
    operator: &str,
    command: &Command,
    now: u64,
) -> Result<Run, Stop> {
    let state = registry.state();
    let entry = match command {
        Command::Operators { list } => Entry::Operators {
            change: OperatorChange::List(list.clone()),
            operator: operator.to_owned(),
            time: now,
        },
        Command::RemoveOperator { name } => {
            let listed = state
                .operators()
                .and_then(|o| o.list.by_name(name).map(|_| !o.removed.contains(name)))
                .unwrap_or(false);
            if name == operator {
                return Ok(Run::Answer(Some(Outcome::Refused)));
            }
            if !listed {
                return Ok(Run::Answer(Some(Outcome::NotFound)));
            }
            Entry::Operators {
                change: OperatorChange::Removed(name.clone()),
                operator: operator.to_owned(),
                time: now,
            }
        }
        Command::RevokeToken { token } => match state.token(token) {
            None => return Ok(Run::Answer(Some(Outcome::NotFound))),
            Some(t) if t.revoked => return Ok(Run::Answer(Some(Outcome::Done))),
            Some(_) => Entry::TokenRevoked {
                token: *token,
                operator: operator.to_owned(),
                time: now,
            },
        },
        Command::Approve { token, fingerprint } => {
            if state.token(token).is_none() {
                return Ok(Run::Answer(Some(Outcome::NotFound)));
            }
            Entry::Approved {
                token: *token,
                fingerprint: *fingerprint,
                operator: operator.to_owned(),
                time: now,
            }
        }
        Command::RevokeNode { node } => match state.node(node) {
            None => return Ok(Run::Answer(Some(Outcome::NotFound))),
            Some(n) if n.revoked => return Ok(Run::Answer(Some(Outcome::Done))),
            Some(_) => Entry::NodeRevoked {
                node: node.clone(),
                operator: operator.to_owned(),
                time: now,
            },
        },
        Command::RefuseSerial { serial } => {
            if state.serial(serial).is_none() {
                return Ok(Run::Answer(Some(Outcome::NotFound)));
            }
            if state.refused(serial) {
                return Ok(Run::Answer(Some(Outcome::Done)));
            }
            Entry::SerialRefused {
                serial: *serial,
                operator: operator.to_owned(),
                time: now,
            }
        }
        Command::StoreRaftToken { node, ciphertext } => match state.node(node) {
            None => return Ok(Run::Answer(Some(Outcome::NotFound))),
            // Sealed to the node's current incarnation: the registry
            // refuses it unless that is an active core node's.
            Some(n) => Entry::RaftToken {
                node: node.clone(),
                incarnation: n.incarnation,
                ciphertext: ciphertext.clone(),
                operator: operator.to_owned(),
                time: now,
            },
        },
        Command::MakeToken { .. } => return Ok(Run::NotServed),
    };
    Ok(Run::Answer(commit(registry, &entry)?))
}

/// The operator `client` names, and whether the list has run out.
fn operator<D: Disk>(registry: &Registry<D>, client: &[u8], now: u64) -> Option<(String, bool)> {
    let cert = der::parse(client).ok()?;
    let operators = registry.state().operators()?;
    let name = operators.name(&key_hash(cert.spki))?;
    Some((name.to_owned(), operators.expired(now)))
}

/// Writes `entry`. `None` when the disk failed and the operator should
/// retry.
fn commit<D: Disk>(registry: &mut Registry<D>, entry: &Entry) -> Result<Option<Outcome>, Stop> {
    match registry.commit(entry) {
        Ok(()) => Ok(Some(Outcome::Done)),
        Err(CommitError::Refused(_) | CommitError::Unwritable(_)) => Ok(Some(Outcome::Refused)),
        Err(CommitError::Io(_)) => Ok(None),
        Err(CommitError::Poisoned) => Err(Stop::Registry),
    }
}

#[cfg(test)]
mod tests;
