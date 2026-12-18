//! Admin on the issuer's side (issuer.md, "Admin"): an operator's command,
//! on a connection whose client certificate is on the operator list.
//!
//! This part serves the two commands that keep the list itself: a new
//! signed list (Operators) and one name taken off it (Remove operator).
//! The token, approval and revocation commands answer `bad_request`
//! until they are served.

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
    let outcome = match command {
        // A list that has run out still lets its operators send the next
        // one, and nothing else.
        _ if expired && !matches!(command, Command::Operators { .. }) => Outcome::Refused,
        Command::Operators { list } => {
            let entry = Entry::Operators {
                change: OperatorChange::List(list.clone()),
                operator: operator.clone(),
                time: now,
            };
            match commit(registry, &entry)? {
                Some(outcome) => outcome,
                None => return refused(Why::Disk),
            }
        }
        Command::RemoveOperator { name } => {
            let listed = registry
                .state()
                .operators()
                .and_then(|o| o.list.by_name(name).map(|_| !o.removed.contains(name)))
                .unwrap_or(false);
            if *name == operator {
                Outcome::Refused
            } else if !listed {
                Outcome::NotFound
            } else {
                let entry = Entry::Operators {
                    change: OperatorChange::Removed(name.clone()),
                    operator: operator.clone(),
                    time: now,
                };
                match commit(registry, &entry)? {
                    Some(outcome) => outcome,
                    None => return refused(Why::Disk),
                }
            }
        }
        _ => return refused(Why::NotServed),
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
