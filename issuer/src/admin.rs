//! Admin on the issuer's side (issuer.md, "Admin"): an operator's command,
//! on a connection whose client certificate is on the operator list.
//!
//! It serves Make token, the commands that keep the list itself
//! (Operators, Remove operator), and the ones that act on the registry
//! alone: Revoke token, Approve, Revoke node, Refuse serial and Store Raft
//! token. The wire gains the other commands with their issuer side.

use std::net::SocketAddr;

use ninelives_join::config::{self, ConfigError, JoinConfig, Roots, TokenSecret};
use ninelives_join::der;
use ninelives_join::state::Role;
use ninelives_join::wire::admin::{self as wire_admin, Answer, Command, Outcome, TokenConfig};
use ninelives_join::wire::{Message, Refusal};
use ring::rand::SecureRandom;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::entry::{self, Entry, OperatorChange, TokenMade};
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
    /// The registry could not be written, or the random source failed:
    /// `retry`.
    Disk,
}

/// The default lifetime of a token, in minutes, when Make token gives
/// none: an hour for a core token, whose join may wait for an approval,
/// and 15 minutes for any other.
#[must_use]
pub fn default_lifetime(role: Role) -> u8 {
    match role {
        Role::Core => 60,
        Role::Storage | Role::Worker => 15,
    }
}

/// What Make token writes into a config besides the registry's Start: the
/// addresses machines dial the issuer at.
#[derive(Clone, Debug)]
pub struct Maker {
    addresses: Vec<SocketAddr>,
}

impl Maker {
    /// Keeps `addresses`, in the order machines try them.
    ///
    /// # Errors
    ///
    /// The [`ConfigError`] a join config would give them: none or more than
    /// four, one that is not usable, or one that repeats.
    pub fn new(addresses: Vec<SocketAddr>) -> Result<Self, ConfigError> {
        let roots = Roots {
            issuer: [0; 32],
            cluster: [0; 32],
            internal: [0; 32],
            raft: [0; 32],
        };
        let name = "issuer.invalid".to_owned();
        JoinConfig::new(
            [0; 16],
            TokenSecret::new([0; 32]),
            addresses.clone(),
            name,
            roots,
        )?;
        Ok(Self { addresses })
    }
}

/// The refusal the wire carries for `why`.
#[must_use]
pub fn refusal(why: Why) -> Refusal {
    match why {
        Why::Operator => Refusal::TokenRefused,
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
    maker: &Maker,
    rng: &dyn SecureRandom,
    client: &[u8],
    command: &Command,
    now: u64,
) -> Result<(Message, Note), Stop> {
    let refused = |why| Ok((Message::Refused(refusal(why)), Note::Refused(why)));
    let Some((operator, expired)) = operator(registry, client, now) else {
        return refused(Why::Operator);
    };
    let answer = if expired && !matches!(command, Command::Operators { .. }) {
        // A list that has run out still lets its operators send the next
        // one, and nothing else.
        Some(Answer::bare(Outcome::Refused))
    } else {
        let context = Context {
            operator: &operator,
            maker,
            rng,
            now,
        };
        run(registry, &context, command)?
    };
    let Some(answer) = answer else {
        return refused(Why::Disk);
    };
    let note = Note::Answered {
        command: command.code(),
        operator,
        outcome: answer.outcome,
    };
    Ok((Message::AdminAnswer(answer), note))
}

/// Runs `command` for `operator`. Each command checks what it can before it
/// writes, so a missing token, node or serial answers `not found` and a
/// repeat of a revocation answers `done` with nothing written; anything
/// else the registry refuses answers `refused`. `None` is a disk or random
/// source that failed: `retry`.
fn run<D: Disk>(
    registry: &mut Registry<D>,
    cx: &Context<'_>,
    command: &Command,
) -> Result<Option<Answer>, Stop> {
    let (operator, now) = (cx.operator, cx.now);
    let bare = |outcome| Ok(Some(Answer::bare(outcome)));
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
                return bare(Outcome::Refused);
            }
            if !listed {
                return bare(Outcome::NotFound);
            }
            Entry::Operators {
                change: OperatorChange::Removed(name.clone()),
                operator: operator.to_owned(),
                time: now,
            }
        }
        Command::RevokeToken { token } => match state.token(token) {
            None => return bare(Outcome::NotFound),
            Some(t) if t.revoked => return bare(Outcome::Done),
            Some(_) => Entry::TokenRevoked {
                token: *token,
                operator: operator.to_owned(),
                time: now,
            },
        },
        Command::Approve { token, fingerprint } => {
            if state.token(token).is_none() {
                return bare(Outcome::NotFound);
            }
            Entry::Approved {
                token: *token,
                fingerprint: *fingerprint,
                operator: operator.to_owned(),
                time: now,
            }
        }
        Command::RevokeNode { node } => match state.node(node) {
            None => return bare(Outcome::NotFound),
            Some(n) if n.revoked => return bare(Outcome::Done),
            Some(_) => Entry::NodeRevoked {
                node: node.clone(),
                operator: operator.to_owned(),
                time: now,
            },
        },
        Command::RefuseSerial { serial } => {
            if state.serial(serial).is_none() {
                return bare(Outcome::NotFound);
            }
            if state.refused(serial) {
                return bare(Outcome::Done);
            }
            Entry::SerialRefused {
                serial: *serial,
                operator: operator.to_owned(),
                time: now,
            }
        }
        Command::StoreRaftToken { node, ciphertext } => match state.node(node) {
            None => return bare(Outcome::NotFound),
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
        Command::MakeToken {
            role,
            node,
            lifetime,
            source,
        } => return make_token(registry, cx, *role, node, *lifetime, *source),
    };
    let outcome = commit(registry, &entry)?;
    Ok(outcome.map(Answer::bare))
}

/// What a command runs with besides the registry.
struct Context<'a> {
    operator: &'a str,
    maker: &'a Maker,
    rng: &'a dyn SecureRandom,
    now: u64,
}

/// Make token: a fresh id and secret, the TokenMade that keeps the
/// secret's hash, and the config that carries the secret itself. The node
/// id must be free: never joined, so never revoked either.
fn make_token<D: Disk>(
    registry: &mut Registry<D>,
    cx: &Context<'_>,
    role: Role,
    node: &str,
    lifetime: Option<u8>,
    source: Option<wire_admin::Source>,
) -> Result<Option<Answer>, Stop> {
    let refused = Ok(Some(Answer::bare(Outcome::Refused)));
    let state = registry.state();
    let Some(start) = state.start() else {
        return refused;
    };
    if state.node(node).is_some() {
        return refused;
    }
    let mut token = [0u8; 16];
    let mut secret = Zeroizing::new([0u8; 32]);
    if cx.rng.fill(&mut token).is_err() || cx.rng.fill(secret.as_mut_slice()).is_err() {
        return Ok(None);
    }
    let roots = Roots {
        issuer: start.roots.issuer,
        cluster: start.roots.cluster,
        internal: start.roots.internal,
        raft: start.roots.raft,
    };
    let made = JoinConfig::new(
        token,
        TokenSecret::new(*secret),
        cx.maker.addresses.clone(),
        start.issuer.clone(),
        roots,
    )
    .and_then(|c| config::encode_unpadded(&c));
    // The Start's name and the maker's addresses both passed the same
    // checks, so this fails only on a config too large for the wire.
    let Ok(Ok(config)) = made.map(TokenConfig::new) else {
        return refused;
    };
    let minutes = lifetime.unwrap_or_else(|| default_lifetime(role));
    let entry = Entry::TokenMade(TokenMade {
        token,
        secret_hash: Sha256::digest(secret.as_slice()).into(),
        role,
        node: node.to_owned(),
        expiry: cx
            .now
            .saturating_add(u64::from(minutes).saturating_mul(60_000)),
        source: source.map(|s| match s {
            wire_admin::Source::V4(addr, len) => entry::Source::V4(addr, len),
            wire_admin::Source::V6(addr, len) => entry::Source::V6(addr, len),
        }),
        operator: cx.operator.to_owned(),
        time: cx.now,
    });
    Ok(commit(registry, &entry)?.map(|outcome| match outcome {
        Outcome::Done => Answer {
            outcome,
            config: Some(config),
        },
        _ => Answer::bare(outcome),
    }))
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
