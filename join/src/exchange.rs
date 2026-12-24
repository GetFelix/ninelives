//! Steps 6 to 8 of a run (join.md, "Order of a run"): the messages with the
//! issuer, in order, on a connection that has already passed the issuer's
//! checks ([`crate::tls`]).
//!
//! Hello, then Join, then the Challenge; the keys for the kinds it asks for
//! (step 7); the Proof; then the answer. An Issued answer must pass every
//! check in [`crate::answer`] and is saved, verbatim, as
//! `join/pending/issued` before this returns, after the issuer root the
//! connection was pinned to (`join/pending/issuer-root`, which the answer
//! does not carry): that is the point after which a crash resumes at step 9
//! without the issuer. AwaitingApproval and
//! Refused(`retry`) end the run for a retry; the other refusals, and every
//! message out of turn, end it for good.

use std::time::Duration;

use crate::answer::{self, Expected, kinds_for};
use crate::clock;
use crate::config::{JoinConfig, TokenSecret};
use crate::keys::{self, KeySet};
use crate::state::{
    Data, ISSUED, ISSUER_ROOT, ISSUERS, MODE_PENDING, Reason, Role, Stop, classify,
};
use crate::tls::{EXPORTER_LEN, Session};
use crate::wire::{Kind, Message, ProofEntry, Refusal};

/// A connection to the issuer, as the exchange uses it.
pub trait Channel {
    /// The exporter output the Proof signs.
    ///
    /// # Errors
    ///
    /// As the connection's.
    fn exporter(&self) -> Result<[u8; EXPORTER_LEN], Stop>;

    /// The issuer root the connection was checked against, DER.
    ///
    /// # Errors
    ///
    /// As the connection's.
    fn issuer_root(&self) -> Result<Vec<u8>, Stop>;

    /// Sends one message.
    ///
    /// # Errors
    ///
    /// As the connection's.
    fn send(&mut self, message: &Message) -> Result<(), Stop>;

    /// Receives one message.
    ///
    /// # Errors
    ///
    /// As the connection's.
    fn receive(&mut self) -> Result<Message, Stop>;
}

impl<S: std::io::Read + std::io::Write> Channel for Session<S> {
    fn exporter(&self) -> Result<[u8; EXPORTER_LEN], Stop> {
        Session::exporter(self)
    }

    fn issuer_root(&self) -> Result<Vec<u8>, Stop> {
        Session::issuer_root(self)
    }

    fn send(&mut self, message: &Message) -> Result<(), Stop> {
        Session::send(self, message)
    }

    fn receive(&mut self) -> Result<Message, Stop> {
        Session::receive(self)
    }
}

/// How an exchange that did not fail ended.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Step 8 is done: the answer passed and is saved. Step 9 is next.
    Saved,
    /// The issuer asked for a retry: exit 75 once `delay` has passed (or
    /// the run's timeout ends the wait sooner).
    RetryAfter(Duration),
    /// A core join held for an operator: show `fingerprint` on the console,
    /// then exit 75. The fingerprint is the join's own, computed from its
    /// keys, never the issuer's.
    AwaitingApproval {
        /// The console form of the join's fingerprint.
        fingerprint: String,
    },
}

/// What the exchange needs from the image and the machine.
pub struct Local<'a> {
    /// Every name the image's services list in `join_env`.
    pub join_env: &'a [&'a str],
    /// The local clock, since the epoch, read each time it is needed.
    pub now: &'a dyn Fn() -> Duration,
}

impl std::fmt::Debug for Local<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Local")
            .field("join_env", &self.join_env)
            .finish_non_exhaustive()
    }
}

/// The `join/env` lines the join itself writes, for the names the image's
/// services list in `join_env` and no others, since the init refuses a
/// `join/env` naming one no service takes: the config's issuer addresses,
/// in its order, and the issuer's name (renew.md).
#[must_use]
pub fn issuer_lines(config: &JoinConfig, join_env: &[&str]) -> Vec<u8> {
    let addresses: Vec<String> = config
        .issuer_addresses()
        .iter()
        .map(ToString::to_string)
        .collect();
    let mut out = String::new();
    for (name, value) in [
        (crate::answer::ISSUERS_ENV, addresses.join(",")),
        (
            crate::answer::ISSUER_NAME_ENV,
            config.issuer_name().to_owned(),
        ),
    ] {
        if join_env.contains(&name) {
            out.push_str(name);
            out.push('=');
            out.push_str(&value);
            out.push('\n');
        }
    }
    out.into_bytes()
}

/// Runs steps 6 (after the handshake) to 8.
///
/// # Errors
///
/// - [`Stop::Retry`]: the connection failed, or a filesystem error worth
///   retrying.
/// - [`Stop::Permanent`]: a message out of turn or that does not read
///   ([`Reason::Protocol`]), the issuer's clock ([`Reason::IssuerClock`]),
///   `token_refused` ([`Reason::TokenRefused`]), `bad_request`
///   ([`Reason::BadRequest`]), a fingerprint that is not the join's
///   ([`Reason::Fingerprint`]), saved keys for other kinds
///   ([`Reason::SavedKeys`]), or any check on the answer.
pub fn exchange(
    channel: &mut impl Channel,
    data: &impl Data,
    config: &JoinConfig,
    local: &Local<'_>,
) -> Result<Outcome, Stop> {
    // Hello, or a refusal while the issuer's own clock is unsynchronized.
    match channel.receive()? {
        Message::Hello { time } => issuer_clock(local, time)?,
        Message::Refused(refusal) => return refused(refusal),
        _ => return Err(protocol()),
    }

    // Copied out of the config for the message; zeroed when the message
    // is dropped, like the config's own copy.
    let secret = TokenSecret::new(*config.token_secret().expose());
    channel.send(&Message::Join {
        token_id: *config.token_id(),
        secret,
    })?;

    let (nonce, kinds) = match channel.receive()? {
        Message::Challenge { nonce, time, kinds } => {
            issuer_clock(local, time)?;
            // Keys are made only for a set some role needs.
            if !kinds_of_a_role(&kinds) {
                return Err(protocol());
            }
            (nonce, kinds)
        }
        Message::Refused(refusal) => return refused(refusal),
        _ => return Err(protocol()),
    };

    // Step 7: the keys are saved before the Proof can be sent.
    let keys = keys::prepare(data, &kinds)?;
    let exporter = channel.exporter()?;
    let entries = proof(&keys, &exporter, &nonce, config.token_id())?;
    channel.send(&Message::Proof { entries })?;

    match channel.receive()? {
        Message::Issued(issued) => {
            let roots = config.roots();
            answer::check(
                &issued,
                &Expected {
                    roots: &roots,
                    keys: &keys,
                    join_env: local.join_env,
                    now: (local.now)(),
                },
            )?;
            // Step 8. The root and the issuer's addresses first: a run that
            // finds `issued` must find them too, since step 9 installs them
            // and neither the issuer nor the config is read again.
            data.write(ISSUERS, &issuer_lines(config, local.join_env), MODE_PENDING)
                .map_err(|e| classify(&e))?;
            let root = channel.issuer_root()?;
            data.write(ISSUER_ROOT, &root, MODE_PENDING)
                .map_err(|e| classify(&e))?;
            // Saved verbatim. A message has one encoding, so this is the
            // frame the issuer sent.
            let frame = Message::Issued(issued).encode().map_err(|_| protocol())?;
            data.write(ISSUED, &frame, MODE_PENDING)
                .map_err(|e| classify(&e))?;
            Ok(Outcome::Saved)
        }
        Message::AwaitingApproval { fingerprint } => {
            // Only a core token is held for approval.
            if kinds != kinds_for(Role::Core) {
                return Err(protocol());
            }
            let own = keys.fingerprint();
            // Not secret: both are shown on consoles.
            if fingerprint != own {
                return Err(Stop::Permanent(Reason::Fingerprint));
            }
            Ok(Outcome::AwaitingApproval {
                fingerprint: keys::show_fingerprint(&own),
            })
        }
        Message::Refused(refusal) => refused(refusal),
        _ => Err(protocol()),
    }
}

fn protocol() -> Stop {
    Stop::Permanent(Reason::Protocol)
}

fn issuer_clock(local: &Local<'_>, issuer: Duration) -> Result<(), Stop> {
    clock::cross_check((local.now)(), issuer).map_err(|_| Stop::Permanent(Reason::IssuerClock))
}

fn refused(refusal: Refusal) -> Result<Outcome, Stop> {
    match refusal {
        Refusal::Retry(delay) => Ok(Outcome::RetryAfter(delay)),
        Refusal::TokenRefused => Err(Stop::Permanent(Reason::TokenRefused)),
        Refusal::BadRequest => Err(Stop::Permanent(Reason::BadRequest)),
    }
}

fn proof(
    keys: &KeySet,
    exporter: &[u8; EXPORTER_LEN],
    nonce: &[u8; 32],
    token_id: &[u8; 16],
) -> Result<Vec<ProofEntry>, Stop> {
    keys.keys()
        .iter()
        .map(|key| {
            let signature = keys
                .sign(key, exporter, nonce, token_id)
                .map_err(|_| Stop::Retry)?;
            Ok(ProofEntry {
                kind: key.kind(),
                spki: key.spki(),
                signature,
            })
        })
        .collect()
}

/// The kinds a Challenge may name: those of some role.
fn kinds_of_a_role(kinds: &[Kind]) -> bool {
    [Role::Core, Role::Storage, Role::Worker]
        .into_iter()
        .any(|role| kinds_for(role) == kinds)
}

#[cfg(test)]
mod tests;
