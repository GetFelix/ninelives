//! Fetch on the issuer's side (issuer.md, "Fetch: the Raft peer token").
//! A control plane's `nl-renew` sends Fetch(`1`) with its Raft
//! certificate, and gets the ciphertext the operator stored for that
//! node's current incarnation. The issuer cannot decrypt it.

use std::time::Duration;

use ninelives_join::wire::{Fetch, Kind, Message, Refusal};

use crate::cert::{self, Cas};
use crate::entry::AlertKind;
use crate::join::Stop;
use crate::registry::{Disk, Registry};
use crate::renew;

/// How long a member waits when nothing is stored for it yet.
pub const NOT_YET: Duration = Duration::from_secs(3600);

/// What happened, for the issuer's log line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Note {
    /// The ciphertext sent.
    Fetched,
    /// Refused, and why.
    Refused(Why),
}

/// Why a Fetch was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// The client certificate is not one this issuer signed.
    Certificate,
    /// The client certificate is the issuer's but not current.
    NotCurrent,
    /// A refused serial, or a revoked node's certificate (alerted).
    Refused,
    /// A superseded serial (alerted).
    Superseded,
    /// The client certificate has run out.
    Expired,
    /// Not a Raft certificate: only a control plane fetches.
    Kind,
    /// Nothing stored for this incarnation yet: `retry` in an hour.
    NotYet,
}

/// The refusal the wire carries for `why`.
#[must_use]
pub fn refusal(why: Why) -> Refusal {
    match why {
        Why::NotYet => Refusal::Retry(NOT_YET),
        _ => Refusal::TokenRefused,
    }
}

/// Answers `what` on a connection that presented `client`, at `now` in
/// milliseconds.
///
/// # Errors
///
/// The registry is poisoned: stop with exit 78.
pub fn fetch<D: Disk>(
    registry: &mut Registry<D>,
    cas: &Cas,
    client: &[u8],
    what: Fetch,
    now: u64,
) -> Result<(Message, Note), Stop> {
    match attempt(registry, cas, client, what, now) {
        Ok(message) => Ok((message, Note::Fetched)),
        Err(Refuse::Why(why)) => Ok((Message::Refused(refusal(why)), Note::Refused(why))),
        Err(Refuse::Stop(stop)) => Err(stop),
    }
}

enum Refuse {
    Why(Why),
    Stop(Stop),
}

impl From<renew::Fail> for Refuse {
    fn from(fail: renew::Fail) -> Self {
        match fail {
            renew::Fail::Stop(stop) => Refuse::Stop(stop),
            renew::Fail::Why(why) => Refuse::Why(match why {
                renew::Why::Refused => Why::Refused,
                renew::Why::NotCurrent => Why::NotCurrent,
                renew::Why::Expired => Why::Expired,
                _ => Why::Certificate,
            }),
        }
    }
}

fn attempt<D: Disk>(
    registry: &mut Registry<D>,
    cas: &Cas,
    client: &[u8],
    what: Fetch,
    now: u64,
) -> Result<Message, Refuse> {
    let Fetch::RaftToken = what;
    let presented = cert::presented(client).ok_or(Refuse::Why(Why::Certificate))?;
    let who = renew::check_client(
        registry,
        cas,
        client,
        &presented,
        now,
        renew::Expiry::Refuse,
    )?;
    if who.superseded_by.is_some() {
        renew::alert(
            registry,
            AlertKind::SerialSuperseded,
            who.serial.to_vec(),
            now,
        )?;
        return Err(Refuse::Why(Why::Superseded));
    }
    if who.kind != Kind::ControlPlaneRaft {
        return Err(Refuse::Why(Why::Kind));
    }
    // The certificate's incarnation is the node's current one, or the
    // check above refused it, so a stored token is sealed to its key.
    let ciphertext = registry
        .state()
        .node(&who.node)
        .and_then(|n| n.raft_token.clone())
        .ok_or(Refuse::Why(Why::NotYet))?;
    Ok(Message::Fetched { ciphertext })
}

#[cfg(test)]
mod tests;
