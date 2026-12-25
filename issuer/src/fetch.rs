//! Fetch on the issuer's side, retired (issuer.md, "Fetch: the Raft peer
//! token"). A control plane's `nl-renew` once sent Fetch(`1`) with its
//! Raft certificate for the peer token an operator stored for it. With
//! Raft peer mTLS (felix#2802), whose certificates name each member
//! (formation.md, proposed), there is no peer token, so every Fetch is
//! refused with `bad_request` and nothing is read or written. The wire
//! still reads the message, and the registry still reads old RaftToken
//! entries.

use ninelives_join::wire::{Message, Refusal};

/// What happened, for the issuer's log line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Note {
    /// Refused, and why.
    Refused(Why),
}

/// Why a Fetch was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// Fetch is retired.
    Retired,
}

/// The refusal the wire carries for `why`: `bad_request`, since the
/// issuer no longer serves the message.
#[must_use]
pub fn refusal(why: Why) -> Refusal {
    match why {
        Why::Retired => Refusal::BadRequest,
    }
}

/// Answers any Fetch.
#[must_use]
pub fn fetch() -> (Message, Note) {
    let why = Why::Retired;
    (Message::Refused(refusal(why)), Note::Refused(why))
}

#[cfg(test)]
mod tests;
