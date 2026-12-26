//! Fetch on the issuer's side (issuer.md, "Fetch"): the storage brokers a
//! machine's services start from, as its join was given them, but as they
//! are now. A join writes the list once. The first core machine joins before
//! any storage machine, so its list is empty, and one whose brokers were all
//! replaced names none that is left. `nl-renew` asks for it here.
//!
//! The other thing a Fetch asked for, the Raft peer token, is retired: with
//! Raft peer mTLS (felix#2802), whose certificates name each member
//! (formation.md), there is none. It is refused with `bad_request`, and the
//! registry still reads old RaftToken entries.

use std::time::Duration;

use ninelives_join::wire::{Fetch, Message, Refusal};

use crate::assertion::{self, Assertions, Refuse};
use crate::cert::Cas;
use crate::join::{self, Policy, Stop};
use crate::registry::{Disk, Registry};

/// How long a machine waits before it asks again while there is no broker.
const NONE_YET: Duration = Duration::from_secs(60);

/// What happened, for the issuer's log line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Note {
    /// The brokers, sent.
    Brokers,
    /// Refused, and why.
    Refused(Why),
}

/// Why a Fetch was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// It asked for the Raft peer token, which is retired.
    Retired,
    /// The certificate, judged as for an assertion: any service of a machine
    /// that is a Felix client may ask, and no operator.
    Certificate(assertion::Why),
    /// No storage broker is active.
    NoBrokers,
}

/// The refusal the wire carries for `why`.
#[must_use]
pub fn refusal(why: Why) -> Refusal {
    match why {
        Why::Retired => Refusal::BadRequest,
        Why::Certificate(why) => assertion::refusal(why, Duration::ZERO),
        Why::NoBrokers => Refusal::Retry(NONE_YET),
    }
}

/// Answers a Fetch on a connection that presented `client`, at `now` in
/// milliseconds.
///
/// # Errors
///
/// The registry is poisoned: stop with exit 78.
pub fn fetch<D: Disk>(
    registry: &mut Registry<D>,
    cas: &Cas,
    policy: &Policy,
    client: &[u8],
    what: Fetch,
    now: u64,
) -> Result<(Message, Note), Stop> {
    let refused = |why| Ok((Message::Refused(refusal(why)), Note::Refused(why)));
    match what {
        Fetch::RaftToken => return refused(Why::Retired),
        Fetch::Brokers => {}
    }
    match Assertions::service(registry, cas, client, now) {
        Ok(_) => {}
        Err(Refuse::Why(why, _)) => return refused(Why::Certificate(why)),
        Err(Refuse::Stop(stop)) => return Err(stop),
    }
    let list = join::brokers(registry.state(), policy, None, now);
    if list.is_empty() {
        return refused(Why::NoBrokers);
    }
    Ok((
        Message::Fetched {
            value: list.into_bytes(),
        },
        Note::Brokers,
    ))
}

#[cfg(test)]
mod tests;
