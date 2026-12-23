//! One request, end to end: decide, record in the journal, write the byte.
//! The journal's sync comes before the FIFO, so a restart never acts twice
//! (O2); a failure at either step drops the request (nl-ops.md, "Failure
//! modes").

use std::fmt;
use std::io;
use std::path::Path;

use crate::check::{self, Answer, Me, Skip};
use crate::fifo;
use crate::journal::{Journal, JournalError};
use crate::request::{ParseError, Request};

/// What became of one record.
#[derive(Debug)]
pub enum Outcome {
    /// Not a request `nl-ops` acts on (O4).
    Ignored(ParseError),
    /// A request it decided not to act on.
    Skipped(Request, Skip),
    /// Recorded and written to the FIFO.
    Acted(Request),
    /// Decided on, but the journal could not record it: nothing was written.
    NotRecorded(Request, JournalError),
    /// Recorded, but its deadline passed before the journal was synced:
    /// nothing was written, and the request is spent.
    Late(Request),
    /// Recorded, but the FIFO write failed: the request is spent.
    NotSent(Request, io::Error),
}

impl Outcome {
    /// Whether the outcome belongs in the log. A record for another machine
    /// is every other machine's business and is not logged, nor is a kind
    /// that is the driver's.
    #[must_use]
    pub fn logged(&self) -> bool {
        !matches!(
            self,
            Outcome::Skipped(_, Skip::OtherMachine) | Outcome::Ignored(ParseError::OtherKind)
        )
    }
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let head = |f: &mut fmt::Formatter<'_>, r: &Request| {
            write!(
                f,
                "request {} {} machine {} boot {} by {:?}: ",
                r.request.as_str(),
                r.kind.as_str(),
                r.machine,
                r.boot.as_str(),
                r.by
            )
        };
        match self {
            Outcome::Ignored(e) => write!(f, "record ignored: {e}"),
            Outcome::Skipped(r, s) => {
                head(f, r)?;
                write!(f, "not acted on, {s}")
            }
            Outcome::Acted(r) => {
                head(f, r)?;
                f.write_str("acted")
            }
            Outcome::NotRecorded(r, e) => {
                head(f, r)?;
                write!(f, "not acted on, {e}")
            }
            Outcome::Late(r) => {
                head(f, r)?;
                f.write_str("recorded, but its deadline passed before that was on disk")
            }
            Outcome::NotSent(r, e) => {
                head(f, r)?;
                write!(f, "recorded, but the request FIFO refused it: {e}")
            }
        }
    }
}

/// Handles one record from `sys.nodeops`, with admission's `answer` for it,
/// if one was found. `now` reads the clock: once to decide, and again after
/// the journal is synced, because a disk that stalls there must not stop the
/// machine long after the person gave up on the request.
pub fn handle(
    me: &Me,
    journal: &mut Journal,
    fifo_path: &Path,
    record: &[u8],
    answer: Option<&Answer>,
    now: impl Fn() -> u64,
) -> Outcome {
    let request = match Request::parse(record) {
        Ok(r) => r,
        Err(e) => return Outcome::Ignored(e),
    };
    let acted = journal.has(&request.request);
    if let Err(skip) = check::decide(me, &request, answer, acted, now()) {
        return Outcome::Skipped(request, skip);
    }
    if let Err(e) = journal.record(&request) {
        return Outcome::NotRecorded(request, e);
    }
    if now() > request.deadline {
        return Outcome::Late(request);
    }
    match fifo::send(fifo_path, request.kind) {
        Ok(()) => Outcome::Acted(request),
        Err(e) => Outcome::NotSent(request, e),
    }
}

#[cfg(test)]
mod tests;
