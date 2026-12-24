//! One round of the relay (security-log.md, "What it does"): read the
//! issuer's Log after what `security.registry` already holds, check each
//! record against the log key and the one before it, publish each at the
//! stream offset equal to its registry index, and publish the signed head
//! to `security.head` once a minute.
//!
//! Offset equals index because the issuer mirrors every entry from Start,
//! index 0. So a publish names the offset it must land at, and a second
//! relay, a retry after a lost answer or a restart can never write a record
//! twice: Felix refuses a conditional publish whose offset is taken. The
//! relay needs no read grant on either stream.

use std::fmt;

use ninelives_issuer::entry::Hash;
use ninelives_issuer::log::GENESIS;
use ninelives_issuer::mirror::{self, Head, Invalid};
use ninelives_join::keys::SPKI_LEN;
use ninelives_join::wire::admin::{Command, MAX_LOG_ENTRIES, Outcome};

/// How often the signed head is published, even when nothing changed.
pub const HEAD_EVERY_MS: u64 = 60_000;

/// What the issuer's Log answered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LogAnswer {
    /// A page: the signed head and the records after the cursor.
    Page {
        head: Vec<u8>,
        records: Vec<Vec<u8>>,
    },
    /// Not found, refused, or an answer without a page.
    Not(Outcome),
}

/// The issuer, as the relay's operator certificate reaches it.
pub trait Issuer {
    /// Sends `command`, always a Log.
    fn log(&mut self, command: &Command) -> Result<LogAnswer, String>;
}

/// What a conditional publish did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Published {
    /// Landed at the offset asked for.
    Written,
    /// The stream's next offset is this one, not the one asked for.
    Refused { tail: u64 },
}

/// The two streams, as the relay's grants reach them: publish only.
pub trait Streams {
    /// The next offset of `security.registry`. With a publish grant and no
    /// read grant, the Felix side finds it from a conditional publish no
    /// offset can satisfy, as `fx run` finds `sys.intake`'s.
    fn tail(&mut self) -> Result<u64, String>;

    /// Publishes `record` on `security.registry` if its next offset is
    /// `expected`. An error means the answer was lost: the record may have
    /// landed, and asking again is safe, since a taken offset is refused.
    fn publish_record(&mut self, record: &[u8], expected: u64) -> Result<Published, String>;

    /// Publishes `head` on `security.head`.
    fn publish_head(&mut self, head: &[u8]) -> Result<(), String>;
}

/// Why a round stopped short. Each one leaves the streams as they were
/// after the last record that went through; the next round starts again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Problem {
    /// The issuer could not be reached.
    Issuer(String),
    /// The issuer answered something other than a page.
    Answered(Outcome),
    /// The issuer holds fewer entries than `security.registry`: the stream is
    /// another registry's, or the issuer lost entries.
    StreamAhead { tail: u64 },
    /// The stream's next offset is before what this relay already saw on
    /// it: it was made again, or lost records. The next round starts from
    /// there.
    StreamBack { tail: u64, seen: u64 },
    /// A record did not verify, at this position in the page.
    Invalid { at: usize, why: Invalid },
    /// A record did not follow the one before it.
    Break { index: u64 },
    /// The head did not verify.
    Head(Invalid),
    /// The head is signed with the log key but names another issuer.
    OtherIssuer(String),
    /// A publish's answer was lost; the tail is read again next round.
    Lost(String),
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Problem::Issuer(e) => write!(f, "the issuer: {e}"),
            Problem::Answered(o) => write!(f, "the issuer answered {o:?} to Log"),
            Problem::StreamAhead { tail } => write!(
                f,
                "security.registry holds {tail} records, more than the issuer's registry"
            ),
            Problem::StreamBack { tail, seen } => write!(
                f,
                "security.registry holds {tail} records and held {seen}; copying again from there"
            ),
            Problem::Invalid { at, why } => write!(f, "record {at} of the page: {why}"),
            Problem::Break { index } => write!(f, "record {index} does not follow the one before"),
            Problem::Head(why) => write!(f, "the signed head: {why}"),
            Problem::OtherIssuer(name) => write!(f, "the signed head names the issuer {name:?}"),
            Problem::Lost(e) => write!(f, "a publish's answer was lost: {e}"),
        }
    }
}

/// What one round did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// Records this relay wrote.
    pub published: u64,
    /// Records another writer had already put at their offset.
    pub already: u64,
    /// Whether the head was published.
    pub head: bool,
    /// Why it stopped short, if it did.
    pub problem: Option<Problem>,
}

/// The relay's state between rounds.
#[derive(Debug)]
pub struct Relay {
    log_key: [u8; SPKI_LEN],
    issuer_name: String,
    /// The stream's next offset, once known.
    next: Option<u64>,
    /// The chain hash of the record at `next - 1`, once known.
    last: Option<Hash>,
    /// When the head was last published, in milliseconds.
    head_at: Option<u64>,
}

impl Relay {
    /// A relay for the issuer named `issuer_name` whose log key is
    /// `log_key`, both from the relay's config, never from the issuer.
    #[must_use]
    pub fn new(log_key: [u8; SPKI_LEN], issuer_name: String) -> Self {
        Self {
            log_key,
            issuer_name,
            next: None,
            last: None,
            head_at: None,
        }
    }

    /// One round at `now_ms`.
    pub fn round(
        &mut self,
        issuer: &mut dyn Issuer,
        streams: &mut dyn Streams,
        now_ms: u64,
    ) -> Report {
        let mut report = Report::default();
        if let Err(problem) = self.records(issuer, streams, now_ms, &mut report) {
            report.problem = Some(problem);
        }
        report
    }

    fn tail(&mut self, streams: &mut dyn Streams) -> Result<u64, Problem> {
        if let Some(next) = self.next {
            return Ok(next);
        }
        let tail = streams.tail().map_err(Problem::Lost)?;
        self.next = Some(tail);
        self.last = None;
        Ok(tail)
    }

    fn records(
        &mut self,
        issuer: &mut dyn Issuer,
        streams: &mut dyn Streams,
        now_ms: u64,
        report: &mut Report,
    ) -> Result<(), Problem> {
        let tail = self.tail(streams)?;
        // Without the chain hash before `tail`, read one record more: the
        // one at `tail - 1`, already on the stream, only to link to.
        let after = match (tail, self.last) {
            (0, _) => None,
            (t, Some(_)) => t.checked_sub(1),
            (t, None) => t.checked_sub(2),
        };
        let page = match issuer.log(&Command::Log {
            after,
            max: MAX_LOG_ENTRIES,
        }) {
            Ok(LogAnswer::Page { head, records }) => (head, records),
            Ok(LogAnswer::Not(Outcome::NotFound)) => return Err(Problem::StreamAhead { tail }),
            Ok(LogAnswer::Not(o)) => return Err(Problem::Answered(o)),
            Err(e) => return Err(Problem::Issuer(e)),
        };
        let (head, records) = page;
        // The head first: it is what tells a reader how far behind the
        // stream is, so it goes out even when a record does not.
        self.head(streams, &head, now_ms, report)?;
        if tail == 0 {
            self.last = Some(GENESIS);
        }
        // The record at `tail - 1` was asked for and is not there, so the
        // stream holds one the registry does not. Going on would take the
        // registry's next entry for it and never publish that entry.
        if self.last.is_none() && records.is_empty() {
            return Err(Problem::StreamAhead { tail });
        }
        for (at, bytes) in records.iter().enumerate() {
            let m =
                mirror::verify(bytes, &self.log_key).map_err(|why| Problem::Invalid { at, why })?;
            let next = self.next.unwrap_or(0);
            if m.index.checked_add(1) == Some(next) && self.last.is_none() {
                // The record before the tail, read only to link to.
                self.last = Some(m.chain);
                continue;
            }
            if m.index != next || self.last != Some(m.previous) {
                return Err(Problem::Break { index: m.index });
            }
            match streams.publish_record(bytes, next) {
                Ok(Published::Written) => report.published = report.published.saturating_add(1),
                Ok(Published::Refused { tail }) if tail > next => {
                    // Another relay wrote it. Its record verified there too,
                    // or readers see the break; start again from its tail.
                    report.already = report.already.saturating_add(1);
                    self.next = Some(tail);
                    self.last = None;
                    return Ok(());
                }
                Ok(Published::Refused { tail }) => {
                    self.next = None;
                    self.last = None;
                    return Err(Problem::StreamBack { tail, seen: next });
                }
                Err(e) => {
                    self.next = None;
                    self.last = None;
                    return Err(Problem::Lost(e));
                }
            }
            self.next = Some(next.saturating_add(1));
            self.last = Some(m.chain);
        }
        Ok(())
    }

    fn head(
        &mut self,
        streams: &mut dyn Streams,
        head: &[u8],
        now_ms: u64,
        report: &mut Report,
    ) -> Result<(), Problem> {
        let due = self
            .head_at
            .is_none_or(|at| now_ms.saturating_sub(at) >= HEAD_EVERY_MS);
        if !due {
            return Ok(());
        }
        let checked: Head = Head::verify(head, &self.log_key).map_err(Problem::Head)?;
        if checked.issuer != self.issuer_name {
            return Err(Problem::OtherIssuer(checked.issuer));
        }
        streams.publish_head(head).map_err(Problem::Lost)?;
        self.head_at = Some(now_ms);
        report.head = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
