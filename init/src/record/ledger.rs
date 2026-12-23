//! How many `launcher-loss-reboot`s fell in the last 24 hours of uptime,
//! summed back through the boots in the records (init.md, "A launcher that
//! dies cannot be replaced"; I23). Pure: the worker reads both records
//! files whole and hands the bytes here.
//!
//! Each boot's `previous shutdown` record carries `boot_count`, one more
//! than the boot before it, and so do its later `uptime` and machine state
//! records ([`stamp`]), so the count outlives that record's rotation. A boot's uptime is its last record's
//! `mono_ms`, which never overstates it: PID 1 writes an uptime record every
//! hour, so after a power cut the sum is at most an hour short. The walk
//! goes back from the newest boot while each boot is whole and its count is
//! the next one down, and stops at the first that is not. Wall time plays
//! no part, because the clock can be set.
//!
//! Every way the records can be wrong errs toward refusing a reboot: an
//! age read short counts a reboot that may be older, and a walk that stops
//! early says the count is unknown. Refusing leaves the node up and
//! `degraded`; overcounting could allow a reboot loop.

use std::time::Duration;

use super::Record;
use super::previous::{START, boot, contains};

/// The window the limit counts in.
pub(crate) const WINDOW: Duration = Duration::from_secs(24 * 60 * 60);

/// Launcher-loss reboots allowed in the window.
pub(crate) const LIMIT: usize = 2;

/// The step every launcher-loss record names.
pub(crate) const STEP: &str = "launcher-loss-reboot";

/// Only a reboot PID 1 made counts: the record it writes, and `fsync`s,
/// before it begins the shutdown. A refused one carries a `result`.
const COUNTED: &[u8] = b"\"action\":\"reboot\",\"step\":\"launcher-loss-reboot\"";

const MONO: &[u8] = b",\"mono_ms\":";
const COUNT: &[u8] = b",\"boot_count\":";

/// What the earlier boots' records show, relative to this boot's start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Ledger {
    /// This boot's count, for its `previous shutdown` record: one more
    /// than the newest earlier boot's, or 1 when that boot has none, which
    /// starts a new count.
    pub(crate) count: u64,
    /// How far before this boot's start, in summed uptime, the latest
    /// `LIMIT` launcher-loss reboots were, nearest first.
    pub(crate) recent: [Option<Duration>; LIMIT],
    /// How much uptime before this boot the walk covered.
    pub(crate) reach: Duration,
    /// The walk reached the first boot the records hold, with count 1, so
    /// nothing earlier can hold a reboot.
    pub(crate) complete: bool,
}

/// Whether a launcher loss may reboot the machine now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    Reboot,
    /// `LIMIT` reboots already fell in the window.
    LimitReached,
    /// The records reach neither 24 hours back nor the first boot, or a
    /// record the count needs is torn.
    CountUnknown,
}

impl Verdict {
    /// The `result` of a refused reboot's record.
    pub(crate) fn reason(self) -> Option<&'static str> {
        match self {
            Verdict::Reboot => None,
            Verdict::LimitReached => Some("limit reached"),
            Verdict::CountUnknown => Some("count unknown"),
        }
    }
}

impl Ledger {
    /// Reads `records.jsonl.1` (`older`) then `records.jsonl` (`newer`),
    /// each whole or empty. `whole` is false for a file read only in part:
    /// its first line is cut, and what came before it is missing.
    pub(crate) fn read(older: (&[u8], bool), newer: (&[u8], bool)) -> Ledger {
        let mut boots = Boots::default();
        for (bytes, whole) in [older, newer] {
            boots.file(bytes, whole);
        }
        boots.ledger()
    }

    /// The verdict at `now`, this boot's uptime, after `this_boot`
    /// launcher-loss reboots this boot already recorded.
    pub(crate) fn verdict(&self, now: Duration, this_boot: usize) -> Verdict {
        let earlier = self
            .recent
            .iter()
            .flatten()
            .filter(|&&before| now.saturating_add(before) < WINDOW)
            .count();
        if this_boot.saturating_add(earlier) >= LIMIT {
            Verdict::LimitReached
        } else if !self.complete && now.saturating_add(self.reach) < WINDOW {
            Verdict::CountUnknown
        } else {
            Verdict::Reboot
        }
    }
}

/// The step of PID 1's hourly record.
pub(crate) const UPTIME: &str = "uptime";

/// `record` with this boot's `count` on it, when it is one of the records
/// that carry it besides `previous shutdown`: the hourly `uptime` record
/// and each change of the machine's own state (`up`, `degraded`,
/// `stopping` and the rest), which are few. A boot that writes more than
/// the two records files hold rotates its `previous shutdown` record out,
/// and the walk then takes the count from these instead (#255).
pub(crate) fn stamp(record: Record, count: Option<u64>) -> Record {
    let carries =
        record.step == Some(UPTIME) || (record.service.is_none() && record.step.is_none());
    if carries && record.boot_count.is_none() {
        Record {
            boot_count: count,
            ..record
        }
    } else {
        record
    }
}

/// One earlier boot, as its records show it.
struct Boot<'a> {
    id: &'a [u8],
    /// Its last record's `mono_ms`.
    uptime: Duration,
    count: Option<u64>,
    /// `mono_ms` of each counted reboot.
    losses: Vec<Duration>,
    /// A record inside it is torn, its times go back, its count changes,
    /// or its id shows up again after another boot's.
    torn: bool,
}

#[derive(Default)]
struct Boots<'a> {
    boots: Vec<Boot<'a>>,
    /// Torn lines since the last whole one.
    torn_since: u32,
    /// A torn line before the first boot.
    leading_torn: bool,
}

impl<'a> Boots<'a> {
    fn file(&mut self, bytes: &'a [u8], whole: bool) {
        if bytes.is_empty() {
            return;
        }
        let mut lines = bytes.split(|&b| b == b'\n').peekable();
        let mut first = true;
        while let Some(line) = lines.next() {
            // What follows the last newline is torn, or empty.
            let last = lines.peek().is_none();
            if last && line.is_empty() {
                break;
            }
            if (first && !whole) || last {
                self.torn();
            } else {
                self.line(line);
            }
            first = false;
        }
    }

    fn torn(&mut self) {
        if self.boots.is_empty() {
            self.leading_torn = true;
        }
        self.torn_since = self.torn_since.saturating_add(1);
    }

    fn line(&mut self, line: &'a [u8]) {
        let Some(parsed) = parse(line) else {
            self.torn();
            return;
        };
        let torn_since = std::mem::take(&mut self.torn_since);
        if let Some(current) = self.boots.last_mut()
            && current.id == parsed.id
        {
            // A torn line between two of one boot's records.
            current.torn |= torn_since > 0 || parsed.mono < current.uptime;
            current.uptime = parsed.mono;
            match (current.count, parsed.count) {
                (_, None) => {}
                (None, Some(n)) => current.count = Some(n),
                (Some(a), Some(b)) => current.torn |= a != b,
            }
            if parsed.loss {
                current.losses.push(parsed.mono);
            }
            return;
        }
        // A power cut tears at most the last line a boot wrote, and the
        // next boot starts on a new line. More than one torn line between
        // two boots is not that.
        if torn_since > 1
            && let Some(previous) = self.boots.last_mut()
        {
            previous.torn = true;
        }
        let again = self.boots.iter().any(|b| b.id == parsed.id);
        self.boots.push(Boot {
            id: parsed.id,
            uptime: parsed.mono,
            count: parsed.count,
            losses: if parsed.loss {
                vec![parsed.mono]
            } else {
                Vec::new()
            },
            torn: again,
        });
    }

    fn ledger(self) -> Ledger {
        let Some(newest) = self.boots.last() else {
            // No records at all, as on a machine's first boot: nothing can
            // hold a reboot. Only torn lines: nothing can be counted.
            return Ledger {
                count: 1,
                recent: [None; LIMIT],
                reach: Duration::ZERO,
                complete: !self.leading_torn,
            };
        };
        let count = newest.count.and_then(|n| n.checked_add(1)).unwrap_or(1);
        let mut befores: Vec<Duration> = Vec::new();
        let mut reach = Duration::ZERO;
        let mut complete = false;
        let mut expected = count.saturating_sub(1);
        let oldest = self.boots.len().saturating_sub(1);
        for (back, b) in self.boots.iter().rev().enumerate() {
            if expected == 0 || b.torn || b.count != Some(expected) {
                break;
            }
            for &mono in &b.losses {
                befores.push(reach.saturating_add(b.uptime.saturating_sub(mono)));
            }
            reach = reach.saturating_add(b.uptime);
            if expected == 1 {
                complete = back == oldest && !self.leading_torn;
                break;
            }
            expected = expected.saturating_sub(1);
        }
        befores.sort_unstable();
        let mut recent = [None; LIMIT];
        for (slot, before) in recent.iter_mut().zip(befores) {
            *slot = Some(before);
        }
        Ledger {
            count,
            recent,
            reach,
            complete,
        }
    }
}

struct Parsed<'a> {
    id: &'a [u8],
    mono: Duration,
    count: Option<u64>,
    loss: bool,
}

/// A line in the encoder's form with a boot id. A line with no boot id
/// cannot be placed in a boot, so it counts as torn.
fn parse(line: &[u8]) -> Option<Parsed<'_>> {
    let id = boot(line)?;
    if id == b"null" {
        return None;
    }
    let rest = line.get(START.len().saturating_add(id.len())..)?;
    let mono = number(rest.strip_prefix(MONO)?)?;
    let count = match find(line, COUNT) {
        Some(at) => Some(number(line.get(at.saturating_add(COUNT.len())..)?)?),
        None => None,
    };
    Some(Parsed {
        id,
        mono: Duration::from_millis(mono),
        count,
        loss: contains(line, COUNTED),
    })
}

/// The decimal number at the start of `bytes`, ended by `,` or `}`.
fn number(bytes: &[u8]) -> Option<u64> {
    let end = bytes.iter().position(|b| !b.is_ascii_digit())?;
    if end == 0 || end > 20 || !matches!(bytes.get(end), Some(b',' | b'}')) {
        return None;
    }
    bytes.get(..end)?.iter().try_fold(0u64, |n, &d| {
        n.checked_mul(10)?
            .checked_add(u64::from(d.checked_sub(b'0')?))
    })
}

fn find(line: &[u8], field: &[u8]) -> Option<usize> {
    line.windows(field.len()).position(|w| w == field)
}

#[cfg(test)]
mod tests;
