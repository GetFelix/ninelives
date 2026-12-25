//! Live views: the newest value of each key of a program's output, sent to a
//! page as server-sent events and again when it changes.
//!
//! A [`View`] is what the gateway knows of one output, from the cache that
//! felixd keeps. It is shared by every page that follows it. A [`Follower`] is
//! one page, and holds nothing but its place in the view: a page that reads
//! slowly is sent the newest value of a key and not the ones between, and
//! costs no memory while it is behind.
//!
//! What a page gets, one connection long:
//!
//! ```text
//! retry: 3000
//! event: start            forget what you had
//! event: value            {"key":"eu","at":41,"value":{"total":12}}, for each key
//! event: ready            that was all there is now
//! event: value | gone     as things change
//! ```
//!
//! A connection starts from the beginning each time, so there are no event ids
//! and nothing to resume.

use std::collections::BTreeMap;
use std::ops::Bound;

use serde::de::IgnoredAny;

/// The most keys of one view that can be followed. A page gets them all at the
/// start, so a view past this is no live view.
pub const MAX_KEYS: usize = 10_000;
/// The most that the values and keys of one view may take.
pub const MAX_BYTES: usize = 16 << 20;
/// A connection is ended after this long and the browser opens it again, so
/// who may read is checked at least this often.
pub const MAX_SECONDS: u64 = 3_600;
/// Something is sent at least this often. Proxies drop a silent connection,
/// and the gateway finds out that a page has gone only when it writes.
pub const QUIET_SECONDS: u64 = 15;
/// What is sent then: a comment, which no page sees.
pub const QUIET: &str = ":\n\n";

/// The headers of the answer, beside [`crate::headers`].
pub const HEADERS: [(&str, &str); 2] = [
    ("content-type", "text/event-stream"),
    ("cache-control", "no-store"),
];

/// What the cache says of a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Bytes(Vec<u8>),
    /// The program took the key away.
    Gone,
    /// It is too large for the cache, and the gateway may read no stream of a
    /// program. The page is told that there is a value it doesn't get.
    TooLarge,
}

/// The view holds more than [`MAX_KEYS`] or [`MAX_BYTES`]. It took nothing of
/// what was given, so its pages would show old values: end them, and answer
/// 503 until the view is read again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Full;

#[derive(Debug)]
struct Held {
    /// The output record it is from.
    at: u64,
    value: Value,
    /// When it changed here, counted in changes.
    change: u64,
}

/// The newest value of each key of one output.
#[derive(Debug, Default)]
pub struct View {
    keys: BTreeMap<String, Held>,
    /// Which key each change was to. A key is here once, at its last change.
    changes: BTreeMap<u64, String>,
    last: u64,
    bytes: usize,
}

impl View {
    pub fn new() -> View {
        View::default()
    }

    /// Takes in what the cache says of `key`: `value`, from the output record
    /// at offset `at`. False if nothing changed, because it isn't newer than
    /// what is known. Reads of the cache and its changes may come in any order.
    pub fn set(&mut self, key: &str, at: u64, value: Value) -> Result<bool, Full> {
        let old = self.keys.get(key);
        if old.is_some_and(|held| held.at >= at) {
            return Ok(false);
        }
        if old.is_none() && self.keys.len() >= MAX_KEYS {
            return Err(Full);
        }
        let freed = old.map_or(0, |held| weight(key, &held.value));
        let bytes = self
            .bytes
            .saturating_sub(freed)
            .saturating_add(weight(key, &value));
        if bytes > MAX_BYTES {
            return Err(Full);
        }
        let Some(change) = self.last.checked_add(1) else {
            return Err(Full);
        };
        self.bytes = bytes;
        self.last = change;
        let held = Held { at, value, change };
        if let Some(old) = self.keys.insert(key.to_owned(), held) {
            self.changes.remove(&old.change);
        }
        self.changes.insert(change, key.to_owned());
        Ok(true)
    }
}

/// A key that is gone still counts for its name: it is kept, so that an older
/// value read late can't bring it back.
fn weight(key: &str, value: &Value) -> usize {
    let value = match value {
        Value::Bytes(bytes) => bytes.len(),
        Value::Gone | Value::TooLarge => 0,
    };
    key.len().saturating_add(value)
}

/// One page's place in a [`View`].
#[derive(Debug)]
pub struct Follower {
    seen: u64,
    /// The view's last change when the page came. Until then it is sent what
    /// there is, and then that this was all.
    until: Option<u64>,
    started: bool,
}

impl Follower {
    pub fn new(view: &View) -> Follower {
        Follower {
            seen: 0,
            until: Some(view.last),
            started: false,
        }
    }

    /// The next event to write, or `None` when the page has all there is. To
    /// be called when the last one is written, and not before.
    pub fn next(&mut self, view: &View) -> Option<String> {
        if !self.started {
            self.started = true;
            return Some("retry: 3000\nevent: start\ndata: {}\n\n".to_owned());
        }
        loop {
            let after = (Bound::Excluded(self.seen), Bound::Unbounded);
            let change = view.changes.range(after).next();
            // A key that changes while the page is sent the rest moves behind
            // this, so the start ends however fast they change.
            if let Some(until) = self.until
                && change.is_none_or(|(&change, _)| change > until)
            {
                self.until = None;
                return Some("event: ready\ndata: {}\n\n".to_owned());
            }
            let (&change, key) = change?;
            self.seen = change;
            let Some(held) = view.keys.get(key) else {
                continue;
            };
            // A new page never had it.
            if self.until.is_some() && held.value == Value::Gone {
                continue;
            }
            return Some(event(key, held));
        }
    }
}

fn event(key: &str, held: &Held) -> String {
    let at = held.at;
    // Every control character in it is written as an escape, so it is one line.
    let key = serde_json::Value::from(key);
    match &held.value {
        Value::Gone => format!("event: gone\ndata: {{\"key\":{key},\"at\":{at}}}\n\n"),
        Value::TooLarge => {
            format!("event: value\ndata: {{\"key\":{key},\"at\":{at},\"too_large\":true}}\n\n")
        }
        Value::Bytes(bytes) => {
            let (name, value) = shown(bytes);
            format!("event: value\ndata: {{\"key\":{key},\"at\":{at},\"{name}\":{value}}}\n\n")
        }
    }
}

/// A value for a page: JSON as it is, `text`, or `hex` for what is neither.
fn shown(bytes: &[u8]) -> (&'static str, String) {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return ("hex", format!("\"{}\"", hex(bytes)));
    };
    if serde_json::from_str::<IgnoredAny>(text).is_err() {
        return ("text", serde_json::Value::from(text).to_string());
    }
    // Passed on as it was written, since reading a number and writing it again
    // can change it. A line break in JSON is only ever between its parts, and
    // would end the event's line here.
    ("value", text.trim().replace(['\n', '\r'], " "))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
