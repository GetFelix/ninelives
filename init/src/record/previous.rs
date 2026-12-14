//! How the previous boot ended, read from the end of its records file
//! (init.md, "Ordered shutdown"):
//!
//! - `clean`: its shutdown record says every service exited on its own,
//!   and a `sync` `done` line follows it.
//! - `forced`: a shutdown record, but a service was killed or left
//!   `stuck`, or no `sync` `done` line follows it.
//! - `unknown`: no shutdown record from that boot, as after a power cut.
//! - `none`: no records of any boot, as on a machine's first boot.
//!
//! A line that is not whole, or not in the encoder's form, counts as
//! missing, so a torn last line or a file someone wrote into cannot make a
//! boot read `clean`. Pure: the worker reads the bytes.

/// How much of the end of the file is read: far more than the few records
/// a shutdown writes, so the previous boot's last ones are all in it.
pub(crate) const TAIL: u64 = 64 << 10;

/// Every line the encoder writes starts with this, then the boot id.
pub(super) const START: &[u8] = b"{\"v\":1,\"boot\":";

/// `tail` is the end of `records.jsonl`; `whole` says it starts at the
/// file's first byte, so its first line is not cut.
pub(crate) fn previous_shutdown(tail: &[u8], whole: bool) -> &'static str {
    let mut lines: Vec<&[u8]> = tail.split(|&b| b == b'\n').collect();
    // What follows the last newline is torn, or empty.
    lines.pop();
    if !whole && !lines.is_empty() {
        lines.remove(0);
    }
    let parsed: Vec<(&[u8], &[u8])> = lines
        .into_iter()
        .filter_map(|line| Some((boot(line)?, line)))
        .collect();
    let Some(&(last, _)) = parsed.last() else {
        return if tail.is_empty() { "none" } else { "unknown" };
    };
    // Whether a shutdown record was seen, whether it read clean, and
    // whether a `sync` `done` line came after it.
    let mut shutdown: Option<bool> = None;
    let mut synced = false;
    for (_, line) in parsed.iter().filter(|(b, _)| *b == last) {
        if contains(line, b"\"step\":\"shutdown\"") {
            shutdown = Some(contains(line, b"\"result\":\"clean\""));
            synced = false;
        } else if shutdown.is_some() && contains(line, b"\"step\":\"sync\",\"result\":\"done\"") {
            synced = true;
        }
    }
    match shutdown {
        None => "unknown",
        Some(true) if synced => "clean",
        Some(_) => "forced",
    }
}

/// The line's boot id as written (`null` or a quoted id), if the line is
/// in the encoder's form: printable ASCII, one object. Inside a string the
/// encoder escapes every `"`, so a field such as `"step":"shutdown"` can
/// only match where the encoder put it.
pub(super) fn boot(line: &[u8]) -> Option<&[u8]> {
    if !line.iter().all(|b| (0x20..=0x7e).contains(b)) || !line.ends_with(b"}") {
        return None;
    }
    let rest = line.strip_prefix(START)?;
    let len = if rest.starts_with(b"null,") {
        4
    } else if rest.first() == Some(&b'"') && rest.get(37..39) == Some(&b"\","[..]) {
        38
    } else {
        return None;
    };
    rest.get(..len)
}

pub(super) fn contains(line: &[u8], field: &[u8]) -> bool {
    line.windows(field.len()).any(|w| w == field)
}

#[cfg(test)]
mod tests;
