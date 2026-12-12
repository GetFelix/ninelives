//! The console banner (init.md, "Console banner"). When the console opens,
//! before the first record, PID 1 prints what it is booting:
//!
//! ```text
//! ninelives  production 4fdc0fde32d3  linux 6.18.64  x86_64
//! ```
//!
//! That identity line is always printed and is the same bytes in every
//! style, so CI and the boot tests can grep the serial log for it. On a
//! colour terminal the mark comes first, in braille, with the name beside
//! it. Anywhere else (no tty, `/dev/kmsg`, `TERM` unset or `dumb`) the
//! identity line is all there is.
//!
//! A panic in PID 1 halts the machine, so nothing here can panic or block:
//! the rendering writes into a fixed buffer that drops what does not fit,
//! the reads are bounded and non-blocking, and every error falls back to
//! printing less.

mod mark;

use crate::record::Out;

/// Where the identity comes from. `/etc/os-release` is a link to it.
pub(crate) const OS_RELEASE: &str = "/usr/lib/os-release";
/// The most of os-release that is read. NineLives writes six short lines.
pub(crate) const OS_RELEASE_MAX: usize = 4096;
/// The whole banner, colour codes included, fits in this. A tty's write
/// buffer is a page, so one non-blocking write takes all of it.
pub(crate) const BANNER_MAX: usize = 3072;

/// The longest each field may be. With the fixed text they keep the
/// identity line within 80 columns: 11 + 12 + 1 + 12 + 8 + 24 + 2 + 8 = 78.
const VARIANT_MAX: usize = 12;
const BUILD_MAX: usize = 12;
const RELEASE_MAX: usize = 24;
const ARCH_MAX: usize = 8;

/// Columns between the mark and the name beside it.
const GAP: usize = 3;

const RESET: &[u8] = b"\x1b[0m";
/// Head: light teal #5fd3ef. Tail: Felix teal #12a3c4. Eyes and the
/// newest record: eye amber #f5a623 (docs/brand/README.md).
const HEAD: &[u8] = b"\x1b[38;2;95;211;239m";
const TAIL: &[u8] = b"\x1b[38;2;18;163;196m";
const AMBER: &[u8] = b"\x1b[38;2;245;166;35m";
/// The wordmark: "nine" bold and "lives" regular, in Felix teal.
const NAME: &[u8] = b"\x1b[1;38;2;18;163;196mnine\x1b[22mlives";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Style {
    Plain,
    Colour,
}

/// Colour only on a terminal that says it can take it. The kernel starts
/// PID 1 with `TERM=linux` unless the command line sets another.
pub(crate) fn style(is_tty: bool, term: Option<&[u8]>) -> Style {
    match term {
        Some(term) if is_tty && !term.is_empty() && term != b"dumb" => Style::Colour,
        _ => Style::Plain,
    }
}

/// What the identity line says. A field that is missing or empty prints
/// as `unknown`.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Identity<'a> {
    pub(crate) variant: Option<&'a [u8]>,
    pub(crate) build: Option<&'a [u8]>,
    pub(crate) release: Option<&'a [u8]>,
    pub(crate) arch: Option<&'a [u8]>,
}

impl<'a> Identity<'a> {
    /// VARIANT_ID and BUILD_ID from os-release, with the kernel's release
    /// and machine from uname.
    pub(crate) fn new(os_release: &'a [u8], release: &'a [u8], arch: &'a [u8]) -> Identity<'a> {
        Identity {
            variant: os_release_field(os_release, b"VARIANT_ID"),
            build: os_release_field(os_release, b"BUILD_ID"),
            release: Some(release),
            arch: Some(arch),
        }
    }
}

/// The value of `key` in os-release text: the last `KEY=value` line, with
/// one pair of surrounding quotes taken off. Escapes are not undone; the
/// banner only prints plain characters anyway.
pub(crate) fn os_release_field<'a>(text: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    text.split(|&b| b == b'\n')
        .filter_map(|line| {
            let rest = line.strip_prefix(key)?.strip_prefix(b"=")?;
            let rest = rest.strip_suffix(b"\r").unwrap_or(rest);
            Some(unquote(rest))
        })
        .next_back()
}

fn unquote(value: &[u8]) -> &[u8] {
    for q in *b"\"'" {
        if let Some(inner) = value.strip_prefix(&[q]).and_then(|v| v.strip_suffix(&[q])) {
            return inner;
        }
    }
    value
}

/// Writes the banner in `style`.
pub(crate) fn render(out: &mut impl Out, style: Style, id: &Identity<'_>) {
    if style == Style::Colour {
        render_mark(out);
    }
    identity_line(out, id);
}

/// `ninelives  VARIANT BUILD  linux RELEASE  ARCH`, plain ASCII, at most
/// 78 columns, ending in a newline.
pub(crate) fn identity_line(out: &mut impl Out, id: &Identity<'_>) {
    out.put(b"ninelives  ");
    field(out, id.variant, VARIANT_MAX);
    out.put(b" ");
    field(out, id.build, BUILD_MAX);
    out.put(b"  linux ");
    field(out, id.release, RELEASE_MAX);
    out.put(b"  ");
    field(out, id.arch, ARCH_MAX);
    out.put(b"\n");
}

/// Printable ASCII only, so nothing from a file can move the cursor or
/// change colours, no spaces, so the line splits into its fields, and at
/// most `max` characters.
fn field(out: &mut impl Out, value: Option<&[u8]>, max: usize) {
    let value = value.filter(|v| !v.is_empty()).unwrap_or(b"unknown");
    for &b in value.iter().take(max) {
        out.put(&[if b.is_ascii_graphic() { b } else { b'?' }]);
    }
}

/// The braille mark, one colour per run of cells, with the name beside its
/// middle row, then a blank line.
fn render_mark(out: &mut impl Out) {
    let width = mark::ROWS
        .iter()
        .map(|row| row.chars().count())
        .max()
        .unwrap_or(0);
    let name_row = mark::ROWS.len().checked_div(2).unwrap_or(0);
    out.put(b"\n");
    for (i, (row, tints)) in mark::ROWS.iter().zip(mark::TINTS.iter()).enumerate() {
        let mut current: Option<u8> = None;
        let mut cols = 0usize;
        for (ch, tint) in row.chars().zip(tints.bytes()) {
            if tint != b' ' && current != Some(tint) {
                out.put(colour(tint));
                current = Some(tint);
            }
            let mut utf8 = [0u8; 4];
            out.put(ch.encode_utf8(&mut utf8).as_bytes());
            cols = cols.saturating_add(1);
        }
        if i == name_row {
            for _ in cols..width.saturating_add(GAP) {
                out.put(b" ");
            }
            out.put(NAME);
            current = Some(b'n');
        }
        if current.is_some() {
            out.put(RESET);
        }
        out.put(b"\n");
    }
    out.put(b"\n");
}

fn colour(tint: u8) -> &'static [u8] {
    match tint {
        b'a' => AMBER,
        b't' => TAIL,
        _ => HEAD,
    }
}

#[cfg(all(target_os = "linux", not(test)))]
pub(crate) mod linux {
    //! Reading the identity and writing the banner to the console.

    use std::os::unix::ffi::OsStrExt;

    use rustix::fs::{FileType, Mode, OFlags, fstat, open};
    use rustix::io::read;

    use super::{BANNER_MAX, Identity, OS_RELEASE, OS_RELEASE_MAX, Style, render, style};
    use crate::console::Console;
    use crate::record::FixedBuf;

    /// Prints the banner on `console`. Called once, right after the
    /// console opens.
    pub(crate) fn show(console: &mut Console) {
        let mut text = [0u8; OS_RELEASE_MAX];
        let n = read_os_release(&mut text);
        let text = text.get(..n).unwrap_or(&[]);
        let uname = rustix::system::uname();
        let id = Identity::new(text, uname.release().to_bytes(), uname.machine().to_bytes());
        // The one place PID 1 reads its environment, and it can only turn
        // colour off; see init.md, "Console banner".
        let term = std::env::var_os("TERM");
        let style = style(console.is_tty(), term.as_deref().map(OsStrExt::as_bytes));
        let mut banner = FixedBuf::<BANNER_MAX>::new();
        render(&mut banner, style, &id);
        console.write_raw(banner.as_bytes(), style == Style::Colour);
    }

    /// At most `buf.len()` bytes of os-release, or nothing. Non-blocking,
    /// no links followed, regular files only, and a fixed number of reads.
    fn read_os_release(buf: &mut [u8]) -> usize {
        let Ok(fd) = open(
            OS_RELEASE,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY,
            Mode::empty(),
        ) else {
            return 0;
        };
        match fstat(&fd) {
            Ok(st) if FileType::from_raw_mode(st.st_mode) == FileType::RegularFile => {}
            _ => return 0,
        }
        let mut n = 0usize;
        for _ in 0..8 {
            let Some(free) = buf.get_mut(n..) else { break };
            if free.is_empty() {
                break;
            }
            match read(&fd, free) {
                Ok(0) | Err(_) => break,
                Ok(got) => n = n.saturating_add(got).min(buf.len()),
            }
        }
        n
    }
}

#[cfg(test)]
mod tests;
