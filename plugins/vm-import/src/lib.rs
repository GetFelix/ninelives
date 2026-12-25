//! Bringing a VM over from Proxmox (docs/components/vm-import.md), the parts
//! that need no cluster and do no I/O of their own:
//!
//! - [`vma`]: a bounded reader for the file `vzdump` writes, which holds the
//!   VM's configuration and the blocks of all its disks, mixed.
//! - [`conf`]: the VM's configuration, `qemu-server.conf`.
//! - [`plan`]: what of it comes over, what will differ, what stays behind and
//!   what isn't possible, before anything is sent.
//!
//! All of it runs on the computer of the person who chose the file (N1), and
//! takes every byte of it as hostile.

#![deny(unsafe_code)]

pub mod conf;
mod md5;
pub mod plan;
pub mod vma;

/// Text from a backup, safe to put on a terminal: at most `max` characters,
/// with everything that isn't printable replaced.
pub(crate) fn printable(text: &str, max: usize) -> String {
    let mut out: String = text
        .chars()
        .take(max)
        .map(|c| if shows(c) { c } else { '\u{fffd}' })
        .collect();
    if text.chars().nth(max).is_some() {
        out.push('…');
    }
    out
}

/// Whether `c` shows as itself: no control characters, and none of those that
/// hide or reorder the text around them.
fn shows(c: char) -> bool {
    !c.is_control()
        && !matches!(c,
            '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e007f}')
}

#[cfg(test)]
mod tests;
