//! Bringing a VM over from Proxmox, ESXi or VirtualBox
//! (docs/components/vm-import.md), the parts that need no cluster and open no
//! file themselves:
//!
//! - [`vma`]: a bounded reader for the file `vzdump` writes, which holds the
//!   VM's configuration and the blocks of all its disks, mixed.
//! - [`conf`]: the VM's configuration, `qemu-server.conf`.
//! - [`disk`]: one disk in a file of its own, for a VM whose configuration was
//!   copied: raw, [`qcow2`] or [`vmdk`].
//! - [`export`]: an export in the form of an OVF with its disks: the sums in its
//!   manifest, what it says of the VM ([`ovf`]), and the disks ([`vmdk`]). An
//!   `.ova` is one in a [`tar`] archive.
//! - [`plan`]: what of it comes over, what will differ, what stays behind and
//!   what isn't possible, before anything is sent.
//!
//! All of it runs on the computer of the person who chose the file (N1), and
//! takes every byte of it as hostile.

#![deny(unsafe_code)]

pub mod conf;
pub mod disk;
pub mod export;
mod md5;
pub mod ovf;
pub mod plan;
pub mod qcow2;
pub mod tar;
pub mod vma;
pub mod vmdk;
mod xml;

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
