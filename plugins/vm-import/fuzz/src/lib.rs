//! What must hold of nl-vm-import's readers for any bytes, besides that they
//! come to an end and don't panic. Each target gives its bytes to one of these.

#![deny(unsafe_code)]

use std::collections::BTreeMap;
use std::io::{self, Cursor};

use nl_vm_import::conf::Conf;
use nl_vm_import::disk::{self, Format};
use nl_vm_import::export::Export;
use nl_vm_import::ovf::Ovf;
use nl_vm_import::plan::{Found, Options, Plan};
use nl_vm_import::vma::{Device, Reader, Sink};

// The reader's own, so that a target can write the sums that it checks.
#[path = "../../src/md5.rs"]
#[allow(unreachable_pub, clippy::all)]
mod md5;

/// What a reader hands on, checked as it comes.
#[derive(Default)]
struct Blocks {
    /// Where each block of each disk begins and ends.
    seen: BTreeMap<String, BTreeMap<u64, u64>>,
    bytes: u64,
}

impl Blocks {
    fn add(&mut self, disk: &str, at: u64, bytes: &[u8]) {
        let end = at + bytes.len() as u64;
        assert!(end > at, "an empty block");
        self.bytes += end - at;
        let seen = self.seen.entry(disk.to_owned()).or_default();
        // No place of a disk twice: the second would win over the first.
        let before = seen.range(..end).next_back();
        assert!(before.is_none_or(|(_, last)| *last <= at), "a place twice");
        seen.insert(at, end);
    }

    /// Nothing past the end of a disk, and no more than the input can hold:
    /// deflate makes a byte into 1032 at most.
    fn check(&self, input: usize, size: impl Fn(&str) -> u64) {
        for (disk, seen) in &self.seen {
            let last = seen.last_key_value().map_or(0, |(_, end)| *end);
            assert!(last <= size(disk), "past the end of {disk}");
        }
        assert!(self.bytes <= input as u64 * 1100, "more than was there");
    }
}

impl Sink for Blocks {
    fn write(&mut self, device: &Device, at: u64, bytes: &[u8]) -> io::Result<()> {
        self.add(&device.name, at, bytes);
        Ok(())
    }
}

/// Decides, and reads the report as a terminal would: nothing in it moves the
/// cursor or hides text. What a plan asks for is within what a VM can have.
fn decide(conf: &Conf, found: &Found) {
    for options in [
        Options::default(),
        Options {
            name: Some("shop".to_owned()),
            networks: conf
                .nics
                .iter()
                .map(|n| (format!("net{}", n.number), "office".to_owned()))
                .collect(),
            notes: true,
            ..Options::default()
        },
    ] {
        let plan = Plan::of(conf, found, &options);
        for width in [0, 80] {
            let text = plan.text(width);
            let bad =
                |c: char| (c.is_control() && c != '\n') || ('\u{202a}'..='\u{202e}').contains(&c);
            assert!(!text.contains(bad), "{text:?}");
        }
        if plan.possible() {
            assert!((1..=64).contains(&plan.vcpus) && plan.memory_mib.is_multiple_of(2));
            assert!((1..=8).contains(&plan.disks.len()) && plan.cards.len() <= 4);
            assert_eq!(plan.disks.iter().filter(|d| d.boot).count(), 1);
            for d in &plan.disks {
                assert!(d.size != 0 && d.size <= d.size_gib << 30);
            }
        }
    }
}

/// Writes the MD5 of `raw` at `at`, over itself as zeros.
fn sum(raw: &mut [u8], at: usize) {
    raw[at..at + 16].fill(0);
    let sum = md5::md5(raw);
    raw[at..at + 16].copy_from_slice(&sum);
}

/// The headers' sums made right. A fuzzer can't write one, and would never see
/// what is behind them.
fn summed(data: &[u8]) -> Vec<u8> {
    let mut raw = data.to_vec();
    let len = raw
        .get(56..60)
        .map(|b| u32::from_be_bytes(b.try_into().unwrap()));
    let len = len.map_or(0, |n| n as usize);
    if len < 60 || len > raw.len() {
        return raw;
    }
    sum(&mut raw[..len], 32);
    let mut at = len;
    while let Some(extent) = raw.get_mut(at..at + 512) {
        let blocks = usize::from(u16::from_be_bytes([extent[6], extent[7]]));
        sum(extent, 24);
        at += 512 + blocks * 4096;
    }
    raw
}

/// A Proxmox backup, without its compression.
pub fn vma(data: &[u8]) {
    let data = summed(data);
    let Ok(reader) = Reader::open(data.as_slice()) else {
        return;
    };
    let header = reader.header().clone();
    let sizes: BTreeMap<String, u64> = header
        .devices
        .iter()
        .map(|d| (d.name.clone(), d.size))
        .collect();
    let conf = header.config("qemu-server.conf").map(Conf::parse);
    let mut blocks = Blocks::default();
    let whole = reader.unpack(&mut blocks).is_ok();
    blocks.check(data.len(), |name| sizes.get(name).copied().unwrap_or(0));
    if let (true, Some(Ok(conf))) = (whole, conf) {
        let found = Found {
            devices: sizes,
            taken: Some(header.taken),
            ..Found::default()
        };
        decide(&conf, &found);
    }
}

/// An `.ova`.
pub fn export(data: &[u8]) {
    let Ok(mut export) = Export::open_ova(Cursor::new(data)) else {
        return;
    };
    let mut blocks = Blocks::default();
    let found = export.unpack(|disk, at, bytes| {
        blocks.add(disk, at, bytes);
        Ok(())
    });
    if let Ok(found) = found {
        blocks.check(data.len(), |id| found.devices[id]);
        decide(&export.ovf.conf, &found);
    }
}

/// A disk by itself. The first byte says which kind.
pub fn disk(data: &[u8]) {
    let Some((kind, data)) = data.split_first() else {
        return;
    };
    let format = match kind {
        0 => Format::Vmdk,
        1 => Format::Qcow2,
        _ => Format::Raw,
    };
    let mut blocks = Blocks::default();
    let size = disk::unpack(format, Cursor::new(data), |at, bytes| {
        blocks.add("disk", at, bytes);
        Ok(())
    });
    if let Ok(size) = size {
        blocks.check(data.len(), |_| size);
    }
}

/// A Proxmox configuration, with a disk of some length for each that it has.
pub fn conf(data: &[u8]) {
    if let Ok(conf) = Conf::parse(data) {
        let drives = conf.drives.iter().map(|d| conf.device(&d.slot.to_string()));
        let found = Found {
            devices: drives.map(|name| (name, (32 << 30) + 1)).collect(),
            ..Found::default()
        };
        decide(&conf, &found);
    }
}

/// The description in an export.
pub fn ovf(data: &[u8]) {
    if let Ok(ovf) = Ovf::parse(data) {
        for file in &ovf.files {
            // The caller joins it to a folder.
            assert!(!file.name.contains(['/', '\\', ':']) && !file.name.starts_with('.'));
        }
        let found = Found {
            devices: ovf.disks.iter().map(|d| (d.id.clone(), d.size)).collect(),
            ..Found::default()
        };
        decide(&ovf.conf, &found);
    }
}

#[cfg(test)]
mod tests;
