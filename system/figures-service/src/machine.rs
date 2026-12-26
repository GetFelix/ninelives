//! The files of the machine that the service opens: `/proc`'s totals, the lists
//! of disks and network cards, the data partition and the slots' control groups.

use std::collections::BTreeSet;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use nl_figures::read::{self, Node, Vm};

/// The most that is read of one file. `/proc/stat` has a line for each
/// processor and all interrupts.
const MAX: u64 = 1 << 20;

/// Where things are.
#[derive(Debug, Clone)]
pub struct Places {
    pub proc: PathBuf,
    pub sys: PathBuf,
    /// The data partition's directory.
    pub data: Option<PathBuf>,
    /// The control group that has one for each slot, by number.
    pub slots: Option<PathBuf>,
}

impl Default for Places {
    fn default() -> Self {
        Places {
            proc: "/proc".into(),
            sys: "/sys".into(),
            data: None,
            slots: None,
        }
    }
}

impl Places {
    /// The kernel's id of this boot.
    pub fn boot(&self) -> Option<String> {
        let id = text(&self.proc.join("sys/kernel/random/boot_id"))?;
        Some(id.trim().to_owned()).filter(|id| !id.is_empty())
    }

    /// How long the machine has been up, in milliseconds.
    pub fn uptime(&self) -> Option<u64> {
        read::uptime(&text(&self.proc.join("uptime"))?)
    }

    /// The machine's counters now.
    pub fn node(&self) -> Node {
        let proc = |name: &str| text(&self.proc.join(name));
        let disks = devices(&self.sys.join("block"));
        let cards = devices(&self.sys.join("class/net"));
        Node {
            cpu: proc("stat").as_deref().and_then(read::cpu),
            mem: proc("meminfo").as_deref().and_then(read::memory),
            data: self.data.as_deref().and_then(used),
            disks: proc("diskstats")
                .map(|text| read::disks(&text, &disks))
                .unwrap_or_default(),
            cards: proc("net/dev")
                .map(|text| read::cards(&text, &cards))
                .unwrap_or_default(),
        }
    }

    /// The processor time and memory of the VM in a slot. Its group is the
    /// slot's `run`, and the launcher beside it isn't the VM's (0017).
    pub fn slot(&self, slot: u64) -> Vm {
        let file = |name: &str| {
            let group = self.slots.as_ref()?.join(slot.to_string()).join("run");
            text(&group.join(name))
        };
        Vm {
            cpu_us: file("cpu.stat").as_deref().and_then(read::group_cpu),
            mem: file("memory.current").and_then(|text| text.trim().parse().ok()),
            ..Vm::default()
        }
    }
}

/// The names under `dir` that are hardware: those with a `device`. A partition
/// isn't listed there, and a mapping, a loop, a bridge or a tap has none, whose
/// bytes would count twice.
fn devices(dir: &Path) -> BTreeSet<String> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return BTreeSet::new();
    };
    entries
        .flatten()
        .filter(|entry| entry.path().join("device").exists())
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect()
}

/// Blocks in use, and blocks that anybody could use: what `df` shows.
fn used(data: &Path) -> Option<(u64, u64)> {
    let stat = rustix::fs::statvfs(data).ok()?;
    let used = stat.f_blocks.checked_sub(stat.f_bfree)?;
    Some((used, used.checked_add(stat.f_bavail)?))
}

fn text(path: &Path) -> Option<String> {
    let mut text = String::new();
    let file = std::fs::File::open(path).ok()?;
    file.take(MAX).read_to_string(&mut text).ok()?;
    Some(text)
}

#[cfg(test)]
pub(crate) mod tests;
