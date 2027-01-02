//! What the machine has for VMs, which the placement controller counts with
//! (vm-placement.md, "A machine's drivers"): the driver says it before anything
//! else, and no VM is placed here until it did.

use std::collections::BTreeSet;
use std::net::SocketAddr;

use nl_driver_host::Has;
use nl_vm_qemu::{Board, VmId};

/// The most labels that the controller reads of a machine.
pub const MAX_LABELS: usize = 64;

/// What the machine keeps for itself: the host's own services, and what each
/// QEMU takes beside its guest's memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Keep {
    pub vcpus: u32,
    pub memory_mib: u64,
}

/// What VMs may have of the machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Machine {
    vcpus: u32,
    memory_mib: u64,
    labels: BTreeSet<String>,
    /// Cluster-reachable `IP:PORT` of this node's mTLS live migration listener (`#337`).
    migrate_addr: Option<SocketAddr>,
}

impl Machine {
    /// From the processors that are online, `/proc/meminfo` as it reads, and
    /// `ceiling`, the bytes that the group of all VMs may use, if it has a
    /// limit: the smaller of the two counts. A machine with less than it keeps
    /// has nothing for VMs.
    ///
    /// # Errors
    ///
    /// Text that isn't meminfo's, and a label that the controller wouldn't
    /// take: it would take nothing else of this machine either.
    pub fn new(
        processors: u32,
        meminfo: &str,
        ceiling: Option<u64>,
        keep: Keep,
        labels: BTreeSet<String>,
    ) -> Result<Self, String> {
        if labels.len() > MAX_LABELS {
            return Err(format!("more than {MAX_LABELS} labels"));
        }
        if let Some(label) = labels.iter().find(|l| VmId::new(l).is_err()) {
            return Err(format!(
                "the label {label:?} is not 1 to 64 of a-z, 0-9 and -"
            ));
        }
        let total = meminfo
            .lines()
            .find_map(|l| l.strip_prefix("MemTotal:"))
            .and_then(|l| l.trim().strip_suffix("kB"))
            .and_then(|n| n.trim().parse::<u64>().ok())
            .ok_or("no MemTotal in meminfo")?;
        let mib = ceiling
            .map_or(u64::MAX, |bytes| bytes >> 20)
            .min(total >> 10);
        Ok(Self {
            vcpus: processors.saturating_sub(keep.vcpus),
            memory_mib: mib.saturating_sub(keep.memory_mib),
            labels,
            migrate_addr: None,
        })
    }

    /// Sets the cluster-reachable `IP:PORT` advertised for this machine's mTLS
    /// live migration listener (`#337`).
    #[must_use]
    pub fn with_migrate_addr(mut self, addr: Option<SocketAddr>) -> Self {
        self.migrate_addr = addr;
        self
    }

    /// As the controller reads it.
    pub fn has(&self) -> Has {
        let mut has = Has::new();
        has.insert("vcpus".to_owned(), self.vcpus.into());
        has.insert("memory_mib".to_owned(), self.memory_mib.into());
        has.insert("processor".to_owned(), Board::HERE.processor().into());
        has.insert("labels".to_owned(), self.labels.iter().cloned().collect());
        if let Some(addr) = self.migrate_addr {
            has.insert("migrate_addr".to_owned(), addr.to_string().into());
        }
        has
    }
}

#[cfg(test)]
mod tests;
