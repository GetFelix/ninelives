//! The responder's read on Felix (guest-leases.md, "The responder's read"):
//! this machine's host entry and its VMs' entries in vm-placement's view
//! `desired`, and their NICs' leases and those leases' networks in ipam's
//! view `out`, both in `system` (0019). Each read is checked against the
//! controller's own output record (`felixd_driver::desired::Felix`), so an
//! entry any node could have written into cache `views` is never served.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;
use felixd_driver::desired::{Found, Source};

use crate::leases::{self, LeaseRecord, NetworkRecord, Wanted};

/// vm-qemu's keys in vm-placement's view.
pub const PLUGIN: &str = "vm-qemu";

/// The host's entry: the VMs placed on it.
pub fn host_key(host: &str) -> String {
    format!("{PLUGIN}.host.{host}")
}

/// A VM's entry.
pub fn vm_key(vm: &str) -> String {
    format!("{PLUGIN}.vm.{vm}")
}

/// A NIC's lease in ipam's view.
pub fn lease_key(vm: &str, nic: usize) -> String {
    format!("lease/{vm}/{nic}")
}

/// A network in ipam's view.
pub fn network_key(name: &str) -> String {
    format!("network/{name}")
}

/// One read of everything served, and whether a record it needs isn't there
/// yet: a lease being decided, or a network not yet in the view. The caller
/// reads again sooner while one is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Read {
    pub wanted: Wanted,
    pub waiting: bool,
}

/// Where the two views are read.
pub struct Reader<P, I> {
    pub host: String,
    /// vm-placement's view `desired`.
    pub placement: P,
    /// ipam's view `out`.
    pub ipam: I,
}

impl<P: Source, I: Source> Reader<P, I> {
    /// Reads the host entry, each VM's entry, each NIC's lease and each
    /// lease's network. A Felix error ends the read, which the caller tries
    /// again; a record that doesn't parse is left out and named.
    pub async fn read(&self) -> Result<Read> {
        let mut out = Read::default();
        let mut left_out = Vec::new();
        let vms = match self.placement.get(&host_key(&self.host)).await? {
            Found::Set { value, .. } => match leases::host_vms(&value) {
                Ok(vms) => vms,
                Err(why) => {
                    left_out.push(format!("host {}: {why}", self.host));
                    Vec::new()
                }
            },
            Found::NotYet => {
                out.waiting = true;
                Vec::new()
            }
            Found::Absent | Found::Deleted { .. } => Vec::new(),
        };
        let mut found: BTreeMap<String, LeaseRecord> = BTreeMap::new();
        for vm in &vms {
            let nics = match self.placement.get(&vm_key(vm)).await? {
                Found::Set { value, .. } => match leases::nics(&value) {
                    Ok(n) => n,
                    Err(why) => {
                        left_out.push(format!("{vm}: {why}"));
                        continue;
                    }
                },
                Found::NotYet => {
                    out.waiting = true;
                    continue;
                }
                Found::Absent | Found::Deleted { .. } => continue,
            };
            for nic in 0..nics {
                let at = format!("{vm}/{nic}");
                match self.ipam.get(&lease_key(vm, nic)).await? {
                    Found::Set { value, .. } => match leases::lease(&value) {
                        Ok(lease) => {
                            found.insert(at, lease);
                        }
                        Err(why) => left_out.push(format!("{at}: {why}")),
                    },
                    Found::NotYet => out.waiting = true,
                    Found::Absent | Found::Deleted { .. } => {}
                }
            }
        }
        let names: BTreeSet<&str> = found
            .values()
            .filter_map(|l| match l {
                LeaseRecord::Leased { network, .. } => Some(network.as_str()),
                LeaseRecord::None => None,
            })
            .collect();
        let mut networks: BTreeMap<String, NetworkRecord> = BTreeMap::new();
        for name in names {
            match self.ipam.get(&network_key(name)).await? {
                Found::Set { value, .. } => match leases::network(&value) {
                    Ok(Some(n)) => {
                        networks.insert(name.to_owned(), n);
                    }
                    Ok(None) => {}
                    Err(why) => left_out.push(format!("network {name}: {why}")),
                },
                Found::NotYet => out.waiting = true,
                Found::Absent | Found::Deleted { .. } => {}
            }
        }
        out.wanted = leases::assemble(&found, &networks);
        out.wanted.left_out.splice(0..0, left_out);
        Ok(out)
    }
}

#[cfg(test)]
mod tests;
