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

/// The two views.
#[derive(Debug, Clone, Copy)]
enum View {
    Placement,
    Ipam,
}

/// What a controller last said of each key that is read. Any node of
/// `system` can write a key of cache `views`: what it writes there makes the
/// key [`Found::NotYet`], or names an older output. Neither takes away what was
/// read, so the last output stands until a later one is read. The VMs' rules
/// (vm-rules.md) are read this way too.
#[derive(Debug, Default)]
pub struct Kept {
    /// The last output read for each key, a deleted one's empty.
    last: BTreeMap<String, (u64, Vec<u8>)>,
    /// The keys read since [`Kept::done`].
    seen: BTreeSet<String>,
}

impl Kept {
    /// What the controller last said of `key` in `view`, and at which output,
    /// `None` when it deleted it or never named it. `waiting` is set when the
    /// view doesn't say.
    pub async fn get(
        &mut self,
        view: &impl Source,
        key: String,
        waiting: &mut bool,
    ) -> Result<Option<(u64, Vec<u8>)>> {
        let now = match view.get(&key).await? {
            Found::Set { version, value } => Some((version, value)),
            Found::Deleted { version } => Some((version, Vec::new())),
            Found::Absent => {
                self.last.remove(&key);
                None
            }
            Found::NotYet => {
                *waiting = true;
                None
            }
        };
        if let Some(now) = now
            && self.last.get(&key).is_none_or(|last| last.0 <= now.0)
        {
            self.last.insert(key.clone(), now);
        }
        let value = self.last.get(&key).cloned();
        self.seen.insert(key);
        Ok(value.filter(|(_, value)| !value.is_empty()))
    }

    /// Everything is read: a key that wasn't is forgotten.
    pub fn done(&mut self) {
        let seen = std::mem::take(&mut self.seen);
        self.last.retain(|key, _| seen.contains(key));
    }
}

/// Where the two views are read, and what they last said.
pub struct Reader<P, I> {
    host: String,
    /// vm-placement's view `desired`.
    placement: P,
    /// ipam's view `out`.
    ipam: I,
    kept: Kept,
}

impl<P: Source, I: Source> Reader<P, I> {
    pub fn new(host: String, placement: P, ipam: I) -> Self {
        Self {
            host,
            placement,
            ipam,
            kept: Kept::default(),
        }
    }

    async fn get(
        &mut self,
        view: View,
        key: String,
        waiting: &mut bool,
    ) -> Result<Option<Vec<u8>>> {
        let read = match view {
            View::Placement => self.kept.get(&self.placement, key, waiting).await?,
            View::Ipam => self.kept.get(&self.ipam, key, waiting).await?,
        };
        Ok(read.map(|(_, value)| value))
    }

    /// Reads the host entry, each VM's entry, each NIC's lease and each
    /// lease's network. A Felix error ends the read, which the caller tries
    /// again; a record that doesn't parse is left out and named.
    pub async fn read(&mut self) -> Result<Read> {
        let mut waiting = false;
        let mut left_out = Vec::new();
        let host = host_key(&self.host);
        let host = self.get(View::Placement, host, &mut waiting).await?;
        let vms = host.map_or(Ok(Vec::new()), |value| leases::host_vms(&value));
        let vms = vms.unwrap_or_else(|why| {
            left_out.push(format!("host {}: {why}", self.host));
            Vec::new()
        });
        let mut found: BTreeMap<String, LeaseRecord> = BTreeMap::new();
        for vm in &vms {
            let entry = self.get(View::Placement, vm_key(vm), &mut waiting).await?;
            let nics = match entry.map_or(Ok(0), |value| leases::nics(&value)) {
                Ok(nics) => nics,
                Err(why) => {
                    left_out.push(format!("{vm}: {why}"));
                    continue;
                }
            };
            for nic in 0..nics {
                let at = format!("{vm}/{nic}");
                let record = self
                    .get(View::Ipam, lease_key(vm, nic), &mut waiting)
                    .await?;
                match record.map(|value| leases::lease(&value)) {
                    Some(Ok(lease)) => {
                        found.insert(at, lease);
                    }
                    Some(Err(why)) => left_out.push(format!("{at}: {why}")),
                    None => {}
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
            let record = self
                .get(View::Ipam, network_key(name), &mut waiting)
                .await?;
            match record.map(|value| leases::network(&value)) {
                Some(Ok(Some(network))) => {
                    networks.insert(name.to_owned(), network);
                }
                Some(Err(why)) => left_out.push(format!("network {name}: {why}")),
                Some(Ok(None)) | None => {}
            }
        }
        self.kept.done();
        let mut wanted = leases::assemble(&found, &networks);
        wanted.left_out.splice(0..0, left_out);
        Ok(Read { wanted, waiting })
    }
}

#[cfg(test)]
mod tests;
