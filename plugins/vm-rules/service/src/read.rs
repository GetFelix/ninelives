//! The rules of this machine's VMs, from vm-placement's view `desired`, and
//! the addresses of the networks they name, from ipam's view `out`.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;
use felixd_driver::desired::Source;
use nl_guest_dhcp::leases::host_vms;
use nl_guest_dhcp::source::{Kept, host_key as placed_key, network_key};
use nl_vm_rules::rule::ENTRY;

use crate::record::{self, Card, Which};

/// What one VM's ports are held to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vm {
    /// The output of vm-placement that says so.
    pub at: u64,
    /// Each card, and its port's entry.
    pub cards: Vec<(Which, [u8; ENTRY])>,
}

/// One read of everything.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Read {
    pub vms: BTreeMap<String, Vm>,
    /// Something isn't there yet, so this is to be read again soon.
    pub waiting: bool,
    /// What couldn't be taken as it is, and why.
    pub left_out: Vec<String>,
}

/// The two views, and what they last said.
pub struct Reader<P, I> {
    host: String,
    placement: P,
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

    pub async fn read(&mut self) -> Result<Read> {
        let mut out = Read::default();
        let key = placed_key(&self.host);
        let placed = self
            .kept
            .get(&self.placement, key, &mut out.waiting)
            .await?;
        let names = placed.map_or(Ok(Vec::new()), |(_, value)| host_vms(&value));
        let names = names.unwrap_or_else(|why| {
            out.left_out.push(format!("{}: {why}", self.host));
            Vec::new()
        });
        let mut vms: BTreeMap<String, (u64, Vec<Card>)> = BTreeMap::new();
        for vm in names {
            let key = record::vm_key(&vm);
            let said = self
                .kept
                .get(&self.placement, key, &mut out.waiting)
                .await?;
            match said.map(|(at, value)| (at, record::cards(&value))) {
                Some((at, Ok(cards))) => {
                    vms.insert(vm, (at, cards));
                }
                Some((_, Err(why))) => out.left_out.push(format!("{vm}: {why}")),
                // It is on its way: the two are written one after the other.
                None => out.waiting = true,
            }
        }
        let named: BTreeSet<&str> = vms
            .values()
            .flat_map(|(_, cards)| cards.iter().flat_map(record::names))
            .collect();
        let mut networks = BTreeMap::new();
        for name in named {
            let key = network_key(name);
            let said = self.kept.get(&self.ipam, key, &mut out.waiting).await?;
            match said.map(|(_, value)| record::network(&value)) {
                Some(Ok(range)) => {
                    networks.insert(name.to_owned(), range);
                }
                Some(Err(why)) => out.left_out.push(format!("network {name}: {why}")),
                None => out.left_out.push(format!(
                    "network {name}: not there, so rules from it let nobody in"
                )),
            }
        }
        self.kept.done();
        for (vm, (at, cards)) in vms {
            let held = cards
                .iter()
                .filter_map(|card| Some((card.which, record::held(card, &networks)?)))
                .collect();
            out.vms.insert(vm, Vm { at, cards: held });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests;
