//! vm-qemu's side of the host loop (`nl_driver_host`): which VMs a machine's
//! list names, what of a VM is on this machine, and its drain without the
//! claim. The loop itself, claims, the list's floor and the second read
//! before a VM off the list is stopped (#478) are `nl_driver_host`'s, shared
//! with storage-local's driver.
//!
//! A VM taken off the list is stopped by its own task, then its claim let
//! go; one that runs here while another driver holds its claim, or whose
//! storage or port refused this driver's epoch (`Fenced`), is drained
//! without the claim. Losing the host claim stops every VM's loop but stops
//! no VM: silence never kills a running VM (driver-workloads.md).

use std::collections::BTreeSet;

use anyhow::{Context as _, Result};
use felixd_driver::actions::{ActionKey, Verdict};
use nl_vm_qemu::Qemu;

pub use nl_driver_host::{
    CHECK, CHECKPOINT, Config, EVERY, Has, HostPlugin, LOOK, OnHost, RECLAIM, Resources, SYSTEM,
    UNCLAIMED, WATCH_RETRY, host_claim_key, list_key, machine_event, placed_keys, placement,
    resource_task, run,
};

use crate::copy;
use crate::migration;
use crate::plugin::{Hypervisor, Seen, VmPlugin};
use crate::wire;

/// Whether anything of the VM is on this host: a QEMU that has not exited,
/// a fenced one, or volumes still open.
pub fn runs_here(seen: &Seen) -> bool {
    !matches!(seen.qemu, Qemu::Absent | Qemu::Exited { .. }) || seen.disks_open.is_some()
}

impl<H: Hypervisor + 'static> HostPlugin for VmPlugin<H> {
    fn name(&self) -> &str {
        wire::PLUGIN
    }

    async fn has(&self) -> Result<Has> {
        Ok(self.machine.has())
    }

    fn list(&self, value: &[u8]) -> Result<BTreeSet<String>> {
        let vms = wire::host_vms(value)?;
        let copies = wire::host_copies(value)?;
        let migrations = wire::host_migrations(value)?;
        Ok(vms
            .iter()
            .map(wire::vm_key)
            .chain(copies)
            .chain(migrations)
            .collect())
    }

    async fn on_host(&self, key: &str) -> Result<OnHost> {
        if copy::is(key) {
            // What it holds goes on by itself, whoever has its claim.
            return Ok(OnHost {
                here: self.host.see_copy(key) != copy::Seen::default(),
                fenced: false,
            });
        }
        if migration::is(key) {
            return Ok(OnHost {
                here: self.host.see_migration(key) != migration::Seen::default(),
                fenced: false,
            });
        }
        let id = wire::vm_of(key).with_context(|| format!("{key} is not a VM's key"))?;
        let seen = self.host.see(&id).await?;
        Ok(OnHost {
            here: runs_here(&seen),
            fenced: seen.qemu == Qemu::Fenced,
        })
    }

    async fn here(&self) -> Result<Vec<String>> {
        Ok(self
            .host
            .running()
            .await?
            .iter()
            .map(wire::vm_key)
            .chain(self.host.copies())
            .chain(self.host.migrations())
            .collect())
    }

    async fn drain(&self, key: &str, epoch: u64, step: &ActionKey) -> Result<Verdict> {
        if copy::is(key) {
            self.host.let_go(key);
            return Ok(Verdict::Done);
        }
        if migration::is(key) {
            self.host.forget_migration(key);
            return Ok(Verdict::Done);
        }
        let id = wire::vm_of(key).with_context(|| format!("{key} is not a VM's key"))?;
        self.host.drain(&id, epoch, step).await
    }
}

#[cfg(test)]
mod tests;
