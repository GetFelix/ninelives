//! Requests about VMs, which `vm-placement` acts on.

use std::collections::BTreeSet;

use felixd_core::admission::{Allowed, Asked, Change, Refusal};
use nl_vm_placement::body::{self, BodyError, VmAsk};
use serde_json::Value;

use crate::{
    IMAGE_READ, NETWORK_ATTACH, VOLUME_ATTACH, VOLUME_CREATE, invalid, reads, storage, trust,
};

pub(crate) const CREATE: &str = "ninelives:vm/create@1";
pub(crate) const START: &str = "ninelives:vm/start@1";
pub(crate) const STOP: &str = "ninelives:vm/stop@1";
pub(crate) const RESTART: &str = "ninelives:vm/restart@1";
pub(crate) const MIGRATE: &str = "ninelives:vm/migrate@1";
pub(crate) const SNAPSHOT: &str = "ninelives:vm/snapshot@1";

/// Grant required on the VM's key when choosing explicit NIC MAC addresses
/// (vm-import.md, "The request", invariant N5).
pub(crate) const VM_IMPORT: &str = "vm.import";

/// The grants on what a VM's description names. Without them anybody who may
/// make a VM could read any volume and join any network by naming it, or make
/// a volume that somebody else is about to make and then boots from.
pub(crate) const ALSO: &[&str] = &[
    NETWORK_ATTACH,
    VOLUME_ATTACH,
    VOLUME_CREATE,
    IMAGE_READ,
    storage::USE,
    VM_IMPORT,
];

pub(crate) fn create(asked: &Asked) -> Result<Allowed, Refusal> {
    let exclusive = describe(asked, body::vm)?;
    Ok(Change::Hold(trust::vm_kept_body(&exclusive)).into())
}

pub(crate) fn reconfigure(asked: &Asked) -> Result<Allowed, Refusal> {
    let exclusive = describe(asked, body::reconfigure)?;
    if asked.held().is_some() {
        Ok(Change::Hold(trust::vm_kept_body(&exclusive)).into())
    } else {
        changed()
    }
}

/// A request about a VM that is there. One that nobody made here, as an app's
/// copy's, isn't noted by it: it goes without a request, and its name would be
/// taken for good.
fn changed() -> Result<Allowed, Refusal> {
    Ok(Change::Keep.into())
}

/// The VM's description, whole. What it names is asked for in the order it
/// stands there, so the refusal is of the first.
fn describe(
    asked: &Asked,
    read: fn(&Value) -> Result<VmAsk, BodyError>,
) -> Result<BTreeSet<String>, Refusal> {
    named(asked)?;
    let ask = read(&asked.request.body).map_err(invalid)?;
    trust::check_asked_labels(asked, &ask.on)?;
    for disk in &ask.disks {
        if let Some(volume) = &disk.volume {
            asked.holds(VOLUME_ATTACH, volume)?;
        }
        // One without a name gets the VM's, which is the request's own key.
        if let Some(name) = &disk.name {
            asked.holds(VOLUME_CREATE, name)?;
        }
        if let Some(image) = &disk.image {
            reads(asked, image)?;
        }
        storage::uses(asked, disk.storage.as_ref())?;
    }
    // An ISO in a CD drive is read as a disk's image is.
    for cd in &ask.cds {
        reads(asked, &cd.image)?;
    }
    for nic in &ask.nics {
        asked.holds(NETWORK_ATTACH, &nic.network)?;
        if nic.mac.is_some() {
            asked.holds(VM_IMPORT, &asked.request.key)?;
        }
    }
    Ok(trust::exclusive_in_set(&ask.on))
}

pub(crate) fn start(asked: &Asked) -> Result<Allowed, Refusal> {
    named(asked)?;
    body::start(&asked.request.body).map_err(invalid)?;
    changed()
}

pub(crate) fn stop(asked: &Asked) -> Result<Allowed, Refusal> {
    named(asked)?;
    body::stop(&asked.request.body).map_err(invalid)?;
    changed()
}

/// `vm.stop` by its rule, and `vm.start` on the same VM here: it ends on.
pub(crate) fn restart(asked: &Asked) -> Result<Allowed, Refusal> {
    named(asked)?;
    body::stop(&asked.request.body).map_err(invalid)?;
    asked.holds("vm.start", &asked.request.key)?;
    changed()
}

pub(crate) fn migrate(asked: &Asked) -> Result<Allowed, Refusal> {
    named(asked)?;
    body::migrate(&asked.request.body).map_err(invalid)?;
    trust::check_vm_migrate(asked)?;
    changed()
}

pub(crate) fn snapshot(asked: &Asked) -> Result<Allowed, Refusal> {
    named(asked)?;
    body::snapshot(&asked.request.body).map_err(invalid)?;
    changed()
}

pub(crate) fn delete(asked: &Asked) -> Result<Allowed, Refusal> {
    named(asked)?;
    body::delete(&asked.request.body).map_err(invalid)?;
    Ok(Change::Delete.into())
}

fn named(asked: &Asked) -> Result<(), Refusal> {
    if body::vm_name_ok(&asked.request.key) {
        Ok(())
    } else {
        Err(Refusal::new(
            "invalid_key",
            "a VM's name is 1 to 64 of a-z, 0-9 and -",
        ))
    }
}
