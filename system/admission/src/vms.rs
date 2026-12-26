//! Requests about VMs, which `vm-placement` acts on.

use felixd_core::admission::{Allowed, Asked, Change, Refusal};
use nl_vm_placement::body;

use crate::{IMAGE_READ, NETWORK_ATTACH, VOLUME_ATTACH, VOLUME_CREATE, invalid, known, reads};

pub(crate) const CREATE: &str = "ninelives:vm/create@1";
pub(crate) const START: &str = "ninelives:vm/start@1";
pub(crate) const STOP: &str = "ninelives:vm/stop@1";

/// The grants on what a VM's description names. Without them anybody who may
/// make a VM could read any volume and join any network by naming it, or make
/// a volume that somebody else is about to make and then boots from.
pub(crate) const ALSO: &[&str] = &[NETWORK_ATTACH, VOLUME_ATTACH, VOLUME_CREATE, IMAGE_READ];

/// `create` and `reconfigure`: the VM's description, whole. What it names is
/// asked for in the order it stands there, so the refusal is of the first.
pub(crate) fn describe(asked: &Asked) -> Result<Allowed, Refusal> {
    named(asked)?;
    let ask = body::vm(&asked.request.body).map_err(invalid)?;
    holds_what_it_names(asked, &ask)
}

/// `reconfigure`: as `create`, without a create's `start`.
pub(crate) fn reconfigure(asked: &Asked) -> Result<Allowed, Refusal> {
    named(asked)?;
    let ask = body::reconfigure(&asked.request.body).map_err(invalid)?;
    holds_what_it_names(asked, &ask)
}

fn holds_what_it_names(asked: &Asked, ask: &body::VmAsk) -> Result<Allowed, Refusal> {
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
    }
    for nic in &ask.nics {
        asked.holds(NETWORK_ATTACH, &nic.network)?;
    }
    known()
}

pub(crate) fn start(asked: &Asked) -> Result<Allowed, Refusal> {
    named(asked)?;
    body::start(&asked.request.body).map_err(invalid)?;
    known()
}

pub(crate) fn stop(asked: &Asked) -> Result<Allowed, Refusal> {
    named(asked)?;
    // A forced stop, and a time of its own up to an hour, reach the driver
    // (vm-placement.md, "A VM's life").
    body::stop(&asked.request.body).map_err(invalid)?;
    known()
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
