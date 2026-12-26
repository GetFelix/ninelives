//! Requests about volumes, which `vm-placement` acts on.

use felixd_core::admission::{Allowed, Asked, Change, Refusal};
use nl_vm_placement::body;

use crate::{IMAGE_READ, invalid, known, not_supported, reads};

/// A grant to take and delete a volume's snapshots, and to make a volume from
/// one.
pub(crate) const SNAPSHOT: &str = "volume.snapshot";

/// A grant on a VM to back it up, and to make a volume from one of its
/// backups' disks (vm-backup.md, "Restore"), whether or not the VM is still
/// there.
pub(crate) const BACKUP: &str = "vm.backup";

pub(crate) const ALSO: &[&str] = &[IMAGE_READ, SNAPSHOT, BACKUP];

pub(crate) fn create(asked: &Asked) -> Result<Allowed, Refusal> {
    named(asked)?;
    let ask = body::volume(&asked.request.body).map_err(invalid)?;
    if ask.copies != 1 {
        return Err(not_supported("a volume with two copies"));
    }
    if let Some(image) = &ask.image {
        reads(asked, image)?;
    }
    if let Some((volume, _)) = ask.from.as_deref().and_then(body::snapshot_of) {
        asked.holds(SNAPSHOT, volume)?;
    }
    if let Some(backup) = &ask.backup {
        asked.holds(BACKUP, &backup.vm)?;
    }
    known()
}

pub(crate) fn grow(asked: &Asked) -> Result<Allowed, Refusal> {
    named(asked)?;
    body::grow(&asked.request.body).map_err(invalid)?;
    known()
}

/// Taking a snapshot, deleting one, and putting the volume back to one.
pub(crate) fn snapshot(asked: &Asked) -> Result<Allowed, Refusal> {
    named(asked)?;
    body::snapshot(&asked.request.body).map_err(invalid)?;
    known()
}

pub(crate) fn delete(asked: &Asked) -> Result<Allowed, Refusal> {
    named(asked)?;
    body::empty(&asked.request.body).map_err(invalid)?;
    Ok(Change::Delete.into())
}

fn named(asked: &Asked) -> Result<(), Refusal> {
    if body::volume_name_ok(&asked.request.key) {
        Ok(())
    } else {
        Err(Refusal::new(
            "invalid_key",
            "a volume's name is 1 to 64 of a-z, 0-9 and -",
        ))
    }
}
