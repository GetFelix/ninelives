//! Requests about volumes, which `vm-placement` acts on, and an operator's
//! order to use a copy of a volume of two copies, which `volume-copies` acts
//! on (storage-replicated.md, `use-copy`).

use std::collections::BTreeSet;

use felixd_core::admission::{Allowed, Asked, Change, Refusal};
use nl_vm_placement::body;

use crate::{IMAGE_READ, invalid, known, reads, storage, trust};

/// A grant to take and delete a volume's snapshots, and to make a volume from
/// one.
pub(crate) const SNAPSHOT: &str = "volume.snapshot";

/// A grant on a VM to back it up, and to make a volume from one of its
/// backups' disks (vm-backup.md, "Restore"), whether or not the VM is still
/// there.
pub(crate) const BACKUP: &str = "vm.backup";

pub(crate) const ALSO: &[&str] = &[IMAGE_READ, SNAPSHOT, BACKUP, storage::USE];

pub(crate) fn create(asked: &Asked) -> Result<Allowed, Refusal> {
    named(asked)?;
    let ask = body::volume(&asked.request.body).map_err(invalid)?;
    if ask.storage.is_none() {
        let empty = BTreeSet::new();
        let labels = ask.on.as_ref().map_or(&empty, |on| &on.labels);
        trust::check_asked_labels(asked, labels)?;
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
    storage::uses(asked, ask.storage.as_ref())?;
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

/// `ninelives:volume/use-copy@1`: accept the copy on `machine` as the volume
/// whatever it lacks, when the holder's machine is gone. `confirmed_off` is
/// the operator's word that the holder's machine is off; volume-copies
/// refuses the order without it, and while the holder still has its lease.
pub(crate) const USE_COPY: &str = "ninelives:volume/use-copy@1";

/// Who may give that order: it can undo writes a guest was told were made.
pub(crate) const USE_COPY_GRANT: &str = "volume.force";

pub(crate) fn use_copy(asked: &Asked) -> Result<Allowed, Refusal> {
    named(asked)?;
    let order = asked
        .request
        .body
        .as_object()
        .filter(|o| o.len() == 2)
        .and_then(|o| {
            Some((
                o.get("machine")?.as_str()?,
                o.get("confirmed_off")?.as_bool()?,
            ))
        });
    let Some((machine, confirmed_off)) = order else {
        return Err(invalid(
            r#"a use-copy order is {"machine", "confirmed_off"}"#,
        ));
    };
    if !body::vm_name_ok(machine) {
        return Err(invalid("a machine's name is 1 to 64 of a-z, 0-9 and -"));
    }
    if !confirmed_off {
        return Err(invalid(
            "confirmed_off: the holder's machine has to be off, said by whoever gives the order",
        ));
    }
    known()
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
