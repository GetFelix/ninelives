//! Requests about a VM's backups (docs/components/vm-backup.md), which the
//! `vm-backup` controller acts on. Both are keyed by the VM's name and need
//! `vm.backup` on it; `nl_vm_backup::body` reads them here as there.

use felixd_core::admission::{Allowed, Asked, Refusal};
use nl_vm_backup::body;
use nl_vm_placement::body::vm_name_ok;

use crate::{invalid, known};

pub(crate) use body::{NOW, SCHEDULE};

pub(crate) fn schedule(asked: &Asked) -> Result<Allowed, Refusal> {
    named(asked)?;
    body::schedule(&asked.request.body).map_err(invalid)?;
    known()
}

pub(crate) fn now(asked: &Asked) -> Result<Allowed, Refusal> {
    named(asked)?;
    body::now(&asked.request.body).map_err(invalid)?;
    known()
}

fn named(asked: &Asked) -> Result<(), Refusal> {
    if vm_name_ok(&asked.request.key) {
        Ok(())
    } else {
        Err(Refusal::new(
            "invalid_key",
            "a VM's name is 1 to 64 of a-z, 0-9 and -",
        ))
    }
}
