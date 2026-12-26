//! Requests about storage boxes, which `vm-placement` acts on, and the grant to
//! put a volume on one (storage-box.md).

use felixd_core::admission::{Allowed, Asked, Change, Refusal};
use nl_vm_placement::body::{self, OnStorage};

use crate::{invalid, known};

/// A grant on a credential, for each one a box is signed in to with.
pub(crate) const CREDENTIAL_USE: &str = "credential.use";
/// A grant on a box, for each one a volume is made on.
pub(crate) const USE: &str = "storage.use";

pub(crate) const ALSO: &[&str] = &[CREDENTIAL_USE];

/// Without the grant on the credential, whoever adds a box could have its
/// password sent to a box of their own.
pub(crate) fn add(asked: &Asked) -> Result<Allowed, Refusal> {
    named(asked)?;
    let storage = body::storage(&asked.request.body).map_err(invalid)?;
    if let Some(credential) = storage.credential() {
        asked.holds(CREDENTIAL_USE, credential)?;
    }
    known()
}

/// Whether a volume is on it is for `vm-placement` to say.
pub(crate) fn remove(asked: &Asked) -> Result<Allowed, Refusal> {
    named(asked)?;
    body::empty(&asked.request.body).map_err(invalid)?;
    Ok(Change::Delete.into())
}

/// Asks for the grant to put a volume on the box that `on` names, if it names
/// one.
pub(crate) fn uses(asked: &Asked, on: Option<&OnStorage>) -> Result<(), Refusal> {
    match on {
        Some(on) => asked.holds(USE, &on.name),
        None => Ok(()),
    }
}

fn named(asked: &Asked) -> Result<(), Refusal> {
    if body::vm_name_ok(&asked.request.key) {
        Ok(())
    } else {
        Err(Refusal::new(
            "invalid_key",
            "a storage box's name is 1 to 64 of a-z, 0-9 and -",
        ))
    }
}
