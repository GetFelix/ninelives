//! Requests about volumes, which `vm-placement` acts on.

use felixd_core::admission::{Allowed, Asked, Change, Refusal};
use nl_vm_placement::body;

use crate::{IMAGE_READ, invalid, known, not_supported, reads};

pub(crate) const ALSO: &[&str] = &[IMAGE_READ];

pub(crate) fn create(asked: &Asked) -> Result<Allowed, Refusal> {
    named(asked)?;
    let ask = body::volume(&asked.request.body).map_err(invalid)?;
    if ask.from.is_some() {
        // It needs a grant on what it copies, whose name has no form yet.
        return Err(not_supported("a volume from a snapshot or a backup"));
    }
    if ask.copies != 1 {
        return Err(not_supported("a volume with two copies"));
    }
    if let Some(image) = &ask.image {
        reads(asked, image)?;
    }
    known()
}

pub(crate) fn grow(asked: &Asked) -> Result<Allowed, Refusal> {
    named(asked)?;
    body::grow(&asked.request.body).map_err(invalid)?;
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
            "a volume's name is 1 to 80 of a-z, 0-9 and -",
        ))
    }
}
