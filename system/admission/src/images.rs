//! Requests about disk images, which `images` and `nl-links` act on
//! (docs/components/vm-images.md).

use felixd_core::admission::{Allowed, Asked, Change, Refusal};
use nl_vm_images::library::{body, key};

use crate::{invalid, known};

pub(crate) const UPLOAD: &str = "image.upload";
pub(crate) const DELETE: &str = "image.delete";

pub(crate) fn create(asked: &Asked) -> Result<Allowed, Refusal> {
    let name = named(asked)?;
    body::create(name, &asked.request.body).map_err(invalid)?;
    known()
}

pub(crate) fn finish(asked: &Asked) -> Result<Allowed, Refusal> {
    named(asked)?;
    body::finish(&asked.request.body).map_err(invalid)?;
    known()
}

pub(crate) fn delete(asked: &Asked) -> Result<Allowed, Refusal> {
    named(asked)?;
    body::delete(&asked.request.body).map_err(invalid)?;
    Ok(Change::Delete.into())
}

/// Links to upload an image's bytes with. They are asked for before the image
/// has a record too, so nothing is kept of it here.
pub(crate) fn upload_links(asked: &Asked) -> Result<Allowed, Refusal> {
    named(asked)?;
    body::upload_links(&asked.request.key, &asked.request.body).map_err(invalid)?;
    Ok(Change::Keep.into())
}

/// A link to delete the bytes of an image that has no record any more.
pub(crate) fn delete_link(asked: &Asked) -> Result<Allowed, Refusal> {
    named(asked)?;
    body::delete_link(&asked.request.key, &asked.request.body).map_err(invalid)?;
    Ok(Change::Keep.into())
}

/// The name in the request's key, `<namespace>_<name>`.
fn named<'a>(asked: &'a Asked) -> Result<&'a str, Refusal> {
    let of = key(&asked.request.key).map(|(_, name)| name);
    of.ok_or_else(|| {
        Refusal::new(
            "invalid_key",
            "an image is <namespace>_<name>, a name of 1 to 64 of a-z, 0-9, - and . that isn't an id",
        )
    })
}
