//! What the workload `images` says of an image.

use anyhow::Result;
use nl_vm_backup::links::State;
use nl_vm_images::library::controller::{ENTRY, IMAGE};
use nl_vm_images::library::read_entry;
use nl_vm_images::library::shown::{self, Shown};
use nl_vm_images::links::Request;
use nl_vm_images::{Entry, ImageId};

/// The workload's records, by their keys: the last one of each.
pub trait Records: Sync {
    /// `None` when there is none, or it was deleted.
    fn get(&self, key: &str) -> impl Future<Output = Result<Option<Vec<u8>>>> + Send;
}

/// The two records of one image, as far as there are any.
#[derive(Debug, Default)]
pub struct Found {
    pub entry: Option<Entry>,
    pub state: Option<State>,
}

/// The records of the image that `request` is about.
pub async fn find(records: &impl Records, request: &Request) -> Result<Found> {
    let ns = &request.namespace;
    let Some(raw) = records.get(&entry_key(ns, &request.image)).await? else {
        return Ok(Found::default());
    };
    let entry = read_entry(&raw).map_err(|why| anyhow::anyhow!("an image's entry: {why}"))?;
    let raw = records.get(&format!("{IMAGE}{ns}/{}", entry.name)).await?;
    let shown = raw.and_then(|raw| Shown::read(&raw));
    // Of another image by now, which has this one's name.
    let shown = shown.filter(|shown| shown.id == request.image);
    let state = shown.map(|shown| match shown.state {
        shown::State::Uploading(_) => State::Uploading {
            writer: shown.owner,
        },
        shown::State::Uploaded => State::Uploaded,
        shown::State::Refused(_) => State::Refused,
    });
    let entry = Some(entry);
    Ok(Found { entry, state })
}

/// The key of an image's entry.
pub fn entry_key(namespace: &str, id: &ImageId) -> String {
    format!("{ENTRY}{namespace}/{id}")
}
