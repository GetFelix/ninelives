//! What storage-local's driver reads from the placement controller's view
//! `desired`, as JSON, and what it writes as a volume's status in its observed entry. The
//! placement controller writes both entries (vm-placement.md):
//!
//! - `storage-local.host.<host>`: the volumes on the machine, by id. The
//!   driver follows this one key and claims each volume it lists.
//! - `storage-local.volume.<id>`: one per volume, its length and owner.
//!
//! Both are read strictly: an unknown field or a format other than this
//! build's is an error, and the driver acts on nothing from that entry.

use anyhow::{Context as _, Result, bail};
use nl_storage_local::{Observed, VolumeId};
use serde::Deserialize;
use serde_json::json;

/// The format of both entries this build reads.
pub const FORMAT: u32 = 1;
/// The plugin's name, the first part of every key it claims.
pub const PLUGIN: &str = "storage-local";
/// Most volumes one machine's list holds: 4096 VMs of up to eight volumes.
pub const MAX_VOLUMES: usize = 32_768;
/// Longest entry read: a list of 32768 ids under 2.2 MiB.
pub const MAX_ENTRY: usize = 3 << 20;

/// The desired key of a machine's volume list.
pub fn host_key(host: &str) -> String {
    format!("{PLUGIN}.host.{host}")
}

/// A volume's desired entry and claim key.
pub fn volume_key(id: &VolumeId) -> String {
    format!("{PLUGIN}.volume.{}", id.as_str())
}

/// The volume a claim key names, if it is one.
pub fn volume_of(key: &str) -> Option<VolumeId> {
    key.strip_prefix(PLUGIN)
        .and_then(|k| k.strip_prefix(".volume."))
        .and_then(|id| VolumeId::new(id).ok())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HostEntry {
    format: u32,
    volumes: Vec<String>,
}

/// The volumes a machine's list names, sorted and each once.
pub fn host_volumes(bytes: &[u8]) -> Result<Vec<VolumeId>> {
    if bytes.len() > MAX_ENTRY {
        bail!("volume list is {} bytes, over {MAX_ENTRY}", bytes.len());
    }
    let e: HostEntry = serde_json::from_slice(bytes).context("a volume list")?;
    if e.format != FORMAT {
        bail!("volume list format {}, this build reads {FORMAT}", e.format);
    }
    if e.volumes.len() > MAX_VOLUMES {
        bail!(
            "volume list holds {} volumes, over {MAX_VOLUMES}",
            e.volumes.len()
        );
    }
    let mut ids = e
        .volumes
        .iter()
        .map(|v| VolumeId::new(v).map_err(|e| anyhow::anyhow!("volume id {v:?}: {e}")))
        .collect::<Result<Vec<_>>>()?;
    ids.sort();
    ids.dedup();
    Ok(ids)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VolumeWire {
    format: u32,
    host: String,
    owner: String,
    length: u64,
    #[serde(default)]
    image: Option<String>,
    #[serde(default, rename = "try")]
    of_try: Option<String>,
    #[serde(default)]
    backup: Option<BackupSource>,
}

/// One disk of a backup to fill a new volume from (vm-backup.md, "Restore"):
/// the VM it is of, the backup's id, and the disk's place in the backup.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupSource {
    pub vm: String,
    pub id: String,
    pub disk: usize,
}

/// One volume, as the controller wants it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wanted {
    /// The machine it is placed on.
    pub host: String,
    /// The VM it belongs to.
    pub owner: VolumeId,
    pub length: u64,
    /// The image to fill it from (#328), as `namespace/id`: the namespace
    /// the VM controller found the image in, and its SHA-256 in hex. One
    /// that does not read as that is left alone rather than made an empty
    /// disk ([`image_of`]).
    pub image: Option<String>,
    /// The copy made for a try that it is of (0035). The VM driver has it
    /// cloned while the copy is made, so one that isn't there is never made
    /// from this entry: an empty disk in its place would look like the real one.
    pub of_try: Option<VolumeId>,
    /// The backup's disk to fill it from. With an image too, it is no entry:
    /// a volume has one source.
    pub backup: Option<BackupSource>,
}

/// A volume's desired entry.
pub fn volume_wanted(bytes: &[u8]) -> Result<Wanted> {
    if bytes.len() > MAX_ENTRY {
        bail!("volume entry is {} bytes, over {MAX_ENTRY}", bytes.len());
    }
    let e: VolumeWire = serde_json::from_slice(bytes).context("a volume entry")?;
    if e.format != FORMAT {
        bail!(
            "volume entry format {}, this build reads {FORMAT}",
            e.format
        );
    }
    if e.backup.is_some() && (e.image.is_some() || e.of_try.is_some()) {
        bail!("a volume entry with a backup and another source");
    }
    let owner =
        VolumeId::new(&e.owner).map_err(|err| anyhow::anyhow!("owner {:?}: {err}", e.owner))?;
    Ok(Wanted {
        host: e.host,
        owner,
        length: e.length,
        image: e.image,
        of_try: e
            .of_try
            .map(|copy| VolumeId::new(&copy).map_err(|err| anyhow::anyhow!("try {copy:?}: {err}")))
            .transpose()?,
        backup: e.backup,
    })
}

/// What a volume is on this machine, for its observed entry. `lost` is a volume
/// that was made here and isn't here now: its file is gone, or its record is.
pub fn state(seen: &Observed) -> &'static str {
    match &seen.record {
        Some(r) if r.deleted => "deleted",
        Some(r) if r.of_try.as_ref().is_some_and(|t| t.ended) => "ended",
        // A clone whose moment never came: no disk.
        Some(r) if r.of_try.is_some() && seen.file_length != Some(r.length) => "unmade",
        Some(_) if seen.file_length.is_none() => "lost",
        Some(_) => "present",
        None if seen.file_length.is_some() => "lost",
        None => "absent",
    }
}

/// A volume's status for its observed entry (storage-local.md): what it
/// is, its length, its owner, the epoch it is attached at, and the machine.
/// Only `deleted` is gone to the placement controller. A volume of
/// a try names its copy, and may be `ended`, emptied for the room, or `unmade`.
pub fn status(seen: &Observed, host: &str) -> serde_json::Value {
    match &seen.record {
        Some(r) if !r.deleted => {
            let mut status = json!({
                "state": state(seen),
                "length": r.length,
                "owner": r.owner.as_ref().map(VolumeId::as_str),
                "attached": r.attached.then_some(r.attach),
                "hosts": [host],
            });
            if let (Some(of), Some(map)) = (&r.of_try, status.as_object_mut()) {
                map.insert("try".to_owned(), json!(of.copy.as_str()));
            }
            status
        }
        _ => json!({"state": state(seen), "hosts": [host]}),
    }
}

#[cfg(test)]
pub(crate) mod tests;

/// An entry's `image`, read: the namespace and the image's id.
pub fn image_of(image: &str) -> Option<(VolumeId, nl_vm_images::ImageId)> {
    let (namespace, id) = image.split_once('/')?;
    Some((
        VolumeId::new(namespace).ok()?,
        nl_vm_images::ImageId::parse(id)?,
    ))
}
