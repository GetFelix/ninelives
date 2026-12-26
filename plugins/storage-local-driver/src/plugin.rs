//! `ninelives:storage-local` as a plugin of felixd-driver's reconcile loop:
//! the loop holds each volume's claim, settles steps a stopped driver left
//! open, reports the volume's observed entry and takes one step a round;
//! this module says what the volume is, what to report and what to do next.
//!
//! A volume taken off its machine's list is let go of, never deleted: only
//! a deleted desired entry deletes it, and the controller keeps the volume
//! listed until it is gone (vm-placement.md). The store's side of each step
//! is a [`Volumes`], so the rules are tested without a state directory.

use std::collections::BTreeSet;
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
use felixd_driver::actions::{ActionKey, Intent, Verdict};
use felixd_driver::claim::State;
use felixd_driver::desired::Desired;
use felixd_driver::reconcile::{Next, Plugin};
use nl_driver_host::Reasons;
use nl_storage_local::images::ImageError;
use nl_storage_local::{Action, Key, MAX_KEYS, Observed, Record, Step, StepError, Store, VolumeId};
use nl_vm_images::ImageId;

use crate::backup::Steps;
use crate::fetch::{FetchError, Fetcher, ImageSource};
use crate::restore::Restorer;
use crate::wire::{self, BackupSource};

/// The store's side of a volume's steps.
pub trait Volumes: Send + Sync {
    /// The bytes that the store may promise to volumes.
    fn capacity(&self) -> impl Future<Output = Result<u64>> + Send;
    /// The volume's record and file, as they are now.
    fn see(&self, volume: &VolumeId) -> impl Future<Output = Result<Observed>> + Send;
    /// Takes `step`: `Ok(Err(_))` for a refusal, `Err` when whether it
    /// happened is not known.
    fn step(&self, step: Step) -> impl Future<Output = Result<Result<(), StepError>>> + Send;
    /// Fetches the image into the machine's cache for `namespace`. A store
    /// with no way to fetch refuses, so a volume from an image the cache
    /// lacks waits.
    fn fetch(
        &self,
        image: &ImageId,
        namespace: &VolumeId,
    ) -> impl Future<Output = Result<(), FetchError>> + Send {
        let _ = (image, namespace);
        async {
            Err(FetchError::Source(anyhow!(
                "this machine fetches no images"
            )))
        }
    }
    /// Writes one disk of a backup into a new file for the volume, which
    /// [`Action::CreateRestored`] then makes it. A store with no way to
    /// reach the backups refuses, so the volume waits.
    fn restore(
        &self,
        volume: &VolumeId,
        length: u64,
        from: &BackupSource,
    ) -> impl Future<Output = Result<(), String>> + Send {
        let _ = (volume, length, from);
        async { Err("this machine restores no backups".to_owned()) }
    }
}

/// The store, shared with the attach socket's service in one process.
pub struct StoreVolumes(pub Arc<Mutex<Store>>);

impl StoreVolumes {
    fn store(&self) -> MutexGuard<'_, Store> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Volumes for StoreVolumes {
    async fn capacity(&self) -> Result<u64> {
        self.store().capacity().map_err(|e| anyhow!("{e}"))
    }

    async fn see(&self, volume: &VolumeId) -> Result<Observed> {
        // Only this one, so a volume whose record can't be read holds up
        // nobody else's.
        self.store().see(volume).map_err(|e| anyhow!("{e}"))
    }

    async fn step(&self, step: Step) -> Result<Result<(), StepError>> {
        match self.store().step(&step) {
            Ok(_) => Ok(Ok(())),
            // A failed system call may have acted: the intent stays open
            // and is probed by its key.
            Err(StepError::Io(e)) => Err(anyhow!("{}: {e}", step.volume.as_str())),
            Err(refused) => Ok(Err(refused)),
        }
    }
}

/// The store with a way to fetch images and restore backups: what the
/// machine's service runs.
pub struct ImageVolumes<S, B> {
    pub volumes: StoreVolumes,
    pub fetcher: Fetcher<S>,
    pub restorer: Restorer<B>,
}

impl<S: ImageSource, B: Steps> Volumes for ImageVolumes<S, B> {
    async fn capacity(&self) -> Result<u64> {
        self.volumes.capacity().await
    }

    async fn see(&self, volume: &VolumeId) -> Result<Observed> {
        self.volumes.see(volume).await
    }

    async fn step(&self, step: Step) -> Result<Result<(), StepError>> {
        self.volumes.step(step).await
    }

    async fn fetch(&self, image: &ImageId, namespace: &VolumeId) -> Result<(), FetchError> {
        self.fetcher.fetch(image, namespace).await
    }

    async fn restore(
        &self,
        volume: &VolumeId,
        length: u64,
        from: &BackupSource,
    ) -> Result<(), String> {
        self.restorer.restore(volume, length, from).await
    }
}

/// The volume plugin over a store, on the machine `host`.
pub struct VolumePlugin<V> {
    pub volumes: V,
    pub host: String,
    /// The volumes that were made here and aren't here now. Only `next` is told
    /// what was acted on, and only `status` reports it.
    lost: Mutex<BTreeSet<VolumeId>>,
    reasons: Reasons,
}

/// How soon a round that found a volume lost is followed by one that says so.
const SAY_LOST: Duration = Duration::from_millis(100);

impl<V> VolumePlugin<V> {
    pub fn new(volumes: V, host: String) -> Self {
        Self {
            volumes,
            host,
            lost: Mutex::default(),
            reasons: Reasons::default(),
        }
    }

    fn lost(&self) -> MutexGuard<'_, BTreeSet<VolumeId>> {
        self.lost.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn volume(resource: &str) -> Result<VolumeId> {
    wire::volume_of(resource).with_context(|| format!("{resource} is not a volume's key"))
}

/// The steps, and the byte each puts in its idempotency key.
const STEPS: [(&str, u8); 8] = [
    ("create", 1),
    ("grow", 2),
    ("delete", 3),
    ("hand", 4),
    ("keep", 5),
    ("snapshot", 6),
    ("roll-back", 7),
    ("delete-snapshot", 8),
];

/// The store's idempotency key for `key`: the desired version, the intent's
/// offset and the step, 17 bytes, all from the log. The volume is the
/// record's own, so it is left out.
pub fn store_key(key: &ActionKey) -> Result<Key> {
    let step = STEPS
        .iter()
        .find(|(name, _)| *name == key.step)
        .map(|(_, b)| *b)
        .with_context(|| format!("no step {}", key.step))?;
    let mut bytes = Vec::with_capacity(17);
    bytes.extend_from_slice(&key.desired_version.to_be_bytes());
    bytes.extend_from_slice(&key.intent.to_be_bytes());
    bytes.push(step);
    Key::new(&bytes).map_err(|e| anyhow!("{e}"))
}

/// Whether the volume was made on this machine and nothing of it is here now.
/// `acted_on` is the desired version of its last step that was done. It is on the
/// log, so it outlives the machine's disk, and a volume's first step is its
/// create: past 0 with nothing here, the machine was installed anew, or its
/// volumes partition was. A try's volume is made by no step, so nothing is
/// known of it. One that may be made anew is never lost: its last step may
/// have been another machine's, which the VM left when it was lost.
pub fn is_lost(desired: Option<&Desired>, seen: &Observed, host: &str, acted_on: u64) -> bool {
    let Some(Desired::Set { value, .. }) = desired else {
        return false;
    };
    seen.record.is_none()
        && seen.file_length.is_none()
        && acted_on > 0
        && wire::volume_wanted(value).is_ok_and(|w| w.host == host && w.of_try.is_none() && !w.anew)
}

/// What to do next for `resource`. Pure: the plugin's `next` is this, but for a
/// volume that [`is_lost`], which is left alone.
pub fn decide(
    resource: &str,
    desired: Option<&Desired>,
    seen: &Observed,
    claim: &State,
    host: &str,
    placed: bool,
) -> Next {
    if volume(resource).is_err() || *claim != State::Held {
        return Next::Wait;
    }
    // Off the list: let go, whatever the volume holds.
    if !placed {
        return Next::Release;
    }
    let record = seen.record.as_ref();
    match desired {
        None => Next::Wait,
        Some(Desired::Deleted { version }) => match record {
            // Gone: reported so, and the controller takes it off the list. A
            // file that a crash kept goes first.
            Some(r) if r.deleted && seen.file_length.is_none() => Next::Wait,
            // Nothing here, and no word of the controller's that it is deleted:
            // it may be about to ask for it.
            None if seen.file_length.is_none() && version.is_none() => Next::Wait,
            // One that isn't here too, lost or never made: the record that it is
            // deleted uses up its id, since a clone of it may still be under
            // way (copies-and-undo.md), and is what the controller waits for.
            _ => Next::Step("delete".to_owned()),
        },
        Some(Desired::Set { value, .. }) => {
            let Ok(wanted) = wire::volume_wanted(value) else {
                return Next::Wait;
            };
            // Another machine's, or an image that does not read: left as
            // it is, never an empty disk in its place.
            if wanted.host != host
                || wanted
                    .image
                    .as_deref()
                    .is_some_and(|i| wire::image_of(i).is_none())
            {
                return Next::Wait;
            }
            match record {
                // A try's volume is made and ended elsewhere, and takes no
                // other step.
                _ if wanted.of_try.is_some() => Next::Settled,
                // Somebody's disk, whose record was lost. The store makes no
                // other in its place.
                None if seen.file_length.is_some() => Next::Wait,
                None => Next::Step("create".to_owned()),
                // A deleted id is never made again: the status says so.
                Some(r) if r.deleted => Next::Wait,
                // Its record without its file: there is nothing to grow.
                Some(_) if seen.file_length.is_none() => Next::Wait,
                // What was a try's is to stay.
                Some(r) if r.of_try.is_some() => Next::Step("keep".to_owned()),
                // As the controller asks for one only while nothing has the
                // volume, and no VM starts on it before it is done.
                Some(r) if wanted.to_roll_back(r).is_some() => Next::Step("roll-back".to_owned()),
                // One that a crash cut short, and nothing asks for it: whatever
                // the file holds, it isn't touched.
                Some(r) if r.rolling.is_some() => Next::Wait,
                // Not of a volume that something writes to, and before it is
                // handed on: what it holds is what the person asked to keep.
                Some(r)
                    if !r.attached
                        && seen.file_length == Some(r.length)
                        && wanted.to_take(r).is_some() =>
                {
                    Next::Step("snapshot".to_owned())
                }
                // Attached to another VM now (0032). The store refuses it
                // while a QEMU has the file, and the next pass tries again.
                Some(r) if wanted.owner.is_some() && r.owner != wanted.owner => {
                    Next::Step("hand".to_owned())
                }
                // A grow to its own length also finishes one a crash left.
                Some(r) if r.length < wanted.length || seen.file_length != Some(r.length) => {
                    Next::Step("grow".to_owned())
                }
                Some(r) if wanted.to_delete(r).is_some() => {
                    Next::Step("delete-snapshot".to_owned())
                }
                Some(_) => Next::Settled,
            }
        }
    }
}

/// What `step` asks the store to do, for a volume whose record is `has`.
fn action(step: &str, wanted: wire::Wanted, has: Option<&Record>) -> Option<Action> {
    Some(match step {
        "create" if wanted.backup.is_some() => Action::CreateRestored {
            length: wanted.length,
            owner: wanted.owner,
        },
        "create" => match (wanted.from, wanted.image) {
            (Some((volume, snapshot)), _) => Action::CreateFromSnapshot {
                length: wanted.length,
                owner: wanted.owner,
                volume,
                snapshot,
            },
            (None, Some(image)) => {
                let (namespace, image) = wire::image_of(&image)?;
                Action::CreateFromImage {
                    length: wanted.length,
                    owner: wanted.owner?,
                    image,
                    namespace,
                }
            }
            (None, None) => Action::Create {
                length: wanted.length,
                owner: wanted.owner?,
            },
        },
        "hand" => Action::Hand {
            owner: wanted.owner?,
        },
        // Never below what it has: the store refuses a shrink.
        "grow" => Action::Grow {
            length: wanted.length.max(has.map_or(0, |r| r.length)),
        },
        "snapshot" => Action::Snapshot {
            name: wanted.to_take(has?)?.clone(),
        },
        "delete-snapshot" => Action::DeleteSnapshot {
            name: wanted.to_delete(has?)?.clone(),
        },
        "roll-back" => {
            let (name, number) = wanted.to_roll_back(has?)?;
            Action::RollBack {
                name: name.clone(),
                number,
            }
        }
        _ => return None,
    })
}

impl<V: Volumes> VolumePlugin<V> {
    /// Takes `step`: `Ok(Err(_))` for a refusal, with why.
    async fn take(
        &self,
        id: &VolumeId,
        step: &str,
        desired: Option<&Desired>,
        version: u64,
        epoch: u64,
        key: &ActionKey,
    ) -> Result<Result<(), String>> {
        let action = match step {
            "keep" => Action::Keep,
            "delete" => Action::Delete,
            _ => {
                let wanted = match desired {
                    Some(Desired::Set { version: v, value }) if *v == version => {
                        wire::volume_wanted(value)?
                    }
                    _ => bail!("{id}: {step} with no desired entry at version {version}"),
                };
                if step == "create"
                    && let Some(from) = &wanted.backup
                {
                    // The disk first, out of the store's sight: only a
                    // finished restore becomes the volume.
                    if let Err(why) = self.volumes.restore(id, wanted.length, from).await {
                        return Ok(Err(format!("its backup: {why}")));
                    }
                }
                let has = self.volumes.see(id).await?.record;
                match action(step, wanted, has.as_ref()) {
                    Some(action) => action,
                    None => bail!("{id}: no step {step}, or nothing to do for it"),
                }
            }
        };
        let step = Step {
            volume: id.clone(),
            epoch,
            key: store_key(key)?,
            action,
        };
        let mut result = self.volumes.step(step.clone()).await?;
        // An image the cache lacks for the namespace: fetched, then the
        // same step again. A fetch that fails leaves the step refused, and
        // the next round tries again.
        if let (
            Err(StepError::Image(ImageError::Missing | ImageError::Namespace)),
            Action::CreateFromImage {
                image, namespace, ..
            },
        ) = (&result, &step.action)
        {
            match self.volumes.fetch(image, namespace).await {
                Ok(()) => result = self.volumes.step(step).await?,
                Err(e) => return Ok(Err(format!("its image: {e}"))),
            }
        }
        Ok(result.map_err(|e| e.to_string()))
    }
}

impl<V: Volumes> Plugin for VolumePlugin<V> {
    type Seen = Observed;

    async fn see(&self, resource: &str) -> Result<Observed> {
        self.volumes.see(&volume(resource)?).await
    }

    fn status(&self, seen: &Observed) -> serde_json::Value {
        let mut status = wire::status(seen, &self.host);
        if let Some(state) = status.get_mut("state")
            && self.lost().contains(&seen.volume)
        {
            *state = "lost".into();
        }
        self.reasons.with(seen.volume.as_str(), status)
    }

    fn next(
        &self,
        resource: &str,
        desired: Option<&Desired>,
        seen: &Observed,
        claim: &State,
        acted_on: u64,
        placed: bool,
    ) -> Next {
        // Never an empty disk in place of one that was made before: a guest
        // would start on it, and the next backup would be of nothing. A person
        // decides, by deleting it or by making another from a backup.
        if placed && *claim == State::Held && is_lost(desired, seen, &self.host, acted_on) {
            // This round has reported already, so the first time another follows.
            return if self.lost().insert(seen.volume.clone()) {
                Next::WaitFor(SAY_LOST)
            } else {
                Next::Wait
            };
        }
        self.lost().remove(&seen.volume);
        let next = decide(resource, desired, seen, claim, &self.host, placed);
        if matches!(next, Next::Settled | Next::Release) {
            self.reasons.clear(seen.volume.as_str());
        }
        next
    }

    /// These can't be taken back, so the loop reads the desired entry again
    /// before one and takes it only if both reads agree.
    fn destructive(&self, step: &str) -> bool {
        matches!(step, "delete" | "roll-back" | "delete-snapshot")
    }

    async fn act(
        &self,
        resource: &str,
        step: &str,
        desired: Option<&Desired>,
        version: u64,
        epoch: u64,
        key: &ActionKey,
    ) -> Result<Verdict> {
        let id = volume(resource)?;
        let took = self.take(&id, step, desired, version, epoch, key).await;
        let (how, why) = match took {
            Ok(Ok(())) => (Ok(Verdict::Done), None),
            // A refusal is the volume's state, which its status reports.
            Ok(Err(why)) => (Ok(Verdict::Failed), Some(why)),
            Err(e) => (Err(e), None),
        };
        self.reasons.took(id.as_str(), step, &how, || why);
        how
    }

    async fn probe(&self, intent: &Intent, key: &ActionKey) -> Result<Verdict> {
        let id = volume(&intent.resource)?;
        let ours = store_key(key)?;
        let seen = self.volumes.see(&id).await?;
        Ok(match seen.record {
            None => Verdict::Failed,
            Some(r) if r.keys.contains(&ours) => Verdict::Done,
            // The record keeps its last keys only: an older one may have
            // fallen out.
            Some(r) if r.keys.len() >= MAX_KEYS => Verdict::Unknown,
            Some(_) => Verdict::Failed,
        })
    }
}

#[cfg(test)]
mod tests;
