//! A volume made from one disk of a backup (vm-backup.md, "Restore"): the
//! store begins a file out of its own sight, `nl-backup` writes the disk
//! into it through its socket, checking every chunk, and only then does the
//! volume's create step make the file the volume. A restore that fails
//! leaves no file, and the volume's status says why; it is tried again no
//! sooner than [`AGAIN`] later, since a missing chunk or backup stays
//! missing.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use nl_storage_local::{Store, VolumeId};
use nl_vm_backup::asks::Of;

use crate::backup::Steps;
use crate::wire::BackupSource;

/// How long after a failed restore the next try waits.
pub const AGAIN: Duration = Duration::from_secs(600);
/// The longest a restore may run: `nl-backup`'s own limit.
const MOST_S: &str = "86400";
/// The most a reason says.
const MOST_REASON: usize = 400;

pub struct Restorer<S> {
    pub store: Arc<Mutex<Store>>,
    pub steps: S,
    under_way: Mutex<BTreeSet<VolumeId>>,
    failed: Mutex<BTreeMap<VolumeId, (Instant, String)>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn short(why: &str) -> String {
    let line = why.lines().find(|l| !l.trim().is_empty()).unwrap_or(why);
    line.chars().take(MOST_REASON).collect()
}

/// Takes a volume off the list of restores under way, however the restore
/// ends.
struct UnderWay<'a> {
    list: &'a Mutex<BTreeSet<VolumeId>>,
    volume: VolumeId,
}

impl Drop for UnderWay<'_> {
    fn drop(&mut self) {
        lock(self.list).remove(&self.volume);
    }
}

impl<S: Steps> Restorer<S> {
    pub fn new(store: Arc<Mutex<Store>>, steps: S) -> Self {
        Self {
            store,
            steps,
            under_way: Mutex::default(),
            failed: Mutex::default(),
        }
    }

    /// Writes the backup's disk into a new file for `volume`, `length` long,
    /// which the create step then makes the volume. `Err` says why not, and
    /// leaves no file.
    pub async fn restore(
        &self,
        volume: &VolumeId,
        length: u64,
        from: &BackupSource,
    ) -> Result<(), String> {
        if let Some((at, why)) = lock(&self.failed).get(volume)
            && at.elapsed() < AGAIN
        {
            return Err(format!("{why} (tried again 10 minutes after)"));
        }
        if !lock(&self.under_way).insert(volume.clone()) {
            return Err("a restore of it is under way".to_owned());
        }
        let _guard = UnderWay {
            list: &self.under_way,
            volume: volume.clone(),
        };
        let done = self.write(volume, length, from).await;
        match &done {
            Ok(()) => {
                lock(&self.failed).remove(volume);
            }
            Err(why) => {
                let (store, id) = (self.store.clone(), volume.clone());
                let _ =
                    tokio::task::spawn_blocking(move || lock(&store).abandon_restore(&id)).await;
                lock(&self.failed).insert(volume.clone(), (Instant::now(), why.clone()));
            }
        }
        done
    }

    async fn write(
        &self,
        volume: &VolumeId,
        length: u64,
        from: &BackupSource,
    ) -> Result<(), String> {
        let (store, id) = (self.store.clone(), volume.clone());
        let fd = tokio::task::spawn_blocking(move || lock(&store).restore_target(&id, length))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
        let args = vec![
            "--timeout".to_owned(),
            MOST_S.to_owned(),
            "restore".to_owned(),
            "--vm".to_owned(),
            from.vm.clone(),
            "--backup".to_owned(),
            from.id.clone(),
            "--into".to_owned(),
            format!("{}=3", from.disk),
        ];
        let of = Of::Volume(volume.as_str().to_owned());
        match self.steps.call(of, args, vec![fd]).await {
            Ok(outcome) if outcome.status == 0 => Ok(()),
            Ok(outcome) => Err(short(&outcome.text)),
            Err(e) => Err(short(&format!("{e:#}"))),
        }
    }
}

#[cfg(test)]
mod tests;
