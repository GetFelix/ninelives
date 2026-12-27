//! The host's side of copying VMs ([`crate::copy`]): the pauses, and what
//! storage-local is asked in between.

use anyhow::Result;
use felixd_driver::actions::Verdict;
use futures_util::future::join_all;
use nl_storage_local::{Part as Clones, Snaps, VolumeId};
use nl_vm_qemu::VmId;

use super::pause::{LONGEST_PAUSE, Pause, Paused};
use super::{Launcher, QemuHost, Taps, Volumes};
use crate::copy::{Ask, Part, Phase, Seen, State};

/// One copy, as this driver knows it. Dropping it lets its VMs go on.
#[derive(Default)]
pub(super) struct Copying {
    state: State,
    still: Vec<(VmId, Still)>,
}

/// What keeps a VM from writing.
enum Still {
    Paused(Pause),
    /// It didn't run. When its last start here was, if there was one: another
    /// since then would show.
    Off(Option<u64>),
}

impl<L: Launcher, V: Volumes, T: Taps> QemuHost<L, V, T> {
    pub(super) fn copy_seen(&self, key: &str) -> Seen {
        Self::lock(&self.copies)
            .get(key)
            .map_or_else(Seen::default, |c| Seen {
                state: c.state.clone(),
                holds: !c.still.is_empty(),
            })
    }

    /// Every copy that this driver knows of.
    pub(super) fn copy_keys(&self) -> Vec<String> {
        Self::lock(&self.copies).keys().cloned().collect()
    }

    /// Lets the VMs go on that `key` holds, and forgets it.
    pub(super) fn copy_let_go(&self, key: &str) {
        Self::lock(&self.copies).remove(key);
    }

    /// Takes one step of a copy. How it went is in what is seen next: a step
    /// that went wrong is done too, since it isn't tried again.
    pub(super) async fn copy_take(&self, key: &str, step: &str, ask: &Ask) -> Verdict {
        let had = Self::lock(&self.copies).remove(key).unwrap_or_default();
        let now = match step {
            "ready" => Copying {
                state: self
                    .prepare(ask)
                    .await
                    .map_or_else(State::gave_up, |_| State::Ready),
                still: Vec::new(),
            },
            "clone" => {
                let ready = had.state == State::Ready && ask.phase == Phase::Clone;
                // Anything that stands still from before goes on.
                drop(had);
                self.clone_all(ask, ready).await
            }
            _ => self.go_on_all(had).await,
        };
        Self::lock(&self.copies).insert(key.to_owned(), now);
        Verdict::Done
    }

    /// What storage-local is asked for each VM.
    async fn parts(&self, ask: &Ask) -> Result<Vec<Clones>, String> {
        let id = |vm: &VmId| VolumeId::new(vm.as_str()).map_err(|e| format!("{vm:?}: {e:?}"));
        let mut parts = Vec::with_capacity(ask.vms.len());
        for Part {
            vm,
            of_copy,
            volumes,
        } in &ask.vms
        {
            let epoch = self.volumes.epoch(vm).await;
            parts.push(Clones {
                vm: id(vm)?,
                epoch: epoch.map_err(|e| format!("{}: {e:#}", vm.as_str()))?,
                owner: id(of_copy)?,
                copy: ask.copy.clone(),
                ends: ask.ends,
                volumes: volumes.clone(),
            });
        }
        Ok(parts)
    }

    /// What storage-local is asked for each VM's snapshots.
    async fn snaps(&self, ask: &Ask) -> Result<Vec<Snaps>, String> {
        let mut all = Vec::with_capacity(ask.vms.len());
        for part in &ask.vms {
            let vm = part.vm.as_str();
            let epoch = self.volumes.epoch(&part.vm).await;
            all.push(Snaps {
                vm: VolumeId::new(vm).map_err(|e| format!("{vm}: {e:?}"))?,
                epoch: epoch.map_err(|e| format!("{vm}: {e:#}"))?,
                volumes: part.volumes.clone(),
            });
        }
        Ok(all)
    }

    /// Everything that takes long, while the VMs run. Repeating it does no harm.
    async fn prepare(&self, ask: &Ask) -> Result<Vec<Clones>, String> {
        let parts = self.parts(ask).await?;
        for part in &parts {
            let vm = part.vm.as_str();
            match self.volumes.ready(part).await {
                Ok(None) => {}
                Ok(Some(no)) => return Err(format!("{vm}: {no}")),
                Err(e) => return Err(format!("{vm}: {e:#}")),
            }
        }
        Ok(parts)
    }

    /// Keeps every VM from writing, then clones all their volumes. For an app
    /// that is here alone it then lets them go on.
    async fn clone_all(&self, ask: &Ask, ready: bool) -> Copying {
        let gave_up = |why: String| Copying {
            state: State::gave_up(why),
            still: Vec::new(),
        };
        // Once every machine is ready each waits for the others with its VMs
        // standing still, so nothing is prepared twice. Snapshots need nothing
        // prepared.
        let parts = match (ask.phase, ready) {
            (Phase::Snapshot, _) => Ok(Vec::new()),
            (_, true) => self.parts(ask).await,
            (_, false) => self.prepare(ask).await,
        };
        let parts = match parts {
            Ok(parts) => parts,
            Err(why) => return gave_up(why),
        };
        let snaps = match ask.phase {
            Phase::Snapshot => self.snaps(ask).await,
            _ => Ok(Vec::new()),
        };
        let snaps = match snaps {
            Ok(snaps) => snaps,
            Err(why) => return gave_up(why),
        };
        let mut still = Vec::with_capacity(ask.vms.len());
        let vms = ask.vms.iter().map(|part| async {
            let kept = self.keep_still(&part.vm).await;
            (part.vm.clone(), kept)
        });
        for (vm, kept) in join_all(vms).await {
            match kept {
                Ok(kept) => still.push((vm, kept)),
                // The rest go on as they are dropped.
                Err(e) => return gave_up(format!("{}: {e:#}", vm.as_str())),
            }
        }
        for part in &parts {
            let vm = part.vm.as_str();
            match self.volumes.clone_ready(part).await {
                Ok(None) => {}
                Ok(Some(no)) => return gave_up(format!("{vm}: {no}")),
                Err(e) => return gave_up(format!("{vm}: {e:#}")),
            }
        }
        for s in &snaps {
            let vm = s.vm.as_str();
            match self.volumes.snapshot(s).await {
                Ok(None) => {}
                Ok(Some(no)) => return gave_up(format!("{vm}: {no}")),
                Err(e) => return gave_up(format!("{vm}: {e:#}")),
            }
        }
        let cloned = Copying {
            state: State::Cloned,
            still,
        };
        match ask.phase {
            Phase::Whole | Phase::Snapshot => self.go_on_all(cloned).await,
            _ => cloned,
        }
    }

    async fn keep_still(&self, vm: &VmId) -> Result<Still> {
        if self.settle(vm).await {
            return Ok(Still::Paused(self.pause(vm, LONGEST_PAUSE).await?));
        }
        Ok(Still::Off(self.last_start(vm)))
    }

    fn last_start(&self, vm: &VmId) -> Option<u64> {
        Self::lock(&self.vms).get(vm.as_str()).map(|vm| vm.since)
    }

    /// Lets all go on, and says whether each stood still until now.
    async fn go_on_all(&self, copying: Copying) -> Copying {
        let cloned = copying.state == State::Cloned;
        let ends = copying.still.into_iter().map(|(vm, still)| async {
            let kept = match still {
                Still::Paused(pause) => match pause.resume().await {
                    Paused::Held(took) => Some(took.as_millis()),
                    Paused::Broken => None,
                },
                Still::Off(since) => {
                    let off = !self.settle(&vm).await && self.last_start(&vm) == since;
                    off.then_some(0)
                }
            };
            (vm, kept)
        });
        let mut longest = 0;
        let mut broke = None;
        for (vm, kept) in join_all(ends).await {
            match kept {
                Some(took) => longest = longest.max(u64::try_from(took).unwrap_or(u64::MAX)),
                None => broke = broke.or(Some(vm)),
            }
        }
        let state = match broke {
            _ if !cloned => State::gave_up("the driver started again in between"),
            Some(vm) => State::gave_up(format!(
                "{} didn't stand still until all were cloned",
                vm.as_str()
            )),
            None => State::Done(longest),
        };
        Copying {
            state,
            still: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests;
