//! The backup steps that the `vm-backup` controller asks of this machine
//! (vm-backup.md, "As built: the controller's workload"), as a second plugin of
//! the same host loop, in the program that holds the volume store: a backup
//! needs a snapshot of each of a VM's volumes, and only the store can take one
//! and hand out its descriptor (B6). `nl-backup` does the step itself, over the
//! socket it serves, so this program starts no process and holds none of the
//! bucket's secrets.
//!
//! Each step is the resource `vm-backup.step.<step>`:
//!
//! 1. Its status says `started`, and nothing else happens until the
//!    controller's entry for it says `go`: a step that was given up, or
//!    whose report came too late, gets none and leaves the list.
//! 2. With the go it runs once: a backup snapshots every volume of the VM
//!    here, while none of them is attached (a VM that runs is not backed up
//!    until 0033's pause is built), has `nl-backup back-up` read the
//!    snapshots, and deletes them; a prune deletes each backup's manifest; a
//!    collection deletes the chunks no manifest names.
//! 3. Its status says how it ended: `backed_up`, `pruned`, `collected`, or
//!    `failed` with a `reason`. A step that was under way when the program
//!    stopped ends `unknown`: whether `nl-backup` finished it, nobody here
//!    can say, and the controller waits out its deadline.
//!
//! What a step has done is kept on the machine, one small file per step in
//! the driver's state directory, so a restart neither runs a step twice nor
//! forgets that it began.

#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::future::Future;
use std::io::{self, PipeReader, Write as _};
use std::os::fd::{AsFd as _, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
use felixd_driver::actions::{ActionKey, Intent, Verdict};
use felixd_driver::claim::State;
use felixd_driver::desired::Desired;
use felixd_driver::reconcile::{Next, Plugin};
use nl_driver_host::{Has, HostPlugin, OnHost};
use nl_storage_local::{Action, Key, Step, Store, VolumeId};
use nl_vm_backup::asks::Of;
use nl_vm_backup::call::{Outcome, call};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::passes;

/// The plugin's name, as the controller's keys and the drivers' claims have it.
pub const PLUGIN: &str = "vm-backup";
const STEP: &str = "vm-backup.step.";
const LIST: &str = "steps";

/// How often a step that waits for its go looks again.
const WAIT: Duration = Duration::from_secs(10);
/// The longest a step may run: `nl-backup`'s own limit.
const MOST_S: i64 = 86_400;
/// The most backups one prune names, as the controller asks.
const MOST_PRUNED: usize = 500;
/// The most a reason says.
const MOST_REASON: usize = 400;

/// What a machine's `nl-backup` is asked to do: a step's command line and
/// descriptors, as [`nl_vm_backup::call`] has them, and what it asks its links
/// for.
pub trait Steps: Send + Sync {
    fn call(
        &self,
        of: Of,
        args: Vec<String>,
        fds: Vec<OwnedFd>,
    ) -> impl Future<Output = Result<Outcome>> + Send;
}

/// `nl-backup serve`'s socket, and who passes on what its steps ask.
pub struct Socket {
    pub path: PathBuf,
    pub felix: Arc<passes::Felix>,
}

impl Steps for Socket {
    async fn call(&self, of: Of, mut args: Vec<String>, mut fds: Vec<OwnedFd>) -> Result<Outcome> {
        let socket = self.path.clone();
        let (ours, theirs) = passes::ends().context("a step's asks")?;
        // After the step's own, which are 3 and on.
        args.push("--links-fd".to_owned());
        args.push(fds.len().saturating_add(3).to_string());
        fds.push(theirs);
        let done = tokio::task::spawn_blocking(move || {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            let fds: Vec<_> = fds.iter().map(|fd| fd.as_fd()).collect();
            call(&socket, &args, &fds)
        });
        let passing = async {
            if let Err(e) = self.felix.pass(ours, of).await {
                eprintln_like(&format!("passing on what a step asks: {e}"));
            }
            // How the step ends is its own to say.
            std::future::pending::<()>().await;
        };
        let done = tokio::select! {
            done = done => done,
            () = passing => bail!("no end to a step"),
        };
        done.context("nl-backup's step")?.context("nl-backup")
    }
}

/// What a step entry asks.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum What {
    BackUp { vm: String, backup: String },
    Prune { vm: String, backups: Vec<String> },
    Collect,
}

#[derive(Debug, Clone, Deserialize)]
struct Entry {
    format: u32,
    host: String,
    what: What,
    deadline_s: i64,
    #[serde(default)]
    go: bool,
    started_s: Option<i64>,
}

/// What this machine has done of a step, kept in its file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Kept {
    /// Its start was reported.
    pub started: bool,
    /// It was taken, and may be under way.
    pub ran: bool,
    /// How it ended, and why when it failed.
    pub ended: Option<String>,
    pub reason: Option<String>,
}

/// The backup steps on the machine `host`.
pub struct BackupPlugin<S> {
    pub store: Arc<Mutex<Store>>,
    pub steps: S,
    pub host: String,
    /// Where each step's file is.
    pub dir: PathBuf,
}

impl<S> BackupPlugin<S> {
    fn path(&self, step: &str) -> PathBuf {
        self.dir.join(format!("{step}.json"))
    }

    fn kept(&self, step: &str) -> Result<Kept> {
        match std::fs::read(self.path(step)) {
            Ok(bytes) => {
                serde_json::from_slice(&bytes).with_context(|| format!("the file of step {step}"))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Kept::default()),
            Err(e) => Err(e).with_context(|| format!("the file of step {step}")),
        }
    }

    /// Writes the step's file whole, through a new file and a rename, and
    /// syncs both, so a crash leaves the old one or the new one.
    fn keep(&self, step: &str, kept: &Kept) -> Result<()> {
        std::fs::create_dir_all(&self.dir)?;
        let temp = self.dir.join(format!(".{step}.tmp"));
        let mut file = std::fs::File::create(&temp)?;
        file.write_all(&serde_json::to_vec(kept)?)?;
        file.sync_all()?;
        std::fs::rename(&temp, self.path(step))?;
        std::fs::File::open(&self.dir)?.sync_all()?;
        Ok(())
    }

    fn forget(&self, step: &str) -> Result<()> {
        match std::fs::remove_file(self.path(step)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

/// The volumes of `vm` here, with whether any is attached.
fn volumes_of(store: &Mutex<Store>, vm: &VolumeId) -> Result<(Vec<(VolumeId, u64)>, bool)> {
    let all = lock(store).probe().map_err(|e| anyhow!("{e}"))?;
    let mut volumes = Vec::new();
    let mut attached = false;
    for seen in all {
        let Some(r) = seen.record else { continue };
        if r.deleted || r.owner.as_ref() != Some(vm) {
            continue;
        }
        attached |= r.attached;
        volumes.push((seen.volume, r.length));
    }
    Ok((volumes, attached))
}

fn lock(store: &Mutex<Store>) -> MutexGuard<'_, Store> {
    store.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Takes, or deletes, the snapshot `name` of `volume`, at the volume's own
/// epoch: the store's volume plugin, in this same process, holds its claim.
/// A snapshot copies the whole disk while the store is held.
fn snapshot(store: &Mutex<Store>, volume: &VolumeId, name: &VolumeId, delete: bool) -> Result<()> {
    let mut store = lock(store);
    let seen = store.see(volume).map_err(|e| anyhow!("{e}"))?;
    let epoch = seen.record.map_or(0, |r| r.epoch);
    let what = if delete {
        "delete-snapshot"
    } else {
        "snapshot"
    };
    let key = Key::new(format!("{PLUGIN}/{name}/{what}").as_bytes()).map_err(|e| anyhow!("{e}"))?;
    let action = if delete {
        Action::DeleteSnapshot { name: name.clone() }
    } else {
        Action::Snapshot { name: name.clone() }
    };
    store
        .step(&Step {
            volume: volume.clone(),
            epoch,
            key,
            action,
        })
        .map(|_| ())
        .map_err(|e| anyhow!("{volume}: {e}"))
}

/// What a backup reads: each snapshot open, and the spec it keeps of the VM.
struct Snapshots {
    disks: Vec<(VolumeId, OwnedFd)>,
    spec: Vec<u8>,
}

/// Takes each volume's snapshot and opens it, and says what the backup holds
/// of the VM: its volumes and their lengths. `taken` gets every snapshot
/// taken, also when a later one fails.
fn read(
    store: &Mutex<Store>,
    volumes: &[(VolumeId, u64)],
    name: &VolumeId,
    taken: &mut Vec<VolumeId>,
) -> Result<Snapshots> {
    let mut disks = Vec::new();
    let mut listed = Vec::new();
    for (volume, _) in volumes {
        snapshot(store, volume, name, false)?;
        taken.push(volume.clone());
        let (fd, length) = lock(store)
            .open_snapshot(volume, name)
            .map_err(|e| anyhow!("{volume}@{name}: {e}"))?;
        listed.push(json!({"serial": volume.as_str(), "length": length}));
        disks.push((volume.clone(), fd));
    }
    let spec = json!({"format": 1, "disks": listed})
        .to_string()
        .into_bytes();
    Ok(Snapshots { disks, spec })
}

/// Deletes every snapshot named `name`, which only a backup of that id takes:
/// what a step that was under way when the program stopped left behind.
fn tidy(store: &Mutex<Store>, name: &VolumeId) {
    let Ok(all) = lock(store).probe() else { return };
    for seen in all {
        let has = seen
            .record
            .is_some_and(|r| r.snapshots.iter().any(|(n, _)| n == name));
        if has && let Err(e) = snapshot(store, &seen.volume, name, true) {
            eprintln_like(&format!(
                "deleting the snapshot {}@{name}: {e:#}",
                seen.volume
            ));
        }
    }
}

/// The step that `resource` names.
fn step_of(resource: &str) -> Result<&str> {
    let step = resource
        .strip_prefix(STEP)
        .ok_or_else(|| anyhow!("{resource} is not a backup step"))?;
    VolumeId::new(step).map_err(|e| anyhow!("step {step:?}: {e}"))?;
    Ok(step)
}

fn entry(desired: Option<&Desired>) -> Option<Entry> {
    match desired? {
        Desired::Set { value, .. } => serde_json::from_slice(value)
            .ok()
            .filter(|e: &Entry| e.format == 1),
        Desired::Deleted { .. } => None,
    }
}

fn clip(text: &str) -> String {
    text.trim_end().chars().take(MOST_REASON).collect()
}

impl<S: Steps> BackupPlugin<S> {
    /// Runs the step `step`, whose entry is `entry`, and says how it ended.
    async fn run(&self, step: &str, entry: &Entry) -> (&'static str, Option<String>) {
        let timeout = entry.deadline_s.clamp(1, MOST_S).to_string();
        let of = Of::Step(step.to_owned());
        let done = match &entry.what {
            What::BackUp { vm, backup } => self.back_up(of, vm, backup, entry, &timeout).await,
            What::Prune { vm, backups } => self.prune(&of, vm, backups, &timeout).await,
            What::Collect => {
                self.one(&of, vec!["--timeout".into(), timeout, "collect".into()])
                    .await
            }
        };
        match (done, &entry.what) {
            (Ok(()), What::BackUp { .. }) => ("backed_up", None),
            (Ok(()), What::Prune { .. }) => ("pruned", None),
            (Ok(()), What::Collect) => ("collected", None),
            (Err(e), _) => ("failed", Some(clip(&format!("{e:#}")))),
        }
    }

    async fn one(&self, of: &Of, args: Vec<String>) -> Result<()> {
        let Outcome { status, text } = self.steps.call(of.clone(), args, Vec::new()).await?;
        match status {
            0 => Ok(()),
            _ => bail!("{}", clip(&text)),
        }
    }

    async fn prune(&self, of: &Of, vm: &str, backups: &[String], timeout: &str) -> Result<()> {
        for backup in backups.iter().take(MOST_PRUNED) {
            let args = [
                "--timeout",
                timeout,
                "delete",
                "--vm",
                vm,
                "--backup",
                backup,
            ];
            self.one(of, args.map(str::to_owned).to_vec()).await?;
        }
        Ok(())
    }

    async fn back_up(
        &self,
        of: Of,
        vm: &str,
        backup: &str,
        entry: &Entry,
        timeout: &str,
    ) -> Result<()> {
        let time = entry
            .started_s
            .ok_or_else(|| anyhow!("the go has no time"))?;
        let vm_id = VolumeId::new(vm).map_err(|e| anyhow!("VM {vm:?}: {e}"))?;
        let name = VolumeId::new(backup).map_err(|e| anyhow!("backup {backup:?}: {e}"))?;
        let store = self.store.clone();
        let (volumes, attached) =
            tokio::task::spawn_blocking(move || volumes_of(&store, &vm_id)).await??;
        if volumes.is_empty() {
            bail!("no volume of {vm} is on {}", self.host);
        }
        if attached {
            bail!(
                "{vm} is running; until its disks can be paused for a snapshot (0033), only a \
                 stopped VM is backed up"
            );
        }
        let (store, at) = (self.store.clone(), name.clone());
        let (read, taken) = tokio::task::spawn_blocking(move || {
            let mut taken = Vec::new();
            let read = read(&store, &volumes, &at, &mut taken);
            (read, taken)
        })
        .await?;
        let result = match read {
            Ok(Snapshots { disks, spec }) => {
                let mut args: Vec<String> = ["--timeout", timeout, "back-up", "--vm", vm]
                    .map(str::to_owned)
                    .to_vec();
                args.extend(["--backup".into(), backup.into()]);
                args.extend(["--time".into(), time.to_string()]);
                args.extend(["--spec-fd".into(), "3".into()]);
                let mut fds: Vec<OwnedFd> = vec![piped(spec)?.into()];
                for (n, (volume, fd)) in (4..).zip(disks) {
                    args.extend(["--disk".into(), format!("{volume}={n}")]);
                    fds.push(fd);
                }
                self.steps
                    .call(of, args, fds)
                    .await
                    .and_then(|Outcome { status, text }| match status {
                        0 => Ok(()),
                        _ => Err(anyhow!("{}", clip(&text))),
                    })
            }
            Err(e) => Err(e),
        };
        // Whatever became of it, the snapshots go: they take the room of
        // whole disks.
        let store = self.store.clone();
        tokio::task::spawn_blocking(move || {
            for volume in &taken {
                if let Err(e) = snapshot(&store, volume, &name, true) {
                    eprintln_like(&format!("deleting the snapshot {volume}@{name}: {e:#}"));
                }
            }
        })
        .await?;
        result
    }
}

/// A line on the program's log. Tests and the service alike write it to
/// standard error.
fn eprintln_like(line: &str) {
    let _ = writeln!(io::stderr(), "{line}");
}

/// A pipe that `bytes` come out of, written by a thread of its own.
fn piped(bytes: Vec<u8>) -> io::Result<PipeReader> {
    let (read, mut write) = io::pipe()?;
    std::thread::Builder::new().spawn(move || {
        let _ = write.write_all(&bytes);
    })?;
    Ok(read)
}

impl<S: Steps> Plugin for BackupPlugin<S> {
    type Seen = Kept;

    async fn see(&self, resource: &str) -> Result<Kept> {
        self.kept(step_of(resource)?)
    }

    fn status(&self, seen: &Kept) -> Value {
        match (&seen.ended, seen.started) {
            (Some(state), _) => match &seen.reason {
                Some(reason) => json!({"state": state, "reason": reason}),
                None => json!({"state": state}),
            },
            (None, true) => json!({"state": "started"}),
            (None, false) => json!({"state": "waiting"}),
        }
    }

    fn next(
        &self,
        _resource: &str,
        desired: Option<&Desired>,
        seen: &Kept,
        claim: &State,
        _acted_on: u64,
        placed: bool,
    ) -> Next {
        let entry = entry(desired).filter(|e| e.host == self.host);
        let Some(entry) = entry.filter(|_| placed) else {
            // Off the list: once its file is gone there is nothing here. On
            // it, an entry that isn't read yet says nothing, and a release
            // would only have the step claimed again at once.
            return match desired {
                None if placed => Next::Wait,
                _ if seen != &Kept::default() => Next::Step("forget".to_owned()),
                Some(Desired::Deleted { .. }) if placed => Next::Wait,
                _ => Next::Release,
            };
        };
        if *claim != State::Held {
            return Next::Wait;
        }
        if seen.ended.is_some() {
            return Next::Settled;
        }
        if !seen.started {
            return Next::Step("start".to_owned());
        }
        if !entry.go {
            return Next::WaitFor(WAIT);
        }
        Next::Step("run".to_owned())
    }

    async fn act(
        &self,
        resource: &str,
        step: &str,
        desired: Option<&Desired>,
        _version: u64,
        _epoch: u64,
        _key: &ActionKey,
    ) -> Result<Verdict> {
        let id = step_of(resource)?;
        let mut kept = self.kept(id)?;
        match step {
            "start" => {
                kept.started = true;
                self.keep(id, &kept)?;
                Ok(Verdict::Done)
            }
            "run" => {
                let entry = entry(desired).ok_or_else(|| anyhow!("{id}: no entry to run"))?;
                if kept.ran {
                    // Taken before, and not known to have ended.
                    kept.ended = Some("unknown".to_owned());
                    self.keep(id, &kept)?;
                    let _ = entry;
                    return Ok(Verdict::Unknown);
                }
                kept.ran = true;
                self.keep(id, &kept)?;
                let (ended, reason) = self.run(id, &entry).await;
                kept.ended = Some(ended.to_owned());
                kept.reason = reason;
                self.keep(id, &kept)?;
                Ok(match ended {
                    "failed" => Verdict::Failed,
                    _ => Verdict::Done,
                })
            }
            "forget" => {
                if let Ok(name) = VolumeId::new(id) {
                    let store = self.store.clone();
                    tokio::task::spawn_blocking(move || tidy(&store, &name)).await?;
                }
                self.forget(id)?;
                Ok(Verdict::Done)
            }
            other => bail!("{id}: no step {other}"),
        }
    }

    /// A start or a forget is its file. A run that was under way when the
    /// program stopped ended nobody knows how.
    async fn probe(&self, intent: &Intent, _key: &ActionKey) -> Result<Verdict> {
        let id = step_of(&intent.resource)?;
        let mut kept = self.kept(id)?;
        Ok(match intent.step.as_str() {
            "start" if kept.started => Verdict::Done,
            "forget" if kept == Kept::default() => Verdict::Done,
            "run" => {
                if kept.ended.is_none() {
                    kept.ended = Some("unknown".to_owned());
                    self.keep(id, &kept)?;
                }
                Verdict::Unknown
            }
            _ => Verdict::Failed,
        })
    }
}

impl<S: Steps + 'static> HostPlugin for BackupPlugin<S> {
    fn name(&self) -> &str {
        PLUGIN
    }

    /// A backup machine has nothing to place by: what its claim says is who
    /// it is.
    async fn has(&self) -> Result<Has> {
        Ok(Has::new())
    }

    fn list(&self, value: &[u8]) -> Result<BTreeSet<String>> {
        let list: Value = serde_json::from_slice(value).context("a machine's backup steps")?;
        if list.get("format").and_then(Value::as_u64) != Some(1) {
            bail!("a list of backup steps of another format");
        }
        let steps = list
            .get(LIST)
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow!("a list without steps"))?;
        let mut keys = BTreeSet::new();
        for step in steps {
            let step = step
                .as_str()
                .ok_or_else(|| anyhow!("a step that isn't a name"))?;
            VolumeId::new(step).map_err(|e| anyhow!("step {step:?}: {e}"))?;
            keys.insert(format!("{STEP}{step}"));
        }
        Ok(keys)
    }

    async fn on_host(&self, _key: &str) -> Result<OnHost> {
        Ok(OnHost {
            here: false,
            fenced: false,
        })
    }

    async fn here(&self) -> Result<Vec<String>> {
        Ok(Vec::new())
    }

    async fn drain(&self, key: &str, _epoch: u64, _step: &ActionKey) -> Result<Verdict> {
        bail!("{key}: a backup step is not drained without its claim")
    }
}

/// Where the steps' files are, under the driver's state directory.
pub fn steps_dir(state: &Path) -> PathBuf {
    state.join(PLUGIN)
}
