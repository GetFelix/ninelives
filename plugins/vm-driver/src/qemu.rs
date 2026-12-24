//! The host's side of each VM step on one machine: QEMU in a slot of the
//! driver's child pool ([`crate::pool`]), driven over QMP, with the VM's
//! volumes and taps from the plugins that own them. [`QemuHost`] is the
//! [`Hypervisor`] the host loop runs.
//!
//! Each VM has a directory of its own under the driver's run directory:
//! the listening sockets QEMU takes for QMP and its console
//! ([`nl_vm_qemu::Fd::Control`], [`nl_vm_qemu::Fd::Console`]), which the
//! driver binds and connects to by path, and a record of the slot, desired
//! version and epoch it was started with. QEMU accepts a new connection on
//! each socket once the last one closes, so a driver that restarts finds
//! its VMs again ([`QemuHost::adopt`]): a record whose slot the pool's
//! launcher lists as busy is a running VM, whose exit the pool still
//! reports.
//!
//! QMP is a short session per question (`query-status`) or step
//! (`system_powerdown`), on a blocking thread with the session's own
//! limits, so no VM's QEMU holds the driver up. A kill writes the slot's
//! `cgroup.kill`, which ends QEMU and anything it could have started,
//! whichever driver started it.
//!
//! Volumes and taps are traits: storage-local's descriptors and the
//! net-bridge helper are not built yet (#327, #349). A refusal of the
//! driver's epoch from either is [`Fenced`]: the VM is then reported
//! fenced and drained.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::io::Write as _;
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;

use anyhow::{Context as _, Result, anyhow, bail};
use felixd_driver::actions::{ActionKey, Intent, Verdict};
use nl_vm_qemu::qmp::{self, Command, RunState, Session};
use nl_vm_qemu::{Fd, Qemu, VmId, VmSpec};
use tokio::sync::oneshot;

use crate::plugin::{Hypervisor, Seen};
use crate::pool::{Exit, PoolError};

/// A plugin refused the driver's epoch for a VM: a newer holder has it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fenced;

impl fmt::Display for Fenced {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("refused the driver's epoch")
    }
}

impl std::error::Error for Fenced {}

fn is_fenced(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.downcast_ref::<Fenced>().is_some())
}

/// A VM's volumes, from storage-local (#327).
pub trait Volumes: Send + Sync {
    /// Opens the VM's volumes for desired `version`, fenced by `epoch`.
    fn open(
        &self,
        vm: &VmId,
        version: u64,
        epoch: u64,
        key: &ActionKey,
    ) -> impl Future<Output = Result<Verdict>> + Send;
    /// The desired version the VM's volumes are open for, if they are.
    fn opened(&self, vm: &VmId) -> impl Future<Output = Result<Option<u64>>> + Send;
    /// For a start: the firmware variable store, then each of `spec`'s
    /// disks in its order, each opened as its disk is (read-only or not).
    fn fds(
        &self,
        spec: &VmSpec,
        epoch: u64,
    ) -> impl Future<Output = Result<(OwnedFd, Vec<OwnedFd>)>> + Send;
    /// Closes them, fenced by `epoch`.
    fn close(
        &self,
        vm: &VmId,
        epoch: u64,
        key: &ActionKey,
    ) -> impl Future<Output = Result<Verdict>> + Send;
    /// Every VM with volumes open here.
    fn open_vms(&self) -> impl Future<Output = Result<Vec<VmId>>> + Send;
}

/// A VM's taps, from the net-bridge helper (#349, #330).
pub trait Taps: Send + Sync {
    /// One tap per NIC of `spec`, in its order, fenced by `epoch`.
    fn open(&self, spec: &VmSpec, epoch: u64) -> impl Future<Output = Result<Vec<OwnedFd>>> + Send;
    fn close(&self, vm: &VmId, epoch: u64) -> impl Future<Output = Result<()>> + Send;
}

/// The child pool, as the host needs it: [`PoolLauncher`] is the live one.
pub trait Launcher: Send + Sync {
    /// Starts QEMU with `args` and `fds`: its slot, and its exit to come.
    fn start(
        &self,
        args: Vec<String>,
        fds: Vec<OwnedFd>,
    ) -> impl Future<Output = Result<(u16, oneshot::Receiver<Exit>), PoolError>> + Send;
    /// The slots that run a child.
    fn busy(&self) -> impl Future<Output = Result<Vec<u16>, PoolError>> + Send;
    /// Waits for the exit of a child an earlier driver started.
    fn adopt(
        &self,
        slot: u16,
    ) -> impl Future<Output = Result<oneshot::Receiver<Exit>, PoolError>> + Send;
    /// Kills everything in `slot`.
    fn kill(&self, slot: u16) -> impl Future<Output = Result<()>> + Send;
}

/// The pool, and its slots' cgroups.
pub struct PoolLauncher {
    pub pool: crate::pool::Pool,
    /// The service's `children` group, under which each slot's `run` group
    /// is (init.md, "Child pools").
    pub children: PathBuf,
}

impl Launcher for PoolLauncher {
    async fn start(
        &self,
        args: Vec<String>,
        fds: Vec<OwnedFd>,
    ) -> Result<(u16, oneshot::Receiver<Exit>), PoolError> {
        let child = self.pool.start(args, fds).await?;
        Ok((child.slot, child.exited))
    }
    async fn busy(&self) -> Result<Vec<u16>, PoolError> {
        self.pool.busy().await
    }
    async fn adopt(&self, slot: u16) -> Result<oneshot::Receiver<Exit>, PoolError> {
        self.pool.adopt(slot).await
    }
    async fn kill(&self, slot: u16) -> Result<()> {
        let path = self
            .children
            .join(slot.to_string())
            .join("run")
            .join("cgroup.kill");
        tokio::task::spawn_blocking(move || {
            std::fs::write(&path, b"1").with_context(|| format!("{}", path.display()))
        })
        .await?
    }
}

/// What the host knows of one VM it started or adopted.
#[derive(Debug)]
struct Vm {
    slot: u16,
    version: u64,
    epoch: u64,
    /// When it was started, or adopted, on the host's clock.
    since: u64,
    /// Answered QMP once since then.
    answered: bool,
    /// Asked to stop: power-down at this time, or a kill.
    stopping: Option<u64>,
    killed: bool,
    exit: ExitState,
    spec: Option<VmSpec>,
}

#[derive(Debug)]
enum ExitState {
    Waiting(oneshot::Receiver<Exit>),
    Exited { at: u64, asked: bool },
}

/// QEMU on this machine, through the pool, QMP, volumes and taps.
pub struct QemuHost<L, V, T> {
    pub launcher: L,
    pub volumes: V,
    pub taps: T,
    /// The driver's run directory: one directory per VM in it.
    pub run: PathBuf,
    vms: Mutex<BTreeMap<String, Vm>>,
    /// Crashes in a row, per VM, across its starts.
    crashes: Mutex<BTreeMap<String, u32>>,
    fenced: Mutex<BTreeMap<String, bool>>,
    clock: Instant,
}

/// A VM's record: what it was started with, for a driver that restarts.
fn record_text(slot: u16, version: u64, epoch: u64) -> String {
    format!("slot {slot}\nversion {version}\nepoch {epoch}\n")
}

fn parse_record(text: &str) -> Option<(u16, u64, u64)> {
    let mut slot = None;
    let mut version = None;
    let mut epoch = None;
    for line in text.lines() {
        let (k, v) = line.split_once(' ')?;
        match k {
            "slot" => slot = Some(v.parse().ok()?),
            "version" => version = Some(v.parse().ok()?),
            "epoch" => epoch = Some(v.parse().ok()?),
            _ => return None,
        }
    }
    Some((slot?, version?, epoch?))
}

/// One QMP session: connect, handshake, `then`, close. On a blocking
/// thread, with the socket's own timeouts at QMP's reply limit.
async fn qmp_session<T: Send + 'static>(
    path: PathBuf,
    then: impl FnOnce(&mut Session<UnixStream>) -> Result<T, qmp::QmpError> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(move || {
        let stream = UnixStream::connect(&path).with_context(|| format!("{}", path.display()))?;
        stream.set_read_timeout(Some(qmp::REPLY_LIMIT))?;
        stream.set_write_timeout(Some(qmp::REPLY_LIMIT))?;
        let mut session = Session::handshake(stream).map_err(|e| anyhow!("QMP: {e}"))?;
        then(&mut session).map_err(|e| anyhow!("QMP: {e}"))
    })
    .await?
}

/// Binds a listening socket at `path`, replacing a stale one.
fn listen(path: &Path) -> Result<OwnedFd> {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("{}", path.display())),
    }
    let listener = UnixListener::bind(path).with_context(|| format!("{}", path.display()))?;
    Ok(OwnedFd::from(listener))
}

/// The cloud-init seed: a sealed memfd holding the image, opened again
/// read-only, as the command line takes it.
fn seed(spec: &VmSpec) -> Result<Option<OwnedFd>> {
    let Some(ci) = &spec.cloud_init else {
        return Ok(None);
    };
    use rustix::fs::{MemfdFlags, SealFlags, fcntl_add_seals, memfd_create};
    let image = ci.image(&spec.id, &spec.nics);
    let fd = memfd_create("cidata", MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING)?;
    let mut file = std::fs::File::from(fd);
    file.write_all(&image)?;
    fcntl_add_seals(
        &file,
        SealFlags::SHRINK | SealFlags::GROW | SealFlags::WRITE | SealFlags::SEAL,
    )?;
    // Read-only, as QEMU takes a read-only drive's fd.
    let reopened = std::fs::File::open(format!(
        "/proc/self/fd/{}",
        std::os::fd::AsRawFd::as_raw_fd(&file)
    ))?;
    Ok(Some(OwnedFd::from(reopened)))
}

impl<L: Launcher, V: Volumes, T: Taps> QemuHost<L, V, T> {
    pub fn new(launcher: L, volumes: V, taps: T, run: PathBuf) -> Self {
        Self {
            launcher,
            volumes,
            taps,
            run,
            vms: Mutex::new(BTreeMap::new()),
            crashes: Mutex::new(BTreeMap::new()),
            fenced: Mutex::new(BTreeMap::new()),
            clock: Instant::now(),
        }
    }

    fn now(&self) -> u64 {
        u64::try_from(self.clock.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn dir(&self, vm: &VmId) -> PathBuf {
        self.run.join(vm.as_str())
    }

    fn lock<'a, K, X>(m: &'a Mutex<BTreeMap<K, X>>) -> std::sync::MutexGuard<'a, BTreeMap<K, X>> {
        m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Finds the VMs an earlier driver started: each record under the run
    /// directory whose slot still runs a child. A record whose slot does
    /// not is a VM that ended while no driver watched: it counts as
    /// exited, not asked, and its record goes.
    pub async fn adopt(&self) -> Result<Vec<VmId>> {
        let busy = self.launcher.busy().await.map_err(|e| anyhow!("{e}"))?;
        let mut found = Vec::new();
        let entries = match std::fs::read_dir(&self.run) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(found),
            Err(e) => return Err(e).with_context(|| format!("{}", self.run.display())),
        };
        for entry in entries {
            let entry = entry?;
            let Some(id) = entry.file_name().to_str().and_then(|n| VmId::new(n).ok()) else {
                continue;
            };
            let Ok(text) = std::fs::read_to_string(entry.path().join("record")) else {
                continue;
            };
            let Some((slot, version, epoch)) = parse_record(&text) else {
                tracing::warn!(vm = id.as_str(), "unreadable record; left alone");
                continue;
            };
            let now = self.now();
            let exit = if busy.contains(&slot) {
                match self.launcher.adopt(slot).await {
                    Ok(rx) => ExitState::Waiting(rx),
                    Err(e) => {
                        tracing::warn!(vm = id.as_str(), slot, error = %e, "cannot adopt");
                        continue;
                    }
                }
            } else {
                let _ = std::fs::remove_file(entry.path().join("record"));
                ExitState::Exited {
                    at: now,
                    asked: false,
                }
            };
            Self::lock(&self.vms).insert(
                id.as_str().to_owned(),
                Vm {
                    slot,
                    version,
                    epoch,
                    since: now,
                    answered: false,
                    stopping: None,
                    killed: false,
                    exit,
                    spec: None,
                },
            );
            found.push(id);
        }
        Ok(found)
    }

    /// Takes a reported exit, if one came, and counts a crash.
    fn poll_exit(&self, id: &VmId, vm: &mut Vm) {
        let now = self.now();
        if let ExitState::Waiting(rx) = &mut vm.exit {
            let exited = match rx.try_recv() {
                Ok(_) => true,
                Err(oneshot::error::TryRecvError::Empty) => false,
                // The pool is gone: the driver ends with it, and a new one
                // adopts. Until then, as running.
                Err(oneshot::error::TryRecvError::Closed) => false,
            };
            if exited {
                let asked = vm.stopping.is_some() || vm.killed;
                vm.exit = ExitState::Exited { at: now, asked };
                let _ = std::fs::remove_file(self.dir(id).join("record"));
                let mut crashes = Self::lock(&self.crashes);
                if asked {
                    crashes.remove(id.as_str());
                } else {
                    let n = crashes.entry(id.as_str().to_owned()).or_insert(0);
                    *n = n.saturating_add(1);
                }
            }
        }
    }
}

impl<L: Launcher, V: Volumes, T: Taps> Hypervisor for QemuHost<L, V, T> {
    async fn see(&self, id: &VmId) -> Result<Seen> {
        let now = self.now();
        let disks_open = self.volumes.opened(id).await?;
        let crashes = Self::lock(&self.crashes)
            .get(id.as_str())
            .copied()
            .unwrap_or(0);
        if Self::lock(&self.fenced)
            .get(id.as_str())
            .copied()
            .unwrap_or(false)
        {
            return Ok(Seen {
                qemu: Qemu::Fenced,
                crashes,
                disks_open,
                spec: None,
                now,
            });
        }
        let ask = {
            let mut vms = Self::lock(&self.vms);
            match vms.get_mut(id.as_str()) {
                None => None,
                Some(vm) => {
                    self.poll_exit(id, vm);
                    match vm.exit {
                        ExitState::Exited { .. } => None,
                        ExitState::Waiting(_) => Some(()),
                    }
                }
            }
        };
        // Running: does it answer?
        let answers = if ask.is_some() {
            qmp_session(self.dir(id).join("qmp.sock"), |s| s.status())
                .await
                .map(|state| state != RunState::Shutdown)
                .unwrap_or(false)
        } else {
            false
        };
        let mut vms = Self::lock(&self.vms);
        let crashes = Self::lock(&self.crashes)
            .get(id.as_str())
            .copied()
            .unwrap_or(0);
        let (qemu, spec) = match vms.get_mut(id.as_str()) {
            None => (Qemu::Absent, None),
            Some(vm) => {
                if answers {
                    vm.answered = true;
                }
                let qemu = match (&vm.exit, vm.stopping) {
                    (ExitState::Exited { at, asked }, _) => Qemu::Exited {
                        at: *at,
                        asked: *asked,
                    },
                    (ExitState::Waiting(_), Some(since)) => Qemu::Stopping { since },
                    (ExitState::Waiting(_), None) if vm.answered => Qemu::Running {
                        version: vm.version,
                    },
                    (ExitState::Waiting(_), None) => Qemu::Starting {
                        since: vm.since,
                        version: vm.version,
                    },
                };
                (qemu, vm.spec.clone())
            }
        };
        Ok(Seen {
            qemu,
            crashes,
            disks_open,
            spec,
            now,
        })
    }

    async fn running(&self) -> Result<Vec<VmId>> {
        let mut keys: Vec<String> = {
            let mut vms = Self::lock(&self.vms);
            let all: Vec<String> = vms.keys().cloned().collect();
            let mut out = Vec::new();
            for key in all {
                let Ok(id) = VmId::new(&key) else { continue };
                if let Some(vm) = vms.get_mut(&key) {
                    self.poll_exit(&id, vm);
                    if matches!(vm.exit, ExitState::Waiting(_)) {
                        out.push(key);
                    }
                }
            }
            out
        };
        keys.extend(
            Self::lock(&self.fenced)
                .iter()
                .filter(|(_, f)| **f)
                .map(|(k, _)| k.clone()),
        );
        keys.extend(
            self.volumes
                .open_vms()
                .await?
                .iter()
                .map(|v| v.as_str().to_owned()),
        );
        keys.sort();
        keys.dedup();
        Ok(keys.iter().filter_map(|k| VmId::new(k).ok()).collect())
    }

    async fn open_disks(
        &self,
        vm: &VmId,
        version: u64,
        epoch: u64,
        key: &ActionKey,
    ) -> Result<Verdict> {
        match self.volumes.open(vm, version, epoch, key).await {
            Err(e) if is_fenced(&e) => {
                Self::lock(&self.fenced).insert(vm.as_str().to_owned(), true);
                Ok(Verdict::Failed)
            }
            other => other,
        }
    }

    async fn start(
        &self,
        spec: &VmSpec,
        version: u64,
        epoch: u64,
        _key: &ActionKey,
    ) -> Result<Verdict> {
        let id = &spec.id;
        {
            let mut vms = Self::lock(&self.vms);
            if let Some(vm) = vms.get_mut(id.as_str()) {
                self.poll_exit(id, vm);
                if matches!(vm.exit, ExitState::Waiting(_)) {
                    // Already runs: the same step again, or a stale one.
                    return Ok(if vm.version == version {
                        Verdict::Done
                    } else {
                        Verdict::Failed
                    });
                }
            }
        }
        let args = nl_vm_qemu::args(spec).map_err(|e| anyhow!("spec: {e:?}"))?;
        let (vars, disks) = match self.volumes.fds(spec, epoch).await {
            Err(e) if is_fenced(&e) => {
                Self::lock(&self.fenced).insert(id.as_str().to_owned(), true);
                return Ok(Verdict::Failed);
            }
            other => other?,
        };
        let taps = match self.taps.open(spec, epoch).await {
            Err(e) if is_fenced(&e) => {
                Self::lock(&self.fenced).insert(id.as_str().to_owned(), true);
                return Ok(Verdict::Failed);
            }
            other => other?,
        };
        if disks.len() != spec.disks.len() || taps.len() != spec.nics.len() {
            bail!("{}: volumes or taps do not match the spec", id.as_str());
        }
        let dir = self.dir(id);
        std::fs::create_dir_all(&dir).with_context(|| format!("{}", dir.display()))?;
        let control = listen(&dir.join("qmp.sock"))?;
        let console = listen(&dir.join("console.sock"))?;
        let seed = seed(spec)?;
        let mut control = Some(control);
        let mut console = Some(console);
        let mut vars = Some(vars);
        let mut disks = disks.into_iter();
        let mut seed = seed;
        let mut taps = taps.into_iter();
        let mut fds = Vec::new();
        for fd in nl_vm_qemu::fd_order(spec) {
            let next = match fd {
                Fd::Control => control.take(),
                Fd::Console => console.take(),
                Fd::FirmwareVars => vars.take(),
                Fd::Disk(_) => disks.next(),
                Fd::Seed => seed.take(),
                Fd::Nic(_) => taps.next(),
            };
            fds.push(next.ok_or_else(|| anyhow!("{}: no fd for {fd:?}", id.as_str()))?);
        }
        let (slot, exited) = match self.launcher.start(args, fds).await {
            Ok(started) => started,
            Err(PoolError::Closed) => bail!("the pool socket closed"),
            Err(refused) => {
                tracing::warn!(vm = id.as_str(), error = %refused, "start refused");
                return Ok(Verdict::Failed);
            }
        };
        std::fs::write(dir.join("record"), record_text(slot, version, epoch))
            .with_context(|| format!("{}", dir.display()))?;
        Self::lock(&self.vms).insert(
            id.as_str().to_owned(),
            Vm {
                slot,
                version,
                epoch,
                since: self.now(),
                answered: false,
                stopping: None,
                killed: false,
                exit: ExitState::Waiting(exited),
                spec: Some(spec.clone()),
            },
        );
        Ok(Verdict::Done)
    }

    async fn power_down(&self, id: &VmId, _key: &ActionKey) -> Result<Verdict> {
        let running = {
            let mut vms = Self::lock(&self.vms);
            match vms.get_mut(id.as_str()) {
                Some(vm) => {
                    self.poll_exit(id, vm);
                    matches!(vm.exit, ExitState::Waiting(_))
                }
                None => false,
            }
        };
        if !running {
            return Ok(Verdict::Done);
        }
        qmp_session(self.dir(id).join("qmp.sock"), |s| {
            s.execute(Command::SystemPowerdown).map(|_| ())
        })
        .await?;
        let now = self.now();
        if let Some(vm) = Self::lock(&self.vms).get_mut(id.as_str()) {
            vm.stopping.get_or_insert(now);
        }
        Ok(Verdict::Done)
    }

    async fn kill(&self, id: &VmId, _key: &ActionKey) -> Result<Verdict> {
        let slot = {
            let mut vms = Self::lock(&self.vms);
            match vms.get_mut(id.as_str()) {
                Some(vm) => {
                    self.poll_exit(id, vm);
                    if matches!(vm.exit, ExitState::Exited { .. }) {
                        return Ok(Verdict::Done);
                    }
                    vm.killed = true;
                    vm.slot
                }
                None => return Ok(Verdict::Done),
            }
        };
        self.launcher.kill(slot).await?;
        Ok(Verdict::Done)
    }

    async fn drain(&self, id: &VmId, epoch: u64, key: &ActionKey) -> Result<Verdict> {
        let _ = self.kill(id, key).await?;
        let verdict = self.volumes.close(id, epoch, key).await?;
        self.taps.close(id, epoch).await?;
        if verdict == Verdict::Done {
            Self::lock(&self.fenced).remove(id.as_str());
        }
        Ok(verdict)
    }

    async fn probe(&self, id: &VmId, intent: &Intent, _key: &ActionKey) -> Result<Verdict> {
        let state = {
            let mut vms = Self::lock(&self.vms);
            vms.get_mut(id.as_str()).map(|vm| {
                self.poll_exit(id, vm);
                (
                    matches!(vm.exit, ExitState::Waiting(_)),
                    vm.version,
                    vm.epoch,
                )
            })
        };
        Ok(match intent.step.as_str() {
            "open-disks" => {
                if self.volumes.opened(id).await? == Some(intent.desired_version) {
                    Verdict::Done
                } else {
                    Verdict::Failed
                }
            }
            // Started for this version under this epoch and still there,
            // or not there at all: then it never ran, or ended, and the
            // loop starts it again if it should.
            "start" => match state {
                Some((true, version, epoch))
                    if version == intent.desired_version && epoch == intent.epoch =>
                {
                    Verdict::Done
                }
                Some((true, _, _)) => Verdict::Unknown,
                _ => Verdict::Failed,
            },
            "power-down" | "kill" | "drain" => match state {
                Some((true, _, _)) => Verdict::Unknown,
                _ => Verdict::Done,
            },
            _ => Verdict::Unknown,
        })
    }
}

#[cfg(test)]
mod tests;
