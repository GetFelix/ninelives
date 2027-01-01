//! The host's side of each VM step on one machine: QEMU in a slot of the
//! driver's child pool ([`crate::pool`]), driven over QMP, with the VM's
//! volumes and taps from the plugins that own them. [`QemuHost`] is the
//! [`Hypervisor`] the host loop runs.
//!
//! Each VM has a directory of its own under the driver's run directory:
//! the listening sockets QEMU takes for QMP and its console
//! ([`nl_vm_qemu::Fd::Control`], [`nl_vm_qemu::Fd::Console`]), which the
//! driver binds and connects to by path, and a record of the slot, desired
//! version and epoch it was started with, written before the pool is asked
//! to start it. QEMU accepts a new connection on
//! each socket once the last one closes, so a driver that restarts finds
//! its VMs again ([`QemuHost::adopt`]): a record whose slot the pool's
//! launcher lists as busy is a running VM, whose exit the pool still
//! reports. A driver that cannot tell which VM a busy slot runs does not
//! start: it could start that VM a second time, on the same disks.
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

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;
use std::io::Write as _;
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, anyhow, bail};
use felixd_driver::actions::{ActionKey, Intent, Verdict};
use nl_storage_local::attach::wire::Reason as Refusal;
use nl_storage_local::{Part as Clones, Snaps};
use nl_vm_console::wire::{Reason as ConsoleReason, Request as ConsoleRequest, Which};
use nl_vm_qemu::qmp::{self, Command, RunState, Session};
use nl_vm_qemu::{Disk, Fd, Qemu, VmId, VmSpec};
use tokio::sync::oneshot;

use crate::copy;
use crate::plugin::{Hypervisor, Seen};
use crate::pool::{Exit, Note, Pick, PoolError, Reason};

mod copying;
mod migrate;
mod pause;
pub use migrate::{
    DEFAULT_MIGRATE_BANDWIDTH_BYTES, DEFAULT_MIGRATE_DOWNTIME_MS, DEFAULT_MIGRATE_POLL,
    DEFAULT_MIGRATE_TIMEOUT, LiveMigrationOptions, MigrationOutcome, OutgoingTarget,
    drive_outgoing, drive_outgoing_mtls,
};
pub use pause::{LONGEST_PAUSE, Pause, Paused, Refused, TEND};

/// How long a VM runs before a crash counts as the first again.
pub const STEADY: Duration = Duration::from_secs(600);
/// How long a kill waits for the slot's launcher to say that QEMU is gone.
pub const KILL_WAIT: Duration = Duration::from_secs(5);
/// How long after the last try a guest that QEMU holds still for want of
/// room on the machine is let go on to try its write again. QEMU keeps the
/// write and tries it at `cont`, so once there is room the guest goes on
/// with nothing lost; while there is none, it is held again at once.
pub const FULL_AGAIN: Duration = Duration::from_secs(10);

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
    /// Opens `spec`'s volumes for desired `version`, fenced by `epoch`, and
    /// lets them go: what counts is that storage-local recorded the epoch.
    fn open(
        &self,
        spec: &VmSpec,
        version: u64,
        epoch: u64,
        key: &ActionKey,
    ) -> impl Future<Output = Result<Verdict>> + Send;
    /// The desired version the VM's volumes are open for, if they are.
    fn opened(&self, vm: &VmId) -> impl Future<Output = Result<Option<u64>>> + Send;
    /// One of a running VM's disks that its desired `version` adds, opened
    /// as the start opens one, fenced by `epoch`.
    fn disk(
        &self,
        vm: &VmId,
        disk: &Disk,
        version: u64,
        epoch: u64,
    ) -> impl Future<Output = Result<OwnedFd>> + Send;
    /// For a start: the firmware variable store, if the VM has one, then each of `spec`'s
    /// disks in its order, each opened as its disk is (read-only or not).
    fn fds(
        &self,
        spec: &VmSpec,
        version: u64,
        epoch: u64,
    ) -> impl Future<Output = Result<(Option<OwnedFd>, Vec<OwnedFd>)>> + Send;
    /// Closes them, fenced by `epoch`. A refusal means that a newer holder
    /// has them, so there is nothing of this host's left to close.
    fn close(
        &self,
        vm: &VmId,
        epoch: u64,
        key: &ActionKey,
    ) -> impl Future<Output = Result<Verdict>> + Send;
    /// Every VM with volumes open here.
    fn open_vms(&self) -> impl Future<Output = Result<Vec<VmId>>> + Send;
    /// The epoch `vm` has its volumes open at, or 0 with none open.
    fn epoch(&self, vm: &VmId) -> impl Future<Output = Result<u64>> + Send;
    /// Prepares a VM's clones for a copy while it runs, or says why not.
    fn ready(&self, part: &Clones) -> impl Future<Output = Result<Option<Refusal>>> + Send;
    /// Makes them, with the VM standing still.
    fn clone_ready(&self, part: &Clones) -> impl Future<Output = Result<Option<Refusal>>> + Send;
    /// Takes snapshots of a VM's volumes, with it standing still (0033).
    fn snapshot(&self, snaps: &Snaps) -> impl Future<Output = Result<Option<Refusal>>> + Send;
    /// The VMs of copies that have to stand still, for want of room (0035).
    fn standing(&self) -> impl Future<Output = Result<Vec<VmId>>> + Send;
}

/// A VM's taps, from the net-bridge helper (#349, #330).
pub trait Taps: Send + Sync {
    /// One tap for each NIC of `spec` that is on a network, in its order, fenced
    /// by `epoch`.
    fn open(&self, spec: &VmSpec, epoch: u64) -> impl Future<Output = Result<Vec<OwnedFd>>> + Send;
    fn close(&self, vm: &VmId, epoch: u64) -> impl Future<Output = Result<()>> + Send;
}

/// Per-VM cgroup `io.max` ceiling on a backing block device (T91).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoLimit {
    pub major: u32,
    pub minor: u32,
    /// Read bandwidth limit in bytes per second (`0` means `max`).
    pub rbps: u64,
    /// Write bandwidth limit in bytes per second (`0` means `max`).
    pub wbps: u64,
    /// Read IOPS limit (`0` means `max`).
    pub riops: u64,
    /// Write IOPS limit (`0` means `max`).
    pub wiops: u64,
}

/// Default per-VM disk bandwidth cap (256 MiB/s) when `--io-device` is given without `--io-max-bps`.
pub const DEFAULT_IO_MAX_BPS: u64 = 256 << 20;
/// Default per-VM disk IOPS cap (4000 IOPS) when `--io-device` is given without `--io-max-iops`.
pub const DEFAULT_IO_MAX_IOPS: u64 = 4_000;

impl IoLimit {
    /// Formats a cgroup v2 `io.max` line: `<major>:<minor> rbps=... wbps=... riops=... wiops=...`.
    #[must_use]
    pub fn to_line(self) -> String {
        let cap = |n: u64| {
            if n == 0 {
                "max".to_owned()
            } else {
                n.to_string()
            }
        };
        format!(
            "{}:{} rbps={} wbps={} riops={} wiops={}",
            self.major,
            self.minor,
            cap(self.rbps),
            cap(self.wbps),
            cap(self.riops),
            cap(self.wiops),
        )
    }
}

/// What one VM's QEMU may use, set on its slot's group before each start
/// (0017: the slot's limit files are the service's). The pool's ceiling
/// still holds every slot together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// `memory.max`, in bytes: the guest's memory and QEMU's own beside it.
    pub memory: u64,
    /// `cpu.max`'s quota, in microseconds of each [`CPU_PERIOD_US`].
    pub cpu_quota_us: u64,
    /// `pids.max`: QEMU's threads.
    pub pids: u32,
    /// Optional `io.max` ceiling on the volumes block device (T91).
    pub io: Option<IoLimit>,
}

/// `cpu.max`'s period.
pub const CPU_PERIOD_US: u64 = 100_000;
/// What QEMU holds beside the guest's memory, at least: its own code and
/// heap, the firmware, the devices' and disks' buffers, KVM's tables.
const QEMU_MEMORY_MIB: u64 = 512;
/// Threads beside the vCPUs: the main loop, RCU, the disks' worker pool
/// (QEMU's default of 64 per context, two contexts) and room to spare. A
/// thread QEMU can't make ends it, so this errs high.
const QEMU_THREADS: u32 = 256;

impl Limits {
    /// For `spec`: its memory, plus QEMU's own 512 MiB and a sixteenth
    /// for what grows with the guest's memory (its page tables, the
    /// dirty-page maps); its vCPUs, plus one for the main loop and I/O
    /// threads; its vCPUs and QEMU's other threads.
    #[must_use]
    pub fn of(spec: &VmSpec) -> Self {
        let mib = u64::from(spec.memory_mib);
        let vcpus = u64::from(spec.vcpus);
        // A spec's memory is at most a few TiB and its vCPUs a u16, so
        // none of these comes near a u64's or u32's end.
        Self {
            memory: mib
                .saturating_add(QEMU_MEMORY_MIB)
                .saturating_add(mib.div_ceil(16))
                .saturating_mul(1 << 20),
            cpu_quota_us: vcpus.saturating_add(1).saturating_mul(CPU_PERIOD_US),
            pids: QEMU_THREADS.saturating_add(u32::from(spec.vcpus)),
            io: None,
        }
    }

    /// Attaches an optional per-VM cgroup `io.max` ceiling.
    #[must_use]
    pub fn with_io(mut self, io: Option<IoLimit>) -> Self {
        self.io = io;
        self
    }

    /// Writes them into `slot`'s group under `children`.
    pub fn write(&self, children: &Path, slot: u16) -> std::io::Result<()> {
        let group = children.join(slot.to_string());
        for (file, text) in [
            ("memory.max", self.memory.to_string()),
            ("cpu.max", format!("{} {CPU_PERIOD_US}", self.cpu_quota_us)),
            ("pids.max", self.pids.to_string()),
        ] {
            std::fs::write(group.join(file), text).map_err(|e| {
                std::io::Error::new(e.kind(), format!("{}: {e}", group.join(file).display()))
            })?;
        }
        if let Some(io) = self.io {
            let path = group.join("io.max");
            std::fs::write(&path, io.to_line())
                .map_err(|e| std::io::Error::new(e.kind(), format!("{}: {e}", path.display())))?;
        }
        Ok(())
    }
}

/// The child pool, as the host needs it: [`PoolLauncher`] is the live one.
pub trait Launcher: Send + Sync {
    /// Starts QEMU with `args` and `fds`, in a slot whose group gets
    /// `limits` before anything starts there: its slot, and its exit to
    /// come. `note` is told the slot before anything starts there.
    fn start(
        &self,
        args: Vec<String>,
        fds: Vec<OwnedFd>,
        limits: Limits,
        note: Note,
        pick: Pick,
    ) -> impl Future<Output = Result<(u16, oneshot::Receiver<Exit>), PoolError>> + Send;
    /// The slots that run a child.
    fn busy(&self) -> impl Future<Output = Result<Vec<u16>, PoolError>> + Send;
    /// Waits for the exit of a child an earlier driver started.
    fn adopt(
        &self,
        slot: u16,
    ) -> impl Future<Output = Result<oneshot::Receiver<Exit>, PoolError>> + Send;
    /// Kills everything in `slot`. Called with a lock held, so it does not
    /// wait for the children to go.
    fn kill(&self, slot: u16) -> Result<()>;
    /// How many slots the pool has, numbered from 0.
    fn slots(&self) -> u16;
    /// Whether anything still runs in `slot`, by its cgroup, whatever its
    /// launcher says. A slot whose launcher died is left out of `busy`
    /// though its QEMU may live on (init.md, "Child pools": the slot is
    /// lost until the next boot); this is how the driver sees it.
    fn populated(&self, slot: u16) -> Result<bool>;
}

/// The pool, and its slots' cgroups.
pub struct PoolLauncher {
    pub pool: crate::pool::Pool,
    /// The service's `children` group, under which each slot's `run` group
    /// is (init.md, "Child pools").
    pub children: PathBuf,
    /// The pool's size, as the config gives it.
    pub slots: u16,
}

impl Launcher for PoolLauncher {
    async fn start(
        &self,
        args: Vec<String>,
        fds: Vec<OwnedFd>,
        limits: Limits,
        note: Note,
        pick: Pick,
    ) -> Result<(u16, oneshot::Receiver<Exit>), PoolError> {
        // The limits go on once the slot is picked and before the start is
        // sent; a slot whose limits can't be written starts nothing.
        let children = self.children.clone();
        let note: Note = Box::new(move |slot| {
            limits.write(&children, slot)?;
            note(slot)
        });
        let child = self.pool.start_picked(args, fds, note, pick).await?;
        Ok((child.slot, child.exited))
    }
    async fn busy(&self) -> Result<Vec<u16>, PoolError> {
        self.pool.busy().await
    }
    async fn adopt(&self, slot: u16) -> Result<oneshot::Receiver<Exit>, PoolError> {
        self.pool.adopt(slot).await
    }
    fn kill(&self, slot: u16) -> Result<()> {
        let path = self
            .children
            .join(slot.to_string())
            .join("run")
            .join("cgroup.kill");
        std::fs::write(&path, b"1").with_context(|| format!("{}", path.display()))
    }
    fn slots(&self) -> u16 {
        self.slots
    }
    fn populated(&self, slot: u16) -> Result<bool> {
        let path = self
            .children
            .join(slot.to_string())
            .join("run")
            .join("cgroup.events");
        let text = std::fs::read_to_string(&path).with_context(|| format!("{}", path.display()))?;
        events_populated(&text).with_context(|| format!("{}: no populated line", path.display()))
    }
}

/// `populated` from a `cgroup.events` file's text.
fn events_populated(text: &str) -> Option<bool> {
    text.lines().find_map(|line| match line.split_once(' ') {
        Some(("populated", "1")) => Some(true),
        Some(("populated", "0")) => Some(false),
        _ => None,
    })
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
    /// Asked to stop at this time: a power-down, or a drain. A kill alone is
    /// not: one for not answering counts as a crash.
    stopping: Option<u64>,
    exit: ExitState,
    spec: Option<VmSpec>,
    /// The restarts of the entry it was started from, if known.
    restarted: Option<u64>,
    /// The desired version whose added disks it could not be given.
    attach_refused: Option<u64>,
    /// Spawned with `-incoming defer` and awaiting live migration handover + QMP `cont`.
    incoming: bool,
}

#[derive(Debug)]
enum ExitState {
    Waiting(oneshot::Receiver<Exit>),
    /// Runs in a slot whose launcher died, so no exit will come: the slot's
    /// cgroup says when it is gone. It may still serve its guest, so it is
    /// not killed for this; no other QEMU starts for the VM meanwhile.
    Orphaned,
    Exited {
        at: u64,
        asked: bool,
        /// The guest powered itself off: QEMU exited 0 with nobody asking.
        by_guest: bool,
        /// How the QEMU child exited, if the slot launcher reported it.
        exit: Option<Exit>,
    },
}

fn format_exit(exit: Exit) -> String {
    match exit {
        Exit::Code(code) => format!("exit code {code}"),
        Exit::Signal(sig) => match sig {
            6 => "signal 6 (SIGABRT)".to_owned(),
            9 => "signal 9 (SIGKILL)".to_owned(),
            11 => "signal 11 (SIGSEGV)".to_owned(),
            15 => "signal 15 (SIGTERM)".to_owned(),
            31 => "signal 31 (SIGSYS)".to_owned(),
            other => format!("signal {other}"),
        },
    }
}

impl ExitState {
    /// A QEMU that may still run.
    fn runs(&self) -> bool {
        !matches!(self, ExitState::Exited { .. })
    }
}

/// QEMU on this machine, through the pool, QMP, volumes and taps.
pub struct QemuHost<L, V, T> {
    pub launcher: L,
    pub volumes: V,
    pub taps: T,
    /// The driver's run directory: one directory per VM in it.
    pub run: PathBuf,
    /// Optional per-VM cgroup `io.max` ceiling on the backing block device (T91).
    pub io_limit: Option<IoLimit>,
    vms: Arc<Mutex<BTreeMap<String, Vm>>>,
    /// Crashes in a row, per VM, across its starts.
    crashes: Mutex<BTreeMap<String, u32>>,
    fenced: Arc<Mutex<BTreeMap<String, bool>>>,
    /// Why the pool refused a VM's start, until the plugin asks.
    refused: Mutex<BTreeMap<String, String>>,
    /// The VM each slot was last started for. A slot is used again as soon
    /// as its child is gone, so a kill looks here first, with the lock held.
    owners: Arc<Mutex<BTreeMap<u16, String>>>,
    /// The slot each VM keeps while its disks are here (until `drain`), by
    /// VM: its `slot` file, read back by `adopt`.
    pins: Arc<Mutex<BTreeMap<String, u16>>>,
    /// The VMs a pause of this driver holds now.
    pauses: Arc<Mutex<BTreeSet<String>>>,
    /// The VMs of copies that stand still for want of room ([`Self::tend`]).
    stands: Arc<Mutex<BTreeSet<String>>>,
    /// VMs currently participating in live migration (either `-incoming defer`
    /// awaiting handover or source at `pre-switchover`), guarded against
    /// automatic `cont` in [`pause::look`].
    migrating: Arc<Mutex<BTreeSet<String>>>,
    /// When the driver last let each VM that QEMU held still, since a write
    /// found no room, go on to try it again ([`FULL_AGAIN`]).
    full: Mutex<BTreeMap<String, u64>>,
    /// What this driver does of copies, by key.
    copies: Mutex<BTreeMap<String, copying::Copying>>,
    /// Per-host live migration coordination state (`vm-qemu.migrate.<vm>.<host>`).
    migrations: Arc<Mutex<BTreeMap<String, migrate::Migrating>>>,
    /// Armed incoming live migration tickets served by the mTLS listener.
    incoming: crate::migrate_transport::IncomingRegistry,
    /// Cluster mTLS credentials used for outgoing inter-node live migrations.
    migrate_creds: Option<crate::migrate_transport::CredentialSource>,
    clock: Instant,
    /// Set once [`Self::adopt`] has run: nothing is started before the
    /// driver knows what an earlier one left running (#474).
    adopted: std::sync::atomic::AtomicBool,
    /// Set when the machine shuts down ([`Self::shut_down`]): no QEMU
    /// starts again.
    closing: std::sync::atomic::AtomicBool,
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

/// The desired entry a VM's QEMU was started from: `version N` on the first
/// line, then the entry's bytes as they were read, so a restarted driver
/// knows the spec it runs (#476).
fn entry_text(version: u64, entry: &[u8]) -> Vec<u8> {
    let mut out = format!("version {version}\n").into_bytes();
    out.extend_from_slice(entry);
    out
}

/// The spec a VM's kept entry gives, if it is for `version`.
fn kept_spec(dir: &Path, id: &VmId, version: u64) -> Option<VmSpec> {
    kept(dir, id, version).map(|d| d.spec)
}

/// The restarts of a VM's kept entry, if it is for `version`.
fn kept_restarts(dir: &Path, id: &VmId, version: u64) -> Option<u64> {
    kept(dir, id, version).map(|d| d.restarts)
}

/// A VM's kept entry, if it is for `version`.
fn kept(dir: &Path, id: &VmId, version: u64) -> Option<nl_vm_qemu::Desired> {
    let bytes = std::fs::read(dir.join("entry")).ok()?;
    let at = bytes.iter().position(|b| *b == b'\n')?;
    let (head, rest) = bytes.split_at(at);
    let kept: u64 = std::str::from_utf8(head)
        .ok()?
        .strip_prefix("version ")?
        .parse()
        .ok()?;
    if kept != version {
        return None;
    }
    crate::wire::vm_desired(id, version, rest.get(1..)?).ok()
}

/// The volume of a disk, by which QEMU tells one added to it from another.
fn disk_volume(disk: &Disk) -> String {
    match &disk.source {
        nl_vm_qemu::Source::Volume(v) => v.clone(),
        nl_vm_qemu::Source::Image { id, .. } => id.clone(),
        nl_vm_qemu::Source::Served { volume, .. } => volume.clone(),
    }
}

/// Writes a VM's record whole or not at all.
fn write_record(dir: &Path, text: &str) -> std::io::Result<()> {
    write_whole(dir, "record", text.as_bytes())
}

/// How long a VM's QMP may take to give its counters: well within the time
/// that a reader has for the whole answer ([`crate::metrics`]).
const FIGURES_WITHIN: Duration = Duration::from_secs(2);

/// One VM's figures for the metrics port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Figures {
    pub vm: String,
    pub slot: u16,
    /// None for a VM an earlier driver started and this one adopted, whose
    /// spec it hasn't read.
    pub vcpus: Option<u16>,
    /// Read and written, in bytes.
    pub disks: Option<(u64, u64)>,
    /// In (to the guest) and out (from it), in bytes, over its taps.
    pub network: Option<(u64, u64)>,
}

/// A tap's name, as the kernel tells it for the descriptor
/// (`/proc/self/fdinfo`'s `iff:` line), which needs no ioctl.
fn tap_name(fd: &OwnedFd) -> Option<String> {
    use std::os::fd::AsRawFd as _;
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd())).ok()?;
    let name = info.lines().find_map(|l| l.strip_prefix("iff:"))?.trim();
    is_tap_name(name).then(|| name.to_owned())
}

/// A name net-bridge gives a guest port (`nlt` and hex), which is all a
/// path under `/sys/class/net` is built from.
fn is_tap_name(name: &str) -> bool {
    name.len() <= 15
        && name
            .strip_prefix("nlt")
            .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// The bytes into and out of the guest over the taps named in `names`, one
/// to a line: a tap sends what the guest receives. None when a counter of
/// one of them can't be read, so a sum is never short.
fn tap_bytes(net: &Path, names: &str) -> Option<(u64, u64)> {
    let counter = |name: &str, which: &str| -> Option<u64> {
        let path = net.join(name).join("statistics").join(which);
        std::fs::read_to_string(path).ok()?.trim().parse().ok()
    };
    let mut into = 0u64;
    let mut out = 0u64;
    for name in names.lines().filter(|n| !n.is_empty()) {
        if !is_tap_name(name) {
            return None;
        }
        into = into.checked_add(counter(name, "tx_bytes")?)?;
        out = out.checked_add(counter(name, "rx_bytes")?)?;
    }
    Some((into, out))
}

/// Writes `dir/name` whole or not at all.
fn write_whole(dir: &Path, name: &str, bytes: &[u8]) -> std::io::Result<()> {
    let temp = dir.join(format!(".{name}.tmp"));
    std::fs::write(&temp, bytes)?;
    std::fs::rename(&temp, dir.join(name))
}

/// Removes `dir`'s record if it names `slot`.
fn drop_record_of(dir: &Path, slot: u16) -> std::io::Result<()> {
    let path = dir.join("record");
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    match parse_record(&text) {
        Some((s, _, _)) if s == slot => std::fs::remove_file(&path),
        _ => Ok(()),
    }
}

/// Connects to a Unix socket, giving up after `limit`. A QEMU that stops
/// accepting leaves its listen backlog full, and a blocking connect would
/// then wait for ever (#475); a non-blocking one is refused with `EAGAIN`
/// and tried again until the limit.
fn connect_within(path: &Path, limit: Duration) -> Result<UnixStream> {
    use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
    use rustix::io::Errno;
    use rustix::net::{
        AddressFamily, SocketAddrUnix, SocketFlags, SocketType, connect, socket_with,
    };
    let address = SocketAddrUnix::new(path).with_context(|| format!("{}", path.display()))?;
    let fd = socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )?;
    let asked = Instant::now();
    loop {
        match connect(&fd, &address) {
            Ok(()) => break,
            Err(Errno::AGAIN | Errno::INTR) if asked.elapsed() < limit => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(Errno::AGAIN) => bail!("{}: no connection within {limit:?}", path.display()),
            Err(e) => return Err(e).with_context(|| format!("{}", path.display())),
        }
    }
    fcntl_setfl(&fd, fcntl_getfl(&fd)?.difference(OFlags::NONBLOCK))?;
    Ok(UnixStream::from(fd))
}

pub(crate) fn connect_within_pub(path: &Path, limit: Duration) -> Result<UnixStream> {
    connect_within(path, limit)
}

/// One QMP session: connect, handshake, `then`, close. On a blocking
/// thread, with the connect and each reply limited to QMP's reply limit.
async fn qmp_session<T: Send + 'static>(
    path: PathBuf,
    then: impl FnOnce(&mut Session<UnixStream>) -> Result<T, qmp::QmpError> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(move || {
        let stream = connect_within(&path, qmp::REPLY_LIMIT)?;
        stream.set_read_timeout(Some(qmp::REPLY_LIMIT))?;
        stream.set_write_timeout(Some(qmp::REPLY_LIMIT))?;
        let mut session = Session::handshake(stream).map_err(|e| anyhow!("QMP: {e}"))?;
        then(&mut session).map_err(|e| anyhow!("QMP: {e}"))
    })
    .await?
}

/// How long a VM's serial console may take to accept a connection.
const CONSOLE_WITHIN: Duration = Duration::from_secs(1);

/// A new client of a VM's screen: one end of a socket pair, the other
/// handed to QEMU's VNC server, which then speaks RFB on it.
fn screen(qmp: &Path) -> Result<OwnedFd> {
    let (mine, theirs) = UnixStream::pair()?;
    let stream = connect_within(qmp, qmp::REPLY_LIMIT)?;
    stream.set_read_timeout(Some(qmp::REPLY_LIMIT))?;
    stream.set_write_timeout(Some(qmp::REPLY_LIMIT))?;
    let mut session = Session::handshake(stream).map_err(|e| anyhow!("QMP: {e}"))?;
    session
        .add_screen_client(theirs.as_fd())
        .map_err(|e| anyhow!("QMP: {e}"))?;
    Ok(OwnedFd::from(mine))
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
    sealed("cidata", &ci.image(&spec.id, &spec.nics)).map(Some)
}

/// The app's description disk (app-runner.md, "The VM"), the same way.
fn description(spec: &VmSpec) -> Result<Option<OwnedFd>> {
    let Some(app) = &spec.app else {
        return Ok(None);
    };
    sealed("app", &app.image()).map(Some)
}

/// `image` in a sealed memfd, opened again read-only.
fn sealed(name: &str, image: &[u8]) -> Result<OwnedFd> {
    use rustix::fs::{MemfdFlags, SealFlags, fcntl_add_seals, memfd_create};
    let fd = memfd_create(name, MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING)?;
    let mut file = std::fs::File::from(fd);
    file.write_all(image)?;
    fcntl_add_seals(
        &file,
        SealFlags::SHRINK | SealFlags::GROW | SealFlags::WRITE | SealFlags::SEAL,
    )?;
    // Read-only, as QEMU takes a read-only drive's fd.
    let reopened = std::fs::File::open(format!(
        "/proc/self/fd/{}",
        std::os::fd::AsRawFd::as_raw_fd(&file)
    ))?;
    Ok(OwnedFd::from(reopened))
}

impl<L: Launcher, V: Volumes, T: Taps> QemuHost<L, V, T> {
    fn new(launcher: L, volumes: V, taps: T, run: PathBuf) -> Self {
        Self {
            launcher,
            volumes,
            taps,
            run,
            io_limit: None,
            vms: Arc::new(Mutex::new(BTreeMap::new())),
            crashes: Mutex::new(BTreeMap::new()),
            fenced: Arc::new(Mutex::new(BTreeMap::new())),
            refused: Mutex::new(BTreeMap::new()),
            owners: Arc::new(Mutex::new(BTreeMap::new())),
            pins: Arc::new(Mutex::new(BTreeMap::new())),
            pauses: Arc::new(Mutex::new(BTreeSet::new())),
            stands: Arc::new(Mutex::new(BTreeSet::new())),
            migrating: Arc::new(Mutex::new(BTreeSet::new())),
            full: Mutex::new(BTreeMap::new()),
            copies: Mutex::new(BTreeMap::new()),
            migrations: Arc::new(Mutex::new(BTreeMap::new())),
            incoming: crate::migrate_transport::IncomingRegistry::new(),
            migrate_creds: None,
            clock: Instant::now(),
            adopted: std::sync::atomic::AtomicBool::new(false),
            closing: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Sets an optional per-VM cgroup `io.max` ceiling applied to every slot started by this host.
    #[must_use]
    pub fn with_io_limit(mut self, io_limit: Option<IoLimit>) -> Self {
        self.io_limit = io_limit;
        self
    }

    /// Configures cluster mTLS credentials for inter-node live VM migration (`#337`).
    #[must_use]
    pub fn with_migrate_creds(
        mut self,
        creds: Option<crate::migrate_transport::CredentialSource>,
    ) -> Self {
        self.migrate_creds = creds;
        self
    }

    /// Returns this host's incoming migration ticket registry, shared with the
    /// mTLS [`crate::migrate_transport::MigrationListener`].
    #[must_use]
    pub fn incoming_registry(&self) -> crate::migrate_transport::IncomingRegistry {
        self.incoming.clone()
    }

    /// The machine is shutting down: the init's `SIGTERM` to the driver
    /// comes only with an ordered shutdown, and the slots' kill at the
    /// service's deadline cuts every guest's power (0017). So each guest
    /// gets the power button now, and nothing starts again, whatever the
    /// host loop or a crash count would do. Returns the VMs asked. A guest
    /// that does not answer, or one standing still for want of room, is
    /// left to that kill.
    pub async fn shut_down(&self) -> Vec<String> {
        self.closing
            .store(true, std::sync::atomic::Ordering::Release);
        let known: Vec<String> = Self::lock(&self.vms).keys().cloned().collect();
        let mut asked = Vec::new();
        let mut sessions = Vec::new();
        for key in known {
            let Ok(id) = VmId::new(&key) else { continue };
            if !self.settle(&id).await {
                continue;
            }
            // Asked to stop, so its exit is not a crash.
            let now = self.now();
            if let Some(vm) = Self::lock(&self.vms).get_mut(id.as_str()) {
                vm.stopping.get_or_insert(now);
            }
            let path = self.dir(&id).join("qmp.sock");
            sessions.push(async move {
                let pressed =
                    qmp_session(path, |s| s.execute(Command::SystemPowerdown).map(|_| ())).await;
                (key, pressed)
            });
        }
        for (key, pressed) in futures_util::future::join_all(sessions).await {
            match pressed {
                Ok(()) => asked.push(key),
                Err(e) => {
                    tracing::warn!(vm = key, error = %format!("{e:#}"), "power button at shutdown");
                }
            }
        }
        asked
    }

    /// The VMs whose QEMU still runs here, for a shutdown that waits for
    /// them.
    pub async fn left(&self) -> Vec<String> {
        let known: Vec<String> = Self::lock(&self.vms).keys().cloned().collect();
        let mut out = Vec::new();
        for key in known {
            if let Ok(id) = VmId::new(&key)
                && self.settle(&id).await
            {
                out.push(key);
            }
        }
        out
    }

    /// The host, once it has found what an earlier driver left: the VMs it
    /// adopted, running or not. A host is made only this way outside its
    /// tests, so no start comes before the adoption (#474).
    pub async fn open(launcher: L, volumes: V, taps: T, run: PathBuf) -> Result<(Self, Vec<VmId>)> {
        let host = Self::new(launcher, volumes, taps, run);
        let found = host.adopt().await?;
        Ok((host, found))
    }

    /// The pool refused to start `vm`.
    fn refuse(&self, vm: &VmId, why: &PoolError) {
        tracing::warn!(vm = vm.as_str(), error = %why, "start refused");
        Self::lock(&self.refused).insert(vm.as_str().to_owned(), why.to_string());
    }

    /// After a start its slot refused because the slot is out of use until
    /// the next boot. A VM that has run in the slot keeps it, and does not
    /// start here before then: its disks go with that uid (0017). A slot
    /// that is `new` to it never ran it, so the next start takes another.
    /// One that holds a process all the same had its launcher die in the
    /// middle of the start: the VM is orphaned there, not started again.
    fn slot_lost(&self, spec: &VmSpec, version: u64, epoch: u64, new: bool) -> Result<Verdict> {
        let id = &spec.id;
        let mut pins = Self::lock(&self.pins);
        let Some(slot) = pins.get(id.as_str()).copied() else {
            return Ok(Verdict::Failed);
        };
        if self.launcher.populated(slot)? {
            drop(pins);
            Self::lock(&self.vms).insert(
                id.as_str().to_owned(),
                Vm {
                    slot,
                    version,
                    epoch,
                    since: self.now(),
                    answered: false,
                    stopping: None,
                    exit: ExitState::Orphaned,
                    spec: Some(spec.clone()),
                    restarted: kept_restarts(&self.dir(id), id, version),
                    attach_refused: None,
                    incoming: false,
                },
            );
            return Ok(Verdict::Done);
        }
        let dir = self.dir(id);
        let gone: &[&str] = if new {
            &["record", "slot"]
        } else {
            &["record"]
        };
        for name in gone {
            match std::fs::remove_file(dir.join(name)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    return Err(e).with_context(|| format!("{}", dir.display()));
                }
                _ => {}
            }
        }
        if new {
            pins.remove(id.as_str());
        }
        Ok(Verdict::Failed)
    }

    fn now(&self) -> u64 {
        u64::try_from(self.clock.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Each running VM's figures for the metrics port (figures.md): its
    /// slot and vCPUs from what the driver started, its disks' bytes from
    /// QMP, its taps' from their counters under `net` (`/sys/class/net`).
    /// A VM whose QMP doesn't answer in time has no disk figures this time,
    /// and the others have theirs.
    pub async fn figures(&self, net: &Path) -> Vec<Figures> {
        let running: Vec<(String, u16, Option<u16>)> = Self::lock(&self.vms)
            .iter()
            .filter(|(_, vm)| vm.stopping.is_none())
            .filter(|(_, vm)| matches!(vm.exit, ExitState::Waiting(_) | ExitState::Orphaned))
            .map(|(name, vm)| (name.clone(), vm.slot, vm.spec.as_ref().map(|s| s.vcpus)))
            .collect();
        futures_util::future::join_all(running.into_iter().map(|(vm, slot, vcpus)| async move {
            let dir = self.run.join(&vm);
            let asked = qmp_session(dir.join("qmp.sock"), |s| {
                s.execute(Command::QueryBlockstats)
            });
            let disks = tokio::time::timeout(FIGURES_WITHIN, asked).await;
            let disks = disks.ok().and_then(Result::ok);
            let network = std::fs::read_to_string(dir.join("taps"))
                .ok()
                .and_then(|names| tap_bytes(net, &names));
            Figures {
                vm,
                slot,
                vcpus,
                disks: disks.and_then(|reply| qmp::disk_bytes(&reply)),
                network,
            }
        }))
        .await
    }

    fn dir(&self, vm: &VmId) -> PathBuf {
        self.run.join(vm.as_str())
    }

    fn lock<'a, K, X>(m: &'a Mutex<BTreeMap<K, X>>) -> std::sync::MutexGuard<'a, BTreeMap<K, X>> {
        m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A VM's console for `nl-vm-console` (vm-console.md, "The console
    /// socket"): only for a VM that runs here now, under a claim not
    /// fenced, and not being stopped (C5). The serial console is a new
    /// connection to the socket QEMU listens on; the screen is one end of
    /// a new socket pair, the other given to QEMU's VNC server over QMP
    /// (`getfd`, `add_client`). Blocking, with QMP's reply limit: call it
    /// from the console socket's own thread.
    pub fn console(&self, request: &ConsoleRequest) -> std::result::Result<OwnedFd, ConsoleReason> {
        let runs = Self::lock(&self.vms)
            .get(&request.vm)
            .is_some_and(|vm| vm.stopping.is_none() && matches!(vm.exit, ExitState::Waiting(_)));
        let fenced = Self::lock(&self.fenced)
            .get(&request.vm)
            .copied()
            .unwrap_or(false);
        if !runs || fenced {
            return Err(ConsoleReason::NotRunning);
        }
        // The id was checked when the request was read: no `/` or `..`.
        let dir = self.run.join(&request.vm);
        match request.which {
            // Bounded, as a QEMU that accepts nobody would hold the
            // console socket's thread, and so every other VM's console.
            Which::Serial => connect_within(&dir.join("console.sock"), CONSOLE_WITHIN)
                .map(OwnedFd::from)
                .map_err(|_| ConsoleReason::Failed),
            Which::Screen => screen(&dir.join("qmp.sock")).map_err(|_| ConsoleReason::Failed),
            // The channel is nl-guest's alone, on the app socket ([`AppHost`]):
            // the console socket never hands it out.
            Which::App => Err(ConsoleReason::NotRunning),
        }
    }

    /// A VM's app channel for `nl-guest` (app-runner.md, "`nl-guest`"): a
    /// new connection to the socket QEMU listens on for the virtio serial
    /// port, on the same terms as a console: a VM with an app, running
    /// here now under a claim not fenced, not being stopped.
    pub fn app_channel(&self, vm: &str) -> std::result::Result<OwnedFd, ConsoleReason> {
        if !self.app_vms().iter().any(|v| v == vm) {
            return Err(ConsoleReason::NotRunning);
        }
        // The id is one `app_vms` listed: no `/` or `..`.
        connect_within(&self.run.join(vm).join("app.sock"), CONSOLE_WITHIN)
            .map(OwnedFd::from)
            .map_err(|_| ConsoleReason::Failed)
    }

    /// The VMs [`Self::app_channel`] answers for now: those of
    /// [`Self::console_vms`] whose running spec has an app.
    pub fn app_vms(&self) -> Vec<String> {
        let running = self.console_vms();
        Self::lock(&self.vms)
            .iter()
            .filter(|(id, vm)| {
                vm.spec.as_ref().is_some_and(|s| s.app.is_some()) && running.contains(id)
            })
            .map(|(id, _)| id.to_string())
            .collect()
    }

    /// The VMs [`Self::console`] would answer for now: running, not being
    /// stopped, under a claim not fenced. The proxy reads their `in`
    /// streams.
    pub fn console_vms(&self) -> Vec<String> {
        let fenced = Self::lock(&self.fenced).clone();
        Self::lock(&self.vms)
            .iter()
            .filter(|(id, vm)| {
                vm.stopping.is_none()
                    && matches!(vm.exit, ExitState::Waiting(_))
                    && !fenced.get(*id).copied().unwrap_or(false)
            })
            .map(|(id, _)| id.to_string())
            .collect()
    }

    /// Finds the VMs an earlier driver started: each record under the run
    /// directory whose slot still runs a child. A record whose slot does
    /// not is a VM that ended while no driver watched: it counts as
    /// exited, not asked, and its record goes. Called once, before the host
    /// loop.
    ///
    /// # Errors
    ///
    /// A record that does not read, or a busy slot no record names. Which VM
    /// runs there is not known then, and starting it again would put two
    /// QEMUs on its disks.
    async fn adopt(&self) -> Result<Vec<VmId>> {
        let busy = self.launcher.busy().await.map_err(|e| anyhow!("{e}"))?;
        let mut found = Vec::new();
        // A run directory that is gone holds no records, but the slots are
        // checked all the same, below: a QEMU no record names stops the
        // driver rather than being started a second time.
        let entries = match std::fs::read_dir(&self.run) {
            Ok(e) => Some(e),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e).with_context(|| format!("{}", self.run.display())),
        };
        for entry in entries.into_iter().flatten() {
            let entry = entry?;
            let Some(id) = entry.file_name().to_str().and_then(|n| VmId::new(n).ok()) else {
                continue;
            };
            match std::fs::read_to_string(entry.path().join("slot")) {
                Ok(text) => {
                    let slot = text
                        .trim()
                        .parse::<u16>()
                        .with_context(|| format!("{}'s slot", id.as_str()))?;
                    Self::lock(&self.pins).insert(id.as_str().to_owned(), slot);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e).with_context(|| format!("{}'s slot", id.as_str())),
            }
            let text = match std::fs::read_to_string(entry.path().join("record")) {
                Ok(text) => text,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e).with_context(|| format!("{}'s record", id.as_str())),
            };
            let (slot, version, epoch) = parse_record(&text)
                .with_context(|| format!("{}'s record does not read", id.as_str()))?;
            let now = self.now();
            let exited = ExitState::Exited {
                at: now,
                asked: false,
                by_guest: false,
                exit: None,
            };
            let exit = if busy.contains(&slot) {
                match self.launcher.adopt(slot).await {
                    Ok(rx) => {
                        Self::lock(&self.owners).insert(slot, id.as_str().to_owned());
                        ExitState::Waiting(rx)
                    }
                    // It ended since `busy` was asked.
                    Err(PoolError::NoChild) if !Self::lock(&self.owners).contains_key(&slot) => {
                        exited
                    }
                    Err(e) => bail!("{}: slot {slot}: {e}", id.as_str()),
                }
            } else if self.launcher.populated(slot)? {
                // Its launcher died and it lives on (#473): not ended, so
                // nothing starts it again until its cgroup is empty.
                Self::lock(&self.owners).insert(slot, id.as_str().to_owned());
                ExitState::Orphaned
            } else {
                exited
            };
            if !exit.runs() {
                let _ = std::fs::remove_file(entry.path().join("record"));
            }
            Self::lock(&self.vms).insert(
                id.as_str().to_owned(),
                Vm {
                    slot,
                    version,
                    epoch,
                    since: now,
                    answered: false,
                    stopping: None,
                    spec: if exit.runs() {
                        kept_spec(&entry.path(), &id, version)
                    } else {
                        None
                    },
                    restarted: if exit.runs() {
                        kept_restarts(&entry.path(), &id, version)
                    } else {
                        None
                    },
                    exit,
                    attach_refused: None,
                    incoming: false,
                },
            );
            found.push(id);
        }
        let busy = self.launcher.busy().await.map_err(|e| anyhow!("{e}"))?;
        let owners = Self::lock(&self.owners).clone();
        if let Some(slot) = busy.iter().find(|s| !owners.contains_key(s)) {
            bail!("slot {slot} runs a child no VM's record names");
        }
        for slot in 0..self.launcher.slots() {
            if !owners.contains_key(&slot) && self.launcher.populated(slot)? {
                bail!("slot {slot} still holds a process no VM's record names");
            }
        }
        self.adopted
            .store(true, std::sync::atomic::Ordering::Release);
        Ok(found)
    }

    /// The VM's QEMU is gone: its record goes, and an exit nobody asked for
    /// counts as a crash, unless QEMU exited 0, which it does only when its
    /// guest powered off (F6): that is the guest's own stop.
    fn ended(&self, id: &VmId, vm: &mut Vm, exit: Option<Exit>) {
        let now = self.now();
        let asked = vm.stopping.is_some();
        let by_guest = !asked && exit == Some(Exit::Code(0));
        vm.exit = ExitState::Exited {
            at: now,
            asked,
            by_guest,
            exit,
        };
        let _ = drop_record_of(&self.dir(id), vm.slot);
        Self::lock(&self.full).remove(id.as_str());
        let ran = Duration::from_millis(now.saturating_sub(vm.since));
        let mut crashes = Self::lock(&self.crashes);
        if asked || by_guest {
            crashes.remove(id.as_str());
        } else {
            let n = crashes.entry(id.as_str().to_owned()).or_insert(0);
            *n = if ran >= STEADY {
                1
            } else {
                n.saturating_add(1)
            };
            let why = exit.map(format_exit);
            tracing::warn!(
                vm = %id.as_str(),
                slot = vm.slot,
                exit = why.as_deref().unwrap_or("unknown"),
                crashes = *n,
                ran_ms = ran.as_millis() as u64,
                "VM QEMU exited unexpectedly"
            );
        }
    }

    /// Takes the VM's exit, if one came, and says whether its QEMU is there.
    /// A channel that ended with no exit is the pool gone, and the driver
    /// with it, or a slot freed without one ([`crate::pool::Pool::adopt`]):
    /// the pool says which.
    async fn settle(&self, id: &VmId) -> bool {
        let slot = {
            let mut vms = Self::lock(&self.vms);
            let Some(vm) = vms.get_mut(id.as_str()) else {
                return false;
            };
            let rx = match &mut vm.exit {
                ExitState::Waiting(rx) => rx,
                ExitState::Orphaned => {
                    let slot = vm.slot;
                    drop(vms);
                    return self.orphan_runs(id, slot);
                }
                ExitState::Exited { .. } => return false,
            };
            match rx.try_recv() {
                Ok(exit) => {
                    self.ended(id, vm, Some(exit));
                    return false;
                }
                Err(oneshot::error::TryRecvError::Empty) => return true,
                Err(oneshot::error::TryRecvError::Closed) => vm.slot,
            }
        };
        let Ok(busy) = self.launcher.busy().await else {
            return true;
        };
        let owned = Self::lock(&self.owners)
            .get(&slot)
            .is_some_and(|o| o == id.as_str());
        if busy.contains(&slot) && owned {
            return true;
        }
        // Out of `busy` with no exit: the slot's launcher may have died
        // with QEMU still in it (#473). Then it is orphaned, never ended.
        let lives = owned && self.launcher.populated(slot).unwrap_or(true);
        if let Some(vm) = Self::lock(&self.vms).get_mut(id.as_str())
            && vm.slot == slot
            && matches!(vm.exit, ExitState::Waiting(_))
        {
            if lives {
                vm.exit = ExitState::Orphaned;
                return true;
            }
            self.ended(id, vm, None);
        }
        false
    }

    /// An orphaned QEMU runs while its slot's cgroup is not empty. A cgroup
    /// that cannot be read counts as running: never started twice on a
    /// guess.
    fn orphan_runs(&self, id: &VmId, slot: u16) -> bool {
        if self.launcher.populated(slot).unwrap_or(true) {
            return true;
        }
        if let Some(vm) = Self::lock(&self.vms).get_mut(id.as_str())
            && vm.slot == slot
            && matches!(vm.exit, ExitState::Orphaned)
        {
            self.ended(id, vm, None);
        }
        false
    }

    /// Kills the VM's QEMU and waits for it to be gone, up to
    /// [`KILL_WAIT`]: `Unknown` if it is not by then.
    async fn end(&self, id: &VmId) -> Result<Verdict> {
        if !self.settle(id).await {
            return Ok(Verdict::Done);
        }
        let slot = Self::lock(&self.vms).get(id.as_str()).map(|vm| vm.slot);
        if let Some(slot) = slot {
            let owners = Self::lock(&self.owners);
            if owners.get(&slot).is_some_and(|o| o == id.as_str()) {
                self.launcher.kill(slot)?;
            }
        }
        let asked = tokio::time::Instant::now();
        while self.settle(id).await {
            if asked.elapsed() >= KILL_WAIT {
                return Ok(Verdict::Unknown);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Ok(Verdict::Done)
    }

    /// The disks the running VM could not be given wait for its next start:
    /// not tried again for this version.
    fn attach_refused(&self, id: &VmId, version: u64) -> Verdict {
        if let Some(vm) = Self::lock(&self.vms).get_mut(id.as_str()) {
            vm.attach_refused = Some(version);
        }
        Verdict::Failed
    }

    fn is_fenced(&self, id: &VmId) -> bool {
        Self::lock(&self.fenced)
            .get(id.as_str())
            .copied()
            .unwrap_or(false)
    }

    /// Starts QEMU for `spec` at `version` and `epoch`, either normally
    /// (`incoming == false`) or paused with `-incoming defer` (`incoming == true`)
    /// awaiting an authenticated live migration stream and epoch-fenced QMP `cont`.
    pub(crate) async fn start_with_mode(
        &self,
        spec: &VmSpec,
        version: u64,
        epoch: u64,
        incoming: bool,
    ) -> Result<Verdict> {
        let id = &spec.id;
        if !self.adopted.load(std::sync::atomic::Ordering::Acquire) {
            bail!("the host has not adopted what an earlier driver left running");
        }
        if self.closing.load(std::sync::atomic::Ordering::Acquire) {
            bail!("the machine is shutting down");
        }
        if self.settle(id).await {
            // Already runs: the same step again, or a stale one.
            let runs = Self::lock(&self.vms).get(id.as_str()).map(|vm| vm.version);
            return Ok(if runs == Some(version) {
                Verdict::Done
            } else {
                Verdict::Failed
            });
        }
        let args = if incoming {
            nl_vm_qemu::args_incoming(spec)
        } else {
            nl_vm_qemu::args(spec)
        }
        .map_err(|e| anyhow!("spec: {e:?}"))?;
        let (vars, disks) = match self.volumes.fds(spec, version, epoch).await {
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
        let wired = spec.nics.iter().filter(|n| n.vlan.is_some()).count();
        if disks.len() != spec.disks.len() || taps.len() != wired {
            bail!("{}: volumes or taps do not match the spec", id.as_str());
        }
        let dir = self.dir(id);
        std::fs::create_dir_all(&dir).with_context(|| format!("{}", dir.display()))?;
        std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .with_context(|| format!("{}", dir.display()))?;
        // The taps' names, for the VM's network figures; a driver that
        // restarts reads them back. When one can't be read, the VM starts
        // and has no network figures, rather than a sum without that tap.
        let names: Option<Vec<String>> = taps.iter().map(tap_name).collect();
        match names {
            Some(names) => write_whole(&dir, "taps", names.join("\n").as_bytes())?,
            None => drop(std::fs::remove_file(dir.join("taps"))),
        }
        let control = listen(&dir.join("qmp.sock"))?;
        let console = listen(&dir.join("console.sock"))?;
        // The app's channel only for a VM with an app; a stale socket of an
        // earlier start without one is left for the directory's next use.
        let app = match spec.app {
            Some(_) => Some(listen(&dir.join("app.sock"))?),
            None => None,
        };
        let seed = seed(spec)?;
        let mut description = description(spec)?;
        let mut control = Some(control);
        let mut console = Some(console);
        let mut app = app;
        let mut vars = vars;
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
                Fd::AppChannel => app.take(),
                Fd::Description => description.take(),
                Fd::Nic(_) => taps.next(),
            };
            fds.push(next.ok_or_else(|| anyhow!("{}: no fd for {fd:?}", id.as_str()))?);
        }
        // Before the start is sent, so a driver that ends right after it
        // leaves word of the QEMU it started.
        let pinned = Self::lock(&self.pins).get(id.as_str()).copied();
        let pick = match pinned {
            Some(slot) => Pick::Slot(slot),
            None => Pick::Any {
                except: Self::lock(&self.pins).values().copied().collect(),
            },
        };
        let note: Note = {
            let (owners, pins, run, dir) = (
                self.owners.clone(),
                self.pins.clone(),
                self.run.clone(),
                dir.clone(),
            );
            let id = id.as_str().to_owned();
            Box::new(move |slot| {
                // Another VM's since this start was asked: not taken.
                let mut pins = Self::lock(&pins);
                if pins.iter().any(|(vm, s)| *s == slot && *vm != id) {
                    return Err(std::io::Error::other("the slot is another VM's"));
                }
                if pins.get(&id) != Some(&slot) {
                    write_whole(&dir, "slot", format!("{slot}\n").as_bytes())?;
                    pins.insert(id.clone(), slot);
                }
                let mut owners = Self::lock(&owners);
                // The slot is free, so whatever VM had it has ended, though
                // its loop may not have looked since: its record must not
                // claim the new child.
                if let Some(old) = owners.remove(&slot)
                    && old != id
                {
                    drop_record_of(&run.join(old), slot)?;
                }
                write_record(&dir, &record_text(slot, version, epoch))?;
                owners.insert(slot, id);
                Ok(())
            })
        };
        if incoming {
            self.migrating
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(id.as_str().to_owned());
        }
        let limits = Limits::of(spec).with_io(self.io_limit);
        let (slot, exited) = match self.launcher.start(args, fds, limits, note, pick).await {
            Ok(started) => started,
            // Whether it started is not known: the record stays for the
            // next driver.
            Err(PoolError::Closed) => {
                if incoming {
                    self.migrating
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(id.as_str());
                }
                bail!("the pool socket closed");
            }
            Err(refused @ PoolError::Refused(Reason::Lost | Reason::Reset, _)) => {
                if incoming {
                    self.migrating
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(id.as_str());
                }
                self.refuse(id, &refused);
                return self.slot_lost(spec, version, epoch, pinned.is_none());
            }
            Err(refused) => {
                if incoming {
                    self.migrating
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(id.as_str());
                }
                self.refuse(id, &refused);
                match std::fs::remove_file(dir.join("record")) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                        return Err(e).with_context(|| format!("{}", dir.display()));
                    }
                    _ => {}
                }
                return Ok(Verdict::Failed);
            }
        };
        Self::lock(&self.vms).insert(
            id.as_str().to_owned(),
            Vm {
                slot,
                version,
                epoch,
                since: self.now(),
                answered: false,
                stopping: None,
                exit: ExitState::Waiting(exited),
                spec: Some(spec.clone()),
                restarted: kept_restarts(&dir, id, version),
                attach_refused: None,
                incoming,
            },
        );
        Ok(Verdict::Done)
    }
}

/// The app socket's view of a host: only the app channel, only VMs with an
/// app. Served on `nl_vm_console::driver::APP_SOCKET` with `nl-guest`'s uid.
pub struct AppHost<'a, L: Launcher, V: Volumes, T: Taps>(pub &'a QemuHost<L, V, T>);

impl<L: Launcher, V: Volumes, T: Taps> nl_vm_console::driver::Host for AppHost<'_, L, V, T> {
    fn console(&self, request: &ConsoleRequest) -> std::result::Result<OwnedFd, ConsoleReason> {
        match request.which {
            Which::App => self.0.app_channel(&request.vm),
            Which::Serial | Which::Screen => Err(ConsoleReason::NotRunning),
        }
    }

    fn running(&self) -> Vec<String> {
        self.0.app_vms()
    }
}

/// The console socket answers from this host.
impl<L: Launcher, V: Volumes, T: Taps> nl_vm_console::driver::Host for QemuHost<L, V, T> {
    fn console(&self, request: &ConsoleRequest) -> std::result::Result<OwnedFd, ConsoleReason> {
        QemuHost::console(self, request)
    }

    fn running(&self) -> Vec<String> {
        self.console_vms()
    }
}

impl<L: Launcher, V: Volumes, T: Taps> Hypervisor for QemuHost<L, V, T> {
    fn see_copy(&self, key: &str) -> copy::Seen {
        self.copy_seen(key)
    }

    fn copies(&self) -> Vec<String> {
        self.copy_keys()
    }

    fn let_go(&self, key: &str) {
        self.copy_let_go(key);
    }

    async fn copy(&self, key: &str, step: &str, ask: &copy::Ask) -> Verdict {
        self.copy_take(key, step, ask).await
    }

    fn see_migration(&self, key: &str) -> crate::migration::Seen {
        self.migration_seen(key)
    }

    fn migrations(&self) -> Vec<String> {
        self.migration_keys()
    }

    fn forget_migration(&self, key: &str) {
        self.migration_forget(key);
    }

    async fn migrate_step(
        &self,
        key: &str,
        step: &str,
        ask: &crate::migration::Ask,
        epoch: u64,
        action_key: &ActionKey,
    ) -> Verdict {
        self.migration_take(key, step, ask, epoch, action_key).await
    }

    fn has_active_outgoing_migration(&self, vm: &VmId) -> bool {
        self.has_outgoing_migration(vm)
    }

    async fn see(&self, id: &VmId) -> Result<Seen> {
        let disks_open = self.volumes.opened(id).await?;
        let runs = self.settle(id).await;
        if self.is_fenced(id) {
            return Ok(Seen {
                qemu: Qemu::Fenced,
                crashes: 0,
                disks_open,
                spec: None,
                restarted: None,
                stands: false,
                by_guest: false,
                full: false,
                attach_refused: None,
                last_exit: None,
                now: self.now(),
            });
        }
        // Running: does it answer?
        let (answers, full) = if runs {
            let (pauses, stands, migrating) = (
                self.pauses.clone(),
                self.stands.clone(),
                self.migrating.clone(),
            );
            let name = id.as_str().to_owned();
            let now = self.now();
            let again = Self::lock(&self.full).get(id.as_str()).is_none_or(|tried| {
                Duration::from_millis(now.saturating_sub(*tried)) >= FULL_AGAIN
            });
            let state = qmp_session(self.dir(id).join("qmp.sock"), move |s| {
                pause::look(s, &[&pauses, &stands, &migrating], &name, again)
            })
            .await;
            if matches!(state, Ok((_, true))) {
                Self::lock(&self.full).insert(id.as_str().to_owned(), now);
            }
            let state = state.map(|(state, _)| state);
            let full = matches!(state, Ok(RunState::IoError));
            (state.is_ok_and(|s| s != RunState::Shutdown), full)
        } else {
            (false, false)
        };
        let mut vms = Self::lock(&self.vms);
        let crashes = Self::lock(&self.crashes)
            .get(id.as_str())
            .copied()
            .unwrap_or(0);
        let by_guest = vms
            .get(id.as_str())
            .is_some_and(|vm| matches!(vm.exit, ExitState::Exited { by_guest: true, .. }));
        let (qemu, spec, restarted, attach_refused, last_exit) = match vms.get_mut(id.as_str()) {
            None => (Qemu::Absent, None, None, None, None),
            Some(vm) => {
                if answers && !vm.incoming {
                    vm.answered = true;
                }
                let (qemu, last_exit) = match (&vm.exit, vm.stopping) {
                    (
                        ExitState::Exited {
                            at,
                            asked,
                            by_guest,
                            exit,
                        },
                        _,
                    ) => {
                        let asked = *asked || *by_guest;
                        let last_exit = (!asked).then_some(*exit).flatten().map(format_exit);
                        (Qemu::Exited { at: *at, asked }, last_exit)
                    }
                    (_, Some(since)) => (Qemu::Stopping { since }, None),
                    (_, None) if vm.answered && !vm.incoming => (
                        Qemu::Running {
                            version: vm.version,
                        },
                        None,
                    ),
                    (_, None) => (
                        Qemu::Starting {
                            since: vm.since,
                            version: vm.version,
                        },
                        None,
                    ),
                };
                (
                    qemu,
                    vm.spec.clone(),
                    vm.restarted,
                    vm.attach_refused,
                    last_exit,
                )
            }
        };
        Ok(Seen {
            qemu,
            crashes,
            disks_open,
            spec,
            restarted,
            by_guest,
            full,
            attach_refused,
            last_exit,
            stands: runs
                && self
                    .stands
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .contains(id.as_str()),
            now: self.now(),
        })
    }

    async fn running(&self) -> Result<Vec<VmId>> {
        let known: Vec<String> = Self::lock(&self.vms).keys().cloned().collect();
        let mut keys = Vec::new();
        for key in known {
            if let Ok(id) = VmId::new(&key)
                && self.settle(&id).await
            {
                keys.push(key);
            }
        }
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

    fn why(&self, vm: &VmId) -> Option<String> {
        Self::lock(&self.refused).remove(vm.as_str())
    }

    async fn open_disks(
        &self,
        spec: &VmSpec,
        version: u64,
        epoch: u64,
        key: &ActionKey,
    ) -> Result<Verdict> {
        match self.volumes.open(spec, version, epoch, key).await {
            Err(e) if is_fenced(&e) => {
                Self::lock(&self.fenced).insert(spec.id.as_str().to_owned(), true);
                Ok(Verdict::Failed)
            }
            other => other,
        }
    }

    async fn start_entry(
        &self,
        spec: &VmSpec,
        entry: &[u8],
        version: u64,
        epoch: u64,
        key: &ActionKey,
    ) -> Result<Verdict> {
        // Kept before the start is sent, beside the record, and only for a
        // start that will be sent: one that finds QEMU running leaves the
        // entry of the QEMU that runs.
        if self.adopted.load(std::sync::atomic::Ordering::Acquire) && !self.settle(&spec.id).await {
            let dir = self.dir(&spec.id);
            std::fs::create_dir_all(&dir).with_context(|| format!("{}", dir.display()))?;
            write_whole(&dir, "entry", &entry_text(version, entry))?;
        }
        self.start(spec, version, epoch, key).await
    }

    async fn start_incoming_entry(
        &self,
        spec: &VmSpec,
        entry: &[u8],
        version: u64,
        epoch: u64,
        _key: &ActionKey,
    ) -> Result<Verdict> {
        if self.adopted.load(std::sync::atomic::Ordering::Acquire) && !self.settle(&spec.id).await {
            let dir = self.dir(&spec.id);
            std::fs::create_dir_all(&dir).with_context(|| format!("{}", dir.display()))?;
            write_whole(&dir, "entry", &entry_text(version, entry))?;
        }
        self.start_with_mode(spec, version, epoch, true).await
    }

    async fn start(
        &self,
        spec: &VmSpec,
        version: u64,
        epoch: u64,
        _key: &ActionKey,
    ) -> Result<Verdict> {
        self.start_with_mode(spec, version, epoch, false).await
    }

    async fn attach(
        &self,
        spec: &VmSpec,
        entry: &[u8],
        version: u64,
        epoch: u64,
        _key: &ActionKey,
    ) -> Result<Verdict> {
        let id = &spec.id;
        if !self.settle(id).await {
            return Ok(Verdict::Failed);
        }
        let (running, runs) = match Self::lock(&self.vms).get(id.as_str()) {
            Some(vm) => (vm.spec.clone(), vm.version),
            None => return Ok(Verdict::Failed),
        };
        // The same step again, after it went through.
        if runs == version {
            return Ok(Verdict::Done);
        }
        let added = running
            .as_ref()
            .filter(|_| runs < version)
            .and_then(|running| nl_vm_qemu::added_disks(running, spec));
        let Some(added) = added else {
            return Ok(self.attach_refused(id, version));
        };
        let mut given = Vec::new();
        for i in added {
            let Some(disk) = spec.disks.get(i) else {
                return Ok(self.attach_refused(id, version));
            };
            match self.volumes.disk(id, disk, version, epoch).await {
                Ok(fd) => given.push((
                    fd,
                    qmp::HotDisk {
                        index: i,
                        volume: disk_volume(disk),
                        serial: disk.serial.clone(),
                        read_only: disk.read_only,
                    },
                )),
                Err(e) if is_fenced(&e) => {
                    Self::lock(&self.fenced).insert(id.as_str().to_owned(), true);
                    return Ok(Verdict::Failed);
                }
                // A disk storage-local won't give: all of them wait for the
                // next start, as any other change of the spec does.
                Err(e) => {
                    tracing::warn!(vm = id.as_str(), error = %format!("{e:#}"), "a disk could not be opened for the running VM; it waits for the next start");
                    return Ok(self.attach_refused(id, version));
                }
            }
        }
        let asked = qmp_session(self.dir(id).join("qmp.sock"), move |s| {
            given
                .iter()
                .try_for_each(|(fd, disk)| s.attach_disk(fd.as_fd(), disk))
        })
        .await;
        if let Err(e) = asked {
            // A QEMU started before it had ports for more disks refuses
            // them too.
            tracing::warn!(vm = id.as_str(), error = %format!("{e:#}"), "QEMU did not take the added disks; they wait for the next start");
            return Ok(self.attach_refused(id, version));
        }
        // The running QEMU is now the entry's: kept as a start keeps it, so a
        // driver that restarts knows the spec it runs.
        let dir = self.dir(id);
        write_whole(&dir, "entry", &entry_text(version, entry))?;
        let slot = {
            let mut vms = Self::lock(&self.vms);
            let Some(vm) = vms.get_mut(id.as_str()) else {
                return Ok(Verdict::Failed);
            };
            vm.version = version;
            vm.spec = Some(spec.clone());
            // Runs from this entry now, which asks for no more restarts than
            // it had: a restart would have come before the attach.
            vm.restarted = crate::wire::vm_desired(id, version, entry)
                .ok()
                .map(|d| d.restarts);
            vm.slot
        };
        write_record(&dir, &record_text(slot, version, epoch))?;
        Ok(Verdict::Done)
    }

    async fn power_down(&self, id: &VmId, _key: &ActionKey) -> Result<Verdict> {
        if !self.settle(id).await {
            return Ok(Verdict::Done);
        }
        // Stopping from the ask, before QMP: a QEMU that answered once and
        // then hangs still reaches the kill after the stop's grace (#475).
        let now = self.now();
        if let Some(vm) = Self::lock(&self.vms).get_mut(id.as_str()) {
            vm.stopping.get_or_insert(now);
        }
        qmp_session(self.dir(id).join("qmp.sock"), |s| {
            s.execute(Command::SystemPowerdown).map(|_| ())
        })
        .await?;
        Ok(Verdict::Done)
    }

    async fn kill(&self, id: &VmId, _key: &ActionKey) -> Result<Verdict> {
        self.end(id).await
    }

    async fn force_off(&self, id: &VmId, _key: &ActionKey) -> Result<Verdict> {
        // Stopping from the ask, as a power-down is: its exit was asked
        // for, so it is no crash and nothing starts it again.
        let now = self.now();
        if let Some(vm) = Self::lock(&self.vms).get_mut(id.as_str()) {
            vm.stopping.get_or_insert(now);
        }
        self.end(id).await
    }

    async fn drain(&self, id: &VmId, epoch: u64, key: &ActionKey) -> Result<Verdict> {
        let now = self.now();
        if let Some(vm) = Self::lock(&self.vms).get_mut(id.as_str()) {
            vm.stopping.get_or_insert(now);
        }
        // Nothing is closed under a QEMU that may still write.
        let ended = self.end(id).await?;
        if ended != Verdict::Done {
            return Ok(ended);
        }
        // Refused: the newer holder has them, and nothing here does.
        match self.volumes.close(id, epoch, key).await {
            Ok(Verdict::Done) => {}
            Err(e) if is_fenced(&e) => {}
            other => return other,
        }
        match self.taps.close(id, epoch).await {
            Err(e) if !is_fenced(&e) => return Err(e),
            _ => {}
        }
        // Nothing of it is left here.
        self.incoming.cancel(id);
        self.migrating
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(id.as_str());
        Self::lock(&self.fenced).remove(id.as_str());
        Self::lock(&self.vms).remove(id.as_str());
        Self::lock(&self.crashes).remove(id.as_str());
        // Its disks are gone from here: its slot may pass to another VM,
        // emptied first.
        let _ = std::fs::remove_dir_all(self.dir(id));
        Self::lock(&self.pins).remove(id.as_str());
        Ok(Verdict::Done)
    }

    async fn probe(&self, id: &VmId, intent: &Intent, _key: &ActionKey) -> Result<Verdict> {
        let runs = self.settle(id).await;
        let state = Self::lock(&self.vms)
            .get(id.as_str())
            .map(|vm| (runs, vm.version, vm.epoch));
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
            "drain"
                if !runs && (self.is_fenced(id) || self.volumes.opened(id).await?.is_some()) =>
            {
                Verdict::Failed
            }
            // Runs the entry's version: its disks were given. Anything else,
            // and the loop looks again.
            "attach" => match state {
                Some((true, version, _)) if version == intent.desired_version => Verdict::Done,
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
