//! The host loop: what runs the VM plugin on one compute machine.
//!
//! 1. Claims the host for the plugin (`<host>.vm-qemu` in `driver-hosts`)
//!    and holds it from that moment. Its lease token writes the host's
//!    action log and event stream, so a driver that lost the host writes
//!    neither.
//! 2. Opens the action log under that claim, and the reporter.
//! 3. Follows `vm-qemu.host.<host>` in `desired`, the VMs placed here
//!    ([`wire::host_vms`]), and runs a [`vm_task`] for each VM listed. A VM
//!    taken off the list is marked not placed, so its task stops it first
//!    and then lets its claim go. After each list, every VM that still runs
//!    here and is not listed gets a task too, not placed: one taken off
//!    while the driver was down is stopped all the same. It looks again
//!    every [`LOOK`], for a look that failed or a task that panicked.
//!
//! The list is never followed back: the newest version acted on is kept on
//! the machine ([`Config::state`], `host-list`) and the list's tracker
//! starts from it, so a cache that lags behind after a restart cannot hand
//! out an older list. And no VM is stopped for being off the list until the
//! list was read again at no lower version and still leaves it off
//! ([`Stops`]), so a list that lags behind the VMs placed here stops none
//! of them (#478).
//!
//! A VM's task claims `vm-qemu.vm.<id>`, holds the claim, and runs
//! felixd-driver's `Resource::run` with [`VmPlugin`]. It ends only once the
//! VM is gone from this host and not listed, or when the host loop stops:
//! a loop that fails or loses its claim is tried again. A VM that runs here
//! while another driver holds its claim, or whose storage or port refused
//! this driver's epoch (`Fenced`), is drained without the claim
//! (driver-workloads.md, "Losing the lease on a host", step 3): the newer
//! holder's epoch is the proof that it is not this host's to run. A claim an
//! earlier run of this driver left on this host proves no such thing: it is
//! waited out, and the VM runs on.
//!
//! Losing the host claim stops every VM's loop but stops no VM: silence
//! never kills a running VM (driver-workloads.md).

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::io::Write as _;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result};
use felix_client::Client;
use felixd_core::lease::{Lease, LeaseTiming};
use felixd_driver::actions::{self, ActionKey, ActionLog};
use felixd_driver::claim::{self, Claim, Claimer, State, Store as _, Tokens};
use felixd_driver::desired::{self, Tracker, Watch};
use felixd_driver::observed::{self, FelixEvents, Reporter};
use felixd_driver::reconcile::Resource;
use felixd_driver::{DRIVER_EPOCHS, DRIVER_HOST_EPOCHS, DRIVER_HOSTS, DRIVER_LEASES};
use nl_vm_qemu::Qemu;
use tokio::sync::{Mutex, watch};
use tokio::task::{Id, JoinSet};

use crate::plugin::{Hypervisor, Seen, VmPlugin};
use crate::wire;

/// How often a VM's loop looks again with nothing else to wake it.
pub const EVERY: Duration = Duration::from_secs(30);
/// How long a VM's task waits before trying again: a claim another driver
/// holds, a loop that failed, Felix out of reach.
pub const RECLAIM: Duration = Duration::from_secs(5);
/// How long the host loop waits after its list's watch fails.
pub const WATCH_RETRY: Duration = Duration::from_secs(1);
/// How often the host loop looks for VMs that run here with no task, once it
/// has read its list.
pub const LOOK: Duration = Duration::from_secs(60);
/// How often the action log is checkpointed, so a restart reads only from
/// the oldest open intent.
pub const CHECKPOINT: Duration = Duration::from_secs(600);
/// The intent number of a drain taken without the claim: outside every
/// action log, whose intents are offsets, so no step's key matches it.
pub const UNCLAIMED: u64 = u64::MAX;

/// Where the host loop runs and as whom.
#[derive(Clone, Debug)]
pub struct Config {
    /// The machine's name, as the placement controller uses it.
    pub host: String,
    /// This driver process's own id, new each time it starts. Its claims
    /// name the host too ([`Config::holder`]).
    pub owner: String,
    pub tenant: String,
    pub namespace: String,
    pub timing: LeaseTiming,
    /// A directory the driver keeps across restarts, on the machine's own
    /// disk: what it must not forget, such as the newest host list acted on.
    pub state: std::path::PathBuf,
}

impl Config {
    /// Who this driver's claims say holds them: `<host>/<owner>`, so a lease
    /// tells a driver on another machine from an earlier run on this one,
    /// whose claims stand until they lapse.
    pub fn holder(&self) -> String {
        format!("{}/{}", self.host, self.owner)
    }
}

/// Whether `lease` is held on another host than `host`, under an epoch: what
/// runs here is stale then. One held from this host is an earlier run of
/// this driver, whose VMs are this one's to take over. One without an epoch
/// is a claim still being made, which proves nothing yet.
fn held_elsewhere(lease: &Lease, host: &str) -> bool {
    let from = lease.owner.split_once('/').map(|(from, _)| from);
    lease.epoch > 0 && from != Some(host)
}

/// The claim key of the host for the plugin.
pub fn host_claim_key(host: &str) -> String {
    format!("{host}.{}", wire::PLUGIN)
}

/// The VM keys a host entry asks for: none for a deleted entry.
pub fn placed_keys(entry: &desired::Desired) -> Result<BTreeSet<String>> {
    Ok(match entry {
        desired::Desired::Set { value, .. } => {
            wire::host_vms(value)?.iter().map(wire::vm_key).collect()
        }
        desired::Desired::Deleted => BTreeSet::new(),
    })
}

/// The newest host list version acted on, kept in `path`: 0 with none.
///
/// # Errors
///
/// A file that does not read or holds no number: the driver does not start
/// with a floor it cannot trust.
pub fn read_floor(path: &std::path::Path) -> Result<u64> {
    match std::fs::read_to_string(path) {
        Ok(text) => text
            .trim()
            .parse()
            .with_context(|| format!("{}: not a version", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(e).with_context(|| format!("{}", path.display())),
    }
}

/// Keeps `version` in `path` if it is newer than what is there, whole or not
/// at all.
pub fn raise_floor(path: &std::path::Path, version: u64) -> Result<()> {
    if read_floor(path).unwrap_or(0) >= version {
        return Ok(());
    }
    let temp = path.with_extension("tmp");
    let write = || {
        let mut file = std::fs::File::create(&temp)?;
        writeln!(file, "{version}")?;
        // On disk before it takes the name: an empty file after a power
        // loss would read as no version, and the driver would not start.
        file.sync_all()?;
        std::fs::rename(&temp, path)
    };
    write().with_context(|| format!("{}", path.display()))
}

/// Which VMs off the host's list may be stopped. One is stopped only once a
/// read of the list made after it went off, at no lower version than the
/// list the loop follows, leaves it off too (#478): a list from a cache that
/// lags behind stops nothing, and a VM placed here again meanwhile runs on.
/// Until then it counts as listed, and stays running. Pure bookkeeping, so
/// it is tested without Felix.
#[derive(Default)]
pub struct Stops {
    /// Off the list, and confirmed off: stopped, and not asked about again
    /// while the list leaves it off.
    confirmed: BTreeSet<String>,
}

impl Stops {
    /// What is off `list` and not confirmed yet: listed before, or running
    /// here. Empty means nothing needs a second read.
    pub fn doubtful<'a>(
        &self,
        list: &BTreeSet<String>,
        listed: impl IntoIterator<Item = &'a String>,
        here: &'a [String],
    ) -> BTreeSet<String> {
        listed
            .into_iter()
            .chain(here)
            .filter(|k| !list.contains(*k) && !self.confirmed.contains(*k))
            .cloned()
            .collect()
    }

    /// The list the roster follows: `list`, and each doubtful key that
    /// `fresh` (the keys a second read found, `None` with no such read)
    /// does not leave off.
    pub fn follow(
        &mut self,
        list: &BTreeSet<String>,
        doubtful: BTreeSet<String>,
        fresh: Option<&BTreeSet<String>>,
    ) -> BTreeSet<String> {
        self.confirmed.retain(|k| !list.contains(k));
        let mut follow = list.clone();
        for key in doubtful {
            match fresh {
                Some(keys) if !keys.contains(&key) => {
                    self.confirmed.insert(key);
                }
                _ => {
                    follow.insert(key);
                }
            }
        }
        follow
    }

    /// A key's task ended: asked about afresh if it shows up again.
    pub fn ended(&mut self, key: &str) {
        self.confirmed.remove(key);
    }
}

/// The host's list read again, for [`Stops`]: its keys if the read found it
/// at `at_least` or newer, the empty list if it found none and the list
/// followed is a delete, `None` otherwise (an error, an older version, or no
/// entry where there should be one).
async fn read_again(
    source: &impl desired::Source,
    key: &str,
    at_least: u64,
    deleted: bool,
) -> Option<BTreeSet<String>> {
    match source.get(key).await {
        Ok(Some((version, value))) if version >= at_least => {
            placed_keys(&desired::Desired::Set { version, value }).ok()
        }
        Ok(None) if deleted => Some(BTreeSet::new()),
        Ok(_) => None,
        Err(error) => {
            tracing::warn!(error = %format!("{error:#}"), "the host's list could not be read again");
            None
        }
    }
}

/// Whether anything of the VM is on this host: a QEMU that has not exited,
/// a fenced one, or volumes still open.
pub fn runs_here(seen: &Seen) -> bool {
    !matches!(seen.qemu, Qemu::Absent | Qemu::Exited { .. }) || seen.disks_open.is_some()
}

/// What a VM's task needs of Felix: its claim, who holds it when this
/// driver does not, and its loop under a held claim. [`FelixVms`] is the
/// live one; the tests use a fake.
pub trait Vms: Send + Sync + 'static {
    type Held: Send;
    /// Claims `key`: `None` while another holder has it.
    fn claim(&self, key: &str) -> impl Future<Output = Result<Option<Self::Held>>> + Send;
    /// The lease on `key` as it is now, if any.
    fn holder(&self, key: &str) -> impl Future<Output = Result<Option<Lease>>> + Send;
    /// Holds `held` and runs the VM's loop under it. True when the VM is
    /// finished here and its claim released.
    fn run_held(
        &self,
        held: Self::Held,
        placed: watch::Receiver<bool>,
        stop: watch::Receiver<bool>,
    ) -> impl Future<Output = Result<bool>> + Send;
}

/// Waits `d`, or less if `placed` or `stop` changes.
async fn pause(placed: &mut watch::Receiver<bool>, stop: &mut watch::Receiver<bool>, d: Duration) {
    tokio::select! {
        () = tokio::time::sleep(d) => {}
        Ok(()) = placed.changed() => {}
        Ok(()) = stop.changed() => {}
    }
}

/// One VM on this host. Returns its key once the VM is gone from here and
/// not placed, or when `stop` is set. `placed` is false while the host's
/// entry does not list the VM.
pub async fn vm_task<V: Vms, H: Hypervisor>(
    vms: Arc<V>,
    plugin: Arc<VmPlugin<H>>,
    host: String,
    key: String,
    mut placed: watch::Receiver<bool>,
    mut stop: watch::Receiver<bool>,
) -> String {
    let Some(id) = wire::vm_of(&key) else {
        tracing::warn!(%key, "not a VM's key: no task");
        return key;
    };
    loop {
        if *stop.borrow_and_update() {
            return key;
        }
        let listed = *placed.borrow_and_update();
        let seen = plugin.host.see(&id).await;
        let here = match &seen {
            Ok(s) => runs_here(s),
            Err(error) => {
                tracing::warn!(%key, error = %format!("{error:#}"), "cannot see the VM; taken as running here");
                true
            }
        };
        if !listed && !here {
            return key;
        }
        let fenced = seen.as_ref().is_ok_and(|s| s.qemu == Qemu::Fenced);
        let mut drain_at = fenced.then_some(0);
        if !fenced {
            match vms.claim(&key).await {
                Ok(Some(held)) => {
                    match vms.run_held(held, placed.clone(), stop.clone()).await {
                        Ok(true) => {
                            tracing::info!(%key, "finished here; claim released");
                            return key;
                        }
                        Ok(false) => {}
                        Err(error) => {
                            tracing::warn!(%key, error = %format!("{error:#}"), "the VM's loop failed; claiming again");
                        }
                    }
                    if *stop.borrow() {
                        return key;
                    }
                }
                Ok(None) if here => match vms.holder(&key).await {
                    // A driver on another host holds it, at an epoch above
                    // any held here: whatever runs here is stale.
                    Ok(Some(lease)) if held_elsewhere(&lease, &host) => {
                        drain_at = Some(lease.epoch);
                    }
                    Ok(_) => {}
                    Err(error) => {
                        tracing::warn!(%key, error = %format!("{error:#}"), "cannot read the VM's lease");
                    }
                },
                Ok(None) => {}
                Err(error) => {
                    tracing::warn!(%key, error = %format!("{error:#}"), "cannot claim the VM");
                }
            }
        }
        if let Some(epoch) = drain_at {
            let step = ActionKey {
                resource: key.clone(),
                desired_version: 0,
                step: "drain".to_owned(),
                intent: UNCLAIMED,
            };
            match plugin.host.drain(&id, epoch, &step).await {
                Ok(verdict) => {
                    tracing::warn!(%key, epoch, ?verdict, fenced, "drain of a VM another holder has");
                }
                Err(error) => {
                    tracing::warn!(%key, error = %format!("{error:#}"), "drain failed");
                }
            }
        }
        pause(&mut placed, &mut stop, RECLAIM).await;
    }
}

/// The host loop's tasks, one per VM key, and the list they follow. Pure
/// bookkeeping, so what starts when is tested without Felix.
#[derive(Default)]
pub struct Roster {
    listed: BTreeSet<String>,
    tasks: BTreeMap<String, watch::Sender<bool>>,
}

impl Roster {
    /// A new list: marks each task placed or not, and returns the keys to
    /// start a task for, placed.
    pub fn list(&mut self, now: BTreeSet<String>) -> Vec<(String, bool)> {
        let mut start = Vec::new();
        for (key, placed) in &self.tasks {
            let _ = placed.send(now.contains(key));
        }
        for key in &now {
            if !self.tasks.contains_key(key) {
                start.push((key.clone(), true));
            }
        }
        self.listed = now;
        start
    }

    /// The keys the last list named.
    pub fn listed(&self) -> &BTreeSet<String> {
        &self.listed
    }

    /// The VMs that run here: each not listed and with no task gets one,
    /// not placed, so it is stopped.
    pub fn running(&self, here: impl IntoIterator<Item = String>) -> Vec<(String, bool)> {
        here.into_iter()
            .filter(|k| !self.listed.contains(k) && !self.tasks.contains_key(k))
            .map(|k| (k, false))
            .collect()
    }

    /// Records a task started for `key`, and its `placed` channel.
    pub fn started(&mut self, key: &str, placed: bool) -> watch::Receiver<bool> {
        let (tx, rx) = watch::channel(placed);
        self.tasks.insert(key.to_owned(), tx);
        rx
    }

    /// A task ended: a key still listed gets a new task, as when the VM was
    /// listed again while its old task was finishing, or the task panicked.
    pub fn ended(&mut self, key: &str) -> Option<(String, bool)> {
        self.tasks.remove(key);
        self.listed.contains(key).then(|| (key.to_owned(), true))
    }

    pub fn is_empty(&self) -> bool {
        self.tasks.is_empty()
    }
}

/// What one VM's loop needs from the host loop, on Felix.
pub struct FelixVms<H> {
    client: Arc<Client>,
    config: Config,
    plugin: Arc<VmPlugin<H>>,
    log: Arc<Mutex<ActionLog<actions::Felix>>>,
    reporter: Arc<Reporter<FelixEvents>>,
    claimer: Claimer<claim::Felix>,
}

fn claimer(
    client: &Arc<Client>,
    config: &Config,
    prefix: &str,
    leases: &str,
    epochs: &str,
) -> Claimer<claim::Felix> {
    Claimer {
        store: claim::Felix {
            client: client.clone(),
            tenant: config.tenant.clone(),
            namespace: config.namespace.clone(),
        },
        owner: config.holder(),
        prefix: prefix.to_owned(),
        leases: leases.to_owned(),
        epochs: epochs.to_owned(),
        timing: config.timing,
        tokens: Tokens::Required,
    }
}

fn claimer_clone(c: &Claimer<claim::Felix>) -> Claimer<claim::Felix> {
    Claimer {
        store: claim::Felix {
            client: c.store.client.clone(),
            tenant: c.store.tenant.clone(),
            namespace: c.store.namespace.clone(),
        },
        owner: c.owner.clone(),
        prefix: c.prefix.clone(),
        leases: c.leases.clone(),
        epochs: c.epochs.clone(),
        timing: c.timing,
        tokens: Tokens::Required,
    }
}

fn desired_source(client: &Arc<Client>, config: &Config) -> desired::Felix {
    desired::Felix {
        client: client.clone(),
        tenant: config.tenant.clone(),
        namespace: config.namespace.clone(),
    }
}

/// A claim being held: its state, the switch that stops holding it, and
/// the holder, which hands the claim back.
type Holding = (
    watch::Receiver<State>,
    watch::Sender<bool>,
    tokio::task::JoinHandle<(Claim, State)>,
);

/// Starts holding `claim` at once: a claim not renewed lapses, whatever
/// else is still being set up under it.
fn start_hold(claimer: &Claimer<claim::Felix>, claim: Claim) -> Holding {
    let (state_tx, state_rx) = watch::channel(State::Held);
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let holder = claimer_clone(claimer);
    let held = tokio::spawn(async move { holder.hold(claim, &state_tx, &mut stop_rx).await });
    (state_rx, stop_tx, held)
}

type Running<H> = (
    Resource<VmPlugin<H>, actions::Felix, observed::Felix, FelixEvents, desired::Felix>,
    Watch,
);

impl<H: Hypervisor + 'static> FelixVms<H> {
    async fn under(&self, claim: &Claim, state: watch::Receiver<State>) -> Result<Running<H>> {
        let entry = observed::Felix::under(
            &self.client,
            &self.config.tenant,
            &self.config.namespace,
            claim,
        )
        .await?;
        let resource = Resource::new(
            self.plugin.clone(),
            desired_source(&self.client, &self.config),
            self.log.clone(),
            entry,
            self.reporter.clone(),
            claim.clone(),
            state,
        )
        .await?;
        let watch = Watch::open(
            desired_source(&self.client, &self.config),
            Tracker::from(&claim.key, resource.acted_on),
        )
        .await
        .with_context(|| format!("following {}", claim.key))?;
        Ok((resource, watch))
    }
}

impl<H: Hypervisor + 'static> Vms for FelixVms<H> {
    type Held = Claim;

    async fn claim(&self, key: &str) -> Result<Option<Claim>> {
        self.claimer.claim(key).await
    }

    async fn holder(&self, key: &str) -> Result<Option<Lease>> {
        let Some(found) = self.claimer.store.get(DRIVER_LEASES, key).await? else {
            return Ok(None);
        };
        Lease::decode(&found.value)
            .map(Some)
            .map_err(|e| anyhow::anyhow!("the lease on {key}: {e:?}"))
    }

    async fn run_held(
        &self,
        claim: Claim,
        placed: watch::Receiver<bool>,
        stop: watch::Receiver<bool>,
    ) -> Result<bool> {
        let (state, stop_hold, held) = start_hold(&self.claimer, claim.clone());
        let ran = match self.under(&claim, state).await {
            Ok((mut resource, watch)) => resource.run(watch, EVERY, placed, stop).await,
            Err(error) => Err(error),
        };
        let _ = stop_hold.send(true);
        let (claim, state) = held.await.context("the claim's holder")?;
        let finished = matches!(ran, Ok(true));
        if finished && state == State::Held {
            self.claimer.release(claim).await?;
        }
        ran.map(|_| finished)
    }
}

/// Claims `key` for the host, trying again every [`RECLAIM`] while another
/// driver holds it, until claimed or `stop` is set.
async fn claim_host(
    claimer: &Claimer<claim::Felix>,
    key: &str,
    stop: &mut watch::Receiver<bool>,
) -> Option<Claim> {
    loop {
        if *stop.borrow_and_update() {
            return None;
        }
        match claimer.claim(key).await {
            Ok(Some(c)) => return Some(c),
            Ok(None) => tracing::info!(%key, "another driver holds this host; waiting"),
            Err(error) => {
                tracing::warn!(%key, error = %format!("{error:#}"), "cannot claim the host");
            }
        }
        tokio::select! {
            () = tokio::time::sleep(RECLAIM) => {}
            Ok(()) = stop.changed() => {}
        }
    }
}

/// The keys of the VMs that run on this host now.
async fn running_here<H: Hypervisor>(plugin: &VmPlugin<H>) -> Vec<String> {
    match plugin.host.running().await {
        Ok(ids) => ids.iter().map(wire::vm_key).collect(),
        Err(error) => {
            tracing::warn!(error = %format!("{error:#}"), "cannot list the VMs that run here");
            Vec::new()
        }
    }
}

/// Runs the plugin on this host until `stop`: claims the host, opens its
/// action log, follows its entry and runs a task per VM placed here or
/// still running here. Returns once `stop` is set and every VM's task has
/// ended, or with an error when the host claim is lost, after stopping
/// every VM's loop (and no VM).
pub async fn run<H: Hypervisor + 'static>(
    client: Arc<Client>,
    config: Config,
    plugin: Arc<VmPlugin<H>>,
    mut stop: watch::Receiver<bool>,
) -> Result<()> {
    let hosts = claimer(&client, &config, "", DRIVER_HOSTS, DRIVER_HOST_EPOCHS);
    let host_key = host_claim_key(&config.host);
    let Some(host) = claim_host(&hosts, &host_key, &mut stop).await else {
        return Ok(());
    };
    let (mut host_seen, stop_host, held) = start_hold(&hosts, host.clone());
    let floor_path = config.state.join("host-list");
    let set_up = async {
        let stream =
            actions::Felix::under(&client, &config.tenant, &config.namespace, &host).await?;
        let (log, _open) = ActionLog::open(stream, &host, &config.holder()).await?;
        let events = FelixEvents::under(&client, &config.tenant, &config.namespace, &host).await?;
        std::fs::create_dir_all(&config.state)
            .with_context(|| format!("{}", config.state.display()))?;
        let floor = read_floor(&floor_path)?;
        let list_key = wire::host_key(&config.host);
        // Nothing below the newest list acted on, from a cache behind it.
        let tracker = if floor == 0 {
            Tracker::new(&list_key)
        } else {
            Tracker::from(&list_key, floor)
        };
        let index = Watch::open(desired_source(&client, &config), tracker).await?;
        anyhow::Ok((log, events, index))
    };
    let (log, events, mut index) = match set_up.await {
        Ok(parts) => parts,
        Err(error) => {
            let _ = stop_host.send(true);
            if let Ok((host, State::Held)) = held.await {
                let _ = hosts.release(host).await;
            }
            return Err(error);
        }
    };
    let log = Arc::new(Mutex::new(log));
    let vms = Arc::new(FelixVms {
        client: client.clone(),
        config: config.clone(),
        plugin: plugin.clone(),
        log: log.clone(),
        reporter: Arc::new(Reporter {
            host: config.host.clone(),
            events,
        }),
        claimer: claimer(
            &client,
            &config,
            &format!("{}.", wire::PLUGIN),
            DRIVER_LEASES,
            DRIVER_EPOCHS,
        ),
    });

    // VMs' loops stop with this, never their VMs.
    let (stop_vms, stop_vms_rx) = watch::channel(false);
    let mut roster = Roster::default();
    let mut tasks: JoinSet<String> = JoinSet::new();
    let mut ids: BTreeMap<Id, String> = BTreeMap::new();
    let spawn = |roster: &mut Roster,
                 tasks: &mut JoinSet<String>,
                 ids: &mut BTreeMap<Id, String>,
                 (key, placed): (String, bool)| {
        let rx = roster.started(&key, placed);
        tracing::info!(%key, placed, "task started");
        let handle = tasks.spawn(vm_task(
            vms.clone(),
            plugin.clone(),
            config.host.clone(),
            key.clone(),
            rx,
            stop_vms_rx.clone(),
        ));
        ids.insert(handle.id(), key);
    };
    let mut checkpoint = tokio::time::interval(CHECKPOINT);
    checkpoint.tick().await;
    let mut look = tokio::time::interval(LOOK);
    // Nothing runs here unlisted until a list was read: the newest one read,
    // its version (the delete's offset for a delete), and whether it is one.
    let mut list: Option<(BTreeSet<String>, u64, bool)> = None;
    let mut stops = Stops::default();
    let list_key = wire::host_key(&config.host);
    let source = desired_source(&client, &config);
    // The list's watch runs on a task of its own: what it waits for between
    // two reads is not started over each time something else happens here.
    let (send, mut lists) = tokio::sync::mpsc::channel(16);
    let watching = tokio::spawn(async move {
        loop {
            match index.next().await {
                Ok(entry) => {
                    let version = index.tracker().last();
                    if send.send((entry, version)).await.is_err() {
                        return;
                    }
                }
                Err(error) => {
                    tracing::warn!(error = %format!("{error:#}"), "the host's list could not be read");
                    tokio::time::sleep(WATCH_RETRY).await;
                }
            }
        }
    });
    let ended: Result<()> = loop {
        tokio::select! {
            entry = lists.recv() => {
                let Some((entry, version)) = entry else {
                    break Err(anyhow::anyhow!("the watch on the host's list ended"));
                };
                let now = match placed_keys(&entry) {
                    Ok(now) => now,
                    // A list this build cannot read changes nothing.
                    Err(error) => {
                        tracing::warn!(error = %format!("{error:#}"), "the host's list is not one this build reads; kept the last");
                        continue;
                    }
                };
                if let Err(error) = raise_floor(&floor_path, version) {
                    tracing::warn!(error = %format!("{error:#}"), "the host's list version was not kept");
                }
                let deleted = matches!(entry, desired::Desired::Deleted);
                // VMs taken off wait for the look, which reads the list
                // again before it stops one; new ones start now.
                let doubtful = stops.doubtful(&now, roster.listed(), &[]);
                for order in roster.list(stops.follow(&now, doubtful, None)) {
                    spawn(&mut roster, &mut tasks, &mut ids, order);
                }
                list = Some((now, version, deleted));
                look.reset_immediately();
            }
            _ = look.tick(), if list.is_some() => {
                let Some((now, version, deleted)) = list.as_ref() else { continue };
                let here = running_here(&plugin).await;
                let doubtful = stops.doubtful(now, roster.listed(), &here);
                let fresh = if doubtful.is_empty() {
                    None
                } else {
                    read_again(&source, &list_key, *version, *deleted).await
                };
                for order in roster.list(stops.follow(now, doubtful, fresh.as_ref())) {
                    spawn(&mut roster, &mut tasks, &mut ids, order);
                }
                for order in roster.running(here) {
                    spawn(&mut roster, &mut tasks, &mut ids, order);
                }
            }
            Some(done) = tasks.join_next_with_id() => {
                let (id, outcome) = match done {
                    Ok((id, key)) => (id, Ok(key)),
                    Err(error) => (error.id(), Err(error)),
                };
                let Some(key) = ids.remove(&id) else { continue };
                match outcome {
                    Ok(_) => tracing::info!(%key, "task ended"),
                    Err(error) => tracing::error!(%key, %error, "a VM's task ended abnormally"),
                }
                stops.ended(&key);
                if let Some(order) = roster.ended(&key) {
                    spawn(&mut roster, &mut tasks, &mut ids, order);
                }
            }
            _ = checkpoint.tick() => {
                if let Err(error) = log.lock().await.checkpoint().await {
                    tracing::warn!(error = %format!("{error:#}"), "action log checkpoint failed");
                }
            }
            changed = host_seen.changed() => {
                if changed.is_err() || *host_seen.borrow() == State::Lost {
                    break Err(anyhow::anyhow!("lost the host claim {host_key}"));
                }
            }
            _ = stop.wait_for(|s| *s) => break Ok(()),
        }
    };
    watching.abort();
    let _ = stop_vms.send(true);
    while tasks.join_next().await.is_some() {}
    let _ = stop_host.send(true);
    if let Ok((host, State::Held)) = held.await {
        let _ = hosts.release(host).await;
    }
    ended
}

#[cfg(test)]
mod tests;
