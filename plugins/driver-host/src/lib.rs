//! The host loop of a NineLives plugin's driver: what runs a plugin's
//! resources on one machine, for every plugin that keeps its resources on
//! a machine (vm-qemu's VMs, storage-local's volumes).
//!
//! 1. Claims the host for the plugin (`<host>.<plugin>` in `driver-hosts`)
//!    and holds it from that moment. Its lease token writes the host's
//!    action log, so a driver that lost the host doesn't write it.
//! 2. Opens the action log under that claim, and says what the machine has
//!    ([`HostPlugin::has`]) on `obs.<plugin>`, the plugin's one stream for
//!    every machine. The controller places nothing here before that, and takes
//!    no other event of this driver's. It says so again every two minutes, by
//!    which the controller knows that the machine is on.
//! 3. Follows `<plugin>.host.<host>` in the controller's view
//!    ([`placement`]), the resources placed here ([`HostPlugin::list`]), and runs a [`resource_task`] for each one
//!    listed. One taken off the list is marked not placed, so its task lets
//!    the plugin act on that (a VM is stopped, a volume let go of) and then
//!    lets its claim go. After each list, every resource that still has
//!    something here and is not listed gets a task too, not placed: one
//!    taken off while the driver was down is acted on all the same. It
//!    looks again every [`LOOK`], for a look that failed or a task that
//!    panicked.
//!
//! The list is never followed back: the newest version acted on is kept on
//! the machine ([`Config::state`], `host-list`) and the list's tracker
//! starts from it, so a cache that lags behind after a restart cannot hand
//! out an older list. And no resource is acted on for being off the list
//! until the list was read again at no lower version and still leaves it
//! off ([`Stops`]), so a list that lags behind stops nothing placed here
//! since (#478).
//!
//! A resource's task claims its key, holds the claim, and runs
//! felixd-driver's `Resource::run` with the plugin. It ends only once
//! nothing of the resource is here and it is not listed, or when the host
//! loop stops: a loop that fails or loses its claim is tried again. A
//! resource that has something here while another driver holds its claim,
//! or that its target fenced, is drained without the claim
//! (driver-workloads.md, "Losing the lease on a host", step 3): the newer
//! holder's epoch is the proof that it is not this host's. A claim an
//! earlier run of this driver left on this host proves no such thing: it is
//! waited out.
//!
//! Losing the host claim stops every resource's loop but acts on no
//! resource: silence never kills a running VM (driver-workloads.md).

#![deny(unsafe_code)]

pub mod felix;
mod reasons;
pub mod room;

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::io::Write as _;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result};
use felix_client::Client;
use felixd_core::lease::{Lease, LeaseTiming};
use felixd_driver::actions::{self, ActionKey, ActionLog, Verdict};
use felixd_driver::claim::{self, Claim, Claimer, State, Store as _, Tokens};
use felixd_driver::desired::{self, Found, Place, Source, Tracker, Watch};
use felixd_driver::observed::{self, Event, Events, FelixEvents, Observed, Reporter};
use felixd_driver::reconcile::{Plugin, Resource, settle_others};
use felixd_driver::{DRIVER_EPOCHS, DRIVER_HOST_EPOCHS, DRIVER_HOSTS, DRIVER_LEASES};
pub use reasons::Reasons;
use tokio::sync::{Mutex, watch};
use tokio::task::{Id, JoinSet};

/// What anything of a resource on this host comes to, for its task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OnHost {
    /// Something of it is here: a running VM, open volumes.
    pub here: bool,
    /// Its target refused this host's epoch: a newer holder has it.
    pub fenced: bool,
}

/// The fields of what a machine has.
pub type Has = serde_json::Map<String, serde_json::Value>;

/// What the host loop needs of a plugin beyond felixd-driver's [`Plugin`].
pub trait HostPlugin: Plugin + 'static {
    /// The plugin's name: `<host>.<name>` is the host's claim,
    /// `<name>.host.<host>` its list, and every resource's key starts with
    /// `<name>.`.
    fn name(&self) -> &str;
    /// What the machine has for the plugin's resources, in the fields that the
    /// controller reads (vm-placement.md, "A machine's drivers").
    fn has(&self) -> impl Future<Output = Result<Has>> + Send;
    /// The resource keys a list entry's value names.
    fn list(&self, value: &[u8]) -> Result<BTreeSet<String>>;
    /// The key that `key`'s desired entry is under. A resource that several
    /// machines have a part of at once is each machine's own: its key, which
    /// its claim is on, names the machine, and the entry they all read
    /// doesn't.
    fn desired_key<'a>(&self, key: &'a str) -> &'a str {
        key
    }
    /// What of `key` is on this host now.
    fn on_host(&self, key: &str) -> impl Future<Output = Result<OnHost>> + Send;
    /// The keys of every resource with something on this host.
    fn here(&self) -> impl Future<Output = Result<Vec<String>>> + Send;
    /// Lets go of what of `key` is here, without its claim, once a newer
    /// holder's `epoch` proves it is not this host's.
    fn drain(
        &self,
        key: &str,
        epoch: u64,
        step: &ActionKey,
    ) -> impl Future<Output = Result<Verdict>> + Send;
}

/// How often a VM's loop looks again with nothing else to wake it.
pub const EVERY: Duration = Duration::from_secs(30);
/// How long a VM's task waits before trying again: a claim another driver
/// holds, a loop that failed, Felix out of reach.
pub const RECLAIM: Duration = Duration::from_secs(5);
/// How long the host loop waits after its list's watch fails.
pub const WATCH_RETRY: Duration = Duration::from_secs(1);
/// How often the host loop looks for VMs that run here with no task, once it
/// has read its list.
pub const LOOK: Duration = Duration::from_secs(30);
/// How often the host loop says what the machine has, and settles the steps of
/// resources that are no longer here. The controller places nothing on a
/// machine that has missed three (`nl_vm_placement::pick::QUIET_MS`).
pub const CHECK: Duration = Duration::from_secs(10);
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
    /// Which of the machines that had this name: 32 hex digits, from its node
    /// certificate (0009). The controller checks it against who publishes.
    pub incarnation: String,
    pub tenant: String,
    /// Where the driver's claims, action log and observed entries are: the
    /// namespace that the machine's felixd agent is a node of.
    pub namespace: String,
    /// Where the controller runs, [`SYSTEM`]: the driver reads what is wanted
    /// there, writes its events there, and has no other right (0019).
    pub control: String,
    /// Where the desired state is there: [`placement`].
    pub place: Place,
    pub timing: LeaseTiming,
    /// A directory the driver keeps across restarts, on the machine's own
    /// disk: what it must not forget, such as the newest host list acted on.
    pub state: std::path::PathBuf,
}

/// The namespace of NineLives' own programs (0019).
pub const SYSTEM: &str = "system";

/// The view of the controller that places VMs and volumes.
pub fn placement() -> Place {
    Place::View {
        controller: "vm-placement".to_owned(),
        view: "desired".to_owned(),
    }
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

/// The claim key of the host for the plugin `name`.
pub fn host_claim_key(host: &str, name: &str) -> String {
    format!("{host}.{name}")
}

/// The desired key of the host's list for the plugin `name`.
pub fn list_key(host: &str, name: &str) -> String {
    format!("{name}.host.{host}")
}

/// The resource keys a list entry asks for: none for a deleted entry.
pub fn placed_keys<P: HostPlugin>(
    plugin: &P,
    entry: &desired::Desired,
) -> Result<BTreeSet<String>> {
    Ok(match entry {
        desired::Desired::Set { value, .. } => plugin.list(value)?,
        desired::Desired::Deleted { .. } => BTreeSet::new(),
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
/// at `at_least` or newer, the empty list if it found a delete as new or, in a
/// place that has none, no entry where the list followed is a delete. `None`
/// otherwise (an error, an older version, or no entry where there should be
/// one).
async fn read_again<P: HostPlugin>(
    plugin: &P,
    source: &impl desired::Source,
    key: &str,
    at_least: u64,
    deleted: bool,
) -> Option<BTreeSet<String>> {
    match source.get(key).await {
        Ok(Found::Set { version, value }) if version >= at_least => {
            placed_keys(plugin, &desired::Desired::Set { version, value }).ok()
        }
        Ok(Found::Deleted { version }) if version >= at_least => Some(BTreeSet::new()),
        Ok(Found::Absent) if deleted => Some(BTreeSet::new()),
        Ok(_) => None,
        Err(error) => {
            tracing::warn!(error = %format!("{error:#}"), "the host's list could not be read again");
            None
        }
    }
}

/// The event that says what the machine `config.host` has for the plugin
/// `name`, as the status of its host claim, held at `epoch`.
pub fn machine_event(config: &Config, name: &str, epoch: u64, mut has: Has) -> Event {
    has.insert("incarnation".to_owned(), config.incarnation.clone().into());
    Event {
        resource: list_key(&config.host, name),
        observed: Observed {
            status: has.into(),
            acted_on: 0,
            epoch,
            host: config.host.clone(),
        },
    }
}

/// Says what the machine `has` for the plugin `name`.
async fn say(
    has: Result<Has>,
    config: &Config,
    name: &str,
    epoch: u64,
    events: &impl Events,
) -> Result<()> {
    let has = has.context("what the machine has")?;
    let event = machine_event(config, name, epoch, has);
    events
        .publish(&event.resource, event.encode())
        .await
        .context("saying what the machine has")?;
    Ok(())
}

/// What a VM's task needs of Felix: its claim, who holds it when this
/// driver does not, and its loop under a held claim. [`FelixResources`] is the
/// live one; the tests use a fake.
pub trait Resources: Send + Sync + 'static {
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

/// One resource on this host. Returns its key once nothing of it is here
/// and it is not placed, or when `stop` is set. `placed` is false while the
/// host's list does not name it.
pub async fn resource_task<V: Resources, P: HostPlugin>(
    vms: Arc<V>,
    plugin: Arc<P>,
    host: String,
    key: String,
    mut placed: watch::Receiver<bool>,
    mut stop: watch::Receiver<bool>,
) -> String {
    loop {
        if *stop.borrow_and_update() {
            return key;
        }
        let listed = *placed.borrow_and_update();
        let seen = plugin.on_host(&key).await;
        let here = match &seen {
            Ok(s) => s.here,
            Err(error) => {
                tracing::warn!(%key, error = %format!("{error:#}"), "cannot see it here; taken as here");
                true
            }
        };
        if !listed && !here {
            return key;
        }
        let fenced = seen.as_ref().is_ok_and(|s| s.fenced);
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
            match plugin.drain(&key, epoch, &step).await {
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

    /// What has something here: each not listed and with no task gets one,
    /// not placed, so the plugin acts on it.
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

    /// Whether `key` has a task, or is to get one.
    pub fn has(&self, key: &str) -> bool {
        self.listed.contains(key) || self.tasks.contains_key(key)
    }

    pub fn is_empty(&self) -> bool {
        self.tasks.is_empty()
    }
}

/// What one VM's loop needs from the host loop, on Felix.
pub struct FelixResources<P> {
    client: Arc<Client>,
    config: Config,
    plugin: Arc<P>,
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
        namespace: config.control.clone(),
        place: config.place.clone(),
    }
}

/// Desired state as a resource's loop reads it: by the resource's own key,
/// from the entry its plugin says it is under ([`HostPlugin::desired_key`]).
pub struct Entries<P, S> {
    plugin: Arc<P>,
    source: S,
}

impl<P: HostPlugin, S: Source> Source for Entries<P, S> {
    async fn get(&self, key: &str) -> Result<Found> {
        self.source.get(self.plugin.desired_key(key)).await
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

type Running<P> = (
    Resource<P, actions::Felix, observed::Felix, FelixEvents, Entries<P, desired::Felix>>,
    Watch,
);

impl<P: HostPlugin> FelixResources<P> {
    async fn under(&self, claim: &Claim, state: watch::Receiver<State>) -> Result<Running<P>> {
        let entry = observed::Felix::under(
            &self.client,
            &self.config.tenant,
            &self.config.namespace,
            claim,
        )
        .await?;
        let resource = Resource::new(
            self.plugin.clone(),
            Entries {
                plugin: self.plugin.clone(),
                source: desired_source(&self.client, &self.config),
            },
            self.log.clone(),
            entry,
            self.reporter.clone(),
            claim.clone(),
            state,
        )
        .await?;
        let watch = Watch::open(
            desired_source(&self.client, &self.config),
            Tracker::from(self.plugin.desired_key(&claim.key), resource.acted_on),
        )
        .await
        .with_context(|| format!("following {}", claim.key))?;
        Ok((resource, watch))
    }
}

impl<P: HostPlugin> Resources for FelixResources<P> {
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

/// The keys of the resources with something on this host now.
async fn running_here<P: HostPlugin>(plugin: &P) -> Vec<String> {
    match plugin.here().await {
        Ok(keys) => keys,
        Err(error) => {
            tracing::warn!(error = %format!("{error:#}"), "cannot list what is here");
            Vec::new()
        }
    }
}

/// Runs the plugin on this host until `stop`: claims the host, opens its
/// action log, follows its entry and runs a task per VM placed here or
/// still running here. Returns once `stop` is set and every VM's task has
/// ended, or with an error when the host claim is lost, after stopping
/// every VM's loop (and no VM).
pub async fn run<P: HostPlugin>(
    client: Arc<Client>,
    config: Config,
    plugin: Arc<P>,
    mut stop: watch::Receiver<bool>,
) -> Result<()> {
    let hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
    anyhow::ensure!(
        config.incarnation.len() == 32 && config.incarnation.bytes().all(hex),
        "the machine's incarnation is not 32 of 0 to 9 and a to f"
    );
    let hosts = claimer(&client, &config, "", DRIVER_HOSTS, DRIVER_HOST_EPOCHS);
    let host_key = host_claim_key(&config.host, plugin.name());
    let Some(host) = claim_host(&hosts, &host_key, &mut stop).await else {
        return Ok(());
    };
    let (mut host_seen, stop_host, held) = start_hold(&hosts, host.clone());
    let floor_path = config.state.join("host-list");
    let set_up = async {
        let stream =
            actions::Felix::under(&client, &config.tenant, &config.namespace, &host).await?;
        let (log, _open) = ActionLog::open(stream, &host, &config.holder()).await?;
        let events = FelixEvents::of(&client, &config.tenant, &config.control, &host)?;
        // Before anything else of this driver's on that stream: until then the
        // controller doesn't know who this is.
        say(
            plugin.has().await,
            &config,
            plugin.name(),
            host.epoch,
            &events,
        )
        .await?;
        std::fs::create_dir_all(&config.state)
            .with_context(|| format!("{}", config.state.display()))?;
        let floor = read_floor(&floor_path)?;
        let list_key = list_key(&config.host, plugin.name());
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
    let vms = Arc::new(FelixResources {
        client: client.clone(),
        config: config.clone(),
        plugin: plugin.clone(),
        log: log.clone(),
        reporter: Arc::new(Reporter {
            host: config.host.clone(),
            events: events.clone(),
        }),
        claimer: claimer(
            &client,
            &config,
            &format!("{}.", plugin.name()),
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
        let handle = tasks.spawn(resource_task(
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
    let mut check = tokio::time::interval(CHECK);
    check.tick().await;
    // Nothing runs here unlisted until a list was read: the newest one read,
    // its version (the delete's offset for a delete), and whether it is one.
    let mut list: Option<(BTreeSet<String>, u64, bool)> = None;
    let mut stops = Stops::default();
    let list_key = list_key(&config.host, plugin.name());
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
                let now = match placed_keys(plugin.as_ref(), &entry) {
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
                let deleted = matches!(entry, desired::Desired::Deleted { .. });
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
                let here = running_here(plugin.as_ref()).await;
                let doubtful = stops.doubtful(now, roster.listed(), &here);
                let fresh = if doubtful.is_empty() {
                    None
                } else {
                    read_again(plugin.as_ref(), &source, &list_key, *version, *deleted).await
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
            _ = check.tick() => {
                let has = plugin.has().await;
                if let Err(error) = say(has, &config, plugin.name(), host.epoch, &events).await {
                    tracing::warn!(error = %format!("{error:#}"), "the controller was not told what the machine has");
                }
                // A resource's own task settles its steps. Those of one that
                // moved away would stay open, and no checkpoint pass them.
                if list.is_some()
                    && let Err(error) = settle_others(plugin.as_ref(), &log, |key| roster.has(key)).await
                {
                    tracing::warn!(error = %format!("{error:#}"), "steps of resources that are not here stay open");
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
