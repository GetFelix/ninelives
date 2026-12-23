//! The host loop: what runs the VM plugin on one compute machine.
//!
//! 1. Claims the host for the plugin (`<host>.vm-qemu` in `driver-hosts`)
//!    and holds it. Its lease token writes the host's action log and event
//!    stream, so a driver that lost the host writes neither.
//! 2. Opens the action log under that claim, and the reporter.
//! 3. Follows `vm-qemu.host.<host>` in `desired`, the VMs placed here
//!    ([`wire::host_vms`]). For each VM listed it runs a [`vm_task`]; a VM
//!    taken off the list is marked not placed, so its loop stops it first
//!    and then lets its claim go.
//!
//! A VM's task claims `vm-qemu.vm.<id>` (waiting while another host holds
//! it, as when the VM moves here), holds the claim, and runs felixd-driver's
//! `Resource::run` with [`VmPlugin`] until the VM is finished here or the
//! claim is lost.
//!
//! Losing the host claim stops every VM's loop but stops no VM: silence
//! never kills a running VM (driver-workloads.md).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result};
use felix_client::Client;
use felixd_core::lease::LeaseTiming;
use felixd_driver::actions::{self, ActionLog};
use felixd_driver::claim::{self, Claim, Claimer, State, Tokens};
use felixd_driver::desired::{self, Tracker, Watch};
use felixd_driver::observed::{self, FelixEvents, Reporter};
use felixd_driver::reconcile::{Resource, changes};
use felixd_driver::{DRIVER_EPOCHS, DRIVER_HOST_EPOCHS, DRIVER_HOSTS, DRIVER_LEASES};
use tokio::sync::{Mutex, watch};

use crate::plugin::{Hypervisor, VmPlugin};
use crate::wire;

/// How often a VM's loop looks again with nothing else to wake it.
pub const EVERY: Duration = Duration::from_secs(30);
/// How long to wait before claiming again when another holder has a claim.
pub const RECLAIM: Duration = Duration::from_secs(5);

/// Where the host loop runs and as whom.
#[derive(Clone, Debug)]
pub struct Config {
    /// The machine's name, as the placement controller uses it.
    pub host: String,
    /// This driver process's own id, written into its claims.
    pub owner: String,
    pub tenant: String,
    pub namespace: String,
    pub timing: LeaseTiming,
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

/// What one VM's task needs from the host loop.
struct Shared<H> {
    client: Arc<Client>,
    config: Config,
    plugin: Arc<VmPlugin<H>>,
    log: Arc<Mutex<ActionLog<actions::Felix>>>,
    reporter: Arc<Reporter<FelixEvents>>,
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
        owner: config.owner.clone(),
        prefix: prefix.to_owned(),
        leases: leases.to_owned(),
        epochs: epochs.to_owned(),
        timing: config.timing,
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

/// Claims `key`, trying again every [`RECLAIM`] while another holder has
/// it, until claimed or `keep_trying` says to stop.
async fn claim_when_free(
    claimer: &Claimer<claim::Felix>,
    key: &str,
    keep_trying: &mut watch::Receiver<bool>,
) -> Result<Option<Claim>> {
    loop {
        if !*keep_trying.borrow_and_update() {
            return Ok(None);
        }
        match claimer.claim(key).await {
            Ok(Some(c)) => return Ok(Some(c)),
            Ok(None) => {}
            // Felix unreachable: try again, as for a claim held elsewhere.
            Err(_) => {}
        }
        tokio::select! {
            () = tokio::time::sleep(RECLAIM) => {}
            Ok(()) = keep_trying.changed() => {}
        }
    }
}

/// One VM on this host, until it is finished here, its claim is lost, or
/// the host loop stops. `placed` is false once the host's entry no longer
/// lists it, `stop` true when the host loop stops.
async fn vm_task<H: Hypervisor + 'static>(
    s: Arc<Shared<H>>,
    key: String,
    placed: watch::Receiver<bool>,
    stop: watch::Receiver<bool>,
) -> Result<()> {
    let claimer = claimer(
        &s.client,
        &s.config,
        &format!("{}.", wire::PLUGIN),
        DRIVER_LEASES,
        DRIVER_EPOCHS,
    );
    loop {
        // Claim while placed here and the host loop runs.
        let (go_on, mut keep) = watch::channel(true);
        let mut p = placed.clone();
        let mut st = stop.clone();
        let watcher = tokio::spawn(async move {
            loop {
                let want = *p.borrow_and_update() && !*st.borrow_and_update();
                if go_on.send(want).is_err() {
                    return;
                }
                tokio::select! {
                    Ok(()) = p.changed() => {}
                    Ok(()) = st.changed() => {}
                    else => return,
                }
            }
        });
        let claimed = claim_when_free(&claimer, &key, &mut keep).await;
        watcher.abort();
        let Some(claim) = claimed? else {
            return Ok(());
        };
        let ran = hold_and_run(&s, &claimer, claim, placed.clone(), stop.clone()).await;
        if matches!(ran, Ok(true)) || *stop.borrow() || !*placed.borrow() {
            return Ok(());
        }
        // Lost, or the loop failed (Felix unreachable, a write refused):
        // claim again after a pause. The VM itself was left as it was.
        tokio::time::sleep(RECLAIM).await;
    }
}

/// Holds `claim` and runs the VM's loop under it. True when the VM is
/// finished here and its claim released.
async fn hold_and_run<H: Hypervisor + 'static>(
    s: &Shared<H>,
    claimer: &Claimer<claim::Felix>,
    claim: Claim,
    placed: watch::Receiver<bool>,
    stop: watch::Receiver<bool>,
) -> Result<bool> {
    let key = claim.key.clone();
    let (state_tx, state_rx) = watch::channel(State::Held);
    let (stop_hold_tx, mut stop_hold_rx) = watch::channel(false);
    let entry =
        observed::Felix::under(&s.client, &s.config.tenant, &s.config.namespace, &claim).await?;
    let mut resource = Resource::new(
        s.plugin.clone(),
        desired_source(&s.client, &s.config),
        s.log.clone(),
        entry,
        s.reporter.clone(),
        claim.clone(),
        state_rx,
    )
    .await?;
    let watch = Watch::open(
        desired_source(&s.client, &s.config),
        Tracker::from(&key, resource.acted_on),
    )
    .await
    .with_context(|| format!("following {key}"))?;
    let holder = claimer_clone(claimer);
    let held = tokio::spawn(async move { holder.hold(claim, &state_tx, &mut stop_hold_rx).await });
    let ran = resource.run(watch, EVERY, placed, stop).await;
    let _ = stop_hold_tx.send(true);
    let (claim, state) = held.await.context("the claim's holder")?;
    let finished = matches!(ran, Ok(true));
    if finished && state == State::Held {
        claimer.release(claim).await?;
    }
    ran.map(|_| finished)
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

/// Runs the plugin on this host until `stop`: claims the host, opens its
/// action log, follows its entry and runs a task per VM placed here.
/// Returns once `stop` is set and every VM's task has ended, or with an
/// error when the host claim is lost or the log is superseded, after
/// stopping every VM's loop (and no VM).
pub async fn run<H: Hypervisor + 'static>(
    client: Arc<Client>,
    config: Config,
    plugin: Arc<VmPlugin<H>>,
    mut stop: watch::Receiver<bool>,
) -> Result<()> {
    let hosts = claimer(&client, &config, "", DRIVER_HOSTS, DRIVER_HOST_EPOCHS);
    let (want, mut wanted) = watch::channel(true);
    let host_key = host_claim_key(&config.host);
    let Some(host) = claim_when_free(&hosts, &host_key, &mut wanted).await? else {
        return Ok(());
    };
    drop(want);
    let stream = actions::Felix::under(&client, &config.tenant, &config.namespace, &host).await?;
    let (log, _open) = ActionLog::open(stream, &host, &config.owner).await?;
    let events = FelixEvents::under(&client, &config.tenant, &config.namespace, &host).await?;
    let shared = Arc::new(Shared {
        client: client.clone(),
        config: config.clone(),
        plugin,
        log: Arc::new(Mutex::new(log)),
        reporter: Arc::new(Reporter {
            host: config.host.clone(),
            events,
        }),
    });

    // The host claim, held for as long as the loop runs.
    let (host_state, mut host_seen) = watch::channel(State::Held);
    let (stop_host, mut stop_host_rx) = watch::channel(false);
    let holder = claimer_clone(&hosts);
    let held = tokio::spawn(async move { holder.hold(host, &host_state, &mut stop_host_rx).await });

    // VMs' loops stop with this, never their VMs.
    let (stop_vms, stop_vms_rx) = watch::channel(false);
    let mut placed: BTreeMap<String, watch::Sender<bool>> = BTreeMap::new();
    let mut tasks = tokio::task::JoinSet::new();
    let mut index = Watch::open(
        desired_source(&client, &config),
        Tracker::new(&wire::host_key(&config.host)),
    )
    .await?;
    let mut listed = BTreeSet::new();
    let ended: Result<()> = loop {
        tokio::select! {
            entry = index.next() => {
                let entry = match entry {
                    Ok(e) => e,
                    // The watch carries on after an error.
                    Err(_) => continue,
                };
                // A list this build cannot read changes nothing.
                let Ok(now) = placed_keys(&entry) else { continue };
                let (claim, unplace) = changes(&listed, &now);
                for key in unplace {
                    if let Some(p) = placed.get(&key) {
                        let _ = p.send(false);
                    }
                }
                for key in claim {
                    // Listed again before its task ended: placed again.
                    if let Some(p) = placed.get(&key)
                        && !p.is_closed()
                    {
                        let _ = p.send(true);
                        continue;
                    }
                    let (tx, rx) = watch::channel(true);
                    placed.insert(key.clone(), tx);
                    tasks.spawn(vm_task(shared.clone(), key, rx, stop_vms_rx.clone()));
                }
                listed = now;
            }
            Some(_) = tasks.join_next() => {
                placed.retain(|_, p| !p.is_closed());
            }
            changed = host_seen.changed() => {
                if changed.is_err() || *host_seen.borrow() == State::Lost {
                    break Err(anyhow::anyhow!("lost the host claim {host_key}"));
                }
            }
            _ = stop.wait_for(|s| *s) => break Ok(()),
        }
    };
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
