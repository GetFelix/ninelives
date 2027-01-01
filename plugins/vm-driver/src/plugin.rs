//! `ninelives:vm-qemu` as a plugin of felixd-driver's reconcile loop
//! (`felixd_driver::reconcile`): the loop holds each VM's claim, settles
//! steps a stopped driver left open, reports the VM's observed entry and
//! takes one step a round; this module says what the VM is, what to report
//! and what to do next, with `nl_vm_qemu::next`'s rules.
//!
//! The host's side of each step (storage-local's volumes, the pool's
//! launcher, QMP) is a [`Hypervisor`], so the rules and their wiring are
//! tested without a host.

use std::future::Future;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use felixd_driver::actions::{ActionKey, Intent, Verdict};
use felixd_driver::claim::State;
use felixd_driver::desired;
use felixd_driver::reconcile::{Next, Plugin};
use nl_driver_host::Reasons;
use nl_vm_qemu::{Claim, History, Qemu, Step, VmId, VmSpec, next};

use crate::copy;
use crate::machine::Machine;
use crate::migration;
use crate::wire;

/// What the host can say of one VM, at one moment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    pub qemu: Qemu,
    /// Crashes in a row, as the host counts them.
    pub crashes: u32,
    /// The desired version its volumes were last opened for, while they are
    /// open still.
    pub disks_open: Option<u64>,
    /// The spec the QEMU there is was started with, if the host knows it.
    pub spec: Option<VmSpec>,
    /// The restarts of the entry it was started from, if the host knows it.
    pub restarted: Option<u64>,
    /// It is a copy's VM and stands still, since the machine has little room
    /// left (0035).
    pub stands: bool,
    /// Its guest powered itself off: QEMU exited 0 with nobody asking (F6).
    pub by_guest: bool,
    /// A write of its guest found no room on the machine, and QEMU holds the
    /// guest still until a try of it goes through.
    pub full: bool,
    /// The desired version whose disks the running QEMU could not be given:
    /// they wait for its next start.
    pub attach_refused: Option<u64>,
    /// Human-readable exit code or signal from the last unexpected QEMU exit
    /// (e.g. `"exit code 1"`, `"signal 9 (SIGKILL)"`), when crashed.
    pub last_exit: Option<String>,
    /// The host's monotonic clock in ms, the one `qemu`'s times are on.
    pub now: u64,
}

/// What the host sees of one resource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sees {
    Vm(VmId, Box<Seen>),
    Copy(copy::Seen),
    Migration(migration::Seen),
}

/// The host's side of a VM's steps. Each step carries the step's key and
/// the claim's epoch, the fencing token storage-local and the pool compare,
/// and answers whether it happened.
pub trait Hypervisor: Send + Sync {
    fn see(&self, vm: &VmId) -> impl Future<Output = Result<Seen>> + Send;
    /// Every VM that has anything on this host: a QEMU, fenced or not, or
    /// open volumes. The host loop stops those no longer listed here.
    fn running(&self) -> impl Future<Output = Result<Vec<VmId>>> + Send;
    /// Opens the VM's volumes, its vars store and each of `spec`'s disks,
    /// at `epoch` for `version`: the fence goes up before anything starts.
    fn open_disks(
        &self,
        spec: &VmSpec,
        version: u64,
        epoch: u64,
        key: &ActionKey,
    ) -> impl Future<Output = Result<Verdict>> + Send;
    fn start(
        &self,
        spec: &VmSpec,
        version: u64,
        epoch: u64,
        key: &ActionKey,
    ) -> impl Future<Output = Result<Verdict>> + Send;
    /// [`Self::start`], given the desired entry `spec` was read from, so a
    /// host that keeps it can tell after a restart which spec its QEMU runs
    /// (#476). A host that keeps nothing just starts.
    fn start_entry(
        &self,
        spec: &VmSpec,
        _entry: &[u8],
        version: u64,
        epoch: u64,
        key: &ActionKey,
    ) -> impl Future<Output = Result<Verdict>> + Send {
        self.start(spec, version, epoch, key)
    }
    /// Starts QEMU with `-incoming defer` on a live-migration target (`#337`),
    /// awaiting the authenticated mTLS stream and epoch-fenced QMP `cont`.
    fn start_incoming_entry(
        &self,
        spec: &VmSpec,
        entry: &[u8],
        version: u64,
        epoch: u64,
        key: &ActionKey,
    ) -> impl Future<Output = Result<Verdict>> + Send {
        self.start_entry(spec, entry, version, epoch, key)
    }
    fn power_down(
        &self,
        vm: &VmId,
        key: &ActionKey,
    ) -> impl Future<Output = Result<Verdict>> + Send;
    fn kill(&self, vm: &VmId, key: &ActionKey) -> impl Future<Output = Result<Verdict>> + Send;
    /// Gives the running guest the disks of `spec` that the spec its QEMU runs
    /// lacks, and counts it as running `entry`, desired `version`. A host that
    /// can't takes it at the VM's next start.
    fn attach(
        &self,
        _spec: &VmSpec,
        _entry: &[u8],
        _version: u64,
        _epoch: u64,
        _key: &ActionKey,
    ) -> impl Future<Output = Result<Verdict>> + Send {
        async { Ok(Verdict::Failed) }
    }
    /// A forced stop: QEMU killed at once, its exit asked for, not a crash.
    /// A host that tells no exits apart kills as for a timeout.
    fn force_off(
        &self,
        vm: &VmId,
        key: &ActionKey,
    ) -> impl Future<Output = Result<Verdict>> + Send {
        self.kill(vm, key)
    }
    fn drain(
        &self,
        vm: &VmId,
        epoch: u64,
        key: &ActionKey,
    ) -> impl Future<Output = Result<Verdict>> + Send;
    /// Whether the step under `key` happened, for an intent the action log
    /// holds with no outcome.
    fn probe(
        &self,
        vm: &VmId,
        intent: &Intent,
        key: &ActionKey,
    ) -> impl Future<Output = Result<Verdict>> + Send;
    /// Why the VM's last step that failed did, once, if the host knows.
    fn why(&self, _vm: &VmId) -> Option<String> {
        None
    }
    /// How far the host is with its part of a copy, by the copy's key. A host
    /// that makes none says nothing.
    fn see_copy(&self, _key: &str) -> copy::Seen {
        copy::Seen::default()
    }
    /// Every copy it knows of.
    fn copies(&self) -> Vec<String> {
        Vec::new()
    }
    /// Lets a copy's VMs go on, and forgets it.
    fn let_go(&self, _key: &str) {}
    /// Takes `step` of a copy. How it went is what is seen next.
    fn copy(
        &self,
        _key: &str,
        _step: &str,
        _ask: &copy::Ask,
    ) -> impl Future<Output = Verdict> + Send {
        async { Verdict::Failed }
    }
    /// How far the host is with its side of a live migration (`vm-qemu.migrate.<vm>.<host>`).
    fn see_migration(&self, _key: &str) -> migration::Seen {
        migration::Seen::default()
    }
    /// Every live migration coordination key this host currently tracks.
    fn migrations(&self) -> Vec<String> {
        Vec::new()
    }
    /// Clears local live migration state and cancels any armed incoming ticket.
    fn forget_migration(&self, _key: &str) {}
    /// Takes one reconcile step for a live migration coordination resource.
    fn migrate_step(
        &self,
        _key: &str,
        _step: &str,
        _ask: &migration::Ask,
        _epoch: u64,
        _action_key: &ActionKey,
    ) -> impl Future<Output = Verdict> + Send {
        async { Verdict::Failed }
    }
    /// Whether `vm` has an active outgoing live migration from this host
    /// (suppresses cold ACPI power-down while RAM transfer is in flight).
    fn has_active_outgoing_migration(&self, _vm: &VmId) -> bool {
        false
    }
}

/// The VM plugin over a host.
pub struct VmPlugin<H> {
    pub host: H,
    /// What VMs may have of the machine.
    pub machine: Machine,
    reasons: Reasons,
}

/// How soon a round that can't read an entry is followed by one that says so.
const SAY_WHY: Duration = Duration::from_millis(100);

impl<H> VmPlugin<H> {
    pub fn new(host: H, machine: Machine) -> Self {
        Self {
            host,
            machine,
            reasons: Reasons::default(),
        }
    }
}

fn vm(resource: &str) -> Result<VmId> {
    wire::vm_of(resource).with_context(|| format!("{resource} is not a VM's key"))
}

fn claim_of(state: &State) -> Claim {
    match state {
        State::Held => Claim::Held,
        State::InDoubt => Claim::InDoubt,
        State::Lost => Claim::Lost,
    }
}

/// The step `nl_vm_qemu::next` gives for `resource`, and what the loop
/// should be told. Pure: the plugin's `next` is this.
pub fn decide(
    resource: &str,
    desired: Option<&desired::Desired>,
    seen: &Seen,
    claim: &State,
    acted_on: u64,
    placed: bool,
) -> (Option<Step>, Next) {
    let Ok(id) = vm(resource) else {
        return (None, Next::Wait);
    };
    // Off the host's index: as deleted, so the VM is stopped here first.
    let wanted = match (placed, desired) {
        (false, _) | (true, Some(desired::Desired::Deleted { .. })) => None,
        (true, None) => return (None, Next::Wait),
        (true, Some(desired::Desired::Set { version, value })) => {
            match wire::vm_desired(&id, *version, value) {
                Ok(d) => Some(d),
                // A spec this build cannot run: leave the VM as it is.
                Err(_) => return (None, Next::Wait),
            }
        }
    };
    let history = History {
        acted: acted_on,
        crashes: seen.crashes,
        disks_open: wanted
            .as_ref()
            .is_some_and(|d| seen.disks_open == Some(d.version)),
        // Off as its guest left it, until an entry newer than any acted on
        // (a start, after placement turned it off for this) asks again.
        guest_off: seen.by_guest && wanted.as_ref().is_some_and(|d| d.version <= acted_on),
        restarted: seen.restarted,
        // Only disks added to the spec its QEMU runs: given to it as it runs.
        attach: match (&seen.spec, &wanted) {
            (Some(running), Some(d)) => {
                seen.attach_refused.is_none_or(|v| v < d.version)
                    && nl_vm_qemu::added_disks(running, &d.spec).is_some()
            }
            _ => false,
        },
    };
    let step = next(
        wanted.as_ref(),
        seen.qemu,
        history,
        claim_of(claim),
        seen.now,
    );
    let told = match &step {
        // As wanted: the loop counts the entry's version as acted on, also
        // when it asked for nothing new.
        Step::Nothing if wanted.is_some() && *claim == State::Held => Next::Settled,
        Step::Nothing => Next::Wait,
        Step::WaitUntil(t) => Next::WaitFor(Duration::from_millis(t.saturating_sub(seen.now))),
        // Deleted while still listed: the index will drop it; until then
        // there is nothing to do, and the claim stays.
        Step::Release if placed => Next::Wait,
        // Stopped, but its volumes are open here still: closed first, as a
        // drain does, or the claim goes while this host holds them.
        Step::Release if seen.disks_open.is_some() => Next::Step(Step::Drain.name().to_owned()),
        Step::Release => Next::Release,
        other => Next::Step(other.name().to_owned()),
    };
    (Some(step), told)
}

impl<H: Hypervisor> VmPlugin<H> {
    async fn take(
        &self,
        id: &VmId,
        step: &str,
        desired: Option<&desired::Desired>,
        version: u64,
        epoch: u64,
        key: &ActionKey,
    ) -> Result<Verdict> {
        match step {
            // Both take the spec of the entry `next` saw, at the intent's
            // version: open-disks for the volumes it names.
            "open-disks" | "start" | "attach" => {
                let (spec, value) = match desired {
                    Some(desired::Desired::Set { version: v, value }) if *v == version => {
                        (wire::vm_desired(id, version, value)?.spec, value)
                    }
                    _ => bail!("{step} with no desired entry at version {version}"),
                };
                if step == "attach" {
                    self.host.attach(&spec, value, version, epoch, key).await
                } else if step == "start" {
                    if wire::vm_migration(value)?.is_some() {
                        self.host
                            .start_incoming_entry(&spec, value, version, epoch, key)
                            .await
                    } else {
                        self.host
                            .start_entry(&spec, value, version, epoch, key)
                            .await
                    }
                } else {
                    self.host.open_disks(&spec, version, epoch, key).await
                }
            }
            "power-down" => self.host.power_down(id, key).await,
            "kill" => self.host.kill(id, key).await,
            "force-off" => self.host.force_off(id, key).await,
            "drain" => self.host.drain(id, epoch, key).await,
            other => bail!("no step {other}"),
        }
    }
}

impl<H: Hypervisor> Plugin for VmPlugin<H> {
    type Seen = Sees;

    async fn see(&self, resource: &str) -> Result<Sees> {
        if copy::is(resource) {
            return Ok(Sees::Copy(self.host.see_copy(resource)));
        }
        if migration::is(resource) {
            return Ok(Sees::Migration(self.host.see_migration(resource)));
        }
        let id = vm(resource)?;
        let seen = self.host.see(&id).await?;
        Ok(Sees::Vm(id, Box::new(seen)))
    }

    fn status(&self, seen: &Sees) -> serde_json::Value {
        match seen {
            Sees::Vm(id, seen) => {
                let here = crate::host::runs_here(seen);
                let status = wire::status_with_crash(
                    seen.qemu,
                    here,
                    seen.stands,
                    seen.full,
                    seen.by_guest,
                    seen.crashes,
                    seen.last_exit.as_deref(),
                );
                self.reasons.with(id.as_str(), status)
            }
            Sees::Copy(seen) => copy::status(seen),
            Sees::Migration(seen) => migration::status(seen),
        }
    }

    fn next(
        &self,
        resource: &str,
        desired: Option<&desired::Desired>,
        seen: &Sees,
        claim: &State,
        acted_on: u64,
        placed: bool,
    ) -> Next {
        match seen {
            Sees::Vm(id, seen) => {
                // While this host is actively live-migrating the VM out to a
                // peer, do not send a cold ACPI power-down when the VM leaves
                // this host's `vms` index: the migration task owns handover
                // teardown (or rollback).
                if !placed && self.host.has_active_outgoing_migration(id) {
                    return Next::Wait;
                }
                let (step, next) = decide(resource, desired, seen, claim, acted_on, placed);
                match (&next, desired) {
                    (Next::Settled | Next::Release, _) => self.reasons.clear(id.as_str()),
                    // The entry isn't one that this build can run. This round has
                    // reported already, so the first time another follows.
                    (Next::Wait, Some(desired::Desired::Set { version, value }))
                        if step.is_none() =>
                    {
                        if let Err(e) = wire::vm_desired(id, *version, value)
                            && self.reasons.say(id.as_str(), "read", &format!("{e:#}"))
                        {
                            return Next::WaitFor(SAY_WHY);
                        }
                    }
                    _ => {}
                }
                next
            }
            Sees::Copy(seen) => copy::decide(desired, seen, claim, placed),
            Sees::Migration(seen) => migration::decide(desired, seen, claim, placed),
        }
    }

    /// Stopping a VM can't be taken back for its guest, so the loop reads
    /// the desired entry again before a power-down or a kill and takes it
    /// only if both reads agree (driver-workloads.md, "When the cache is
    /// behind"). Draining is not: it follows a newer holder's fence, or
    /// closes the volumes of a VM that has stopped.
    fn destructive(&self, step: &str) -> bool {
        matches!(step, "power-down" | "kill")
    }

    async fn act(
        &self,
        resource: &str,
        step: &str,
        desired: Option<&desired::Desired>,
        version: u64,
        epoch: u64,
        key: &ActionKey,
    ) -> Result<Verdict> {
        if copy::is(resource) {
            if step == "let-go" {
                self.host.let_go(resource);
                return Ok(Verdict::Done);
            }
            let Some(desired::Desired::Set { value, .. }) = desired else {
                bail!("{resource}: {step} with no desired entry");
            };
            return Ok(self.host.copy(resource, step, &copy::read(value)?).await);
        }
        if migration::is(resource) {
            if step == "forget-migration" {
                self.host.forget_migration(resource);
                return Ok(Verdict::Done);
            }
            let Some(desired::Desired::Set { value, .. }) = desired else {
                bail!("{resource}: {step} with no desired entry");
            };
            let ask = migration::read(value)?;
            return Ok(self
                .host
                .migrate_step(resource, step, &ask, epoch, key)
                .await);
        }
        let id = vm(resource)?;
        let took = self.take(&id, step, desired, version, epoch, key).await;
        self.reasons
            .took(id.as_str(), step, &took, || self.host.why(&id));
        took
    }

    async fn probe(&self, intent: &Intent, key: &ActionKey) -> Result<Verdict> {
        if copy::is(&intent.resource) || migration::is(&intent.resource) {
            // Its driver ended in the middle, and with it any in-flight step.
            return Ok(Verdict::Failed);
        }
        self.host.probe(&vm(&intent.resource)?, intent, key).await
    }
}

#[cfg(test)]
pub(crate) mod tests;
