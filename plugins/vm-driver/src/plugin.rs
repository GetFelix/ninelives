//! `ninelives:vm-qemu` as a plugin of felixd-driver's reconcile loop
//! (`felixd_driver::reconcile`): the loop holds each VM's claim, settles
//! steps a stopped driver left open, reports the VM's observed entry and
//! takes one step a round; this module says what the VM is, what to report
//! and what to do next, with `nl_vm_qemu::next`'s rules.
//!
//! The host's side of each step (storage-local's volumes, the pool's
//! launcher, QMP) is a [`Hypervisor`], so the rules and their wiring are
//! tested without a host.

use std::collections::HashMap;
use std::future::Future;
use std::sync::Mutex;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use felixd_driver::actions::{ActionKey, Intent, Verdict};
use felixd_driver::claim::State;
use felixd_driver::desired;
use felixd_driver::reconcile::{Next, Plugin};
use nl_vm_qemu::{Claim, History, Qemu, Step, VmId, VmSpec, next};

use crate::wire;

/// What the host can say of one VM, at one moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seen {
    pub qemu: Qemu,
    /// Crashes in a row, and whether its volumes are open for the desired
    /// version, as the host counts them.
    pub crashes: u32,
    pub disks_open: bool,
    /// The host's monotonic clock in ms, the one `qemu`'s times are on.
    pub now: u64,
}

/// The host's side of a VM's steps. Each step carries the step's key and
/// the claim's epoch, the fencing token storage-local and the pool compare,
/// and answers whether it happened.
pub trait Hypervisor: Send + Sync {
    fn see(&self, vm: &VmId) -> impl Future<Output = Result<Seen>> + Send;
    fn open_disks(
        &self,
        vm: &VmId,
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
    fn power_down(
        &self,
        vm: &VmId,
        key: &ActionKey,
    ) -> impl Future<Output = Result<Verdict>> + Send;
    fn kill(&self, vm: &VmId, key: &ActionKey) -> impl Future<Output = Result<Verdict>> + Send;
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
}

/// The VM plugin over a host.
pub struct VmPlugin<H> {
    pub host: H,
    /// The spec `next` last decided to start at each VM's version, so `act`
    /// starts exactly that, and nothing a later read changed.
    starting: Mutex<HashMap<String, (u64, VmSpec)>>,
}

impl<H> VmPlugin<H> {
    pub fn new(host: H) -> Self {
        Self {
            host,
            starting: Mutex::new(HashMap::new()),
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
/// should be told. Pure: the plugin's `next` is this, plus remembering the
/// spec a start names.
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
        (false, _) | (true, Some(desired::Desired::Deleted)) => None,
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
        disks_open: seen.disks_open,
    };
    let step = next(
        wanted.as_ref(),
        seen.qemu,
        history,
        claim_of(claim),
        seen.now,
    );
    let told = match &step {
        Step::Nothing => Next::Wait,
        Step::WaitUntil(t) => Next::WaitFor(Duration::from_millis(t.saturating_sub(seen.now))),
        // Deleted while still listed: the index will drop it; until then
        // there is nothing to do, and the claim stays.
        Step::Release if placed => Next::Wait,
        Step::Release => Next::Release,
        other => Next::Step(other.name().to_owned()),
    };
    (Some(step), told)
}

impl<H: Hypervisor> Plugin for VmPlugin<H> {
    type Seen = Seen;

    async fn see(&self, resource: &str) -> Result<Seen> {
        self.host.see(&vm(resource)?).await
    }

    fn status(&self, seen: &Seen) -> serde_json::Value {
        wire::status(seen.qemu)
    }

    fn next(
        &self,
        resource: &str,
        desired: Option<&desired::Desired>,
        seen: &Seen,
        claim: &State,
        acted_on: u64,
        placed: bool,
    ) -> Next {
        let (step, told) = decide(resource, desired, seen, claim, acted_on, placed);
        if let Some(Step::Start { version, spec }) = step
            && let Ok(mut s) = self.starting.lock()
        {
            s.insert(resource.to_owned(), (version, spec));
        }
        told
    }

    async fn act(
        &self,
        resource: &str,
        step: &str,
        version: u64,
        epoch: u64,
        key: &ActionKey,
    ) -> Result<Verdict> {
        let id = vm(resource)?;
        match step {
            "open-disks" => self.host.open_disks(&id, version, epoch, key).await,
            "start" => {
                let spec = self
                    .starting
                    .lock()
                    .ok()
                    .and_then(|s| s.get(resource).cloned())
                    .filter(|(v, _)| *v == version)
                    .map(|(_, spec)| spec)
                    .with_context(|| {
                        format!("no spec decided for {resource} at version {version}")
                    })?;
                self.host.start(&spec, version, epoch, key).await
            }
            "power-down" => self.host.power_down(&id, key).await,
            "kill" => self.host.kill(&id, key).await,
            "drain" => self.host.drain(&id, epoch, key).await,
            other => bail!("{resource}: no step {other}"),
        }
    }

    async fn probe(&self, intent: &Intent, key: &ActionKey) -> Result<Verdict> {
        self.host.probe(&vm(&intent.resource)?, intent, key).await
    }
}

#[cfg(test)]
mod tests;
