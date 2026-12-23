//! Taking one VM's step on the host, through the action log: an intent
//! before it, an outcome after it (felixd docs/driver-workloads.md,
//! "Reconciling"). The step's [`ActionKey`] goes to the [`Host`], so a
//! target that already did the step under that key does nothing again, and
//! a step whose outcome was never written is probed by its key when the log
//! opens again ([`recover`]).

use std::future::Future;

use anyhow::Result;
use felixd_driver::actions::{ActionKey, ActionLog, Intent, Log, Verdict};
use nl_vm_qemu::{Step, VmId, VmSpec, Why};

/// What a step on the host came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Done {
    Yes,
    /// It failed, and why, for the outcome's detail.
    Failed(String),
    /// The host cannot tell whether it happened.
    Unknown(String),
}

/// The host's side of each step: storage-local, the pool's launcher, QMP.
/// Every call carries the step's key and the VM claim's epoch, the fencing
/// token its targets compare.
pub trait Host: Send + Sync {
    /// Asks storage-local to open the VM's volumes for desired `version`.
    fn open_disks(
        &self,
        key: &ActionKey,
        vm: &VmId,
        version: u64,
    ) -> impl Future<Output = Done> + Send;
    /// Starts QEMU for `spec` in the pool, with the volumes, taps and seed.
    fn start(&self, key: &ActionKey, spec: &VmSpec) -> impl Future<Output = Done> + Send;
    /// ACPI power-down through QMP.
    fn power_down(&self, key: &ActionKey, vm: &VmId) -> impl Future<Output = Done> + Send;
    /// Kills QEMU through its slot's cgroup.
    fn kill(&self, key: &ActionKey, vm: &VmId) -> impl Future<Output = Done> + Send;
    /// Stops QEMU, closes its volumes and port: another holder has the VM.
    fn drain(&self, key: &ActionKey, vm: &VmId) -> impl Future<Output = Done> + Send;
    /// Whether the step under `key` happened, for an intent the log holds
    /// with no outcome.
    fn probe(&self, key: &ActionKey, intent: &Intent) -> impl Future<Output = Done> + Send;
}

/// The action log as the steps use it, so they are tested without a broker.
pub trait Journal: Send {
    fn intent(&mut self, intent: Intent) -> impl Future<Output = Result<u64>> + Send;
    fn outcome(
        &mut self,
        intent: u64,
        result: Verdict,
        detail: &str,
    ) -> impl Future<Output = Result<u64>> + Send;
}

impl<L: Log> Journal for ActionLog<L> {
    async fn intent(&mut self, intent: Intent) -> Result<u64> {
        ActionLog::intent(self, intent).await
    }

    async fn outcome(&mut self, intent: u64, result: Verdict, detail: &str) -> Result<u64> {
        ActionLog::outcome(self, intent, result, detail).await
    }
}

fn why(w: Why) -> &'static str {
    match w {
        Why::Off => "off",
        Why::Deleted => "deleted",
        Why::NewSpec => "new spec",
        Why::StopTimeout => "did not power down in time",
        Why::StartTimeout => "did not answer in time",
    }
}

fn verdict(done: &Done) -> (Verdict, &str) {
    match done {
        Done::Yes => (Verdict::Done, ""),
        Done::Failed(d) => (Verdict::Failed, d),
        Done::Unknown(d) => (Verdict::Unknown, d),
    }
}

/// Takes `step` for the VM held under claim `resource` at `epoch`, acting
/// on desired `version`: appends its intent, does it on the host with the
/// intent's key, and appends its outcome. Returns what came of it, or
/// `None` for a step with nothing to do on the host ([`Step::Nothing`],
/// [`Step::WaitUntil`], and [`Step::Release`], which is the claim's).
///
/// An error appending is returned as it is: the intent may stand open, and
/// the next attempt with the same intent finds it and reuses its key, so a
/// target that did the step does not do it twice.
pub async fn take(
    log: &mut impl Journal,
    host: &impl Host,
    resource: &str,
    epoch: u64,
    version: u64,
    vm: &VmId,
    step: &Step,
) -> Result<Option<Done>> {
    if matches!(step, Step::Nothing | Step::WaitUntil(_) | Step::Release) {
        return Ok(None);
    }
    let intent = Intent {
        resource: resource.to_owned(),
        epoch,
        desired_version: version,
        step: step.name().to_owned(),
    };
    let at = log.intent(intent.clone()).await?;
    let key = intent.key(at);
    let done = match step {
        Step::OpenDisks { version } => host.open_disks(&key, vm, *version).await,
        Step::Start { spec, .. } => host.start(&key, spec).await,
        Step::PowerDown(_) => host.power_down(&key, vm).await,
        Step::Kill(_) => host.kill(&key, vm).await,
        Step::Drain => host.drain(&key, vm).await,
        Step::Nothing | Step::WaitUntil(_) | Step::Release => Done::Yes,
    };
    let (result, detail) = verdict(&done);
    let detail = match step {
        Step::PowerDown(w) | Step::Kill(w) if detail.is_empty() => why(*w).to_owned(),
        _ => detail.to_owned(),
    };
    log.outcome(at, result, &detail).await?;
    Ok(Some(done))
}

/// Settles the intents the log held open when it was opened: probes each by
/// its key, oldest first, and appends what the host says. Returns how many
/// were found done, failed and unknown.
pub async fn recover(
    log: &mut impl Journal,
    host: &impl Host,
    open: &[(u64, Intent)],
) -> Result<(usize, usize, usize)> {
    let (mut done, mut failed, mut unknown) = (0usize, 0usize, 0usize);
    for (at, intent) in open {
        let probed = host.probe(&intent.key(*at), intent).await;
        let (result, detail) = verdict(&probed);
        let n = match result {
            Verdict::Done => &mut done,
            Verdict::Failed => &mut failed,
            Verdict::Unknown => &mut unknown,
        };
        *n = n.saturating_add(1);
        log.outcome(*at, result, detail).await?;
    }
    Ok((done, failed, unknown))
}

#[cfg(test)]
mod tests;
