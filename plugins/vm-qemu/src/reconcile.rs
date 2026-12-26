//! What the VM driver does next for one VM: a pure function of the VM's
//! desired entry, what the driver observes of its QEMU, the claim's state
//! and the clock (felixd docs/driver-workloads.md, "Reconciling" and
//! "Losing the lease on a host"). The loop around it takes the step,
//! keyed and fenced as the action log asks; nothing here does I/O, so
//! every rule is tested on its own.
//!
//! The rules, in the order they apply:
//!
//! 1. A VM whose storage or port refused the driver's epoch (`Fenced`) is
//!    drained, whatever the claim says: a newer holder has it.
//! 2. **Silence never kills a running VM.** With the claim in doubt or
//!    lost, the driver takes no step at all.
//! 3. A desired entry older than the one the driver last acted on, or than
//!    the one QEMU was started for, is a cache behind: no step, so the VM is
//!    never moved backwards.
//! 4. Otherwise the driver moves QEMU toward the desired power state:
//!    starts it once its volumes are open, powers it down through ACPI
//!    and kills it only when it has not gone in [`STOP_GRACE`], restarts
//!    it for another spec, and restarts it after a crash with a growing
//!    wait. A newer entry with the same spec restarts nothing: a controller
//!    may write an entry again as it was. A guest that powered itself off is
//!    no crash, and stays off until an entry newer than any the driver
//!    acted on asks for it.

use crate::spec::VmSpec;

/// How long a guest gets to power down through ACPI before QEMU is killed.
pub const STOP_GRACE_MS: u64 = 120_000;
/// How long a started QEMU may take to answer on its control socket.
pub const START_TIMEOUT_MS: u64 = 60_000;
/// The wait before the first restart after a crash; it doubles with each
/// crash in a row, up to [`MAX_BACKOFF_MS`].
pub const FIRST_BACKOFF_MS: u64 = 10_000;
pub const MAX_BACKOFF_MS: u64 = 300_000;

/// The power state the desired entry asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Power {
    On,
    Off,
}

/// The VM's desired entry, with its cache version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Desired {
    pub version: u64,
    pub power: Power,
    pub spec: VmSpec,
}

/// The claim on the VM, as felixd-driver reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Claim {
    Held,
    InDoubt,
    Lost,
}

/// What the driver sees of the VM's QEMU. Times are the driver's monotonic
/// clock, in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Qemu {
    /// No QEMU for this VM.
    Absent,
    /// Started at `since`, for desired `version`; its control socket has not
    /// answered yet.
    Starting { since: u64, version: u64 },
    /// Answering on its control socket, running desired `version`'s spec.
    Running { version: u64 },
    /// Asked to power down at `since`.
    Stopping { since: u64 },
    /// Exited at `at`: after the driver powered it down, a kill at the end
    /// of that included (`asked`), or by itself. One killed for not
    /// answering ([`Why::StartTimeout`]) was not asked: it counts as a crash,
    /// or it would be started again at once, for ever.
    Exited { at: u64, asked: bool },
    /// Its storage or port refused the driver's epoch: another holder has
    /// the VM.
    Fenced,
}

/// What the driver knows of the VM besides QEMU's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct History {
    /// The highest desired version the driver has acted on (its observed
    /// entry's `observedGeneration`).
    pub acted: u64,
    /// Crashes in a row since the VM last ran for a while.
    pub crashes: u32,
    /// Whether storage-local has passed the VM's volumes, open, for the
    /// desired version.
    pub disks_open: bool,
    /// Its guest powered itself off, and no entry newer than any acted on
    /// asks for it on since: it stays off, as a guest's own stop.
    pub guest_off: bool,
    /// Whether the QEMU there is was started with another spec than the
    /// desired entry's. `false` when the driver cannot tell, so a doubt
    /// restarts nothing.
    pub other_spec: bool,
}

/// The next step for one VM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Nothing to do until something changes.
    Nothing,
    /// Nothing to do before `until` (monotonic ms), then look again.
    WaitUntil(u64),
    /// Ask storage-local for the volumes of desired `version`.
    OpenDisks { version: u64 },
    /// Start QEMU for desired `version`, with this spec.
    Start { version: u64, spec: Box<VmSpec> },
    /// ACPI power-down through QMP, for this reason.
    PowerDown(Why),
    /// Kill QEMU: it did not power down or start in time.
    Kill(Why),
    /// Another holder has the VM: stop QEMU, close its volumes and port,
    /// record the outcome and report `fenced`.
    Drain,
    /// The VM is gone from desired state and stopped: give up its claim.
    Release,
}

/// Why the driver stops or kills a VM, for the action log and `fx why`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// The desired entry asks for it off.
    Off,
    /// The desired entry was deleted. Stopping for this, and releasing the
    /// claim after it, cannot be taken back, so the loop takes these steps
    /// only after a second read finds the entry still gone
    /// (driver-workloads.md, "When the cache is behind").
    Deleted,
    /// Another spec needs a restart.
    NewSpec,
    /// It did not power down in [`STOP_GRACE_MS`].
    StopTimeout,
    /// Its control socket did not answer in [`START_TIMEOUT_MS`].
    StartTimeout,
}

impl Step {
    /// The step's name in its action key (resource, desired version, step,
    /// intent offset).
    pub fn name(&self) -> &'static str {
        match self {
            Self::Nothing | Self::WaitUntil(_) => "none",
            Self::OpenDisks { .. } => "open-disks",
            Self::Start { .. } => "start",
            Self::PowerDown(_) => "power-down",
            Self::Kill(_) => "kill",
            Self::Drain => "drain",
            Self::Release => "release",
        }
    }
}

/// The wait after `crashes` crashes in a row.
pub fn backoff_ms(crashes: u32) -> u64 {
    let doublings = crashes.saturating_sub(1).min(16);
    FIRST_BACKOFF_MS
        .saturating_mul(1u64 << doublings)
        .min(MAX_BACKOFF_MS)
}

/// The next step for one VM. `desired` is `None` once its entry is deleted.
pub fn next(
    desired: Option<&Desired>,
    qemu: Qemu,
    history: History,
    claim: Claim,
    now: u64,
) -> Step {
    if qemu == Qemu::Fenced {
        return Step::Drain;
    }
    if claim != Claim::Held {
        return Step::Nothing;
    }
    let seen = match qemu {
        Qemu::Starting { version, .. } | Qemu::Running { version } => version.max(history.acted),
        _ => history.acted,
    };
    if desired.is_some_and(|d| d.version < seen) {
        return Step::Nothing;
    }
    let off_reason = match desired {
        None => Some(Why::Deleted),
        Some(d) if d.power == Power::Off => Some(Why::Off),
        Some(_) => None,
    };
    match (off_reason, desired, qemu) {
        // Stopping, whatever is wanted next: wait it out, then kill.
        (_, _, Qemu::Stopping { since }) => {
            let deadline = since.saturating_add(STOP_GRACE_MS);
            if now >= deadline {
                Step::Kill(Why::StopTimeout)
            } else {
                Step::WaitUntil(deadline)
            }
        }
        // Not answering yet, so it cannot be asked for anything, whatever
        // is wanted: once it answers it is running, and if it does not, it
        // is killed.
        (_, _, Qemu::Starting { since, .. }) => {
            let deadline = since.saturating_add(START_TIMEOUT_MS);
            if now >= deadline {
                Step::Kill(Why::StartTimeout)
            } else {
                Step::WaitUntil(deadline)
            }
        }
        // Wanted off or gone.
        (Some(why), _, Qemu::Running { .. }) => Step::PowerDown(why),
        (Some(Why::Deleted), _, Qemu::Absent | Qemu::Exited { .. }) => Step::Release,
        (Some(_), _, _) => Step::Nothing,
        // Wanted on.
        (None, Some(d), Qemu::Running { version }) if version < d.version && history.other_spec => {
            Step::PowerDown(Why::NewSpec)
        }
        (None, Some(_), Qemu::Running { .. }) => Step::Nothing,
        // Its guest powered it off: no crash, and not started again for the
        // entry the driver had acted on when it did (F6).
        (None, Some(_), Qemu::Absent | Qemu::Exited { .. }) if history.guest_off => Step::Nothing,
        // A crash: the loop counts it in `history.crashes`; one it has not
        // counted yet waits as the first.
        (None, Some(d), Qemu::Exited { at, asked: false }) => {
            let until = at.saturating_add(backoff_ms(history.crashes.max(1)));
            if now < until {
                Step::WaitUntil(until)
            } else {
                start(d, history)
            }
        }
        (None, Some(d), Qemu::Absent | Qemu::Exited { .. }) => start(d, history),
        // Unreachable: `None` desired is always an off reason, and Fenced
        // returned first; kept total without a panic.
        (None, None, _) | (None, Some(_), Qemu::Fenced) => Step::Nothing,
    }
}

fn start(d: &Desired, history: History) -> Step {
    if history.disks_open {
        Step::Start {
            version: d.version,
            spec: Box::new(d.spec.clone()),
        }
    } else {
        Step::OpenDisks { version: d.version }
    }
}

#[cfg(test)]
mod tests;
