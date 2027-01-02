//! Live RAM migration orchestration over QMP + mTLS with claim-epoch fencing (`#337`).
//!
//! Coordinates QEMU's `pause-before-switchover` capability so guest RAM copies
//! while the VM runs, pauses briefly right before final switchover so storage
//! and network lease epochs hand over atomically without split-brain, cancels
//! and resumes cleanly on transport error or target failure without losing the
//! running source VM, and tears down the source only after confirmed target
//! handover.

use std::io::{self, Read as _, Write};
use std::net::SocketAddr;
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail};
use felixd_driver::actions::{ActionKey, Verdict};
use nl_vm_qemu::VmId;
use nl_vm_qemu::qmp::{
    self, Command, MigrateParameters, MigrationInfo, MigrationStatus, RunState, Session,
};

use super::{ExitState, Launcher, QemuHost, Taps, Volumes, connect_within};
use crate::migrate_transport::{
    DATA_CHUNK_LEN, Frame, HANDSHAKE_TIMEOUT, Hello, IncomingTicket, MigrateCredentials,
    TargetOutcome, connect_mtls, read_frame, write_frame,
};
use crate::migration::{self, Ask, Role, State as MigrationState};

/// Default live migration bandwidth cap (256 MiB/s).
pub const DEFAULT_MIGRATE_BANDWIDTH_BYTES: u64 = 256 << 20;
/// Default target maximum switchover downtime (300 ms).
pub const DEFAULT_MIGRATE_DOWNTIME_MS: u64 = 300;
/// Default polling interval for `query-migrate`.
pub const DEFAULT_MIGRATE_POLL: Duration = Duration::from_millis(100);
/// Default convergence timeout before aborting live migration.
pub const DEFAULT_MIGRATE_TIMEOUT: Duration = Duration::from_secs(120);
/// Grace window to drain remaining socket bytes after QEMU reports `completed`.
const POST_COMPLETE_DRAIN_IDLE: Duration = Duration::from_millis(50);

/// Tuning options for an outgoing QEMU live RAM migration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveMigrationOptions {
    pub max_bandwidth_bytes: u64,
    pub downtime_limit_ms: u64,
    pub poll_interval: Duration,
    pub convergence_timeout: Duration,
}

impl Default for LiveMigrationOptions {
    fn default() -> Self {
        Self {
            max_bandwidth_bytes: DEFAULT_MIGRATE_BANDWIDTH_BYTES,
            downtime_limit_ms: DEFAULT_MIGRATE_DOWNTIME_MS,
            poll_interval: DEFAULT_MIGRATE_POLL,
            convergence_timeout: DEFAULT_MIGRATE_TIMEOUT,
        }
    }
}

/// Terminal outcome of an outgoing live migration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MigrationOutcome {
    /// Guest RAM and device state transferred and resumed on target.
    Completed {
        downtime_ms: u64,
        total_ram_bytes: u64,
    },
    /// Migration was cancelled cleanly; source VM remains running.
    Cancelled,
    /// Host claim epoch changed or was fenced before switchover; cancelled safely.
    Fenced,
    /// Transport error, target rejection, or handover failure before target
    /// resumed: migration was cancelled and the source VM remains running.
    RolledBack(String),
}

/// Parameters identifying an inter-node mTLS live migration from source to target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutgoingTarget {
    pub vm: VmId,
    pub from: String,
    pub to: String,
    pub start: u64,
    pub source_epoch: u64,
    pub target_addr: SocketAddr,
}

/// Local tracking entry for one `vm-qemu.migrate.<vm>.<host>` coordination key.
#[derive(Debug, Clone, Default)]
pub(super) struct Migrating {
    pub(super) vm: Option<VmId>,
    pub(super) role: Option<Role>,
    pub(super) seen: migration::Seen,
}

/// Parameters for arming an epoch-fenced incoming live migration on the target host.
pub struct ArmIncoming {
    /// Expected source node identity (verified against peer mTLS certificate SAN).
    pub expected_from: String,
    /// This target node's identity.
    pub local_node: String,
    /// Expected VM start generation from `vm-placement`.
    pub expected_start: u64,
    /// Target claim epoch required before issuing QMP `cont`.
    pub target_epoch: u64,
    /// Minimum acceptable source claim epoch.
    pub min_source_epoch: u64,
    /// Hook executed at `PreSwitchover` to advance/verify storage and network lease epoch.
    pub on_advance_epoch: Arc<dyn Fn() -> Result<u64> + Send + Sync>,
    /// Callback invoked with the final target migration outcome.
    pub on_outcome: Arc<dyn Fn(TargetOutcome) + Send + Sync>,
}

/// Removes `vm` from `QemuHost::migrating` whenever the migration finishes or
/// unwinds, unless `disarm` is called (used when keeping an incoming VM guarded
/// until `cont` completes).
struct MigratingGuard {
    set: Arc<std::sync::Mutex<std::collections::BTreeSet<String>>>,
    vm: String,
    armed: bool,
}

impl MigratingGuard {
    fn new(set: Arc<std::sync::Mutex<std::collections::BTreeSet<String>>>, vm: &VmId) -> Self {
        let name = vm.as_str().to_owned();
        set.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(name.clone());
        Self {
            set,
            vm: name,
            armed: true,
        }
    }
}

impl Drop for MigratingGuard {
    fn drop(&mut self) {
        if self.armed {
            self.set
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&self.vm);
        }
    }
}

impl<L: Launcher, V: Volumes, T: Taps> QemuHost<L, V, T> {
    /// Runs an outgoing live RAM migration over a pre-connected peer stream
    /// (`stream`, e.g. an mTLS-wrapped socket fd) with claim-epoch fencing.
    ///
    /// When QEMU reaches `pre-switchover`, `on_pre_switchover` is invoked so
    /// the caller can flush source disks and fence/open target volumes at the
    /// next epoch before calling `migrate-continue`. If `on_pre_switchover`
    /// returns an error or the VM is fenced, `migrate_cancel` is sent so the
    /// source VM continues running safely.
    pub async fn migrate_outgoing<F>(
        &self,
        id: &VmId,
        expected_epoch: u64,
        stream: OwnedFd,
        opts: LiveMigrationOptions,
        on_pre_switchover: F,
    ) -> Result<MigrationOutcome>
    where
        F: FnOnce() -> Result<()> + Send + 'static,
    {
        if !self.epoch_matches_running(id, expected_epoch) {
            return Ok(MigrationOutcome::Fenced);
        }
        let _guard = MigratingGuard::new(self.migrating.clone(), id);
        let path = self.dir(id).join("qmp.sock");
        let start_path = path.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let mut session = open_qmp(&start_path)?;
            session
                .enable_pause_before_switchover()
                .context("enable pause-before-switchover")?;
            session
                .set_migrate_parameters(&MigrateParameters {
                    max_bandwidth_bytes: Some(opts.max_bandwidth_bytes),
                    downtime_limit_ms: Some(opts.downtime_limit_ms),
                })
                .context("set migrate parameters")?;
            session
                .migrate_to_fd(stream.as_fd())
                .context("start outgoing migrate")?;
            Ok(())
        })
        .await
        .context("live migration start worker panicked")??;

        let started = Instant::now();
        let mut hook = Some(on_pre_switchover);

        loop {
            if !self.epoch_matches_running(id, expected_epoch) {
                let _ = self.migrate_cancel_and_resume(id).await;
                return Ok(MigrationOutcome::Fenced);
            }
            let info = self.migrate_status(id).await?;
            match info.status {
                MigrationStatus::Completed => {
                    return Ok(MigrationOutcome::Completed {
                        downtime_ms: info.downtime_ms.unwrap_or(0),
                        total_ram_bytes: info.total_ram_bytes,
                    });
                }
                MigrationStatus::Cancelled | MigrationStatus::Cancelling => {
                    return Ok(MigrationOutcome::Cancelled);
                }
                MigrationStatus::Failed => {
                    let reason = info
                        .error_desc
                        .unwrap_or_else(|| "unknown QEMU migration error".to_owned());
                    let _ = self.ensure_source_running(id).await;
                    return Ok(MigrationOutcome::RolledBack(format!(
                        "QEMU live migration failed: {reason}"
                    )));
                }
                MigrationStatus::PreSwitchover => {
                    if let Some(callback) = hook.take() {
                        if !self.epoch_matches_running(id, expected_epoch) {
                            let _ = self.migrate_cancel_and_resume(id).await;
                            return Ok(MigrationOutcome::Fenced);
                        }
                        let handoff = tokio::task::spawn_blocking(callback)
                            .await
                            .context("pre-switchover handoff panicked")?;
                        if let Err(err) = handoff {
                            let _ = self.migrate_cancel_and_resume(id).await;
                            return Err(
                                err.context("pre-switchover handoff failed; migration cancelled")
                            );
                        }
                        if !self.epoch_matches_running(id, expected_epoch) {
                            let _ = self.migrate_cancel_and_resume(id).await;
                            return Ok(MigrationOutcome::Fenced);
                        }
                        let cont_path = path.clone();
                        tokio::task::spawn_blocking(move || -> Result<()> {
                            let mut session = open_qmp(&cont_path)?;
                            session
                                .migrate_continue()
                                .context("continue migration past pre-switchover")
                        })
                        .await
                        .context("migrate-continue worker panicked")??;
                    }
                }
                MigrationStatus::None
                | MigrationStatus::Setup
                | MigrationStatus::Active
                | MigrationStatus::Device
                | MigrationStatus::Other(_) => {}
            }
            if started.elapsed() >= opts.convergence_timeout {
                let _ = self.migrate_cancel_and_resume(id).await;
                bail!(
                    "live migration did not converge within {}s",
                    opts.convergence_timeout.as_secs()
                );
            }
            tokio::time::sleep(opts.poll_interval).await;
        }
    }

    /// Runs a full source-side inter-node live migration over authenticated
    /// mTLS 1.3 to `target`, bridging the local QEMU migration socketpair over
    /// the framed mTLS stream and coordinating `pre-switchover` epoch handover.
    ///
    /// - On [`MigrationOutcome::Completed`], the target has already confirmed
    ///   epoch handover and issued QMP `cont`, so the caller may tear down the
    ///   source cleanly via `drain`.
    /// - On [`MigrationOutcome::RolledBack`], [`MigrationOutcome::Cancelled`],
    ///   or [`MigrationOutcome::Fenced`], QMP migration was cancelled cleanly
    ///   and the source VM remains running.
    pub async fn migrate_outgoing_mtls<F>(
        &self,
        target: OutgoingTarget,
        creds: Arc<MigrateCredentials>,
        opts: LiveMigrationOptions,
        on_pre_switchover: F,
    ) -> Result<MigrationOutcome>
    where
        F: FnOnce() -> Result<()> + Send + 'static,
    {
        if !self.epoch_matches_running(&target.vm, target.source_epoch) {
            return Ok(MigrationOutcome::Fenced);
        }
        let _guard = MigratingGuard::new(self.migrating.clone(), &target.vm);
        let qmp_path = self.dir(&target.vm).join("qmp.sock");
        let fenced_map = self.fenced.clone();
        let vm_name = target.vm.as_str().to_owned();
        let is_fenced = move || {
            fenced_map
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&vm_name)
                .copied()
                .unwrap_or(false)
        };
        tokio::task::spawn_blocking(move || {
            drive_outgoing_mtls(
                &qmp_path,
                &target,
                &creds,
                opts,
                is_fenced,
                on_pre_switchover,
            )
        })
        .await
        .context("mTLS live migration worker panicked")?
    }

    /// Attaches a pre-connected migration stream `fd` to a `-incoming defer`
    /// destination QEMU instance via QMP `migrate-incoming`.
    pub async fn migrate_incoming_attach(&self, id: &VmId, stream: OwnedFd) -> Result<()> {
        let path = self.dir(id).join("qmp.sock");
        tokio::task::spawn_blocking(move || {
            let mut session = open_qmp(&path)?;
            session
                .migrate_incoming_fd(stream.as_fd())
                .context("qmp migrate-incoming")
        })
        .await
        .context("incoming migration attach worker panicked")?
    }

    /// Enforces epoch-fencing on a `-incoming defer` target VM and issues QMP
    /// `cont` only if the target claim is not fenced and its epoch matches
    /// `expected_epoch`.
    pub async fn migrate_incoming_cont(&self, id: &VmId, expected_epoch: u64) -> Result<()> {
        if !self.epoch_matches_incoming(id, expected_epoch) {
            bail!(
                "refusing QMP cont for {}: claim fenced or epoch mismatch (expected {expected_epoch})",
                id.as_str()
            );
        }
        let path = self.dir(id).join("qmp.sock");
        tokio::task::spawn_blocking(move || -> Result<()> {
            let mut session = open_qmp(&path)?;
            session
                .execute(Command::Cont)
                .context("qmp cont on incoming target")?;
            let state = session.status().context("qmp query-status after cont")?;
            if state != RunState::Running {
                bail!("target QEMU runstate after cont is {state:?}, expected Running");
            }
            Ok(())
        })
        .await
        .context("incoming cont worker panicked")??;
        self.mark_incoming_running(id);
        Ok(())
    }

    /// Marks an incoming `-incoming defer` VM as actively running once QMP
    /// `cont` has succeeded after confirmed handover.
    pub(super) fn mark_incoming_running(&self, id: &VmId) {
        self.migrating
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(id.as_str());
        if let Some(vm) = Self::lock(&self.vms).get_mut(id.as_str()) {
            vm.incoming = false;
            vm.answered = true;
        }
    }

    /// Registers an epoch-fenced incoming migration ticket for `id` on this
    /// host's [`crate::migrate_transport::IncomingRegistry`].
    pub fn arm_incoming_migration(&self, id: &VmId, arm: ArmIncoming) {
        let fenced_map = self.fenced.clone();
        let vm_name = id.as_str().to_owned();
        let is_fenced: Arc<dyn Fn() -> bool + Send + Sync> = Arc::new(move || {
            fenced_map
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&vm_name)
                .copied()
                .unwrap_or(false)
        });
        let ticket = IncomingTicket {
            vm: id.clone(),
            expected_from: arm.expected_from,
            local_node: arm.local_node,
            expected_start: arm.expected_start,
            target_epoch: arm.target_epoch,
            min_source_epoch: arm.min_source_epoch,
            qmp_path: self.dir(id).join("qmp.sock"),
            is_fenced,
            on_advance_epoch: arm.on_advance_epoch,
            on_outcome: arm.on_outcome,
        };
        self.incoming.register(ticket);
    }

    /// Queries the live migration status of VM `id`.
    pub async fn migrate_status(&self, id: &VmId) -> Result<MigrationInfo> {
        let path = self.dir(id).join("qmp.sock");
        tokio::task::spawn_blocking(move || {
            let mut session = open_qmp(&path)?;
            session.query_migrate().context("qmp query-migrate")
        })
        .await
        .context("query-migrate worker panicked")?
    }

    /// Cancels an active live migration on VM `id`.
    pub async fn migrate_cancel(&self, id: &VmId) -> Result<()> {
        let path = self.dir(id).join("qmp.sock");
        tokio::task::spawn_blocking(move || {
            let mut session = open_qmp(&path)?;
            session.migrate_cancel().context("qmp migrate_cancel")
        })
        .await
        .context("migrate-cancel worker panicked")?
    }

    async fn migrate_cancel_and_resume(&self, id: &VmId) -> Result<()> {
        let path = self.dir(id).join("qmp.sock");
        tokio::task::spawn_blocking(move || -> Result<()> {
            let mut session = open_qmp(&path)?;
            cancel_and_resume_source(&mut session);
            Ok(())
        })
        .await
        .context("migrate-cancel-and-resume worker panicked")?
    }

    async fn ensure_source_running(&self, id: &VmId) -> Result<()> {
        let path = self.dir(id).join("qmp.sock");
        tokio::task::spawn_blocking(move || -> Result<()> {
            let mut session = open_qmp(&path)?;
            resume_if_paused(&mut session);
            Ok(())
        })
        .await
        .context("ensure-source-running worker panicked")?
    }

    fn epoch_matches_running(&self, id: &VmId, expected_epoch: u64) -> bool {
        if self.is_fenced(id) {
            return false;
        }
        Self::lock(&self.vms).get(id.as_str()).is_some_and(|vm| {
            vm.epoch == expected_epoch
                && !vm.incoming
                && vm.stopping.is_none()
                && matches!(vm.exit, ExitState::Waiting(_))
        })
    }

    fn epoch_matches_incoming(&self, id: &VmId, expected_epoch: u64) -> bool {
        if self.is_fenced(id) {
            return false;
        }
        Self::lock(&self.vms).get(id.as_str()).is_some_and(|vm| {
            vm.epoch == expected_epoch
                && vm.incoming
                && vm.stopping.is_none()
                && matches!(vm.exit, ExitState::Waiting(_))
        })
    }

    /// Observed state of one `vm-qemu.migrate.<vm>.<host>` coordination key.
    pub(super) fn migration_seen(&self, key: &str) -> migration::Seen {
        Self::lock(&self.migrations)
            .get(key)
            .map_or_else(migration::Seen::default, |m| m.seen.clone())
    }

    /// Every migration coordination key this host currently tracks.
    pub(super) fn migration_keys(&self) -> Vec<String> {
        Self::lock(&self.migrations).keys().cloned().collect()
    }

    /// Returns `true` while this host is the source of an in-flight outgoing
    /// live migration for `id` (used to suppress cold ACPI power-down when the
    /// VM is temporarily unlisted from the source's `vms` index).
    pub(super) fn has_outgoing_migration(&self, id: &VmId) -> bool {
        Self::lock(&self.migrations).values().any(|m| {
            m.role == Some(Role::Source)
                && m.vm.as_ref() == Some(id)
                && m.seen.active
                && !matches!(m.seen.state, MigrationState::Completed)
        })
    }

    /// Forgets local tracking for migration coordination key `key` and disarms
    /// any pending incoming ticket.
    pub(super) fn migration_forget(&self, key: &str) {
        if let Some(old) = Self::lock(&self.migrations).remove(key)
            && let Some(vm) = old.vm
        {
            self.incoming.cancel(&vm);
        }
    }

    /// Takes one reconcile step for a `vm-qemu.migrate.<vm>.<host>` resource.
    pub(super) async fn migration_take(
        &self,
        key: &str,
        step: &str,
        ask: &Ask,
        epoch: u64,
        action_key: &ActionKey,
    ) -> Verdict {
        match step {
            "migrate-prepare" => {
                // Target side: requires `-incoming defer` QEMU already spawned
                // (or arms the ticket so the mTLS listener can accept as soon
                // as the source connects).
                let vm_epoch = Self::lock(&self.vms)
                    .get(ask.vm.as_str())
                    .filter(|vm| vm.incoming && vm.stopping.is_none())
                    .map(|vm| vm.epoch);
                let Some(target_epoch) = vm_epoch else {
                    // Target VM hasn't spawned `-incoming defer` yet; wait for
                    // the VM reconcile task to open disks & launch QEMU.
                    return Verdict::Failed;
                };
                let mig_map = self.migrations.clone();
                let migrating_set = self.migrating.clone();
                let vms_map = self.vms.clone();
                let mig_key = key.to_owned();
                let vm_id = ask.vm.clone();
                let start = ask.start;
                let on_advance_epoch: Arc<dyn Fn() -> Result<u64> + Send + Sync> =
                    Arc::new(move || Ok(target_epoch.saturating_add(1)));
                let on_outcome: Arc<dyn Fn(TargetOutcome) + Send + Sync> =
                    Arc::new(move |outcome| match outcome {
                        TargetOutcome::Completed { .. } => {
                            migrating_set
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .remove(vm_id.as_str());
                            if let Some(vm) = vms_map
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .get_mut(vm_id.as_str())
                            {
                                vm.incoming = false;
                                vm.answered = true;
                            }
                            mig_map
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .insert(
                                    mig_key.clone(),
                                    Migrating {
                                        vm: Some(vm_id.clone()),
                                        role: Some(Role::Target),
                                        seen: migration::Seen {
                                            state: MigrationState::Completed,
                                            start,
                                            active: false,
                                        },
                                    },
                                );
                        }
                        TargetOutcome::Aborted(why) => {
                            migrating_set
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .remove(vm_id.as_str());
                            mig_map
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .insert(
                                    mig_key.clone(),
                                    Migrating {
                                        vm: Some(vm_id.clone()),
                                        role: Some(Role::Target),
                                        seen: migration::Seen {
                                            state: MigrationState::failed(why),
                                            start,
                                            active: false,
                                        },
                                    },
                                );
                        }
                    });
                self.arm_incoming_migration(
                    &ask.vm,
                    ArmIncoming {
                        expected_from: ask.from.clone(),
                        local_node: ask.to.clone(),
                        expected_start: ask.start,
                        target_epoch,
                        min_source_epoch: 0,
                        on_advance_epoch,
                        on_outcome,
                    },
                );
                Self::lock(&self.migrations).insert(
                    key.to_owned(),
                    Migrating {
                        vm: Some(ask.vm.clone()),
                        role: Some(Role::Target),
                        seen: migration::Seen {
                            state: MigrationState::Ready,
                            start: ask.start,
                            active: true,
                        },
                    },
                );
                Verdict::Done
            }
            "migrate-source" => {
                // Mark source migration active immediately so the VM's reconcile
                // loop suppresses cold ACPI power-down during transfer.
                Self::lock(&self.migrations).insert(
                    key.to_owned(),
                    Migrating {
                        vm: Some(ask.vm.clone()),
                        role: Some(Role::Source),
                        seen: migration::Seen {
                            state: MigrationState::New,
                            start: ask.start,
                            active: true,
                        },
                    },
                );
                let Some(target_addr) = ask.target_addr else {
                    self.record_migration_result(
                        key,
                        ask,
                        MigrationState::failed("target node has no advertised migration address"),
                    );
                    return Verdict::Done;
                };
                let creds = match self.migrate_creds.as_ref().map(|c| c.load()) {
                    Some(Ok(c)) => c,
                    Some(Err(err)) => {
                        self.record_migration_result(
                            key,
                            ask,
                            MigrationState::failed(format!("migration credentials: {err:#}")),
                        );
                        return Verdict::Done;
                    }
                    None => {
                        self.record_migration_result(
                            key,
                            ask,
                            MigrationState::failed("mTLS migration credentials not configured"),
                        );
                        return Verdict::Done;
                    }
                };
                let source_epoch = Self::lock(&self.vms)
                    .get(ask.vm.as_str())
                    .map(|vm| vm.epoch)
                    .unwrap_or(epoch);
                let target = OutgoingTarget {
                    vm: ask.vm.clone(),
                    from: ask.from.clone(),
                    to: ask.to.clone(),
                    start: ask.start,
                    source_epoch,
                    target_addr,
                };
                let outcome = self
                    .migrate_outgoing_mtls(
                        target,
                        creds,
                        LiveMigrationOptions::default(),
                        || Ok(()),
                    )
                    .await;
                match outcome {
                    Ok(MigrationOutcome::Completed { .. }) => {
                        // Target has confirmed handover and resumed guest execution;
                        // tear down source cleanly.
                        let _ = self
                            .drain_after_handover(&ask.vm, source_epoch, action_key)
                            .await;
                        self.record_migration_result(key, ask, MigrationState::Completed);
                    }
                    Ok(MigrationOutcome::RolledBack(why)) => {
                        self.record_migration_result(key, ask, MigrationState::failed(why));
                    }
                    Ok(MigrationOutcome::Cancelled) => {
                        self.record_migration_result(
                            key,
                            ask,
                            MigrationState::failed("migration cancelled"),
                        );
                    }
                    Ok(MigrationOutcome::Fenced) => {
                        self.record_migration_result(
                            key,
                            ask,
                            MigrationState::failed("source claim fenced before switchover"),
                        );
                    }
                    Err(err) => {
                        self.record_migration_result(
                            key,
                            ask,
                            MigrationState::failed(format!("{err:#}")),
                        );
                    }
                }
                Verdict::Done
            }
            _ => Verdict::Failed,
        }
    }

    fn record_migration_result(&self, key: &str, ask: &Ask, state: MigrationState) {
        Self::lock(&self.migrations).insert(
            key.to_owned(),
            Migrating {
                vm: Some(ask.vm.clone()),
                role: Some(ask.role),
                seen: migration::Seen {
                    state,
                    start: ask.start,
                    active: false,
                },
            },
        );
    }

    /// Cleanly tears down the source QEMU, volumes, and taps after confirmed
    /// target handover without counting the exit as a crash.
    async fn drain_after_handover(
        &self,
        id: &VmId,
        epoch: u64,
        key: &ActionKey,
    ) -> Result<Verdict> {
        use crate::plugin::Hypervisor as _;
        if self.closing.load(Ordering::Acquire) {
            return Ok(Verdict::Done);
        }
        self.drain(id, epoch, key).await
    }
}

fn open_qmp(path: &Path) -> Result<Session<UnixStream>> {
    let sock = connect_within(path, qmp::REPLY_LIMIT)?;
    sock.set_read_timeout(Some(qmp::REPLY_LIMIT))
        .context("set qmp read timeout")?;
    sock.set_write_timeout(Some(qmp::REPLY_LIMIT))
        .context("set qmp write timeout")?;
    Session::handshake(sock).context("qmp handshake")
}

/// Issues `migrate_cancel` and resumes the source guest if QEMU paused at
/// `pre-switchover`, so a rolled-back migration leaves the source VM running.
fn cancel_and_resume_source(session: &mut Session<UnixStream>) {
    let _ = session.migrate_cancel();
    resume_if_paused(session);
}

fn resume_if_paused(session: &mut Session<UnixStream>) {
    if let Ok(state) = session.status()
        && matches!(
            state,
            RunState::Paused | RunState::Other(_) // e.g. pre-switchover / finish-migrate
        )
    {
        let _ = session.execute(Command::Cont);
    }
}

/// Drains currently available bytes from a non-blocking `UnixStream` and sends
/// them as `Frame::Data` chunks on `tls`. Returns `Ok(true)` if `driver_end`
/// hit EOF (`Ok(0)`).
fn drain_qemu_to_tls<W: Write>(driver_end: &mut UnixStream, tls: &mut W) -> io::Result<bool> {
    let mut buf = vec![0u8; DATA_CHUNK_LEN];
    loop {
        match driver_end.read(&mut buf) {
            Ok(0) => return Ok(true),
            Ok(n) => {
                let slice = buf.get(..n).unwrap_or_default();
                write_frame(tls, &Frame::Data(slice.to_vec()))?;
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

/// Core synchronous source-side live migration state machine over an
/// authenticated mTLS 1.3 connection to the target node (`#337`).
///
/// 1. Establishes mTLS 1.3 to `target.target_addr`, verifying target node's
///    cluster certificate SAN matches `target.to`.
/// 2. Sends epoch-fenced `Hello` and waits for `Accept` (returning
///    `RolledBack` immediately if rejected, with source untouched).
/// 3. Bridges a local `UnixStream::pair()` (`qemu_end` handed to QEMU via QMP
///    `getfd` + `migrate`) onto framed `Data` messages over mTLS while polling
///    `query-migrate`.
/// 4. On `PreSwitchover`: runs `on_pre_switchover` (flush/close source disks),
///    sends `PreSwitchover`, waits for target `SwitchoverAck` (confirming
///    target epoch fencing & lease advancement), then calls `migrate-continue`.
/// 5. On `Completed`: drains remaining stream bytes, sends `DataEof`, and waits
///    for target `HandoverConfirmed` (confirming target issued QMP `cont`).
/// 6. On ANY network error, target refusal, or fencing loss before handover:
///    cancels QEMU migration, resumes source if paused, and returns
///    `RolledBack` / `Fenced` with the source VM still running cleanly.
pub fn drive_outgoing_mtls<C, F>(
    qmp_path: &Path,
    target: &OutgoingTarget,
    creds: &MigrateCredentials,
    opts: LiveMigrationOptions,
    is_fenced: C,
    on_pre_switchover: F,
) -> Result<MigrationOutcome>
where
    C: Fn() -> bool,
    F: FnOnce() -> Result<()>,
{
    if is_fenced() {
        return Ok(MigrationOutcome::Fenced);
    }
    let mut tls = match connect_mtls(creds, &target.to, target.target_addr, HANDSHAKE_TIMEOUT) {
        Ok(stream) => stream,
        Err(err) => {
            return Ok(MigrationOutcome::RolledBack(format!(
                "mTLS connect to target {} failed: {err:#}",
                target.to
            )));
        }
    };
    let hello = Hello {
        vm: target.vm.as_str().to_owned(),
        from: target.from.clone(),
        to: target.to.clone(),
        start: target.start,
        epoch: target.source_epoch,
    };
    if let Err(err) = write_frame(&mut tls, &Frame::Hello(hello)) {
        return Ok(MigrationOutcome::RolledBack(format!(
            "send migration Hello failed: {err}"
        )));
    }
    match read_frame(&mut tls) {
        Ok(Frame::Accept { .. }) => {}
        Ok(Frame::Reject { reason }) => {
            return Ok(MigrationOutcome::RolledBack(format!(
                "target {} rejected migration: {reason}",
                target.to
            )));
        }
        Ok(other) => {
            return Ok(MigrationOutcome::RolledBack(format!(
                "unexpected migration handshake frame from {}: {other:?}",
                target.to
            )));
        }
        Err(err) => {
            return Ok(MigrationOutcome::RolledBack(format!(
                "migration handshake failed with {}: {err}",
                target.to
            )));
        }
    }

    let (mut driver_end, qemu_end) =
        UnixStream::pair().context("create source migration socketpair")?;
    driver_end
        .set_nonblocking(true)
        .context("set source socketpair nonblocking")?;

    let mut session = open_qmp(qmp_path)?;
    session
        .enable_pause_before_switchover()
        .context("enable pause-before-switchover")?;
    session
        .set_migrate_parameters(&MigrateParameters {
            max_bandwidth_bytes: Some(opts.max_bandwidth_bytes),
            downtime_limit_ms: Some(opts.downtime_limit_ms),
        })
        .context("set migrate parameters")?;
    session
        .migrate_to_fd(qemu_end.as_fd())
        .context("start outgoing migrate")?;
    drop(qemu_end);

    let started = Instant::now();
    let mut hook = Some(on_pre_switchover);
    let mut qemu_eof = false;

    loop {
        if !qemu_eof {
            match drain_qemu_to_tls(&mut driver_end, &mut tls) {
                Ok(eof) => qemu_eof = eof,
                Err(err) => {
                    cancel_and_resume_source(&mut session);
                    return Ok(MigrationOutcome::RolledBack(format!(
                        "mid-migration transport failure: {err}"
                    )));
                }
            }
        }
        if is_fenced() {
            let _ = write_frame(
                &mut tls,
                &Frame::Abort {
                    reason: "source claim fenced".to_owned(),
                },
            );
            cancel_and_resume_source(&mut session);
            return Ok(MigrationOutcome::Fenced);
        }

        let info = session.query_migrate().context("poll query-migrate")?;
        match info.status {
            MigrationStatus::Completed => {
                // Drain any final device-state bytes written by QEMU before signaling EOF.
                let drain_deadline = Instant::now();
                while !qemu_eof && drain_deadline.elapsed() < POST_COMPLETE_DRAIN_IDLE {
                    match drain_qemu_to_tls(&mut driver_end, &mut tls) {
                        Ok(true) => break,
                        Ok(false) => std::thread::sleep(Duration::from_millis(2)),
                        Err(err) => {
                            cancel_and_resume_source(&mut session);
                            return Ok(MigrationOutcome::RolledBack(format!(
                                "transport failure draining final device state: {err}"
                            )));
                        }
                    }
                }
                if let Err(err) = write_frame(&mut tls, &Frame::DataEof) {
                    cancel_and_resume_source(&mut session);
                    return Ok(MigrationOutcome::RolledBack(format!(
                        "failed sending DataEof to target: {err}"
                    )));
                }
                match read_frame(&mut tls) {
                    Ok(Frame::HandoverConfirmed { ok: true, .. }) => {
                        return Ok(MigrationOutcome::Completed {
                            downtime_ms: info.downtime_ms.unwrap_or(0),
                            total_ram_bytes: info.total_ram_bytes,
                        });
                    }
                    Ok(Frame::HandoverConfirmed {
                        ok: false, error, ..
                    }) => {
                        let reason = error
                            .unwrap_or_else(|| "target refused handover before cont".to_owned());
                        cancel_and_resume_source(&mut session);
                        return Ok(MigrationOutcome::RolledBack(reason));
                    }
                    Ok(Frame::Abort { reason }) => {
                        cancel_and_resume_source(&mut session);
                        return Ok(MigrationOutcome::RolledBack(format!(
                            "target aborted handover: {reason}"
                        )));
                    }
                    Ok(other) => {
                        cancel_and_resume_source(&mut session);
                        return Ok(MigrationOutcome::RolledBack(format!(
                            "unexpected handover reply from target: {other:?}"
                        )));
                    }
                    Err(err) => {
                        cancel_and_resume_source(&mut session);
                        return Ok(MigrationOutcome::RolledBack(format!(
                            "lost target connection waiting for handover confirmation: {err}"
                        )));
                    }
                }
            }
            MigrationStatus::Cancelled | MigrationStatus::Cancelling => {
                let _ = write_frame(
                    &mut tls,
                    &Frame::Abort {
                        reason: "QEMU migration cancelled on source".to_owned(),
                    },
                );
                resume_if_paused(&mut session);
                return Ok(MigrationOutcome::Cancelled);
            }
            MigrationStatus::Failed => {
                let reason = info
                    .error_desc
                    .unwrap_or_else(|| "unknown QEMU migration error".to_owned());
                let _ = write_frame(
                    &mut tls,
                    &Frame::Abort {
                        reason: reason.clone(),
                    },
                );
                resume_if_paused(&mut session);
                return Ok(MigrationOutcome::RolledBack(format!(
                    "QEMU live migration failed: {reason}"
                )));
            }
            MigrationStatus::PreSwitchover => {
                if let Some(callback) = hook.take() {
                    if !qemu_eof && let Err(err) = drain_qemu_to_tls(&mut driver_end, &mut tls) {
                        cancel_and_resume_source(&mut session);
                        return Ok(MigrationOutcome::RolledBack(format!(
                            "transport failure before switchover: {err}"
                        )));
                    }
                    if is_fenced() {
                        let _ = write_frame(
                            &mut tls,
                            &Frame::Abort {
                                reason: "source claim fenced at pre-switchover".to_owned(),
                            },
                        );
                        cancel_and_resume_source(&mut session);
                        return Ok(MigrationOutcome::Fenced);
                    }
                    if let Err(err) = callback() {
                        let reason = format!("pre-switchover storage handoff failed: {err:#}");
                        let _ = write_frame(
                            &mut tls,
                            &Frame::Abort {
                                reason: reason.clone(),
                            },
                        );
                        cancel_and_resume_source(&mut session);
                        return Ok(MigrationOutcome::RolledBack(reason));
                    }
                    if let Err(err) = write_frame(
                        &mut tls,
                        &Frame::PreSwitchover {
                            source_epoch: target.source_epoch,
                        },
                    ) {
                        cancel_and_resume_source(&mut session);
                        return Ok(MigrationOutcome::RolledBack(format!(
                            "failed sending PreSwitchover to target: {err}"
                        )));
                    }
                    match read_frame(&mut tls) {
                        Ok(Frame::SwitchoverAck { ok: true, .. }) => {}
                        Ok(Frame::SwitchoverAck {
                            ok: false, error, ..
                        }) => {
                            let reason = error.unwrap_or_else(|| {
                                "target rejected pre-switchover epoch handover".to_owned()
                            });
                            cancel_and_resume_source(&mut session);
                            return Ok(MigrationOutcome::RolledBack(reason));
                        }
                        Ok(Frame::Abort { reason }) => {
                            cancel_and_resume_source(&mut session);
                            return Ok(MigrationOutcome::RolledBack(format!(
                                "target aborted at switchover: {reason}"
                            )));
                        }
                        Ok(other) => {
                            cancel_and_resume_source(&mut session);
                            return Ok(MigrationOutcome::RolledBack(format!(
                                "unexpected frame at switchover: {other:?}"
                            )));
                        }
                        Err(err) => {
                            cancel_and_resume_source(&mut session);
                            return Ok(MigrationOutcome::RolledBack(format!(
                                "lost target connection at pre-switchover: {err}"
                            )));
                        }
                    }
                    if is_fenced() {
                        let _ = write_frame(
                            &mut tls,
                            &Frame::Abort {
                                reason: "source claim fenced after switchover ack".to_owned(),
                            },
                        );
                        cancel_and_resume_source(&mut session);
                        return Ok(MigrationOutcome::Fenced);
                    }
                    session
                        .migrate_continue()
                        .context("continue migration past pre-switchover")?;
                }
            }
            MigrationStatus::None
            | MigrationStatus::Setup
            | MigrationStatus::Active
            | MigrationStatus::Device
            | MigrationStatus::Other(_) => {}
        }

        if started.elapsed() >= opts.convergence_timeout {
            let _ = write_frame(
                &mut tls,
                &Frame::Abort {
                    reason: format!(
                        "live migration did not converge within {}s",
                        opts.convergence_timeout.as_secs()
                    ),
                },
            );
            cancel_and_resume_source(&mut session);
            return Ok(MigrationOutcome::RolledBack(format!(
                "live migration did not converge within {}s",
                opts.convergence_timeout.as_secs()
            )));
        }
        std::thread::sleep(opts.poll_interval);
    }
}

/// Core synchronous QMP state machine for outgoing live migration over a raw
/// pre-connected stream fd.
pub fn drive_outgoing<C, F>(
    qmp_path: &Path,
    stream: OwnedFd,
    opts: LiveMigrationOptions,
    is_fenced: C,
    on_pre_switchover: F,
) -> Result<MigrationOutcome>
where
    C: Fn() -> bool,
    F: FnOnce() -> Result<()>,
{
    if is_fenced() {
        return Ok(MigrationOutcome::Fenced);
    }
    let mut session = open_qmp(qmp_path)?;
    session
        .enable_pause_before_switchover()
        .context("enable pause-before-switchover")?;
    session
        .set_migrate_parameters(&MigrateParameters {
            max_bandwidth_bytes: Some(opts.max_bandwidth_bytes),
            downtime_limit_ms: Some(opts.downtime_limit_ms),
        })
        .context("set migrate parameters")?;
    session
        .migrate_to_fd(stream.as_fd())
        .context("start outgoing migrate")?;

    let started = Instant::now();
    let mut hook = Some(on_pre_switchover);

    loop {
        if is_fenced() {
            cancel_and_resume_source(&mut session);
            return Ok(MigrationOutcome::Fenced);
        }
        let info = session.query_migrate().context("poll query-migrate")?;
        match info.status {
            MigrationStatus::Completed => {
                return Ok(MigrationOutcome::Completed {
                    downtime_ms: info.downtime_ms.unwrap_or(0),
                    total_ram_bytes: info.total_ram_bytes,
                });
            }
            MigrationStatus::Cancelled | MigrationStatus::Cancelling => {
                return Ok(MigrationOutcome::Cancelled);
            }
            MigrationStatus::Failed => {
                let reason = info
                    .error_desc
                    .unwrap_or_else(|| "unknown QEMU migration error".to_owned());
                resume_if_paused(&mut session);
                bail!("QEMU live migration failed: {reason}");
            }
            MigrationStatus::PreSwitchover => {
                if let Some(callback) = hook.take() {
                    if is_fenced() {
                        cancel_and_resume_source(&mut session);
                        return Ok(MigrationOutcome::Fenced);
                    }
                    if let Err(err) = callback() {
                        cancel_and_resume_source(&mut session);
                        return Err(
                            err.context("pre-switchover handoff failed; migration cancelled")
                        );
                    }
                    if is_fenced() {
                        cancel_and_resume_source(&mut session);
                        return Ok(MigrationOutcome::Fenced);
                    }
                    session
                        .migrate_continue()
                        .context("continue migration past pre-switchover")?;
                }
            }
            MigrationStatus::None
            | MigrationStatus::Setup
            | MigrationStatus::Active
            | MigrationStatus::Device
            | MigrationStatus::Other(_) => {}
        }

        if started.elapsed() >= opts.convergence_timeout {
            cancel_and_resume_source(&mut session);
            bail!(
                "live migration did not converge within {}s",
                opts.convergence_timeout.as_secs()
            );
        }
        std::thread::sleep(opts.poll_interval);
    }
}

#[cfg(test)]
mod tests;
