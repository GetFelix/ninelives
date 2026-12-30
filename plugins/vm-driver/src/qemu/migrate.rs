//! Live RAM migration orchestration over QMP with claim-epoch fencing.
//!
//! Coordinates QEMU's `pause-before-switchover` capability so guest RAM copies
//! while the VM runs, pauses briefly right before final switchover so storage
//! epochs hand over atomically without split-brain, and cancels cleanly if the
//! claim epoch is fenced or storage handoff fails.

use std::os::fd::{AsFd as _, OwnedFd};
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail};
use nl_vm_qemu::VmId;
use nl_vm_qemu::qmp::{self, MigrateParameters, MigrationInfo, MigrationStatus, Session};

use super::{ExitState, Launcher, QemuHost, Taps, Volumes, connect_within};

/// Default live migration bandwidth cap (256 MiB/s).
pub const DEFAULT_MIGRATE_BANDWIDTH_BYTES: u64 = 256 << 20;
/// Default target maximum switchover downtime (300 ms).
pub const DEFAULT_MIGRATE_DOWNTIME_MS: u64 = 300;
/// Default polling interval for `query-migrate`.
pub const DEFAULT_MIGRATE_POLL: Duration = Duration::from_millis(100);
/// Default convergence timeout before aborting live migration.
pub const DEFAULT_MIGRATE_TIMEOUT: Duration = Duration::from_secs(120);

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
                let _ = self.migrate_cancel(id).await;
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
                    bail!("QEMU live migration failed: {reason}");
                }
                MigrationStatus::PreSwitchover => {
                    if let Some(callback) = hook.take() {
                        if !self.epoch_matches_running(id, expected_epoch) {
                            let _ = self.migrate_cancel(id).await;
                            return Ok(MigrationOutcome::Fenced);
                        }
                        let handoff = tokio::task::spawn_blocking(callback)
                            .await
                            .context("pre-switchover handoff panicked")?;
                        if let Err(err) = handoff {
                            let _ = self.migrate_cancel(id).await;
                            return Err(
                                err.context("pre-switchover handoff failed; migration cancelled")
                            );
                        }
                        if !self.epoch_matches_running(id, expected_epoch) {
                            let _ = self.migrate_cancel(id).await;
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
                let _ = self.migrate_cancel(id).await;
                bail!(
                    "live migration did not converge within {}s",
                    opts.convergence_timeout.as_secs()
                );
            }
            tokio::time::sleep(opts.poll_interval).await;
        }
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

    fn epoch_matches_running(&self, id: &VmId, expected_epoch: u64) -> bool {
        if self.is_fenced(id) {
            return false;
        }
        Self::lock(&self.vms).get(id.as_str()).is_some_and(|vm| {
            vm.epoch == expected_epoch
                && vm.stopping.is_none()
                && matches!(vm.exit, ExitState::Waiting(_))
        })
    }
}

fn open_qmp(path: &Path) -> Result<Session<std::os::unix::net::UnixStream>> {
    let sock = connect_within(path, qmp::REPLY_LIMIT)?;
    sock.set_read_timeout(Some(qmp::REPLY_LIMIT))
        .context("set qmp read timeout")?;
    sock.set_write_timeout(Some(qmp::REPLY_LIMIT))
        .context("set qmp write timeout")?;
    Session::handshake(sock).context("qmp handshake")
}

/// Core synchronous QMP state machine for outgoing live migration.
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
            let _ = session.migrate_cancel();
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
                bail!("QEMU live migration failed: {reason}");
            }
            MigrationStatus::PreSwitchover => {
                if let Some(callback) = hook.take() {
                    if is_fenced() {
                        let _ = session.migrate_cancel();
                        return Ok(MigrationOutcome::Fenced);
                    }
                    if let Err(err) = callback() {
                        let _ = session.migrate_cancel();
                        return Err(
                            err.context("pre-switchover handoff failed; migration cancelled")
                        );
                    }
                    if is_fenced() {
                        let _ = session.migrate_cancel();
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
            let _ = session.migrate_cancel();
            bail!(
                "live migration did not converge within {}s",
                opts.convergence_timeout.as_secs()
            );
        }
        std::thread::sleep(opts.poll_interval);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use std::io::{BufRead as _, BufReader, Write as _};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;

    use serde_json::{Value, json};

    use super::*;

    fn spawn_fake_qmp(
        dir: &Path,
        statuses: Vec<&'static str>,
    ) -> (std::path::PathBuf, Arc<std::sync::Mutex<Vec<String>>>) {
        let path = dir.join("qmp.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let commands = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = commands.clone();

        thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let greeting = json!({
                "QMP": {
                    "version": {"qemu": {"major": 9, "minor": 2, "micro": 0}, "package": ""},
                    "capabilities": []
                }
            });
            writeln!(stream, "{greeting}").unwrap();
            stream.flush().unwrap();

            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut idx = 0usize;
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line).unwrap_or(0);
                if n == 0 {
                    break;
                }
                let req: Value = serde_json::from_str(&line).unwrap();
                let cmd = req["execute"].as_str().unwrap().to_owned();
                let id = req.get("id").cloned();
                seen.lock().unwrap().push(cmd.clone());

                let ret = if cmd == "query-migrate" {
                    let st = statuses
                        .get(idx)
                        .copied()
                        .unwrap_or_else(|| statuses.last().copied().unwrap_or("completed"));
                    idx = idx.saturating_add(1);
                    json!({
                        "status": st,
                        "downtime": 42,
                        "ram": {"total": 1_073_741_824u64, "remaining": 0u64}
                    })
                } else {
                    json!({})
                };
                let mut reply = serde_json::Map::new();
                reply.insert("return".to_owned(), ret);
                if let Some(id) = id {
                    reply.insert("id".to_owned(), id);
                }
                writeln!(stream, "{}", Value::Object(reply)).unwrap();
                stream.flush().unwrap();
            }
        });

        (path, commands)
    }

    #[test]
    fn outgoing_live_migration_runs_pre_switchover_hook_and_completes() {
        let dir = std::env::temp_dir().join(format!("nl-mig-ok-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let (path, cmds) =
            spawn_fake_qmp(&dir, vec!["setup", "active", "pre-switchover", "completed"]);
        let (a, _b) = UnixStream::pair().unwrap();
        let hook_ran = Arc::new(AtomicBool::new(false));
        let hook_flag = hook_ran.clone();

        let opts = LiveMigrationOptions {
            poll_interval: Duration::from_millis(5),
            convergence_timeout: Duration::from_secs(5),
            ..LiveMigrationOptions::default()
        };
        let outcome = drive_outgoing(
            &path,
            OwnedFd::from(a),
            opts,
            || false,
            move || {
                hook_flag.store(true, Ordering::SeqCst);
                Ok(())
            },
        )
        .unwrap();

        assert_eq!(
            outcome,
            MigrationOutcome::Completed {
                downtime_ms: 42,
                total_ram_bytes: 1_073_741_824,
            }
        );
        assert!(hook_ran.load(Ordering::SeqCst));
        let seen = cmds.lock().unwrap().clone();
        assert!(seen.contains(&"migrate-set-capabilities".to_owned()));
        assert!(seen.contains(&"migrate-set-parameters".to_owned()));
        assert!(seen.contains(&"getfd".to_owned()));
        assert!(seen.contains(&"migrate".to_owned()));
        assert!(seen.contains(&"migrate-continue".to_owned()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fenced_epoch_before_switchover_cancels_migration_cleanly() {
        let dir = std::env::temp_dir().join(format!("nl-mig-fence-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let (path, cmds) = spawn_fake_qmp(&dir, vec!["active", "pre-switchover"]);
        let (a, _b) = UnixStream::pair().unwrap();
        let fenced = Arc::new(AtomicBool::new(false));
        let fenced_for_check = fenced.clone();
        let fenced_for_hook = fenced.clone();

        let opts = LiveMigrationOptions {
            poll_interval: Duration::from_millis(5),
            convergence_timeout: Duration::from_secs(5),
            ..LiveMigrationOptions::default()
        };
        let outcome = drive_outgoing(
            &path,
            OwnedFd::from(a),
            opts,
            move || fenced_for_check.load(Ordering::SeqCst),
            move || {
                // Simulate epoch loss during storage handoff before switchover commit.
                fenced_for_hook.store(true, Ordering::SeqCst);
                Ok(())
            },
        )
        .unwrap();

        assert_eq!(outcome, MigrationOutcome::Fenced);
        let seen = cmds.lock().unwrap().clone();
        assert!(seen.contains(&"migrate_cancel".to_owned()));
        assert!(!seen.contains(&"migrate-continue".to_owned()));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
