#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::io::IoSliceMut;
use std::mem::MaybeUninit;
use std::net::TcpListener;
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, recvmsg};
use serde_json::{Value, json};

use super::*;
use crate::migrate_transport::{
    CredentialSource, IncomingRegistry, MigrationListener, accept_mtls,
};

const CA_ROOT: &[u8] = include_bytes!("testdata/storage-root.pem");
const OTHER_ROOT: &[u8] = include_bytes!("testdata/other-root.pem");
const NODE_A_CERT: &[u8] = include_bytes!("testdata/node-a.pem");
const NODE_A_KEY: &[u8] = include_bytes!("testdata/node-a.key");
const NODE_B_CERT: &[u8] = include_bytes!("testdata/node-b.pem");
const NODE_B_KEY: &[u8] = include_bytes!("testdata/node-b.key");
const STRANGER_CERT: &[u8] = include_bytes!("testdata/stranger-a.pem");
const STRANGER_KEY: &[u8] = include_bytes!("testdata/stranger-a.key");

fn creds_a() -> Arc<MigrateCredentials> {
    Arc::new(MigrateCredentials::from_pem(NODE_A_CERT, NODE_A_KEY, CA_ROOT).unwrap())
}

fn creds_b() -> Arc<MigrateCredentials> {
    Arc::new(MigrateCredentials::from_pem(NODE_B_CERT, NODE_B_KEY, CA_ROOT).unwrap())
}

fn creds_stranger() -> Arc<MigrateCredentials> {
    Arc::new(MigrateCredentials::from_pem(STRANGER_CERT, STRANGER_KEY, OTHER_ROOT).unwrap())
}

fn temp_dir(tag: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(1);
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("nl-mig-{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Reads one QMP JSON line and any `SCM_RIGHTS` file descriptor passed with it.
fn read_qmp_line(stream: &UnixStream, buf: &mut Vec<u8>) -> Option<(String, Option<OwnedFd>)> {
    let mut received_fd: Option<OwnedFd> = None;
    loop {
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let mut line: Vec<u8> = buf.drain(..=pos).collect();
            line.pop();
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return Some((String::from_utf8(line).unwrap(), received_fd));
        }
        let mut chunk = [0u8; 4096];
        let mut iov = [IoSliceMut::new(&mut chunk)];
        let mut cmsg_space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
        let mut control = RecvAncillaryBuffer::new(&mut cmsg_space);
        let msg = recvmsg(
            stream.as_fd(),
            &mut iov,
            &mut control,
            RecvFlags::CMSG_CLOEXEC,
        )
        .ok()?;
        if msg.bytes == 0 {
            return None;
        }
        for cmsg in control.drain() {
            if let RecvAncillaryMessage::ScmRights(fds) = cmsg {
                for fd in fds {
                    received_fd = Some(fd);
                }
            }
        }
        buf.extend_from_slice(&chunk[..msg.bytes]);
    }
}

/// Mock source QEMU QMP server that accepts multiple short QMP connections,
/// receives the `getfd` socketpair fd, writes simulated guest RAM & final
/// device state bytes into it, tracks `migrate_cancel` / `cont`, and tracks
/// whether the source guest stays running.
struct MockSourceQemu {
    qmp_path: PathBuf,
    commands: Arc<Mutex<Vec<String>>>,
    runstate: Arc<Mutex<String>>,
    stop: Arc<AtomicBool>,
}

impl MockSourceQemu {
    fn spawn(dir: &Path, ram_payload: Vec<u8>, device_payload: Vec<u8>) -> Self {
        let qmp_path = dir.join("source-qmp.sock");
        let listener = UnixListener::bind(&qmp_path).unwrap();
        listener.set_nonblocking(true).unwrap();

        let commands = Arc::new(Mutex::new(Vec::new()));
        let runstate = Arc::new(Mutex::new("running".to_owned()));
        let stop = Arc::new(AtomicBool::new(false));

        let seen = commands.clone();
        let state = runstate.clone();
        let stop_loop = stop.clone();

        thread::spawn(move || {
            let mut mig_fd: Option<UnixStream> = None;
            let mut mig_stage: usize = 0; // 0=none, 1=setup, 2=active, 3=pre-switchover, 4=completed, 5=cancelled
            while !stop_loop.load(Ordering::Acquire) {
                let stream = match listener.accept() {
                    Ok((s, _)) => s,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(_) => break,
                };
                stream.set_nonblocking(false).unwrap();
                let mut writer = stream.try_clone().unwrap();
                let greeting = json!({
                    "QMP": {
                        "version": {"qemu": {"major": 9, "minor": 2, "micro": 0}, "package": ""},
                        "capabilities": []
                    }
                });
                if writeln!(writer, "{greeting}").is_err() || writer.flush().is_err() {
                    continue;
                }
                let mut buf = Vec::new();
                while let Some((line, fd)) = read_qmp_line(&stream, &mut buf) {
                    let req: Value = serde_json::from_str(&line).unwrap();
                    let cmd = req["execute"].as_str().unwrap().to_owned();
                    let id = req.get("id").cloned();
                    seen.lock().unwrap().push(cmd.clone());

                    let ret = match cmd.as_str() {
                        "getfd" => {
                            if let Some(fd) = fd {
                                mig_fd = Some(UnixStream::from(fd));
                            }
                            json!({})
                        }
                        "migrate" => {
                            mig_stage = 1;
                            if let Some(pipe) = mig_fd.as_mut() {
                                let _ = pipe.write_all(&ram_payload);
                                let _ = pipe.flush();
                            }
                            json!({})
                        }
                        "migrate-continue" => {
                            if let Some(mut pipe) = mig_fd.take() {
                                let _ = pipe.write_all(&device_payload);
                                let _ = pipe.flush();
                                // Drop closes QEMU's write end -> EOF for driver.
                            }
                            mig_stage = 4;
                            *state.lock().unwrap() = "postmigrate".to_owned();
                            json!({})
                        }
                        "migrate_cancel" => {
                            mig_fd = None;
                            mig_stage = 5;
                            json!({})
                        }
                        "cont" => {
                            *state.lock().unwrap() = "running".to_owned();
                            json!({})
                        }
                        "query-status" => {
                            let st = state.lock().unwrap().clone();
                            json!({"status": st, "running": st == "running"})
                        }
                        "query-migrate" => {
                            let st = match mig_stage {
                                0 => "none",
                                1 => {
                                    mig_stage = 2;
                                    "setup"
                                }
                                2 => {
                                    mig_stage = 3;
                                    *state.lock().unwrap() = "paused".to_owned();
                                    "active"
                                }
                                3 => "pre-switchover",
                                4 => "completed",
                                _ => "cancelled",
                            };
                            json!({
                                "status": st,
                                "downtime": 18,
                                "ram": {
                                    "total": (ram_payload.len() + device_payload.len()) as u64,
                                    "remaining": if st == "completed" { 0u64 } else { 4096u64 }
                                }
                            })
                        }
                        _ => json!({}),
                    };
                    let mut reply = serde_json::Map::new();
                    reply.insert("return".to_owned(), ret);
                    if let Some(id) = id {
                        reply.insert("id".to_owned(), id);
                    }
                    if writeln!(writer, "{}", Value::Object(reply)).is_err()
                        || writer.flush().is_err()
                    {
                        break;
                    }
                }
            }
        });

        Self {
            qmp_path,
            commands,
            runstate,
            stop,
        }
    }

    fn commands(&self) -> Vec<String> {
        self.commands.lock().unwrap().clone()
    }

    fn runstate(&self) -> String {
        self.runstate.lock().unwrap().clone()
    }
}

impl Drop for MockSourceQemu {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
    }
}

/// Mock `-incoming defer` target QEMU QMP server: receives the incoming fd via
/// `getfd` + `migrate-incoming`, drains all transferred bytes into `received`,
/// transitions `query-migrate` to `completed` once EOF is reached, and switches
/// `query-status` from `inmigrate` to `running` ONLY upon receiving QMP `cont`.
struct MockTargetQemu {
    qmp_path: PathBuf,
    commands: Arc<Mutex<Vec<String>>>,
    received: Arc<Mutex<Vec<u8>>>,
    runstate: Arc<Mutex<String>>,
    stop: Arc<AtomicBool>,
}

impl MockTargetQemu {
    fn spawn(dir: &Path) -> Self {
        let qmp_path = dir.join("target-qmp.sock");
        let listener = UnixListener::bind(&qmp_path).unwrap();
        listener.set_nonblocking(true).unwrap();

        let commands = Arc::new(Mutex::new(Vec::new()));
        let received = Arc::new(Mutex::new(Vec::new()));
        let runstate = Arc::new(Mutex::new("inmigrate".to_owned()));
        let incoming_done = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));

        let seen = commands.clone();
        let recv_buf = received.clone();
        let state = runstate.clone();
        let done_flag = incoming_done.clone();
        let stop_loop = stop.clone();

        thread::spawn(move || {
            let mut pending_fd: Option<UnixStream> = None;
            while !stop_loop.load(Ordering::Acquire) {
                let stream = match listener.accept() {
                    Ok((s, _)) => s,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(_) => break,
                };
                stream.set_nonblocking(false).unwrap();
                let mut writer = stream.try_clone().unwrap();
                let greeting = json!({
                    "QMP": {
                        "version": {"qemu": {"major": 9, "minor": 2, "micro": 0}, "package": ""},
                        "capabilities": []
                    }
                });
                if writeln!(writer, "{greeting}").is_err() || writer.flush().is_err() {
                    continue;
                }
                let mut buf = Vec::new();
                while let Some((line, fd)) = read_qmp_line(&stream, &mut buf) {
                    let req: Value = serde_json::from_str(&line).unwrap();
                    let cmd = req["execute"].as_str().unwrap().to_owned();
                    let id = req.get("id").cloned();
                    seen.lock().unwrap().push(cmd.clone());

                    let ret = match cmd.as_str() {
                        "getfd" => {
                            if let Some(fd) = fd {
                                pending_fd = Some(UnixStream::from(fd));
                            }
                            json!({})
                        }
                        "migrate-incoming" => {
                            if let Some(mut pipe) = pending_fd.take() {
                                let out = recv_buf.clone();
                                let finished = done_flag.clone();
                                thread::spawn(move || {
                                    let mut data = Vec::new();
                                    let _ = pipe.read_to_end(&mut data);
                                    out.lock().unwrap().extend_from_slice(&data);
                                    finished.store(true, Ordering::Release);
                                });
                            }
                            json!({})
                        }
                        "query-migrate" => {
                            let st = if done_flag.load(Ordering::Acquire) {
                                "completed"
                            } else {
                                "active"
                            };
                            json!({"status": st})
                        }
                        "cont" => {
                            *state.lock().unwrap() = "running".to_owned();
                            json!({})
                        }
                        "query-status" => {
                            let st = state.lock().unwrap().clone();
                            json!({"status": st, "running": st == "running"})
                        }
                        _ => json!({}),
                    };
                    let mut reply = serde_json::Map::new();
                    reply.insert("return".to_owned(), ret);
                    if let Some(id) = id {
                        reply.insert("id".to_owned(), id);
                    }
                    if writeln!(writer, "{}", Value::Object(reply)).is_err()
                        || writer.flush().is_err()
                    {
                        break;
                    }
                }
            }
        });

        Self {
            qmp_path,
            commands,
            received,
            runstate,
            stop,
        }
    }

    fn commands(&self) -> Vec<String> {
        self.commands.lock().unwrap().clone()
    }

    fn received(&self) -> Vec<u8> {
        self.received.lock().unwrap().clone()
    }

    fn runstate(&self) -> String {
        self.runstate.lock().unwrap().clone()
    }
}

impl Drop for MockTargetQemu {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
    }
}

fn spawn_fake_qmp(dir: &Path, statuses: Vec<&'static str>) -> (PathBuf, Arc<Mutex<Vec<String>>>) {
    let path = dir.join("qmp.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let commands = Arc::new(Mutex::new(Vec::new()));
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

        let mut buf = Vec::new();
        let mut idx = 0usize;
        while let Some((line, _fd)) = read_qmp_line(&stream, &mut buf) {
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
            } else if cmd == "query-status" {
                json!({"status": "running", "running": true})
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

fn fast_opts() -> LiveMigrationOptions {
    LiveMigrationOptions {
        poll_interval: Duration::from_millis(5),
        convergence_timeout: Duration::from_secs(5),
        ..LiveMigrationOptions::default()
    }
}

#[test]
fn outgoing_live_migration_runs_pre_switchover_hook_and_completes() {
    let dir = temp_dir("ok");
    let (path, cmds) = spawn_fake_qmp(&dir, vec!["setup", "active", "pre-switchover", "completed"]);
    let (a, _b) = UnixStream::pair().unwrap();
    let hook_ran = Arc::new(AtomicBool::new(false));
    let hook_flag = hook_ran.clone();

    let outcome = drive_outgoing(
        &path,
        OwnedFd::from(a),
        fast_opts(),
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
    let dir = temp_dir("fence");
    let (path, cmds) = spawn_fake_qmp(&dir, vec!["active", "pre-switchover"]);
    let (a, _b) = UnixStream::pair().unwrap();
    let fenced = Arc::new(AtomicBool::new(false));
    let fenced_for_check = fenced.clone();
    let fenced_for_hook = fenced.clone();

    let outcome = drive_outgoing(
        &path,
        OwnedFd::from(a),
        fast_opts(),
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

/// (a) End-to-end happy-path pre-copy live migration over real mTLS 1.3 +
/// mock QMP on both source and `-incoming defer` target with strict epoch
/// handover ordering.
#[test]
fn mtls_happy_path_pre_copy_live_migration_and_epoch_handover() {
    let dir = temp_dir("mtls-happy");
    let ram = b"QEMU_RAM_PAGES_PRE_COPY_STREAM_0123456789".to_vec();
    let device = b"FINAL_DIRTY_PAGES_AND_DEVICE_STATE".to_vec();
    let mut expected_stream = ram.clone();
    expected_stream.extend_from_slice(&device);

    let source_qemu = MockSourceQemu::spawn(&dir, ram, device);
    let target_qemu = MockTargetQemu::spawn(&dir);

    let registry = IncomingRegistry::new();
    let events = Arc::new(Mutex::new(Vec::<&'static str>::new()));
    let target_epoch = Arc::new(AtomicU64::new(10));
    let target_outcome: Arc<Mutex<Option<TargetOutcome>>> = Arc::new(Mutex::new(None));

    let events_for_target = events.clone();
    let epoch_for_target = target_epoch.clone();
    let outcome_for_target = target_outcome.clone();
    let target_cmds_ref = target_qemu.commands.clone();

    registry.register(IncomingTicket {
        vm: VmId::new("web-1").unwrap(),
        expected_from: "node-a".to_owned(),
        local_node: "node-b".to_owned(),
        expected_start: 7,
        target_epoch: 10,
        min_source_epoch: 4,
        qmp_path: target_qemu.qmp_path.clone(),
        is_fenced: Arc::new(|| false),
        on_advance_epoch: Arc::new(move || {
            // QMP `cont` MUST NOT have been issued before lease epoch advances!
            assert!(
                !target_cmds_ref.lock().unwrap().contains(&"cont".to_owned()),
                "target issued QMP cont before advancing storage/network lease epoch"
            );
            events_for_target
                .lock()
                .unwrap()
                .push("target-epoch-advanced");
            let next = epoch_for_target.fetch_add(1, Ordering::SeqCst) + 1;
            Ok(next)
        }),
        on_outcome: Arc::new(move |outcome| {
            *outcome_for_target.lock().unwrap() = Some(outcome);
        }),
    });

    let listener = MigrationListener::spawn(
        "127.0.0.1:0".parse().unwrap(),
        CredentialSource::Inline(creds_b()),
        registry,
    )
    .unwrap();

    let events_for_source = events.clone();
    let target = OutgoingTarget {
        vm: VmId::new("web-1").unwrap(),
        from: "node-a".to_owned(),
        to: "node-b".to_owned(),
        start: 7,
        source_epoch: 5,
        target_addr: listener.local_addr(),
    };

    let outcome = drive_outgoing_mtls(
        &source_qemu.qmp_path,
        &target,
        &creds_a(),
        fast_opts(),
        || false,
        move || {
            events_for_source
                .lock()
                .unwrap()
                .push("source-storage-flushed");
            Ok(())
        },
    )
    .unwrap();

    assert_eq!(
        outcome,
        MigrationOutcome::Completed {
            downtime_ms: 18,
            total_ram_bytes: expected_stream.len() as u64,
        }
    );

    // Wait briefly for target callback completion.
    let deadline = Instant::now() + Duration::from_secs(2);
    while target_outcome.lock().unwrap().is_none() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }

    assert_eq!(
        *target_outcome.lock().unwrap(),
        Some(TargetOutcome::Completed { target_epoch: 11 })
    );
    assert_eq!(target_epoch.load(Ordering::SeqCst), 11);
    assert_eq!(target_qemu.received(), expected_stream);
    assert_eq!(target_qemu.runstate(), "running");
    assert_eq!(
        *events.lock().unwrap(),
        vec!["source-storage-flushed", "target-epoch-advanced"]
    );

    let src_cmds = source_qemu.commands();
    assert!(src_cmds.contains(&"migrate-set-capabilities".to_owned()));
    assert!(src_cmds.contains(&"migrate-set-parameters".to_owned()));
    assert!(src_cmds.contains(&"migrate".to_owned()));
    assert!(src_cmds.contains(&"migrate-continue".to_owned()));
    assert!(!src_cmds.contains(&"migrate_cancel".to_owned()));

    let dst_cmds = target_qemu.commands();
    assert!(dst_cmds.contains(&"migrate-incoming".to_owned()));
    assert!(dst_cmds.contains(&"cont".to_owned()));

    listener.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

/// (b) Mid-migration transport failure cleanly rolls back with source still
/// running and target never issuing QMP `cont`.
#[test]
fn mtls_mid_migration_transport_failure_rolls_back_with_source_still_running() {
    let dir = temp_dir("mtls-drop");
    let source_qemu = MockSourceQemu::spawn(&dir, vec![0xAA; 8192], vec![0xBB; 1024]);

    // Stand-in target server that completes mTLS + Accept, reads the first RAM
    // data chunk, and then abruptly drops the TCP connection mid-migration.
    let tcp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = tcp_listener.local_addr().unwrap();
    let server_creds = creds_b();
    let server = thread::spawn(move || {
        let (tcp, _) = tcp_listener.accept().unwrap();
        let (mut tls, peer) = accept_mtls(&server_creds, tcp, HANDSHAKE_TIMEOUT).unwrap();
        assert!(peer.matches("node-a"));
        let Frame::Hello(hello) = read_frame(&mut tls).unwrap() else {
            panic!("expected Hello");
        };
        assert_eq!(hello.vm, "web-1");
        write_frame(&mut tls, &Frame::Accept { target_epoch: 10 }).unwrap();
        // Read first RAM frame or PreSwitchover, then violently sever TCP connection.
        let _ = read_frame(&mut tls);
        drop(tls);
    });

    let target = OutgoingTarget {
        vm: VmId::new("web-1").unwrap(),
        from: "node-a".to_owned(),
        to: "node-b".to_owned(),
        start: 9,
        source_epoch: 5,
        target_addr: addr,
    };

    let outcome = drive_outgoing_mtls(
        &source_qemu.qmp_path,
        &target,
        &creds_a(),
        fast_opts(),
        || false,
        || Ok(()),
    )
    .unwrap();

    server.join().unwrap();
    assert!(
        matches!(outcome, MigrationOutcome::RolledBack(_)),
        "expected RolledBack, got {outcome:?}"
    );
    // Source QEMU MUST have cancelled migration and resumed to `running`!
    let src_cmds = source_qemu.commands();
    assert!(src_cmds.contains(&"migrate_cancel".to_owned()));
    assert!(!src_cmds.contains(&"migrate-continue".to_owned()));
    assert_eq!(source_qemu.runstate(), "running");

    let _ = std::fs::remove_dir_all(&dir);
}

/// (b2) Target epoch-advancement failure at `pre-switchover` aborts target
/// without QMP `cont` and rolls back source cleanly with source still running.
#[test]
fn mtls_target_epoch_handover_failure_aborts_without_cont_and_keeps_source_running() {
    let dir = temp_dir("mtls-epoch-fail");
    let source_qemu = MockSourceQemu::spawn(&dir, b"RAM".to_vec(), b"DEV".to_vec());
    let target_qemu = MockTargetQemu::spawn(&dir);

    let registry = IncomingRegistry::new();
    let target_outcome: Arc<Mutex<Option<TargetOutcome>>> = Arc::new(Mutex::new(None));
    let outcome_ref = target_outcome.clone();

    registry.register(IncomingTicket {
        vm: VmId::new("web-1").unwrap(),
        expected_from: "node-a".to_owned(),
        local_node: "node-b".to_owned(),
        expected_start: 12,
        target_epoch: 20,
        min_source_epoch: 5,
        qmp_path: target_qemu.qmp_path.clone(),
        is_fenced: Arc::new(|| false),
        on_advance_epoch: Arc::new(|| bail!("storage lease fencing error")),
        on_outcome: Arc::new(move |o| {
            *outcome_ref.lock().unwrap() = Some(o);
        }),
    });

    let listener = MigrationListener::spawn(
        "127.0.0.1:0".parse().unwrap(),
        CredentialSource::Inline(creds_b()),
        registry,
    )
    .unwrap();

    let target = OutgoingTarget {
        vm: VmId::new("web-1").unwrap(),
        from: "node-a".to_owned(),
        to: "node-b".to_owned(),
        start: 12,
        source_epoch: 5,
        target_addr: listener.local_addr(),
    };

    let outcome = drive_outgoing_mtls(
        &source_qemu.qmp_path,
        &target,
        &creds_a(),
        fast_opts(),
        || false,
        || Ok(()),
    )
    .unwrap();

    assert!(
        matches!(&outcome, MigrationOutcome::RolledBack(why) if why.contains("storage lease fencing error")),
        "expected RolledBack with storage error, got {outcome:?}"
    );
    assert_eq!(source_qemu.runstate(), "running");
    assert!(
        source_qemu
            .commands()
            .contains(&"migrate_cancel".to_owned())
    );
    assert!(
        !source_qemu
            .commands()
            .contains(&"migrate-continue".to_owned())
    );

    let deadline = Instant::now() + Duration::from_secs(2);
    while target_outcome.lock().unwrap().is_none() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert!(matches!(
        *target_outcome.lock().unwrap(),
        Some(TargetOutcome::Aborted(_))
    ));
    // Target MUST NEVER issue `cont` when epoch handover failed!
    assert!(!target_qemu.commands().contains(&"cont".to_owned()));
    assert_eq!(target_qemu.runstate(), "inmigrate");

    listener.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

/// (c) Unauthorized peer (untrusted CA OR wrong cluster node SAN) and stale
/// epoch / stale start generation are ALL rejected without consuming the armed
/// ticket or issuing QMP `cont`.
#[test]
fn mtls_rejects_unauthorized_peer_and_stale_epoch_without_consuming_ticket() {
    let dir = temp_dir("mtls-reject");
    let source_qemu = MockSourceQemu::spawn(&dir, b"RAM".to_vec(), b"DEV".to_vec());
    let target_qemu = MockTargetQemu::spawn(&dir);

    let registry = IncomingRegistry::new();
    registry.register(IncomingTicket {
        vm: VmId::new("web-1").unwrap(),
        expected_from: "node-a".to_owned(),
        local_node: "node-b".to_owned(),
        expected_start: 42,
        target_epoch: 100,
        min_source_epoch: 10,
        qmp_path: target_qemu.qmp_path.clone(),
        is_fenced: Arc::new(|| false),
        on_advance_epoch: Arc::new(|| Ok(101)),
        on_outcome: Arc::new(|_| {}),
    });

    let listener = MigrationListener::spawn(
        "127.0.0.1:0".parse().unwrap(),
        CredentialSource::Inline(creds_b()),
        registry.clone(),
    )
    .unwrap();
    let addr = listener.local_addr();

    // 1. Untrusted CA (`stranger-a` under `other-root.pem`) fails at TLS 1.3 handshake.
    let bad_ca = OutgoingTarget {
        vm: VmId::new("web-1").unwrap(),
        from: "node-a".to_owned(),
        to: "node-b".to_owned(),
        start: 42,
        source_epoch: 15,
        target_addr: addr,
    };
    let out = drive_outgoing_mtls(
        &source_qemu.qmp_path,
        &bad_ca,
        &creds_stranger(),
        fast_opts(),
        || false,
        || Ok(()),
    )
    .unwrap();
    assert!(matches!(out, MigrationOutcome::RolledBack(ref w) if w.contains("mTLS connect")));
    assert!(registry.contains("web-1"));

    // 2. Valid cluster cert for `node-b` impersonating `node-a` is rejected by SAN check.
    let spoofed = OutgoingTarget {
        vm: VmId::new("web-1").unwrap(),
        from: "node-a".to_owned(),
        to: "node-b".to_owned(),
        start: 42,
        source_epoch: 15,
        target_addr: addr,
    };
    let out = drive_outgoing_mtls(
        &source_qemu.qmp_path,
        &spoofed,
        &creds_b(),
        fast_opts(),
        || false,
        || Ok(()),
    )
    .unwrap();
    assert!(
        matches!(out, MigrationOutcome::RolledBack(ref w) if w.contains("unauthorized peer certificate")),
        "expected unauthorized peer rejection, got {out:?}"
    );
    assert!(registry.contains("web-1"));

    // 3. Authorized `node-a` with stale migration start generation (41 < 42) is rejected.
    let stale_start = OutgoingTarget {
        vm: VmId::new("web-1").unwrap(),
        from: "node-a".to_owned(),
        to: "node-b".to_owned(),
        start: 41,
        source_epoch: 15,
        target_addr: addr,
    };
    let out = drive_outgoing_mtls(
        &source_qemu.qmp_path,
        &stale_start,
        &creds_a(),
        fast_opts(),
        || false,
        || Ok(()),
    )
    .unwrap();
    assert!(
        matches!(out, MigrationOutcome::RolledBack(ref w) if w.contains("stale migration start")),
        "expected stale start rejection, got {out:?}"
    );
    assert!(registry.contains("web-1"));

    // 4. Authorized `node-a` with stale source epoch (9 < min 10) is rejected.
    let stale_epoch = OutgoingTarget {
        vm: VmId::new("web-1").unwrap(),
        from: "node-a".to_owned(),
        to: "node-b".to_owned(),
        start: 42,
        source_epoch: 9,
        target_addr: addr,
    };
    let out = drive_outgoing_mtls(
        &source_qemu.qmp_path,
        &stale_epoch,
        &creds_a(),
        fast_opts(),
        || false,
        || Ok(()),
    )
    .unwrap();
    assert!(
        matches!(out, MigrationOutcome::RolledBack(ref w) if w.contains("stale source epoch")),
        "expected stale source epoch rejection, got {out:?}"
    );
    assert!(registry.contains("web-1"));

    // Target QEMU never received `migrate-incoming` or `cont` during any rejected attempt!
    assert!(target_qemu.commands().is_empty());
    assert_eq!(target_qemu.runstate(), "inmigrate");

    // 5. Finally, the legitimate `node-a` with valid start=42 and epoch=15 succeeds!
    let valid = OutgoingTarget {
        vm: VmId::new("web-1").unwrap(),
        from: "node-a".to_owned(),
        to: "node-b".to_owned(),
        start: 42,
        source_epoch: 15,
        target_addr: addr,
    };
    let out = drive_outgoing_mtls(
        &source_qemu.qmp_path,
        &valid,
        &creds_a(),
        fast_opts(),
        || false,
        || Ok(()),
    )
    .unwrap();
    assert!(matches!(out, MigrationOutcome::Completed { .. }));
    assert_eq!(target_qemu.runstate(), "running");

    listener.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

/// (c2) Target fenced right before QMP `cont` refuses to resume the guest,
/// preventing split-brain.
#[test]
fn mtls_target_fenced_immediately_before_cont_refuses_resume() {
    let dir = temp_dir("mtls-fence-cont");
    let source_qemu = MockSourceQemu::spawn(&dir, b"RAM".to_vec(), b"DEV".to_vec());
    let target_qemu = MockTargetQemu::spawn(&dir);

    let registry = IncomingRegistry::new();
    let target_fenced = Arc::new(AtomicBool::new(false));
    let fence_check = target_fenced.clone();
    let fence_flip = target_fenced.clone();

    registry.register(IncomingTicket {
        vm: VmId::new("web-1").unwrap(),
        expected_from: "node-a".to_owned(),
        local_node: "node-b".to_owned(),
        expected_start: 19,
        target_epoch: 30,
        min_source_epoch: 5,
        qmp_path: target_qemu.qmp_path.clone(),
        is_fenced: Arc::new(move || fence_check.load(Ordering::Acquire)),
        on_advance_epoch: Arc::new(move || {
            // Simulate losing target lease right after pre-switchover ack,
            // before final QMP `cont`.
            let flip = fence_flip.clone();
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(10));
                flip.store(true, Ordering::Release);
            });
            Ok(31)
        }),
        on_outcome: Arc::new(|_| {}),
    });

    let listener = MigrationListener::spawn(
        "127.0.0.1:0".parse().unwrap(),
        CredentialSource::Inline(creds_b()),
        registry,
    )
    .unwrap();

    // Give the fencing timer time to trip before `DataEof` completes.
    let target = OutgoingTarget {
        vm: VmId::new("web-1").unwrap(),
        from: "node-a".to_owned(),
        to: "node-b".to_owned(),
        start: 19,
        source_epoch: 5,
        target_addr: listener.local_addr(),
    };
    let out = drive_outgoing_mtls(
        &source_qemu.qmp_path,
        &target,
        &creds_a(),
        LiveMigrationOptions {
            poll_interval: Duration::from_millis(25),
            ..fast_opts()
        },
        || false,
        || Ok(()),
    )
    .unwrap();

    assert!(
        matches!(out, MigrationOutcome::RolledBack(ref w) if w.contains("fenced")),
        "expected target fencing refusal, got {out:?}"
    );
    assert!(!target_qemu.commands().contains(&"cont".to_owned()));
    assert_eq!(target_qemu.runstate(), "inmigrate");

    listener.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}
