#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::io::BufReader;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nl_storage_box::ceph::{Cidr, Encryption, OsdPorts, mock::MockCephCluster};
use serde_json::{Value, json};

use super::*;

fn sample_cluster() -> Cluster {
    Cluster {
        monitors: vec![
            "10.10.0.11:3300".parse().unwrap(),
            "10.10.0.12:3300".parse().unwrap(),
        ],
        osd_cidrs: vec![Cidr::parse_osd("10.10.0.0/24").unwrap()],
        osd_ports: OsdPorts::default(),
        pool: "vms".to_owned(),
        rados_namespace: Some("prod".to_owned()),
        image: "nl-7f3a-v1".to_owned(),
        user: "nl-vms".to_owned(),
        encryption: Encryption::Secure,
    }
}

fn sample_key() -> CephKey {
    CephKey::new(b"AQABsecretKeyValue==".to_vec()).unwrap()
}

#[test]
fn ctl_request_debug_redacts_secret_key() {
    let req = CtlRequest {
        monitors: vec!["10.10.0.11:3300".to_owned()],
        pool: "vms".to_owned(),
        rados_namespace: None,
        image: "nl-7f3a-v1".to_owned(),
        user: "nl-vms".to_owned(),
        conf: "[global]\nms_client_mode = secure\n".to_owned(),
        key: "AQABsuperSecretValue==".to_owned(),
        op: CtlOp::Stat,
    };
    let dbg = format!("{req:?}");
    assert!(!dbg.contains("superSecretValue"), "{dbg}");
    assert!(dbg.contains("<redacted>"), "{dbg}");
}

struct MockSocketTransport {
    mock: MockCephCluster,
    seen_ops: Mutex<Vec<CtlOp>>,
}

impl CtlTransport for MockSocketTransport {
    fn exchange(&self, request_json: &[u8]) -> Result<Vec<u8>, Fail> {
        let (mut client, mut server) = UnixStream::pair().unwrap();
        let req_bytes = request_json.to_vec();
        let mock = self.mock.clone();
        let server_thread = std::thread::spawn(move || {
            let mut line = String::new();
            BufReader::new(&server).read_line(&mut line).unwrap();
            let req: CtlRequest = serde_json::from_str(&line).unwrap();
            assert!(req.conf.contains("ms_client_mode = secure"));
            assert!(req.conf.contains("rbd_blacklist_on_break_lock = true"));
            let cluster = Cluster {
                monitors: req.monitors.iter().map(|m| m.parse().unwrap()).collect(),
                osd_cidrs: vec![Cidr::parse_osd("10.10.0.0/24").unwrap()],
                osd_ports: OsdPorts::default(),
                pool: req.pool,
                rados_namespace: req.rados_namespace,
                image: req.image,
                user: req.user,
                encryption: Encryption::Secure,
            };
            let key = CephKey::new(req.key.into_bytes()).unwrap();
            let reply = match req.op {
                CtlOp::Stat => match mock.stat(&cluster, &key) {
                    Ok(None) => CtlReply::Absent,
                    Ok(Some(i)) => CtlReply::Stat {
                        length: i.length,
                        epoch: i.epoch,
                        snapshots: i.snapshots,
                        lockers: i
                            .lockers
                            .into_iter()
                            .map(|l| CtlLocker {
                                client: l.client,
                                cookie: l.cookie,
                                address: l.address,
                            })
                            .collect(),
                    },
                    Err(e) => fail_to_reply(e),
                },
                CtlOp::Create { length } => match mock.create(&cluster, &key, length) {
                    Ok(l) => CtlReply::Sized { length: l },
                    Err(e) => fail_to_reply(e),
                },
                CtlOp::Resize { length } => match mock.resize(&cluster, &key, length) {
                    Ok(l) => CtlReply::Sized { length: l },
                    Err(e) => fail_to_reply(e),
                },
                CtlOp::Remove { expected_epoch } => {
                    match mock.remove(&cluster, &key, expected_epoch) {
                        Ok(()) => CtlReply::Done,
                        Err(e) => fail_to_reply(e),
                    }
                }
                CtlOp::Fence {
                    epoch,
                    blocklist_ttl_secs,
                } => match mock.fence(&cluster, &key, epoch, blocklist_ttl_secs) {
                    Ok(o) => CtlReply::FencedOk {
                        epoch: o.epoch,
                        blocklisted: o.blocklisted,
                        broke_locks: o.broke_locks,
                    },
                    Err(e) => fail_to_reply(e),
                },
                CtlOp::SnapCreate { name, epoch } => {
                    match mock.snap_create(&cluster, &key, &name, epoch) {
                        Ok(()) => CtlReply::Done,
                        Err(e) => fail_to_reply(e),
                    }
                }
                CtlOp::SnapRollback { name, epoch } => {
                    match mock.snap_rollback(&cluster, &key, &name, epoch) {
                        Ok(()) => CtlReply::Done,
                        Err(e) => fail_to_reply(e),
                    }
                }
                CtlOp::SnapRemove { name, epoch } => {
                    match mock.snap_remove(&cluster, &key, &name, epoch) {
                        Ok(()) => CtlReply::Done,
                        Err(e) => fail_to_reply(e),
                    }
                }
                CtlOp::Clone {
                    snapshot,
                    target_image,
                    epoch,
                } => match mock.clone_image(&cluster, &key, &snapshot, &target_image, epoch) {
                    Ok(()) => CtlReply::Done,
                    Err(e) => fail_to_reply(e),
                },
            };
            let mut out = serde_json::to_vec(&reply).unwrap();
            out.push(b'\n');
            server.write_all(&out).unwrap();
        });
        let parsed: CtlRequest = serde_json::from_slice(&req_bytes).unwrap();
        self.seen_ops.lock().unwrap().push(parsed.op);
        let reply = exchange_unix_json(&mut client, &req_bytes, Duration::from_secs(5))?;
        server_thread.join().unwrap();
        Ok(reply)
    }
}

fn fail_to_reply(fail: Fail) -> CtlReply {
    match fail {
        Fail::Fenced(message) => CtlReply::Error {
            kind: CtlErrorKind::Fenced,
            message,
        },
        Fail::SignIn(message) => CtlReply::Error {
            kind: CtlErrorKind::AuthRefused,
            message,
        },
        Fail::Full => CtlReply::Error {
            kind: CtlErrorKind::NoSpace,
            message: "no space".to_owned(),
        },
        Fail::Away(message) => CtlReply::Error {
            kind: CtlErrorKind::MonitorsUnreachable,
            message,
        },
        Fail::Refused(message) => CtlReply::Error {
            kind: CtlErrorKind::Refused,
            message,
        },
        Fail::Forgot => CtlReply::Error {
            kind: CtlErrorKind::Refused,
            message: "restarted".to_owned(),
        },
    }
}

#[test]
fn socket_rbd_ctl_roundtrips_full_lifecycle_and_fencing_over_unix_socketpair() {
    let mock = MockCephCluster::new();
    let transport = Arc::new(MockSocketTransport {
        mock: mock.clone(),
        seen_ops: Mutex::default(),
    });
    let ctl = SocketRbdCtl::new(transport.clone());
    let cluster = sample_cluster();
    let k = sample_key();

    assert_eq!(ctl.stat(&cluster, &k).unwrap(), None);
    assert_eq!(ctl.create(&cluster, &k, 4096).unwrap(), 4096);
    assert_eq!(ctl.resize(&cluster, &k, 8192).unwrap(), 8192);
    let info = ctl.stat(&cluster, &k).unwrap().unwrap();
    assert_eq!((info.length, info.epoch), (8192, 0));

    // Open at epoch 1 on mock data path so a locker is registered, then fence at epoch 2.
    let f1 = ctl.fence(&cluster, &k, 1, 3600).unwrap();
    assert_eq!((f1.epoch, f1.broke_locks), (1, 0));
    let mut old_holder = mock.open_data(&cluster, &k, 8192, 1).unwrap();
    let f2 = ctl.fence(&cluster, &k, 2, 3600).unwrap();
    assert_eq!((f2.epoch, f2.broke_locks, f2.blocklisted.len()), (2, 1, 1));
    assert!(matches!(
        old_holder.write(0, &[1u8; 512]),
        Err(Fail::Fenced(_))
    ));

    // Stale epoch 1 fence fails with Fail::Fenced over the wire.
    assert!(matches!(
        ctl.fence(&cluster, &k, 1, 3600),
        Err(Fail::Fenced(_))
    ));

    // Snapshot, clone, rollback, remove.
    ctl.snap_create(&cluster, &k, "s1", 2).unwrap();
    ctl.clone_image(&cluster, &k, "s1", "nl-7f3a-clone", 2)
        .unwrap();
    ctl.snap_rollback(&cluster, &k, "s1", 2).unwrap();
    assert!(matches!(
        ctl.remove(&cluster, &k, Some(2)),
        Err(Fail::Refused(_))
    ));

    let mut clone_cluster = cluster.clone();
    clone_cluster.image = "nl-7f3a-clone".to_owned();
    ctl.remove(&clone_cluster, &k, None).unwrap();
    ctl.snap_remove(&cluster, &k, "s1", 2).unwrap();
    ctl.remove(&cluster, &k, Some(2)).unwrap();
    assert_eq!(ctl.stat(&cluster, &k).unwrap(), None);
}

#[test]
fn qmp_client_delivers_secret_rbd_export_live_resize_and_quit_in_memory() {
    let (client_sock, server_sock) = UnixStream::pair().unwrap();
    let cluster = sample_cluster();
    let k = sample_key();

    let server = std::thread::spawn(move || {
        let mut reader = BufReader::new(server_sock.try_clone().unwrap());
        let mut writer = server_sock;
        // Send QMP greeting.
        writer
            .write_all(b"{\"QMP\":{\"version\":{\"qemu\":{\"major\":10}},\"capabilities\":[]}}\n")
            .unwrap();
        let mut commands = Vec::new();
        for _ in 0..6 {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let cmd: Value = serde_json::from_str(&line).unwrap();
            let exec = cmd["execute"].as_str().unwrap().to_owned();
            commands.push(cmd);
            // Emit an async event before one reply to confirm QmpClient skips events.
            if exec == "blockdev-add" {
                writer
                    .write_all(b"{\"event\":\"BLOCK_JOB_READY\",\"data\":{}}\n")
                    .unwrap();
            }
            writer.write_all(b"{\"return\":{}}\n").unwrap();
        }
        commands
    });

    let mut qmp = QmpClient::new(client_sock);
    qmp.handshake().unwrap();
    qmp.configure_rbd_export(&cluster, &k, 1, "v1").unwrap();
    qmp.block_resize(16_384).unwrap();
    qmp.quit().unwrap();

    let commands = server.join().unwrap();
    assert_eq!(commands[0]["execute"], "qmp_capabilities");
    assert_eq!(commands[1]["execute"], "object-add");
    assert_eq!(commands[1]["arguments"]["qom-type"], "secret");
    assert_eq!(commands[1]["arguments"]["id"], "ceph-key");
    assert_eq!(commands[1]["arguments"]["data"], "AQABsecretKeyValue==");

    assert_eq!(commands[2]["execute"], "blockdev-add");
    assert_eq!(commands[2]["arguments"]["driver"], "rbd");
    assert_eq!(commands[2]["arguments"]["pool"], "vms");
    assert_eq!(commands[2]["arguments"]["namespace"], "prod");
    assert_eq!(commands[2]["arguments"]["image"], "nl-7f3a-v1");
    assert_eq!(commands[2]["arguments"]["user"], "nl-vms");
    assert_eq!(commands[2]["arguments"]["key-secret"], "ceph-key");
    assert_eq!(commands[2]["arguments"]["conf"], "/dev/fdset/1");
    assert_eq!(
        commands[2]["arguments"]["auth-client-required"],
        json!(["cephx"])
    );

    assert_eq!(commands[3]["execute"], "block-export-add");
    assert_eq!(commands[3]["arguments"]["type"], "nbd");
    assert_eq!(commands[3]["arguments"]["name"], "v1");

    assert_eq!(commands[4]["execute"], "block_resize");
    assert_eq!(commands[4]["arguments"]["size"], 16_384);

    assert_eq!(commands[5]["execute"], "quit");
}

#[test]
fn qmp_error_classification_and_no_ceph_backend() {
    assert!(matches!(
        classify_qmp_error("rbd: client blacklisted (-ESHUTDOWN)"),
        Fail::Fenced(_)
    ));
    assert!(matches!(
        classify_qmp_error("Permission denied during CephX auth"),
        Fail::SignIn(_)
    ));
    assert_eq!(
        classify_qmp_error("No space left on device (ENOSPC)"),
        Fail::Full
    );
    assert!(matches!(
        classify_qmp_error("Connection timed out to monitor"),
        Fail::Away(_)
    ));
    assert!(matches!(
        classify_qmp_error("image not found"),
        Fail::Refused(_)
    ));

    let err = NoCephBackend
        .stat(&sample_cluster(), &sample_key())
        .unwrap_err();
    assert!(matches!(err, Fail::Refused(m) if m.contains("ADR 0040")));
}
