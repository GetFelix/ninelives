#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use nl_storage_replicated::nbd::{self, Disk as _};

use super::mock::MockCephCluster;
use super::*;
use crate::held::Held;

fn sample_cluster() -> Cluster {
    Cluster {
        monitors: vec![
            "10.10.0.12:3300".parse().unwrap(),
            "10.10.0.11:3300".parse().unwrap(),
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

fn key(secret: &str) -> CephKey {
    CephKey::new(secret.as_bytes().to_vec()).unwrap()
}

#[test]
fn egress_policy_matches_adr_0040_rules() {
    let cluster = sample_cluster();
    let policy = cluster.validate().unwrap();
    // Monitors are sorted canonically.
    assert_eq!(
        policy.monitors,
        vec![
            "10.10.0.11:3300".parse::<SocketAddr>().unwrap(),
            "10.10.0.12:3300".parse::<SocketAddr>().unwrap(),
        ]
    );

    // Allowed: configured monitors on 3300, and OSD subnet on 6800..=7300.
    assert!(policy.allows_tcp_connect("10.10.0.11:3300".parse().unwrap()));
    assert!(policy.allows_tcp_connect("10.10.0.12:3300".parse().unwrap()));
    assert!(policy.allows_tcp_connect("10.10.0.42:6800".parse().unwrap()));
    assert!(policy.allows_tcp_connect("10.10.0.99:7300".parse().unwrap()));
    // IPv4-mapped IPv6 to an allowed monitor canonicalizes to IPv4 and passes.
    let mapped_mon = SocketAddr::new(
        IpAddr::V6(Ipv4Addr::new(10, 10, 0, 11).to_ipv6_mapped()),
        3300,
    );
    assert!(policy.allows_tcp_connect(mapped_mon));

    // Denied: loopback, IPv4-mapped loopback, cluster ports, non-CIDR IPs,
    // out-of-range OSD ports, link-local, multicast, non-monitor 3300.
    let denied = [
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3300),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 6800),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 3300),
        SocketAddr::new(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()), 3300),
        "10.10.0.11:5000".parse().unwrap(),
        "10.10.0.11:6789".parse().unwrap(),
        "10.10.0.42:6799".parse().unwrap(),
        "10.10.0.42:7301".parse().unwrap(),
        "10.10.0.42:3300".parse().unwrap(),
        "10.20.0.5:6800".parse().unwrap(),
        "169.254.1.1:6800".parse().unwrap(),
        "224.0.0.1:6800".parse().unwrap(),
        "0.0.0.0:6800".parse().unwrap(),
    ];
    for dst in denied {
        assert!(!policy.allows_tcp_connect(dst), "must deny {dst}");
    }
}

#[test]
fn guest_subnet_overlap_is_refused() {
    let mock = Arc::new(MockCephCluster::new());
    let guest_net = Cidr::parse_any("10.10.0.0/25").unwrap();
    let client = CephClient::new(mock.clone(), mock).with_guest_subnets(vec![guest_net]);
    let err = client
        .stat(&sample_cluster(), &key("AQABsecret=="))
        .unwrap_err();
    assert!(
        matches!(&err, Fail::Refused(msg) if msg.contains("osd_cidr_denied")),
        "{err:?}"
    );
}

#[test]
fn secret_redaction_and_in_memory_config_rendering() {
    let k = key("AQABsuperSecretKey==\n");
    assert_eq!(k.as_str().unwrap(), "AQABsuperSecretKey==");
    let dbg = format!("{k:?}");
    assert!(!dbg.contains("superSecretKey"), "{dbg}");
    assert!(dbg.contains("redacted"), "{dbg}");

    // Reject empty or control/quote-bearing secrets.
    assert!(matches!(
        CephKey::new(b"   \n".to_vec()),
        Err(Fail::SignIn(_))
    ));
    assert!(matches!(
        CephKey::new(b"bad\nkey".to_vec()),
        Err(Fail::SignIn(_))
    ));
    assert!(matches!(
        CephKey::new(b"bad\"key".to_vec()),
        Err(Fail::SignIn(_))
    ));

    // Minimal in-memory ceph.conf matches ADR 0040 and contains no disk paths.
    let mut cluster = sample_cluster();
    let conf = cluster.render_conf();
    assert!(conf.contains("ms_client_mode = secure"));
    assert!(conf.contains("ms_bind_msgr1 = false"));
    assert!(conf.contains("ms_bind_msgr2 = true"));
    assert!(conf.contains("rbd_default_features = 5"));
    assert!(conf.contains("rbd_blacklist_on_break_lock = true"));
    assert!(conf.contains("rbd_cache = false"));
    assert!(!conf.contains("/etc/ceph"));
    assert!(!conf.contains("key"));

    cluster.encryption = Encryption::Crc;
    assert!(cluster.render_conf().contains("ms_client_mode = crc"));

    // Fixed qsd argv has zero secrets, pools, or addresses.
    assert_eq!(
        QSD_ARGV,
        &[
            "--chardev",
            "socket,id=qmp,fd=3",
            "--monitor",
            "chardev=qmp"
        ]
    );
}

#[test]
fn full_lifecycle_create_stat_resize_io_delete() {
    let mock = Arc::new(MockCephCluster::new());
    let client = CephClient::new(mock.clone(), mock.clone());
    let cluster = sample_cluster();
    let k = key("AQABtest==");

    assert_eq!(client.stat(&cluster, &k).unwrap(), None);
    assert_eq!(client.create(&cluster, &k, 4096).unwrap(), 4096);
    // Idempotent create on same size.
    assert_eq!(client.create(&cluster, &k, 4096).unwrap(), 4096);
    // Creating larger when smaller exists is refused.
    assert!(matches!(
        client.create(&cluster, &k, 8192),
        Err(Fail::Refused(_))
    ));

    let info = client.stat(&cluster, &k).unwrap().unwrap();
    assert_eq!(info.length, 4096);
    assert_eq!(info.epoch, 0);

    // Grow image to 8192; shrinking is a no-op returning current size.
    assert_eq!(client.resize(&cluster, &k, 8192).unwrap(), 8192);
    assert_eq!(client.resize(&cluster, &k, 4096).unwrap(), 8192);

    // Open fenced at epoch 1, write + flush + read back.
    let (mut disk, fence) = client.open_fenced(&cluster, &k, 8192, 1).unwrap();
    assert_eq!(fence.unwrap().epoch, 1);
    disk.write(4096, &[0xAB; 512]).unwrap();
    disk.flush().unwrap();
    let mut buf = [0u8; 512];
    disk.read(4096, &mut buf).unwrap();
    assert_eq!(buf, [0xAB; 512]);
    drop(disk);

    // Remove succeeds with matching epoch.
    client.remove(&cluster, &k, Some(1)).unwrap();
    assert_eq!(client.stat(&cluster, &k).unwrap(), None);
}

#[test]
fn epoch_fencing_and_osd_blocklist_stop_partitioned_holder() {
    let mock = Arc::new(MockCephCluster::new());
    let client = Arc::new(CephClient::new(mock.clone(), mock.clone()));
    let cluster = sample_cluster();
    let k = key("AQABtest==");
    client.create(&cluster, &k, 4096).unwrap();

    // Host A opens at epoch 1 via Held and writes initial bytes.
    let mut host_a = Held::open(
        CephConnect {
            client: client.clone(),
            cluster: cluster.clone(),
            length: 4096,
            epoch: 1,
            fetch_key: || Ok(key("AQABtest==")),
        },
        4096,
    )
    .unwrap();
    let watch_a = host_a.watch();
    host_a.write(0, &[1u8; 512]).unwrap();
    host_a.flush().unwrap();
    assert!(!watch_a.fenced());

    // Host B takes over at epoch 2 during HA failover.
    let (mut host_b, outcome) = client.open_fenced(&cluster, &k, 4096, 2).unwrap();
    let outcome = outcome.unwrap();
    assert_eq!(outcome.epoch, 2);
    assert_eq!(outcome.broke_locks, 1);
    assert_eq!(outcome.blocklisted.len(), 1);
    assert!(mock.blocklisted().contains(&outcome.blocklisted[0]));

    // Host B writes new bytes at epoch 2.
    host_b.write(0, &[2u8; 512]).unwrap();
    host_b.flush().unwrap();

    // Partitioned Host A attempts to write: OSD rejects blocklisted entity with
    // Fail::Fenced -> Held sets watch.fenced() and returns ESHUTDOWN.
    assert_eq!(host_a.write(0, &[9u8; 512]), Err(nbd::ESHUTDOWN));
    assert!(watch_a.fenced());

    // Host A attempting to reconnect directly at stale epoch 1 is also fenced.
    assert!(matches!(
        client.open_fenced(&cluster, &k, 4096, 1),
        Err(Fail::Fenced(_))
    ));

    // Host B's bytes are untouched — zero post-failover writes committed by A.
    let bytes = mock.image_bytes(&cluster).unwrap();
    assert_eq!(&bytes[..512], &[2u8; 512]);
}

#[test]
fn snapshots_rollback_and_cow_clones_enforce_dependencies_and_fencing() {
    let mock = Arc::new(MockCephCluster::new());
    let client = CephClient::new(mock.clone(), mock.clone());
    let cluster = sample_cluster();
    let k = key("AQABtest==");
    client.create(&cluster, &k, 4096).unwrap();

    let (mut disk, _) = client.open_fenced(&cluster, &k, 4096, 2).unwrap();
    disk.write(0, &[0x11; 512]).unwrap();
    disk.flush().unwrap();

    // Stale epoch 1 cannot snapshot.
    assert!(matches!(
        client.snapshot(
            &cluster,
            &k,
            &SnapshotOp::Create {
                name: "s1".to_owned()
            },
            1
        ),
        Err(Fail::Fenced(_))
    ));

    // Take snapshot at epoch 2, overwrite data, then create a CoW clone.
    client
        .snapshot(
            &cluster,
            &k,
            &SnapshotOp::Create {
                name: "before-upgrade".to_owned(),
            },
            2,
        )
        .unwrap();
    disk.write(0, &[0x22; 512]).unwrap();
    disk.flush().unwrap();

    client
        .snapshot(
            &cluster,
            &k,
            &SnapshotOp::Clone {
                snapshot: "before-upgrade".to_owned(),
                target_image: "nl-7f3a-v2-clone".to_owned(),
            },
            2,
        )
        .unwrap();

    // Clone sees snapshot bytes (0x11), independent of parent's 0x22 writes.
    let mut clone_cluster = cluster.clone();
    clone_cluster.image = "nl-7f3a-v2-clone".to_owned();
    assert_eq!(
        &mock.image_bytes(&clone_cluster).unwrap()[..512],
        &[0x11; 512]
    );

    // Rollback restores parent to 0x11.
    client
        .snapshot(
            &cluster,
            &k,
            &SnapshotOp::Rollback {
                name: "before-upgrade".to_owned(),
            },
            2,
        )
        .unwrap();
    assert_eq!(&mock.image_bytes(&cluster).unwrap()[..512], &[0x11; 512]);

    // Deleting parent snapshot or parent image while clone depends on it fails.
    assert!(matches!(
        client.snapshot(
            &cluster,
            &k,
            &SnapshotOp::Remove {
                name: "before-upgrade".to_owned()
            },
            2
        ),
        Err(Fail::Refused(msg)) if msg.contains("busy")
    ));
    assert!(matches!(
        client.remove(&cluster, &k, Some(2)),
        Err(Fail::Refused(msg)) if msg.contains("busy")
    ));

    // Remove clone, then snapshot, then parent image cleanly.
    client.remove(&clone_cluster, &k, None).unwrap();
    client
        .snapshot(
            &cluster,
            &k,
            &SnapshotOp::Remove {
                name: "before-upgrade".to_owned(),
            },
            2,
        )
        .unwrap();
    client.remove(&cluster, &k, Some(2)).unwrap();
}

#[test]
fn auth_refusal_pool_missing_quota_and_live_key_rotation() {
    let mock = Arc::new(MockCephCluster::new());
    mock.set_expected_key(Some("AQAB-v1==".to_owned()));
    let client = Arc::new(CephClient::new(mock.clone(), mock.clone()));
    let cluster = sample_cluster();

    // Wrong key -> SignIn error.
    assert!(matches!(
        client.stat(&cluster, &key("AQAB-wrong==")),
        Err(Fail::SignIn(msg)) if msg.contains("auth_refused")
    ));

    // Missing pool -> Refused error.
    let mut bad_pool = cluster.clone();
    bad_pool.pool = "nonexistent".to_owned();
    assert!(matches!(
        client.stat(&bad_pool, &key("AQAB-v1==")),
        Err(Fail::Refused(msg)) if msg.contains("pool_missing")
    ));

    // Quota exhaustion -> Full error.
    mock.set_quota_bytes(Some(2048));
    assert!(matches!(
        client.create(&cluster, &key("AQAB-v1=="), 4096),
        Err(Fail::Full)
    ));
    mock.set_quota_bytes(None);
    client.create(&cluster, &key("AQAB-v1=="), 4096).unwrap();

    // Live key rotation behind Held: rotate key on cluster, trigger a transient
    // disconnect, and verify Held reconnects with the rotated key smoothly.
    let rotated = Arc::new(AtomicBool::new(false));
    let flag = rotated.clone();
    let mut disk = Held::open(
        CephConnect {
            client: client.clone(),
            cluster: cluster.clone(),
            length: 4096,
            epoch: 1,
            fetch_key: move || {
                if flag.load(Ordering::Acquire) {
                    Ok(key("AQAB-v2=="))
                } else {
                    Ok(key("AQAB-v1=="))
                }
            },
        },
        4096,
    )
    .unwrap();
    disk.write(0, &[0x55; 512]).unwrap();
    disk.flush().unwrap();

    // Rotate expected key on Ceph and simulate one transient monitor blip.
    mock.set_expected_key(Some("AQAB-v2==".to_owned()));
    rotated.store(true, Ordering::Release);
    mock.set_fault(Some(Fail::Away("monitors_unreachable".to_owned())));
    let mock_clear = mock.clone();
    let clearer = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(250));
        mock_clear.set_fault(None);
    });
    disk.write(512, &[0x66; 512]).unwrap();
    disk.flush().unwrap();
    clearer.join().unwrap();

    let stored = mock.image_bytes(&cluster).unwrap();
    assert_eq!(&stored[..512], &[0x55; 512]);
    assert_eq!(&stored[512..1024], &[0x66; 512]);
}
