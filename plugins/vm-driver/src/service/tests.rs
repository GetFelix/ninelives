use super::*;

fn args(s: &str) -> Vec<String> {
    s.split_whitespace().map(str::to_owned).collect()
}

const BASE: &str = "--state /var/lib/ninelives/vm-driver --slots 64 --children /sys/fs/cgroup/ninelives/vm-driver/children";

#[test]
fn the_needed_and_the_defaults() {
    let a = Args::parse(&args(BASE)).unwrap();
    assert_eq!(a.slots, 64);
    assert_eq!(a.run, PathBuf::from(RUN));
    assert_eq!(a.storage, PathBuf::from(crate::volumes::SOCKET));
    assert_eq!(a.taps, PathBuf::from(crate::taps::SOCKET));
    assert_eq!(
        a.vars_template,
        PathBuf::from(nl_vm_qemu::Board::HERE.firmware_vars())
    );
    assert_eq!(a.console_proxy, None);
    assert_eq!(a.keep, Keep::default());
    assert!(a.labels.is_empty());
    assert_eq!(a.namespace, "default");
    assert_eq!(a.metrics, None);
    assert_eq!(a.migrate_listen, None);
    assert_eq!(a.io, IoPolicy::default());
}

#[test]
fn the_rest() {
    let a = Args::parse(&args(&format!(
        "{BASE} --console-proxy 931 --app-peer 932 --keep-vcpus 2 --keep-memory-mib 2048 --label ssd --label gpu --metrics 127.0.0.1:9105 --migrate-listen 0.0.0.0:7440"
    )))
    .unwrap();
    assert_eq!(a.metrics, Some("127.0.0.1:9105".parse().unwrap()));
    assert_eq!(a.migrate_listen, Some("0.0.0.0:7440".parse().unwrap()));
    assert_eq!((a.console_proxy, a.app_peer), (Some(931), Some(932)));
    assert_eq!(
        a.keep,
        Keep {
            vcpus: 2,
            memory_mib: 2048
        }
    );
    assert_eq!(a.labels.into_iter().collect::<Vec<_>>(), ["gpu", "ssd"]);
}

#[test]
fn io_device_modes_and_limits() {
    let explicit = Args::parse(&args(&format!(
        "{BASE} --io-device 253:0 --io-max-bps 104857600 --io-max-iops 2500"
    )))
    .unwrap();
    assert_eq!(
        explicit.io,
        IoPolicy {
            device: IoDevice::Explicit(253, 0),
            bps: 104_857_600,
            iops: 2500,
        }
    );
    assert_eq!(
        explicit.io.resolve(),
        ResolvedIo::Enabled(IoLimit {
            major: 253,
            minor: 0,
            rbps: 104_857_600,
            wbps: 104_857_600,
            riops: 2500,
            wiops: 2500,
        })
    );

    let auto_explicit = Args::parse(&args(&format!(
        "{BASE} --io-device auto --io-max-bps 52428800"
    )))
    .unwrap();
    assert_eq!(
        auto_explicit.io,
        IoPolicy {
            device: IoDevice::Auto(PathBuf::from(VOLUMES_MOUNT)),
            bps: 52_428_800,
            iops: DEFAULT_IO_MAX_IOPS,
        }
    );

    let custom_mount = Args::parse(&args(&format!("{BASE} --io-device /mnt/volumes"))).unwrap();
    assert_eq!(
        custom_mount.io.device,
        IoDevice::Auto(PathBuf::from("/mnt/volumes"))
    );

    for off in ["none", "off"] {
        let disabled = Args::parse(&args(&format!("{BASE} --io-device {off}"))).unwrap();
        assert_eq!(disabled.io.device, IoDevice::None);
        assert_eq!(disabled.io.resolve(), ResolvedIo::Disabled);
    }

    // Caps without --io-device apply to the default auto-detected volumes mount.
    let caps_only = Args::parse(&args(&format!("{BASE} --io-max-iops 1500"))).unwrap();
    assert_eq!(
        caps_only.io,
        IoPolicy {
            device: IoDevice::Auto(PathBuf::from(VOLUMES_MOUNT)),
            bps: DEFAULT_IO_MAX_BPS,
            iops: 1500,
        }
    );
}

#[test]
fn refused() {
    for bad in [
        "",
        "--slots 4 --children /c",
        "--state /s --children /c",
        "--state /s --slots 4",
        "--state s --slots 4 --children /c",
        "--state /s --slots 0 --children /c",
        "--state /s --slots 70000 --children /c",
        "--state /s --slots 4 --children /c --console-proxy 0",
        "--state /s --slots 4 --children /c --keep-vcpus x",
        "--state /s --slots 4 --children /c --label a --label a",
        "--state /s --state /t --slots 4 --children /c",
        "--state /s --slots 4 --children /c --namespace a/b",
        "--state /s --slots 4 --children /c --other 1",
        "--state /s --slots 4 --children /c --metrics 0.0.0.0:9105",
        "--state /s --slots 4 --children /c --metrics 10.0.0.1:9105",
        "--state /s --slots 4 --children /c --metrics 127.0.0.1",
        "--state /s --slots 4 --children /c --migrate-listen 0.0.0.0:0",
        "--state /s --slots 4 --children /c --migrate-listen not-an-addr",
        "--state /s --slots 4 --children /c --migrate-listen 0.0.0.0:7440 --migrate-listen 0.0.0.0:7441",
        "--state /s --slots 4 --children /c --io-device 0:0",
        "--state /s --slots 4 --children /c --io-device 253",
        "--state /s --slots 4 --children /c --io-device vda",
        "--state /s --slots 4 --children /c --io-device none --io-max-bps 1024",
        "--state /s --slots 4 --children /c --io-device off --io-max-iops 100",
        "--state /s --slots 4 --children /c --io-max-bps 0",
        "--state /s --slots 4 --children /c --io-max-iops 0",
        "--state /s --slots 4 --children",
    ] {
        assert!(Args::parse(&args(bad)).is_err(), "{bad}");
    }
}

#[test]
fn detect_block_device_maps_partitions_and_keeps_whole_disks() {
    let partitions = "\
major minor  #blocks  name

 254        0  104857600 vda
 254        8   52428800 vda8
   8        0  209715200 sda
   8       12   52428800 sda12
 259        0  500107608 nvme0n1
 259        8   52428800 nvme0n1p8
 179        0   31116288 mmcblk0
 179        8   16777216 mmcblk0p8
   7        0    1048576 loop0
   7        8     524288 loop0p8
 252        0   52428800 dm-0
";

    let mountinfo = "\
29 1 0:23 / / rw,relatime - overlay overlay rw
40 29 254:8 / /var/lib/ninelives-volumes rw,nosuid,nodev,noexec - xfs /dev/vda8 rw
41 29 8:12 / /mnt/scsi rw - xfs /dev/sda12 rw
42 29 259:8 / /mnt/nvme rw - xfs /dev/nvme0n1p8 rw
43 29 259:0 / /mnt/nvme-whole rw - xfs /dev/nvme0n1 rw
44 29 179:8 / /mnt/mmc rw - xfs /dev/mmcblk0p8 rw
45 29 7:8 / /mnt/loop-part rw - xfs /dev/loop0p8 rw
46 29 7:0 / /mnt/loop-whole rw - xfs /dev/loop0 rw
47 29 252:0 / /mnt/sealed rw - xfs /dev/mapper/ninelives-volumes rw
48 29 254:0 / /mnt/whole rw - ext4 /dev/vda rw
49 29 0:42 / /mnt/tmpfs rw - tmpfs tmpfs rw
50 29 254:8 / /mnt/my\\040volumes rw - xfs /dev/vda8 rw
51 29 254:8 / /mnt/over rw - xfs /dev/vda8 rw
52 29 252:0 / /mnt/over rw - xfs /dev/dm-0 rw
";

    let detect = |p: &str| detect_block_device(Path::new(p), mountinfo, partitions);
    assert_eq!(detect("/var/lib/ninelives-volumes"), Some((254, 0)));
    assert_eq!(detect("/var/lib/ninelives-volumes/"), Some((254, 0)));
    assert_eq!(detect("/mnt/scsi"), Some((8, 0)));
    assert_eq!(detect("/mnt/nvme"), Some((259, 0)));
    assert_eq!(detect("/mnt/nvme-whole"), Some((259, 0)));
    assert_eq!(detect("/mnt/mmc"), Some((179, 0)));
    assert_eq!(detect("/mnt/loop-part"), Some((7, 0)));
    assert_eq!(detect("/mnt/loop-whole"), Some((7, 0)));
    assert_eq!(detect("/mnt/sealed"), Some((252, 0)));
    assert_eq!(detect("/mnt/whole"), Some((254, 0)));
    assert_eq!(detect("/mnt/my volumes"), Some((254, 0)));
    // Over-mounted path resolves to the topmost (last) mount.
    assert_eq!(detect("/mnt/over"), Some((252, 0)));
    // Pseudo-filesystems (major 0) and unmounted paths return None.
    assert_eq!(detect("/mnt/tmpfs"), None);
    assert_eq!(detect("/"), None);
    assert_eq!(detect("/mnt/missing"), None);
}

#[test]
fn files_it_reads() {
    assert_eq!(memory_max("max\n"), Ok(None));
    assert_eq!(memory_max("8589934592\n"), Ok(Some(8 << 30)));
    assert!(memory_max("lots").is_err());
    assert_eq!(online("0-3\n"), Ok(4));
    assert_eq!(online("0-3,6,8-9"), Ok(7));
    assert_eq!(online("0"), Ok(1));
    for bad in ["", "3-1", "a-b", "0-3,", "-1"] {
        assert!(online(bad).is_err(), "{bad}");
    }
}
