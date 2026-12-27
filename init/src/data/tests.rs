use std::time::Duration;

use super::*;
use crate::config;

/// The image's config: `ninelives-data`, mounted at /var/lib/ninelives,
/// waited for up to 60 s.
fn machine() -> Machine {
    let bytes = include_bytes!("../../../images/init.toml");
    match config::load(bytes) {
        Ok(c) => c.machine,
        Err(p) => panic!("{p:?}"),
    }
}

fn part(name: &str, label: &str, disk: &str) -> Partition {
    Partition {
        name: name.to_owned(),
        label: Some(label.to_owned()),
        disk: disk.to_owned(),
    }
}

/// The qemu image's disk: the root and its hash tree on vda, the data
/// partition seventh.
fn qemu_disk() -> Vec<Partition> {
    vec![
        part("vda1", "ninelives-esp", "vda"),
        part("vda2", "ninelives-root-a", "vda"),
        part("vda3", "ninelives-verity-a", "vda"),
        part("vda7", "ninelives-data", "vda"),
    ]
}

#[derive(Debug, PartialEq)]
enum Call {
    RootDisks,
    Partitions,
    NodeReady(String),
    Mount(String, String),
    Open,
    Sleep,
}

struct Fake {
    calls: Vec<Call>,
    root_disks: Result<Vec<String>, i32>,
    /// What each scan returns, in turn; the last repeats.
    scans: Vec<Result<Vec<Partition>, i32>>,
    /// Scans after which `/dev/<name>` is there.
    node_after: usize,
    mount: Result<(), i32>,
    open: Result<(), i32>,
    now: Duration,
}

impl Default for Fake {
    fn default() -> Fake {
        Fake {
            calls: Vec::new(),
            root_disks: Ok(vec!["vda".to_owned(), "vda".to_owned()]),
            scans: vec![Ok(qemu_disk())],
            node_after: 0,
            mount: Ok(()),
            open: Ok(()),
            now: Duration::from_secs(5),
        }
    }
}

impl Fake {
    fn scans_done(&self) -> usize {
        self.calls
            .iter()
            .filter(|c| matches!(c, Call::Partitions))
            .count()
    }
}

impl DataOps for Fake {
    fn root_disks(&mut self) -> Result<Vec<String>, i32> {
        self.calls.push(Call::RootDisks);
        self.root_disks.clone()
    }
    fn partitions(&mut self) -> Result<Vec<Partition>, i32> {
        let n = self.scans_done();
        self.calls.push(Call::Partitions);
        let i = n.min(self.scans.len().saturating_sub(1));
        self.scans.get(i).cloned().unwrap_or(Ok(Vec::new()))
    }
    fn node_ready(&mut self, name: &str) -> bool {
        self.calls.push(Call::NodeReady(name.to_owned()));
        self.scans_done() > self.node_after
    }
    fn mount(&mut self, name: &str, machine: &Machine) -> Result<(), i32> {
        self.calls
            .push(Call::Mount(name.to_owned(), options(machine)));
        self.mount
    }
    fn open(&mut self, _machine: &Machine) -> Result<(), i32> {
        self.calls.push(Call::Open);
        self.open
    }
    fn now(&mut self) -> Duration {
        self.now
    }
    fn sleep(&mut self, d: Duration) {
        self.calls.push(Call::Sleep);
        self.now = self.now.saturating_add(d);
    }
}

fn failure(step: &'static str, errno: i32) -> Result<(), Failure> {
    Err(Failure { step, errno })
}

#[test]
fn the_partition_on_the_roots_disk_is_mounted_with_quota_and_reserved_blocks() {
    let mut fake = Fake::default();
    assert_eq!(mount(&mut fake, &machine()), Ok(()));
    assert_eq!(
        fake.calls,
        vec![
            Call::RootDisks,
            Call::Partitions,
            Call::NodeReady("vda7".to_owned()),
            Call::Mount("vda7".to_owned(), "prjquota,resuid=900".to_owned()),
            Call::Open,
        ]
    );
}

#[test]
fn a_partition_with_the_name_on_another_disk_never_counts() {
    let mut other = qemu_disk();
    other.retain(|p| p.name != "vda7");
    other.push(part("vdb1", "ninelives-data", "vdb"));
    let mut fake = Fake {
        scans: vec![Ok(other)],
        ..Fake::default()
    };
    assert_eq!(mount(&mut fake, &machine()), failure(NOT_FOUND, 110));
    assert!(!fake.calls.iter().any(|c| matches!(c, Call::Mount(..))));
}

#[test]
fn two_matches_on_the_roots_disk_mount_neither_at_once() {
    let mut two = qemu_disk();
    two.push(part("vda8", "ninelives-data", "vda"));
    let mut fake = Fake {
        scans: vec![Ok(two)],
        ..Fake::default()
    };
    assert_eq!(mount(&mut fake, &machine()), failure(TWO_MATCHES, 17));
    assert_eq!(fake.calls, vec![Call::RootDisks, Call::Partitions]);
}

#[test]
fn a_root_on_two_disks_or_none_names_no_disk() {
    for disks in [vec![], vec!["vda".to_owned(), "vdb".to_owned()]] {
        let mut fake = Fake {
            root_disks: Ok(disks.clone()),
            ..Fake::default()
        };
        assert_eq!(
            mount(&mut fake, &machine()),
            failure(ROOT_DISK, 19),
            "{disks:?}"
        );
        assert_eq!(fake.calls, vec![Call::RootDisks]);
    }
    let mut fake = Fake {
        root_disks: Err(2),
        ..Fake::default()
    };
    assert_eq!(mount(&mut fake, &machine()), failure(ROOT_DISK, 2));
}

#[test]
fn a_late_partition_is_waited_for() {
    let mut early = qemu_disk();
    early.retain(|p| p.name != "vda7");
    let mut fake = Fake {
        scans: vec![Ok(early.clone()), Ok(early), Ok(qemu_disk())],
        ..Fake::default()
    };
    assert_eq!(mount(&mut fake, &machine()), Ok(()));
    assert_eq!(fake.scans_done(), 3);
    assert_eq!(fake.now, Duration::from_secs(5) + POLL * 2);
}

#[test]
fn a_partition_whose_node_is_late_is_waited_for() {
    let mut fake = Fake {
        node_after: 2,
        ..Fake::default()
    };
    assert_eq!(mount(&mut fake, &machine()), Ok(()));
    assert_eq!(fake.scans_done(), 3);
}

#[test]
fn the_wait_ends_at_data_wait_s() {
    let mut fake = Fake {
        scans: vec![Ok(Vec::new())],
        ..Fake::default()
    };
    let mut machine = machine();
    machine.data_wait_s = 1;
    assert_eq!(mount(&mut fake, &machine), failure(NOT_FOUND, 110));
    // Read at the start and after each poll, through the deadline.
    assert_eq!(fake.scans_done(), 11);
    assert_eq!(fake.now, Duration::from_secs(6));
}

#[test]
fn a_failed_scan_mount_or_open_is_named() {
    let mut fake = Fake {
        scans: vec![Err(5)],
        ..Fake::default()
    };
    assert_eq!(mount(&mut fake, &machine()), failure(SCAN, 5));
    let mut fake = Fake {
        mount: Err(22),
        ..Fake::default()
    };
    assert_eq!(mount(&mut fake, &machine()), failure(MOUNT, 22));
    assert!(!fake.calls.contains(&Call::Open));
    let mut fake = Fake {
        open: Err(13),
        ..Fake::default()
    };
    assert_eq!(mount(&mut fake, &machine()), failure(OPEN, 13));
}

#[test]
fn a_uevent_is_read_for_its_name_type_and_label() {
    let uevent = b"MAJOR=252\nMINOR=7\nDEVNAME=vda7\nDEVTYPE=partition\nDISKSEQ=1\nPARTN=7\nPARTNAME=ninelives-data\n";
    assert_eq!(
        parse_uevent(uevent),
        Some(Block {
            name: "vda7".to_owned(),
            partition: true,
            label: Some("ninelives-data".to_owned()),
        })
    );
    assert_eq!(
        parse_uevent(b"MAJOR=253\nMINOR=0\nDEVNAME=dm-0\nDEVTYPE=disk\n"),
        Some(Block {
            name: "dm-0".to_owned(),
            partition: false,
            label: None,
        })
    );
}

#[test]
fn a_uevent_without_a_plain_name_is_refused() {
    for bad in [
        &b"DEVTYPE=partition\n"[..],
        b"DEVNAME=\n",
        b"DEVNAME=../sda1\n",
        b"DEVNAME=disk/by-label/x\n",
        b"DEVNAME=vda 7\n",
        b"DEVNAME=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
    ] {
        assert_eq!(parse_uevent(bad), None, "{bad:?}");
    }
}

#[test]
fn a_label_that_is_not_utf8_matches_nothing() {
    let block = parse_uevent(b"DEVNAME=vda7\nDEVTYPE=partition\nPARTNAME=\xff\n");
    assert_eq!(block.map(|b| b.label), Some(None));
}

#[test]
fn only_the_exact_name_matches() {
    let parts = vec![
        part("vda6", "ninelives-data-old", "vda"),
        part("vda7", "ninelives-data", "vda"),
        part("vda8", "Ninelives-data", "vda"),
    ];
    assert_eq!(matching(&parts, "vda", "ninelives-data"), vec!["vda7"]);
}

fn valid() -> Config {
    match config::load(config::tests::VALID.as_bytes()) {
        Ok(c) => c,
        Err(p) => panic!("{p:?}"),
    }
}

type Owner = (String, u32, u32, u32);

fn d(path: &str, uid: u32, gid: u32, mode: u32) -> Owner {
    (path.to_owned(), uid, gid, mode)
}

fn owners(dirs: Vec<Dir>) -> Vec<Owner> {
    dirs.into_iter()
        .map(|d| (d.path, d.uid, d.gid, d.mode))
        .collect()
}

/// init.md step 5, for a machine with every role's services: the join is
/// uid 1003, `time` and the three Felix services keep state.
#[test]
fn every_directory_has_init_mds_owner_and_mode() {
    assert_eq!(
        owners(dirs(&valid())),
        vec![
            d("", 0, 0, 0o755),
            d("init", 900, 900, 0o700),
            d("init/output", 900, 900, 0o700),
            d("join", 1003, 900, 0o2750),
            d("credentials", 0, 0, 0o755),
            d("trust", 1003, 1003, 0o755),
            // No `nl-tpm` in this config: the blob would be root's group.
            d("tpm", 1003, 0, 0o2750),
            d("time", 1002, 1002, 0o700),
            d("felix-controlplane", 1101, 1101, 0o700),
            d("felix-broker", 1102, 1102, 0o700),
            d("felixd", 1105, 1105, 0o700),
            d("credentials/firewall", 1003, 1001, 0o2770),
            d("credentials/time", 1003, 1002, 0o2770),
            d("credentials/join", 1003, 1003, 0o2770),
            d("credentials/renew-felixd", 1003, 1105, 0o2770),
            d("credentials/felix-controlplane", 1003, 1101, 0o2770),
            d("credentials/felix-broker", 1003, 1102, 0o2770),
            d("credentials/felixd", 1003, 1105, 0o2770),
        ]
    );
}

#[test]
fn without_a_join_its_directories_are_roots() {
    let mut c = valid();
    c.services.retain(|s| !s.first_boot);
    let all = owners(dirs(&c));
    assert!(all.contains(&d("join", 0, 900, 0o2750)));
    assert!(all.contains(&d("trust", 0, 0, 0o755)));
    assert!(all.contains(&d("tpm", 0, 0, 0o755)));
    assert!(all.contains(&d("credentials/felixd", 0, 1105, 0o2750)));
    assert!(
        all.iter()
            .filter(|(_, uid, _, _)| *uid == 0)
            .all(|(_, _, _, mode)| mode & 0o022 == 0),
        "a root-owned directory its group or others can write: {all:?}"
    );
}

/// An issuer's provisioning directory is group init's and setgid, as
/// `join` is, so PID 1 can read the block the service writes there; every
/// other `state_dir` stays its service's alone.
#[test]
fn the_provisioning_directory_lets_pid_1_read_the_block() {
    let c = match config::load(config::tests::fixed_issuer().as_bytes()) {
        Ok(c) => c,
        Err(p) => panic!("{p:?}"),
    };
    let all = owners(dirs(&c));
    assert!(all.contains(&d("issuer", 1010, 900, 0o2750)), "{all:?}");
    assert!(all.contains(&d("time", 1002, 1002, 0o700)), "{all:?}");
}

#[test]
fn the_image_config_gets_only_the_fixed_directories() {
    let c = match config::load(include_bytes!("../../../images/init.toml")) {
        Ok(c) => c,
        Err(p) => panic!("{p:?}"),
    };
    let paths: Vec<String> = dirs(&c).into_iter().map(|d| d.path).collect();
    assert_eq!(
        paths,
        [
            "",
            "init",
            "init/output",
            "join",
            "credentials",
            "trust",
            "tpm",
            "credentials/time",
            "credentials/time-host",
            "credentials/network",
            "credentials/network-parse"
        ]
    );
}

#[test]
fn parents_come_before_their_children_and_no_path_leaves_data() {
    let all = dirs(&valid());
    for (i, dir) in all.iter().enumerate() {
        assert!(
            !dir.path.starts_with('/') && !dir.path.contains(".."),
            "{dir:?}"
        );
        if let Some((parent, _)) = dir.path.rsplit_once('/') {
            assert!(all[..i].iter().any(|p| p.path == parent), "{dir:?}");
        }
    }
    assert_eq!(dir_step(&all[3], Stage::Dir), "data dir /join");
    assert_eq!(dir_step(&all[3], Stage::Project), "data project /join");
    assert_eq!(dir_step(&all[3], Stage::Quota), "data quota /join");
}

const MIB: u64 = 1 << 20;

/// Every directory's project and quota: `$DATA` is project 0 with its own
/// small limit, the init gets I15's records and, in `init/output`, output
/// per service (seven here) and for the kernel, each state directory its
/// config `quota`.
#[test]
fn every_directory_has_its_project_and_quota() {
    let all = dirs(&valid());
    let quota = |path: &str| {
        all.iter()
            .find(|d| d.path == path)
            .map(|d| (d.project, d.quota))
    };
    assert_eq!(quota(""), Some((0, 64 * MIB)));
    assert_eq!(quota("init"), Some((project_id("init"), 8 * MIB)));
    assert_eq!(
        quota("init/output"),
        Some((project_id("init/output"), 8 * 32 * MIB))
    );
    assert_eq!(quota("join"), Some((project_id("join"), 16 * MIB)));
    assert_eq!(quota("credentials"), Some((project_id("credentials"), MIB)));
    assert_eq!(quota("trust"), Some((project_id("trust"), 16 * MIB)));
    assert_eq!(quota("time"), Some((project_id("time"), 16 * MIB)));
    assert_eq!(
        quota("felix-broker"),
        Some((project_id("felix-broker"), 100 << 30))
    );
    assert_eq!(
        quota("credentials/felixd"),
        Some((project_id("credentials/felixd"), 4 * MIB))
    );
}

/// The ids are a fixed function of the path, distinct for every directory
/// here and never 0 but for `$DATA`, so a file keeps counting against the
/// same quota on every boot.
#[test]
fn project_ids_are_fixed_and_distinct() {
    // FNV-1a 32 test vectors.
    assert_eq!(project_id("a"), 0xe40c_292c);
    assert_eq!(project_id("foobar"), 0xbf9c_f968);
    assert_eq!(project_id(""), 0);
    let all = dirs(&valid());
    let mut ids: Vec<u32> = all.iter().map(|d| d.project).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), all.len());
    assert!(all.iter().skip(1).all(|d| d.project != 0));
}

/// One inode per 16 KiB of quota, the partition's own ratio, and never
/// fewer than 64; and no directory ever goes to the kernel with a 0 limit,
/// which would mean none.
#[test]
fn inodes_follow_the_quota_and_no_limit_is_zero() {
    assert_eq!(inodes(MIB), 64);
    assert_eq!(inodes(16 * MIB), 1024);
    assert_eq!(inodes(100 << 30), 6_553_600);
    assert_eq!(inodes(0), 64);
    let mut c = valid();
    for s in &mut c.services {
        s.quota = None;
    }
    assert!(dirs(&c).iter().all(|d| d.quota >= MIN_QUOTA));
}

#[test]
fn a_pool_with_slot_state_gets_one_project_per_slot() {
    use crate::config::pool::tests::{POOL, with_pool};
    let text = with_pool(&POOL.replace("args_max = 8", "args_max = 8\nstate_quota = \"64M\""));
    let c = config::load(text.as_bytes()).unwrap_or_else(|p| panic!("{p:#?}"));
    let all = dirs(&c);
    let pool: Vec<&Dir> = all
        .iter()
        .filter(|d| d.path == CHILDREN || d.path.starts_with("children/"))
        .collect();
    let got: Vec<Owner> = pool
        .iter()
        .map(|d| (d.path.clone(), d.uid, d.gid, d.mode))
        .collect();
    assert_eq!(
        got,
        vec![
            d("children", 0, 0, 0o755),
            d("children/felixd", 0, 0, 0o755),
            d("children/felixd/0", 200_000, 2100, 0o700),
            d("children/felixd/1", 200_001, 2100, 0o700),
            d("children/felixd/2", 200_002, 2100, 0o700),
            d("children/felixd/3", 200_003, 2100, 0o700),
        ]
    );
    for slot in pool.iter().skip(2) {
        assert_eq!(slot.quota, 64 << 20, "{}", slot.path);
        assert_eq!(slot.project, project_id(&slot.path));
    }
    // Every project id is its own, as `init check` requires.
    let mut ids: Vec<u32> = all.iter().map(|d| d.project).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), all.len());
}

#[test]
fn a_pool_without_slot_state_adds_no_directory() {
    use crate::config::pool::tests::{POOL, with_pool};
    let c = config::load(with_pool(POOL).as_bytes()).unwrap_or_else(|p| panic!("{p:#?}"));
    assert_eq!(dirs(&c), dirs(&valid()));
}

/// `$DATA/tpm` is the join's, with `nl-tpm`'s group once the config has
/// `nl-tpm`, so the cluster key's blob the join leaves there takes it.
#[test]
fn the_tpm_directory_takes_nl_tpm_s_group() {
    let mut c = valid();
    let mut tpm = c.services.iter().find(|s| !s.first_boot).unwrap().clone();
    tpm.name = crate::tpm::SIGNER.to_owned();
    tpm.uid = 1200;
    tpm.gid = 1200;
    tpm.state_dir = None;
    c.services.push(tpm);
    let all = owners(dirs(&c));
    assert!(all.contains(&d(TPM_DIR, 1003, 1200, 0o2750)), "{all:?}");
}
