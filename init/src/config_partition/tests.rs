use super::*;

fn part(name: &str, label: &str, disk: &str) -> Partition {
    Partition {
        name: name.to_owned(),
        label: Some(label.to_owned()),
        disk: disk.to_owned(),
    }
}

/// The qemu image's disk as image_assemble.py lays it out: the ESP, root
/// and verity A and B, the config partition sixth and the data partition
/// seventh, on a 4 GiB disk.
struct Fake {
    disks: Vec<String>,
    partitions: Vec<Partition>,
    extents: Vec<(String, Extent)>,
    disk_sectors: u64,
    dev: (u32, u32),
    opened: Result<Opened, i32>,
    /// What was opened and is still held.
    held: Option<String>,
    opens: usize,
}

const DISK: u64 = 8 << 20;

impl Fake {
    fn new() -> Self {
        let extent = |start, sectors| Extent { start, sectors };
        Fake {
            disks: vec!["vda".into(), "vda".into()],
            partitions: vec![
                part("vda1", "ninelives-esp", "vda"),
                part("vda2", "ninelives-root-a", "vda"),
                part("vda6", LABEL, "vda"),
                part("vda7", "ninelives-data", "vda"),
            ],
            extents: vec![
                ("vda1".into(), extent(2048, 131_072)),
                ("vda2".into(), extent(133_120, 1_048_576)),
                ("vda6".into(), extent(1_181_696, SECTORS)),
                ("vda7".into(), extent(1_183_744, 1_048_576)),
            ],
            disk_sectors: DISK,
            dev: (254, 6),
            opened: Ok(Opened {
                rdev: (254, 6),
                bytes: BYTES,
            }),
            held: None,
            opens: 0,
        }
    }

    fn with_config_at(mut self, start: u64, sectors: u64) -> Self {
        for (name, e) in &mut self.extents {
            if name == "vda6" {
                *e = Extent { start, sectors };
            }
        }
        self
    }
}

impl ConfigOps for Fake {
    fn root_disks(&mut self) -> Result<Vec<String>, i32> {
        Ok(self.disks.clone())
    }
    fn partitions(&mut self) -> Result<Vec<Partition>, i32> {
        Ok(self.partitions.clone())
    }
    fn extents(&mut self, _disk: &str) -> Result<Vec<(String, Extent)>, i32> {
        Ok(self.extents.clone())
    }
    fn disk_sectors(&mut self, _disk: &str) -> Result<u64, i32> {
        Ok(self.disk_sectors)
    }
    fn dev(&mut self, _name: &str) -> Result<(u32, u32), i32> {
        Ok(self.dev)
    }
    fn open(&mut self, name: &str) -> Result<Opened, i32> {
        self.opens = self.opens.saturating_add(1);
        let opened = self.opened?;
        self.held = Some(name.to_owned());
        Ok(opened)
    }
    fn close(&mut self) {
        self.held = None;
    }
}

fn failed(fake: &mut Fake) -> &'static str {
    let step = open(fake, LABEL).unwrap_err().step;
    assert_eq!(fake.held, None, "{step}: the fd must be closed");
    step
}

#[test]
fn the_one_config_partition_on_the_root_disk_is_opened() {
    let mut fake = Fake::new();
    open(&mut fake, LABEL).unwrap();
    assert_eq!(fake.held.as_deref(), Some("vda6"));
}

#[test]
fn none_two_or_one_on_another_disk_opens_nothing() {
    let mut fake = Fake::new();
    fake.partitions.retain(|p| p.name != "vda6");
    assert_eq!(failed(&mut fake), NOT_FOUND);
    assert_eq!(fake.opens, 0);

    let mut fake = Fake::new();
    fake.partitions.push(part("vda8", LABEL, "vda"));
    assert_eq!(failed(&mut fake), TWO_MATCHES);
    assert_eq!(fake.opens, 0);

    // A second disk's copy never counts, whatever its checks would say.
    let mut fake = Fake::new();
    fake.partitions.retain(|p| p.name != "vda6");
    fake.partitions.push(part("vdb1", LABEL, "vdb"));
    assert_eq!(failed(&mut fake), NOT_FOUND);
}

#[test]
fn a_root_on_two_disks_or_none_opens_nothing() {
    let mut fake = Fake::new();
    fake.disks = vec!["vda".into(), "vdb".into()];
    assert_eq!(failed(&mut fake), ROOT_DISK);
    let mut fake = Fake::new();
    fake.disks.clear();
    assert_eq!(failed(&mut fake), ROOT_DISK);
    assert_eq!(fake.opens, 0);
}

#[test]
fn the_fd_must_name_the_partition_sysfs_describes() {
    let mut fake = Fake::new();
    fake.opened = Ok(Opened {
        rdev: (254, 7),
        bytes: BYTES,
    });
    assert_eq!(failed(&mut fake), DEVICE);
    let mut fake = Fake::new();
    fake.opened = Err(13);
    assert_eq!(
        open(&mut fake, LABEL).unwrap_err(),
        Failure {
            step: OPEN,
            errno: 13
        }
    );
}

#[test]
fn the_device_and_the_partition_must_be_exactly_1_mib() {
    for bytes in [BYTES - 512, BYTES + 512, 0] {
        let mut fake = Fake::new();
        fake.opened = Ok(Opened {
            rdev: (254, 6),
            bytes,
        });
        assert_eq!(failed(&mut fake), SIZE);
    }
    let mut fake = Fake::new().with_config_at(1_181_696, SECTORS + 1);
    assert_eq!(failed(&mut fake), SIZE);
}

#[test]
fn the_partition_must_lie_inside_the_usable_sectors() {
    // Over the protective MBR and the primary GPT.
    let mut fake = Fake::new().with_config_at(0, SECTORS);
    fake.extents.retain(|(n, _)| n == "vda6");
    assert_eq!(failed(&mut fake), PLACE);
    let mut fake = Fake::new().with_config_at(GPT_HEAD - 1, SECTORS);
    fake.extents.retain(|(n, _)| n == "vda6");
    assert_eq!(failed(&mut fake), PLACE);
    let mut fake = Fake::new().with_config_at(GPT_HEAD, SECTORS);
    fake.extents.retain(|(n, _)| n == "vda6");
    open(&mut fake, LABEL).unwrap();
    // Over the backup GPT at the disk's end.
    let mut fake = Fake::new().with_config_at(DISK - GPT_TAIL - SECTORS + 1, SECTORS);
    fake.extents.retain(|(n, _)| n == "vda6");
    assert_eq!(failed(&mut fake), PLACE);
    let mut fake = Fake::new().with_config_at(DISK - GPT_TAIL - SECTORS, SECTORS);
    fake.extents.retain(|(n, _)| n == "vda6");
    open(&mut fake, LABEL).unwrap();
    // Past a disk smaller than the tail itself.
    let mut fake = Fake::new();
    fake.disk_sectors = 10;
    assert_eq!(failed(&mut fake), PLACE);
}

#[test]
fn the_partition_must_overlap_no_other() {
    // Laid over the data partition's first MiB.
    let mut fake = Fake::new().with_config_at(1_183_744, SECTORS);
    assert_eq!(failed(&mut fake), OVERLAP);
    // Its last sector on the data partition's first.
    let mut fake = Fake::new().with_config_at(1_183_744 - SECTORS + 1, SECTORS);
    assert_eq!(failed(&mut fake), OVERLAP);
    // An unlabelled partition counts as much as a labelled one.
    let mut fake = Fake::new();
    fake.extents.push((
        "vda9".into(),
        Extent {
            start: 1_182_000,
            sectors: 8,
        },
    ));
    assert_eq!(failed(&mut fake), OVERLAP);
    // Touching is not overlapping: vda6 ends where vda7 starts.
    let mut fake = Fake::new();
    open(&mut fake, LABEL).unwrap();
}

#[test]
fn a_run_past_u64_overlaps_everything() {
    let huge = Extent {
        start: u64::MAX - 1,
        sectors: 8,
    };
    let small = Extent {
        start: 0,
        sectors: 1,
    };
    assert!(huge.overlaps(small));
    assert!(small.overlaps(huge));
}

#[test]
fn sysfs_dev_reads_as_major_and_minor() {
    assert_eq!(parse_dev("254:6\n"), Some((254, 6)));
    assert_eq!(parse_dev("8:0"), Some((8, 0)));
    for bad in [
        "", "254", "254:", ":6", "254:6:1", "+254:6", "254: 6", "a:b\n",
    ] {
        assert_eq!(parse_dev(bad), None, "{bad:?}");
    }
}

/// An issuer image's disk: the config partition sixth, `nl-people`'s
/// seventh, the data partition eighth.
fn issuer_disk() -> Fake {
    let extent = |start, sectors| Extent { start, sectors };
    let mut fake = Fake::new();
    fake.partitions = vec![
        part("vda1", "ninelives-esp", "vda"),
        part("vda2", "ninelives-root-a", "vda"),
        part("vda6", LABEL, "vda"),
        part("vda7", PEOPLE_LABEL, "vda"),
        part("vda8", "ninelives-data", "vda"),
    ];
    fake.extents = vec![
        ("vda1".into(), extent(2048, 131_072)),
        ("vda2".into(), extent(133_120, 1_048_576)),
        ("vda6".into(), extent(1_181_696, SECTORS)),
        ("vda7".into(), extent(1_183_744, SECTORS)),
        ("vda8".into(), extent(1_185_792, 1_048_576)),
    ];
    fake
}

fn failed_for(fake: &mut Fake, label: &str) -> &'static str {
    let step = open(fake, label).unwrap_err().step;
    assert_eq!(fake.held, None, "{label}: {step}: the fd must be closed");
    step
}

#[test]
fn each_label_opens_only_its_own_partition() {
    let mut fake = issuer_disk();
    open(&mut fake, LABEL).unwrap();
    assert_eq!(fake.held.as_deref(), Some("vda6"));
    let mut fake = issuer_disk();
    open(&mut fake, PEOPLE_LABEL).unwrap();
    assert_eq!(fake.held.as_deref(), Some("vda7"));
}

#[test]
fn a_missing_people_partition_opens_nothing_for_it_and_leaves_the_other() {
    let mut fake = issuer_disk();
    fake.partitions.retain(|p| p.name != "vda7");
    assert_eq!(failed_for(&mut fake, PEOPLE_LABEL), NOT_FOUND);
    assert_eq!(fake.opens, 0);
    // The config partition is never a stand-in for it.
    open(&mut fake, LABEL).unwrap();
    assert_eq!(fake.held.as_deref(), Some("vda6"));
}

#[test]
fn a_duplicated_label_opens_neither_copy() {
    // Two `ninelives-people`: neither is opened.
    let mut fake = issuer_disk();
    fake.partitions.push(part("vda9", PEOPLE_LABEL, "vda"));
    assert_eq!(failed_for(&mut fake, PEOPLE_LABEL), TWO_MATCHES);
    assert_eq!(fake.opens, 0);
    // The people partition renamed `ninelives-config`: two of that name,
    // and none of the other.
    let mut fake = issuer_disk();
    for p in &mut fake.partitions {
        if p.name == "vda7" {
            p.label = Some(LABEL.to_owned());
        }
    }
    assert_eq!(failed_for(&mut fake, LABEL), TWO_MATCHES);
    assert_eq!(failed_for(&mut fake, PEOPLE_LABEL), NOT_FOUND);
    assert_eq!(fake.opens, 0);
}

#[test]
fn the_two_partitions_must_not_overlap() {
    let mut fake = issuer_disk();
    for (name, e) in &mut fake.extents {
        if name == "vda7" {
            *e = Extent {
                start: 1_181_696 + 8,
                sectors: SECTORS,
            };
        }
    }
    assert_eq!(failed_for(&mut fake, PEOPLE_LABEL), OVERLAP);
    assert_eq!(failed_for(&mut fake, LABEL), OVERLAP);
}

#[test]
fn a_label_outside_the_provisioning_partitions_is_never_looked_for() {
    for label in [
        "ninelives-data",
        "ninelives-root-a",
        "ninelives-esp",
        crate::volumes::PARTITION,
        "ninelives-volumes-sums",
        "",
    ] {
        let mut fake = issuer_disk();
        assert_eq!(failed_for(&mut fake, label), NOT_FOUND, "{label}");
        assert_eq!(fake.opens, 0, "{label}");
    }
}

#[test]
fn each_launcher_takes_only_its_own_label_s_partition_and_only_once() {
    let mut held = Vec::new();
    keep(&mut held, LABEL, "config fd");
    keep(&mut held, PEOPLE_LABEL, "people fd");
    // A service that holds no partition gets none.
    assert_eq!(take(&mut held, None), None);
    // nl-people's launcher gets its own, never the config partition.
    assert_eq!(take(&mut held, Some(PEOPLE_LABEL)), Some("people fd"));
    assert_eq!(take(&mut held, Some(PEOPLE_LABEL)), None);
    assert_eq!(held, [(LABEL, "config fd")]);
    assert_eq!(take(&mut held, Some(LABEL)), Some("config fd"));
    assert!(held.is_empty());
    // A label boot did not open gives nothing, not another's partition.
    let mut held = Vec::new();
    keep(&mut held, LABEL, "config fd");
    assert_eq!(take(&mut held, Some(PEOPLE_LABEL)), None);
    assert_eq!(take(&mut held, Some("ninelives-data")), None);
    // A label kept twice keeps only the later fd.
    keep(&mut held, LABEL, "second");
    assert_eq!(held, [(LABEL, "second")]);
}
