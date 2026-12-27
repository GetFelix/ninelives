//! Snapshots of a running VM's volumes (0033), on a small XFS of their own,
//! since they need a file system that clones. Mounting one takes root and
//! mkfs.xfs: without them each test says so and passes. CI runs them as root
//! and with `NL_XFS=1`, which makes that a failure.

#![cfg(target_os = "linux")]
#![deny(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::print_stderr
)]

use std::fs;
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use nl_storage_local::attach::answer;
use nl_storage_local::attach::wire::{Reason, Reply, Request};
use nl_storage_local::{
    Action, Key, MAX_LIVE_PIECES, Record, Snaps, Step, StepError, Store, VolumeId,
};

const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;

/// An XFS on a sparse file, unmounted at the end, one test at a time (as in
/// tests/copies.rs).
struct Xfs(PathBuf, #[expect(dead_code)] MutexGuard<'static, ()>);

impl Xfs {
    fn new(gib: u64) -> Option<Self> {
        static ONE: Mutex<()> = Mutex::new(());
        static N: AtomicUsize = AtomicUsize::new(0);
        let one = ONE.lock().unwrap_or_else(PoisonError::into_inner);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("nl-live-{}-{n}", std::process::id()));
        fs::create_dir_all(p.join("at")).unwrap();
        let image = fs::File::create(p.join("image")).unwrap();
        image.set_len(gib * GIB).unwrap();
        let ran = |program: &str, args: &[&str]| {
            let run = Command::new(program).args(args).current_dir(&p).output();
            run.is_ok_and(|o| o.status.success())
        };
        if ran("mkfs.xfs", &["-q", "-m", "reflink=1", "image"])
            && ran("mount", &["-o", "loop", "image", "at"])
        {
            return Some(Self(p, one));
        }
        let _ = fs::remove_dir_all(&p);
        assert!(
            std::env::var_os("NL_XFS").is_none(),
            "no XFS can be mounted"
        );
        eprintln!("SKIPPED: no XFS can be mounted");
        None
    }

    fn at(&self) -> PathBuf {
        self.0.join("at")
    }

    fn file(&self, volume: &str) -> PathBuf {
        self.at().join(format!("volumes/{volume}.raw"))
    }

    fn snapshot(&self, volume: &str, name: &str) -> PathBuf {
        self.at().join(format!("snapshots/{volume}@{name}.raw"))
    }

    fn record(&self, volume: &str) -> Record {
        Record::decode(&fs::read_to_string(self.at().join("state").join(volume)).unwrap()).unwrap()
    }
}

impl Drop for Xfs {
    fn drop(&mut self) {
        let _ = Command::new("umount").arg(self.at()).status();
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn id(s: &str) -> VolumeId {
    VolumeId::new(s).unwrap()
}

/// `volume` of `mib` MiB, web's, with its first half written with `byte`.
fn make(xfs: &Xfs, store: &mut Store, volume: &str, mib: u64, byte: u8) {
    create(store, volume, mib);
    write(&xfs.file(volume), 0, mib / 2, byte);
}

/// `volume` of `mib` MiB, web's, empty.
fn create(store: &mut Store, volume: &str, mib: u64) {
    let step = Step {
        volume: id(volume),
        epoch: 1,
        key: Key::new(&[1]).unwrap(),
        action: Action::Create {
            length: mib * MIB,
            owner: id("web"),
        },
    };
    store.step(&step).unwrap();
}

fn write(file: &Path, at_mib: u64, mib: u64, byte: u8) {
    let f = fs::OpenOptions::new().write(true).open(file).unwrap();
    let all = vec![byte; usize::try_from(mib * MIB).unwrap()];
    f.write_all_at(&all, at_mib * MIB).unwrap();
    f.sync_all().unwrap();
}

fn snaps(epoch: u64, volumes: &[&str], name: &str) -> Snaps {
    Snaps {
        vm: id("web"),
        epoch,
        volumes: volumes.iter().map(|v| (id(v), id(name))).collect(),
    }
}

#[test]
fn a_running_vms_volumes_are_snapshotted_at_one_moment() {
    let Some(xfs) = Xfs::new(8) else { return };
    let mut store = Store::open(&xfs.at(), 256 * MIB).unwrap();
    make(&xfs, &mut store, "root", 16, 7);
    make(&xfs, &mut store, "data", 16, 5);
    // The VM runs, with both files open to write.
    let web = id("web");
    let held = [
        store.attach(&id("root"), &web, 5, 1, false, true).unwrap(),
        store.attach(&id("data"), &web, 5, 1, false, true).unwrap(),
    ];
    write(&xfs.file("root"), 4, 1, 9);
    store
        .snapshot_running(&snaps(5, &["root", "data"], "noon"))
        .unwrap();
    // What the VM writes after it is the volume's, not the snapshot's.
    write(&xfs.file("root"), 4, 1, 1);
    write(&xfs.file("data"), 0, 1, 2);
    drop(held);

    let root = fs::read(xfs.snapshot("root", "noon")).unwrap();
    let data = fs::read(xfs.snapshot("data", "noon")).unwrap();
    assert_eq!((root.len() as u64, data.len() as u64), (16 * MIB, 16 * MIB));
    let at = |b: &[u8], mib: u64| b[usize::try_from(mib * MIB).unwrap()];
    assert_eq!((at(&root, 0), at(&root, 4), at(&root, 8)), (7, 9, 0));
    assert_eq!((at(&data, 0), at(&data, 8)), (5, 0));
    for v in ["root", "data"] {
        assert_eq!(xfs.record(v).snapshots, vec![(id("noon"), 16 * MIB)]);
    }
    // No temporary file is left.
    let names: Vec<String> = fs::read_dir(xfs.at().join("snapshots"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(names.iter().all(|n| !n.starts_with('.')), "{names:?}");
}

#[test]
fn asked_again_after_a_restart_it_gives_the_same_snapshots() {
    let Some(xfs) = Xfs::new(8) else { return };
    let mut store = Store::open(&xfs.at(), 256 * MIB).unwrap();
    make(&xfs, &mut store, "root", 16, 7);
    let s = snaps(5, &["root"], "noon");
    store.snapshot_running(&s).unwrap();
    write(&xfs.file("root"), 0, 1, 3);
    drop(store);
    let mut store = Store::open(&xfs.at(), 256 * MIB).unwrap();
    store.snapshot_running(&s).unwrap();
    assert_eq!(fs::read(xfs.snapshot("root", "noon")).unwrap()[0], 7);
    assert_eq!(xfs.record("root").snapshots.len(), 1);
}

#[test]
fn what_is_refused_clones_nothing() {
    let Some(xfs) = Xfs::new(8) else { return };
    let mut store = Store::open(&xfs.at(), 256 * MIB).unwrap();
    make(&xfs, &mut store, "root", 16, 7);
    make(&xfs, &mut store, "data", 16, 5);
    let web = id("web");
    drop(store.attach(&id("root"), &web, 6, 1, false, true).unwrap());
    let mut refused = |s: Snaps| store.snapshot_running(&s).unwrap_err();
    assert!(matches!(
        refused(snaps(5, &["data", "root"], "noon")),
        StepError::Fenced { held: 6 }
    ));
    let mut other = snaps(6, &["root"], "noon");
    other.vm = id("db");
    assert!(matches!(refused(other), StepError::Owner));
    assert!(matches!(
        refused(snaps(6, &["root", "nosuch"], "noon")),
        StepError::Missing
    ));
    assert!(matches!(
        refused(snaps(6, &[], "noon")),
        StepError::BadLength
    ));
    let mut twice = snaps(6, &["root", "root"], "noon");
    twice.volumes[1].1 = id("late");
    assert!(matches!(refused(twice), StepError::BadLength));
    // None of them left a snapshot of the volume that was fine.
    assert_eq!(fs::read_dir(xfs.at().join("snapshots")).unwrap().count(), 0);
    assert!(xfs.record("data").snapshots.is_empty());
}

/// A volume in more pieces than a short pause clones is refused before
/// anything is cloned, with its count, for a snapshot of the stopped VM.
#[test]
fn a_volume_in_too_many_pieces_is_refused_whole() {
    let Some(xfs) = Xfs::new(8) else { return };
    let mut store = Store::open(&xfs.at(), 2 * GIB).unwrap();
    make(&xfs, &mut store, "root", 16, 7);
    create(&mut store, "data", 1024);
    // One 4 KiB block in five written: one piece each.
    let f = fs::OpenOptions::new()
        .write(true)
        .open(xfs.file("data"))
        .unwrap();
    let block = [6u8; 4096];
    let n = MAX_LIVE_PIECES + 2;
    for i in 0..n {
        f.write_all_at(&block, i * 5 * 4096).unwrap();
    }
    f.sync_all().unwrap();
    drop(f);
    let s = snaps(5, &["root", "data"], "noon");
    match store.snapshot_running(&s) {
        Err(StepError::Pieces { volume, pieces }) => {
            assert_eq!(volume, id("data"));
            assert!(pieces > MAX_LIVE_PIECES, "{pieces}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(fs::read_dir(xfs.at().join("snapshots")).unwrap().count(), 0);
    // Through the driver's socket, it is its own reason.
    let reply = answer(&mut store, &Request::Snapshot(s)).0;
    assert_eq!(reply, Reply::Refused(Reason::Pieces));
}
