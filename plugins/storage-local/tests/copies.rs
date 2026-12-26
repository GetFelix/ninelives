//! Copies made for a try (0035), on a small XFS of their own, since they need a
//! file system that clones. Mounting one takes root and mkfs.xfs: without them each
//! test says so and passes. CI runs them as root and with `NL_XFS=1`, which makes
//! that a failure.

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
use std::os::unix::fs::{FileExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use nl_storage_local::attach::answer;
use nl_storage_local::attach::wire::{Reason, Reply, Request};
use nl_storage_local::tries::{LEAST_LINE, No, Why};
use nl_storage_local::{Action, Key, Part, Step, StepError, Store, VolumeId};

const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;

/// An XFS on a sparse file, unmounted at the end. One test at a time has one:
/// starting `mount` copies every open file of the process for a moment, so a
/// store that another test has just closed could still be held.
struct Xfs(PathBuf, #[expect(dead_code)] MutexGuard<'static, ()>);

impl Xfs {
    fn new(gib: u64) -> Option<Self> {
        static ONE: Mutex<()> = Mutex::new(());
        static N: AtomicUsize = AtomicUsize::new(0);
        let one = ONE.lock().unwrap_or_else(PoisonError::into_inner);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("nl-copies-{}-{n}", std::process::id()));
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

/// `volume` of 16 MiB, web's, with a written half.
fn make(xfs: &Xfs, store: &mut Store, volume: &str) {
    let action = Action::Create {
        length: 16 * MIB,
        owner: id("web"),
    };
    step(store, volume, 1, action);
    write(&xfs.file(volume), 0, 8, 7);
}

fn step(store: &mut Store, volume: &str, key: u8, action: Action) {
    let step = Step {
        volume: id(volume),
        epoch: 1,
        key: Key::new(&[key]).unwrap(),
        action,
    };
    store.step(&step).unwrap();
}

fn write(file: &Path, at_mib: u64, mib: u64, byte: u8) {
    let f = fs::OpenOptions::new().write(true).open(file).unwrap();
    let all = vec![byte; usize::try_from(mib * MIB).unwrap()];
    f.write_all_at(&all, at_mib * MIB).unwrap();
    f.sync_all().unwrap();
}

fn part(volumes: &[&str]) -> Part {
    Part {
        vm: id("web"),
        epoch: 5,
        owner: id("try-web"),
        copy: id("try"),
        ends: 100,
        volumes: volumes
            .iter()
            .map(|v| (id(v), id(&format!("t-{v}"))))
            .collect(),
    }
}

/// As it is prepared while something looks.
fn ready(store: &mut Store, part: &Part) -> Result<(), StepError> {
    store.look(0).unwrap();
    store.ready(part)
}

#[test]
fn a_clone_is_its_volume_at_that_moment_and_takes_no_room() {
    let Some(xfs) = Xfs::new(8) else { return };
    let mut store = Store::open(&xfs.at(), 32 * MIB).unwrap();
    make(&xfs, &mut store, "root");
    make(&xfs, &mut store, "data");
    // The VM runs, with its files open to write.
    let (web, root) = (id("web"), id("root"));
    let qemu = store.attach(&root, &web, 5, 1, false, true).unwrap();
    let both = part(&["root", "data"]);
    ready(&mut store, &both).unwrap();
    ready(&mut store, &both).unwrap();
    // Not a disk yet, for anybody.
    let early = store.attach(&id("t-root"), &id("try-web"), 1, 1, false, false);
    assert!(matches!(early, Err(StepError::Mismatch(_))), "{early:?}");
    write(&xfs.file("root"), 4, 1, 9);
    store.clone_ready(&both).unwrap();
    write(&xfs.file("root"), 4, 1, 1);
    drop(qemu);

    let clone = fs::read(xfs.file("t-root")).unwrap();
    assert_eq!(clone.len() as u64, 16 * MIB);
    let at = |mib: u64| clone[usize::try_from(mib * MIB).unwrap()];
    assert_eq!((at(0), at(4), at(5), at(8)), (7, 9, 7, 0));
    // The store was full before it, and promises it nothing.
    let facts = store.facts().unwrap();
    assert_eq!((facts.allocated, facts.volumes), (32 * MIB, 4));
    let (fd, length) = store
        .attach(&id("t-root"), &id("try-web"), 1, 1, false, true)
        .unwrap();
    assert_eq!(length, 16 * MIB);
    drop(fd);
    // Nobody else's, and never made a second time from another moment.
    let other = store.attach(&id("t-root"), &web, 9, 1, false, false);
    assert!(matches!(other, Err(StepError::Owner)));
    for again in [ready(&mut store, &both), store.clone_ready(&both)] {
        assert!(matches!(again, Err(StepError::Exists { .. })), "{again:?}");
    }
    // What the copy writes is its own.
    write(&xfs.file("t-root"), 0, 1, 3);
    assert_eq!(fs::read(xfs.file("root")).unwrap()[0], 7);
}

#[test]
fn what_is_refused() {
    let Some(xfs) = Xfs::new(8) else { return };
    let mut store = Store::open(&xfs.at(), 64 * MIB).unwrap();
    make(&xfs, &mut store, "root");
    let mut refused = |change: &dyn Fn(&mut Part)| {
        let mut p = part(&["root"]);
        change(&mut p);
        ready(&mut store, &p).unwrap_err()
    };
    assert!(matches!(refused(&|p| p.vm = id("db")), StepError::Owner));
    assert!(matches!(
        refused(&|p| p.volumes[0].0 = id("no")),
        StepError::Missing
    ));
    assert!(matches!(
        refused(&|p| p.volumes.clear()),
        StepError::BadLength
    ));
    // Another volume's name.
    assert!(matches!(
        refused(&|p| p.volumes[0].1 = id("root")),
        StepError::Exists { .. }
    ));
    // A driver whose claim is over.
    drop(store.attach(&id("root"), &id("web"), 6, 1, true, false));
    let late = ready(&mut store, &part(&["root"]));
    assert!(matches!(late, Err(StepError::Fenced { held: 6 })));
    // Never prepared.
    let mut p = part(&["root"]);
    p.epoch = 6;
    assert!(matches!(store.clone_ready(&p), Err(StepError::Missing)));
    ready(&mut store, &p).unwrap();
    store.clone_ready(&p).unwrap();
    // A copy of a copy.
    let mut second = part(&["t-root"]);
    (second.vm, second.copy) = (id("try-web"), id("again"));
    assert!(matches!(ready(&mut store, &second), Err(StepError::OfTry)));
}

#[test]
fn a_machine_that_died_before_the_clone_has_no_disk_of_it() {
    let Some(xfs) = Xfs::new(8) else { return };
    let mut store = Store::open(&xfs.at(), 64 * MIB).unwrap();
    make(&xfs, &mut store, "root");
    ready(&mut store, &part(&["root"])).unwrap();
    drop(store);
    let mut store = Store::open(&xfs.at(), 64 * MIB).unwrap();
    assert_eq!(store.sweep().unwrap(), 0);
    let opened = store.attach(&id("t-root"), &id("try-web"), 1, 1, false, false);
    assert!(matches!(opened, Err(StepError::Mismatch(_))));
    step(&mut store, "t-root", 1, Action::Delete);
    assert!(!xfs.file("t-root").exists());
    // Its name is used up, as any deleted volume's.
    assert!(matches!(
        ready(&mut store, &part(&["root"])),
        Err(StepError::Exists { .. })
    ));
}

/// A VM that is off has no epoch, and nothing of it open.
#[test]
fn a_vm_that_is_off_is_cloned_while_nobody_has_its_volumes() {
    let Some(xfs) = Xfs::new(9) else { return };
    let mut store = Store::open(&xfs.at(), 64 * MIB).unwrap();
    make(&xfs, &mut store, "root");
    let mut p = part(&["root"]);
    p.epoch = 0;
    let (fd, _) = store
        .attach(&id("root"), &id("web"), 5, 1, false, false)
        .unwrap();
    assert!(matches!(ready(&mut store, &p), Err(StepError::InUse)));
    drop(fd);
    store.detach(&id("web"), 5).unwrap();
    ready(&mut store, &p).unwrap();
    store.clone_ready(&p).unwrap();
    assert!(xfs.file("t-root").metadata().unwrap().len() == 16 * MIB);
    // Attached in between, it is refused again.
    p.volumes[0].1 = id("u-root");
    p.copy = id("other");
    ready(&mut store, &p).unwrap();
    store
        .attach(&id("root"), &id("web"), 6, 1, false, false)
        .unwrap();
    assert!(matches!(store.clone_ready(&p), Err(StepError::InUse)));
}

/// The rule of 0035 with a real disk under it: 9 GiB, of which a try needs 6
/// free.
#[test]
fn a_try_stands_still_and_ends_for_room_and_the_rest_stays() {
    let Some(xfs) = Xfs::new(9) else { return };
    let mut store = Store::open(&xfs.at(), 64 * MIB).unwrap();
    make(&xfs, &mut store, "root");
    let p = part(&["root"]);
    ready(&mut store, &p).unwrap();
    store.clone_ready(&p).unwrap();
    let look = |store: &mut Store| {
        let v = store.look(50).unwrap();
        let end: Vec<Why> = v.end.iter().map(|(_, why)| *why).collect();
        (end, store.low().to_vec())
    };
    assert_eq!(look(&mut store), (vec![], vec![]));
    // Room that is taken without writing it.
    let rest = fs::File::create(xfs.at().join("rest")).unwrap();
    let free_to = |left: u64| {
        rustix::fs::fallocate(
            &rest,
            rustix::fs::FallocateFlags::PUNCH_HOLE | rustix::fs::FallocateFlags::KEEP_SIZE,
            0,
            16 * GIB,
        )
        .unwrap();
        let s = rustix::fs::fstatvfs(&rest).unwrap();
        let take = (s.f_bavail * s.f_frsize).saturating_sub(left);
        rustix::fs::fallocate(&rest, rustix::fs::FallocateFlags::empty(), 0, take).unwrap();
    };
    let line = LEAST_LINE;
    let low = vec![id("try")];
    free_to(2 * line - 64 * MIB);
    assert_eq!(look(&mut store), (vec![], low.clone()));
    let asked = answer(&mut store, &Request::Low).0;
    assert_eq!(asked, Reply::Stand(vec![id("try-web")]));
    // It goes on only with as much as a new one needs.
    free_to(2 * line + 256 * MIB);
    assert_eq!(look(&mut store), (vec![], low.clone()));
    let mut other = part(&["root"]);
    (other.copy, other.volumes[0].1) = (id("late"), id("l-root"));
    let refused = ready(&mut store, &other);
    assert!(matches!(refused, Err(StepError::Try(No::Room { .. }))));
    let sent = answer(&mut store, &Request::Ready(other)).0;
    assert_eq!(sent, Reply::Refused(Reason::Room));
    free_to(3 * line + 64 * MIB);
    assert_eq!(look(&mut store), (vec![], vec![]));

    free_to(line - 64 * MIB);
    let (_fd, _) = store
        .attach(&id("t-root"), &id("try-web"), 1, 1, false, false)
        .unwrap();
    assert_eq!(look(&mut store), (vec![Why::Room], vec![]));
    assert_eq!(fs::metadata(xfs.file("t-root")).unwrap().blocks(), 0);
    assert_eq!(look(&mut store), (vec![], vec![]));
    // Only what had the mark.
    assert_eq!(fs::read(xfs.file("root")).unwrap()[0], 7);
}

#[test]
fn a_try_that_is_kept_is_promised_its_room() {
    let Some(xfs) = Xfs::new(8) else { return };
    let mut store = Store::open(&xfs.at(), 32 * MIB).unwrap();
    make(&xfs, &mut store, "root");
    make(&xfs, &mut store, "data");
    let both = part(&["root", "data"]);
    ready(&mut store, &both).unwrap();
    let keep = |store: &mut Store, volume: &str, key: u8| {
        store.step(&Step {
            volume: id(volume),
            epoch: 1,
            key: Key::new(&[key]).unwrap(),
            action: Action::Keep,
        })
    };
    let early = keep(&mut store, "t-root", 1);
    assert!(matches!(early, Err(StepError::Mismatch(_))));
    store.clone_ready(&both).unwrap();
    // The two that are there were promised all of it.
    let full = keep(&mut store, "t-root", 2);
    assert!(matches!(full, Err(StepError::NoRoom { .. })));
    step(&mut store, "data", 9, Action::Delete);
    keep(&mut store, "t-root", 3).unwrap();
    keep(&mut store, "t-root", 4).unwrap();
    assert_eq!(store.facts().unwrap().allocated, 32 * MIB);
    // Only the other one still ends.
    assert_eq!(store.look(100).unwrap().end, [(id("try"), Why::Time)]);
    assert_eq!(fs::read(xfs.file("t-root")).unwrap()[0], 7);
    assert_eq!(fs::metadata(xfs.file("t-data")).unwrap().len(), 0);
    let gone = keep(&mut store, "t-data", 5);
    assert!(matches!(gone, Err(StepError::Ended)));
}

#[test]
fn a_volume_in_too_many_pieces_is_refused_and_a_try_ends_in_time() {
    let Some(xfs) = Xfs::new(8) else { return };
    let mut store = Store::open(&xfs.at(), GIB).unwrap();
    make(&xfs, &mut store, "root");
    let p = part(&["root"]);
    ready(&mut store, &p).unwrap();
    store.clone_ready(&p).unwrap();
    assert_eq!(store.look(99).unwrap().end, []);
    assert_eq!(store.look(100).unwrap().end, [(id("try"), Why::Time)]);

    let action = Action::Create {
        length: 512 * MIB,
        owner: id("web"),
    };
    step(&mut store, "worn", 2, action);
    let f = fs::OpenOptions::new()
        .write(true)
        .open(xfs.file("worn"))
        .unwrap();
    for n in 0..20_100 {
        f.write_all_at(&[1; 4096], n * 5 * 4096).unwrap();
    }
    f.sync_all().unwrap();
    let mut worn = part(&["worn"]);
    worn.copy = id("other");
    let no = ready(&mut store, &worn);
    assert!(matches!(no, Err(StepError::Try(No::Pieces { pieces, .. })) if pieces > 20_000));
}

/// ext4 and tmpfs, as in a development image.
#[test]
fn where_files_cant_be_cloned_it_says_so() {
    let dir = std::env::temp_dir().join(format!("nl-noclone-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let here = fs::File::create(dir.join("a")).unwrap();
    here.set_len(4096).unwrap();
    let to = fs::File::create(dir.join("b")).unwrap();
    let clones = rustix::fs::ioctl_ficlone(&to, &here).is_ok();
    let mut store = Store::open(&dir, 64 * MIB).unwrap();
    let action = Action::Create {
        length: MIB,
        owner: id("web"),
    };
    step(&mut store, "root", 1, action);
    let unwatched = store.ready(&part(&["root"]));
    assert!(matches!(unwatched, Err(StepError::Unwatched)));
    let done =
        ready(&mut store, &part(&["root"])).and_then(|()| store.clone_ready(&part(&["root"])));
    let _ = fs::remove_dir_all(&dir);
    match done {
        Ok(()) => assert!(clones),
        Err(StepError::NoClones | StepError::Try(No::Room { .. })) => assert!(!clones),
        Err(StepError::Io(e)) => assert!(!clones, "{e}"),
        Err(e) => panic!("{e}"),
    }
}

/// One volume that can't be ended keeps no other from giving its room back.
#[test]
fn a_volume_that_cant_be_ended_leaves_the_rest_to_end() {
    let Some(xfs) = Xfs::new(8) else { return };
    let mut store = Store::open(&xfs.at(), GIB).unwrap();
    let all = ["a", "b", "c", "d"];
    for volume in all {
        make(&xfs, &mut store, volume);
    }
    let p = part(&all);
    ready(&mut store, &p).unwrap();
    store.clone_ready(&p).unwrap();
    for broken in ["t-b", "t-c"] {
        fs::remove_file(xfs.file(broken)).unwrap();
        fs::create_dir(xfs.file(broken)).unwrap();
    }
    assert!(store.look(100).is_err());
    for ended in ["t-a", "t-d"] {
        assert_eq!(fs::metadata(xfs.file(ended)).unwrap().len(), 0, "{ended}");
    }
}
