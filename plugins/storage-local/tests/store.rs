//! The store against a real directory: steps, the fence, idempotency,
//! room, crashes between acting and recording, and the probe.

#![cfg(target_os = "linux")]
#![deny(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use nl_storage_local::{ALIGN, Action, Key, Outcome, Record, Step, StepError, Store, VolumeId};

const MIB: u64 = 1 << 20;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "nl-storage-local-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn id(s: &str) -> VolumeId {
    VolumeId::new(s).unwrap()
}

fn step(volume: &str, epoch: u64, key: u8, action: Action) -> Step {
    Step {
        volume: id(volume),
        epoch,
        key: Key::new(&[key]).unwrap(),
        action,
    }
}

fn file(dir: &TempDir, volume: &str) -> PathBuf {
    dir.0.join("volumes").join(format!("{volume}.raw"))
}

fn record(dir: &TempDir, volume: &str) -> Record {
    Record::decode(&fs::read_to_string(dir.0.join("state").join(volume)).unwrap()).unwrap()
}

#[test]
fn create_grow_delete() {
    let dir = TempDir::new();
    let mut store = Store::open(&dir.0, 64 * MIB).unwrap();
    assert_eq!(
        store
            .step(&step("d0", 1, 1, Action::Create { length: 8 * MIB }))
            .unwrap(),
        Outcome::Applied
    );
    let meta = fs::metadata(file(&dir, "d0")).unwrap();
    assert_eq!(meta.len(), 8 * MIB);
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    // Sparse: nothing written yet takes no blocks.
    assert!(store.facts().unwrap().written < MIB);

    store
        .step(&step("d0", 1, 2, Action::Grow { length: 16 * MIB }))
        .unwrap();
    assert_eq!(fs::metadata(file(&dir, "d0")).unwrap().len(), 16 * MIB);
    let facts = store.facts().unwrap();
    assert_eq!(
        (facts.capacity, facts.allocated, facts.volumes),
        (64 * MIB, 16 * MIB, 1)
    );

    store.step(&step("d0", 1, 3, Action::Delete)).unwrap();
    assert!(!file(&dir, "d0").exists());
    let r = record(&dir, "d0");
    assert!(r.deleted);
    assert_eq!(r.length, 0);
    assert_eq!(store.facts().unwrap().allocated, 0);
    // The id is not reused.
    assert!(matches!(
        store.step(&step("d0", 2, 4, Action::Create { length: 8 * MIB })),
        Err(StepError::Deleted)
    ));
    assert!(matches!(
        store.open_volume(&id("d0"), false),
        Err(StepError::Deleted)
    ));
}

#[test]
fn a_late_holder_is_fenced() {
    let dir = TempDir::new();
    let mut store = Store::open(&dir.0, 64 * MIB).unwrap();
    store
        .step(&step("d0", 3, 1, Action::Create { length: 4 * MIB }))
        .unwrap();
    // A new holder raises the epoch with its first step.
    store
        .step(&step("d0", 4, 2, Action::Grow { length: 8 * MIB }))
        .unwrap();
    assert_eq!(record(&dir, "d0").epoch, 4);
    // The old holder wakes and acts: refused, and nothing changes.
    match store.step(&step("d0", 3, 3, Action::Delete)) {
        Err(StepError::Fenced { held: 4 }) => {}
        other => panic!("{other:?}"),
    }
    assert!(file(&dir, "d0").exists());
    // Even a key it used before is refused once fenced.
    assert!(matches!(
        store.step(&step("d0", 3, 1, Action::Create { length: 4 * MIB })),
        Err(StepError::Fenced { .. })
    ));
}

#[test]
fn a_new_holder_fences_even_when_its_step_is_replayed_or_refused() {
    let dir = TempDir::new();
    let mut store = Store::open(&dir.0, 16 * MIB).unwrap();
    let create = Action::Create { length: 4 * MIB };
    store.step(&step("d0", 3, 1, create)).unwrap();
    // The new holder repeats the last step, not knowing how it ended.
    assert_eq!(
        store.step(&step("d0", 4, 1, create)).unwrap(),
        Outcome::Replayed
    );
    assert!(matches!(
        store.step(&step("d0", 3, 2, Action::Delete)),
        Err(StepError::Fenced { held: 4 })
    ));
    // The next one's step is refused for its length.
    assert!(matches!(
        store.step(&step("d0", 5, 3, Action::Grow { length: 2 * MIB })),
        Err(StepError::Shrink { .. })
    ));
    assert!(matches!(
        store.step(&step("d0", 4, 4, Action::Delete)),
        Err(StepError::Fenced { held: 5 })
    ));
    assert!(file(&dir, "d0").exists());
}

#[test]
fn a_file_that_is_not_its_records_length() {
    let dir = TempDir::new();
    let mut store = Store::open(&dir.0, 64 * MIB).unwrap();
    let create = Action::Create { length: 4 * MIB };
    store.step(&step("d0", 1, 1, create)).unwrap();
    let set_len = |n: u64| {
        fs::OpenOptions::new()
            .write(true)
            .open(file(&dir, "d0"))
            .unwrap()
            .set_len(n)
            .unwrap();
    };
    // A grow that never got its record, and is no longer wanted.
    set_len(8 * MIB);
    assert!(store.open_volume(&id("d0"), false).is_err());
    let same = Action::Grow { length: 4 * MIB };
    store.step(&step("d0", 1, 2, same)).unwrap();
    assert_eq!(fs::metadata(file(&dir, "d0")).unwrap().len(), 4 * MIB);
    assert!(store.open_volume(&id("d0"), false).is_ok());
    // A file that lost its end is not grown over.
    set_len(MIB);
    assert!(matches!(
        store.step(&step("d0", 1, 3, Action::Grow { length: 8 * MIB })),
        Err(StepError::Mismatch(_))
    ));
    assert_eq!(fs::metadata(file(&dir, "d0")).unwrap().len(), MIB);
    // Nor is a volume whose file is gone as a create asks.
    fs::remove_file(file(&dir, "d0")).unwrap();
    for (key, action) in [(4, create), (5, Action::Grow { length: 8 * MIB })] {
        assert!(matches!(
            store.step(&step("d0", 1, key, action)),
            Err(StepError::Mismatch(_))
        ));
    }
}

#[test]
fn a_repeated_key_is_replayed() {
    let dir = TempDir::new();
    let mut store = Store::open(&dir.0, 64 * MIB).unwrap();
    let s = step("d0", 1, 9, Action::Create { length: 4 * MIB });
    assert_eq!(store.step(&s).unwrap(), Outcome::Applied);
    assert_eq!(store.step(&s).unwrap(), Outcome::Replayed);
    // A new key for the same create is applied again, idempotently.
    assert_eq!(
        store
            .step(&step("d0", 1, 10, Action::Create { length: 4 * MIB }))
            .unwrap(),
        Outcome::Applied
    );
    assert!(matches!(
        store.step(&step("d0", 1, 11, Action::Create { length: 8 * MIB })),
        Err(StepError::Exists { length }) if length == 4 * MIB
    ));
}

#[test]
fn lengths_and_room() {
    let dir = TempDir::new();
    let mut store = Store::open(&dir.0, 16 * MIB).unwrap();
    for length in [0, ALIGN + 1, 32 * MIB] {
        assert!(
            matches!(
                store.step(&step("d0", 1, 1, Action::Create { length })),
                Err(StepError::BadLength)
            ),
            "{length}"
        );
    }
    store
        .step(&step("d0", 1, 1, Action::Create { length: 12 * MIB }))
        .unwrap();
    match store.step(&step("d1", 1, 1, Action::Create { length: 8 * MIB })) {
        Err(StepError::NoRoom { need, free }) => assert_eq!((need, free), (8 * MIB, 4 * MIB)),
        other => panic!("{other:?}"),
    }
    assert!(!file(&dir, "d1").exists());
    assert!(matches!(
        store.step(&step("d0", 1, 2, Action::Grow { length: 20 * MIB })),
        Err(StepError::BadLength)
    ));
    assert!(matches!(
        store.step(&step("d0", 1, 2, Action::Grow { length: 8 * MIB })),
        Err(StepError::Shrink { .. })
    ));
    assert!(matches!(
        store.step(&step("d9", 1, 2, Action::Grow { length: 8 * MIB })),
        Err(StepError::Missing)
    ));
    store
        .step(&step("d0", 1, 3, Action::Grow { length: 16 * MIB }))
        .unwrap();
    // Deleting gives the room back.
    store.step(&step("d0", 1, 4, Action::Delete)).unwrap();
    store
        .step(&step("d1", 1, 1, Action::Create { length: 16 * MIB }))
        .unwrap();
}

#[test]
fn one_process_at_a_time() {
    let dir = TempDir::new();
    let _store = Store::open(&dir.0, MIB).unwrap();
    assert!(Store::open(&dir.0, MIB).is_err());
}

#[test]
fn crashes_between_acting_and_recording() {
    let dir = TempDir::new();
    {
        let mut store = Store::open(&dir.0, 64 * MIB).unwrap();
        store
            .step(&step("d0", 1, 1, Action::Create { length: 4 * MIB }))
            .unwrap();
        store
            .step(&step("d1", 1, 1, Action::Create { length: 4 * MIB }))
            .unwrap();
    }
    // A create that made its file and died: an orphan, which a create
    // reuses and a sweep removes.
    fs::write(file(&dir, "d2"), b"left over").unwrap();
    // A grow that truncated the file and died before its record.
    fs::OpenOptions::new()
        .write(true)
        .open(file(&dir, "d0"))
        .unwrap()
        .set_len(8 * MIB)
        .unwrap();
    // A delete that recorded and died before removing the file.
    let mut r = record(&dir, "d1");
    r.deleted = true;
    r.length = 0;
    r.remember(Key::new(&[7]).unwrap());
    fs::write(dir.0.join("state").join("d1"), r.encode()).unwrap();
    // A record write that died before its rename.
    fs::write(dir.0.join("state").join(".d9.tmp"), "epoch 1\n").unwrap();

    let mut store = Store::open(&dir.0, 64 * MIB).unwrap();
    let seen = store.probe().unwrap();
    let summary: Vec<_> = seen
        .iter()
        .map(|o| {
            (
                o.volume.as_str().to_owned(),
                o.record.as_ref().map(|r| (r.length, r.deleted)),
                o.file_length,
            )
        })
        .collect();
    assert_eq!(
        summary,
        [
            ("d0".to_owned(), Some((4 * MIB, false)), Some(8 * MIB)),
            ("d1".to_owned(), Some((0, true)), Some(4 * MIB)),
            ("d2".to_owned(), None, Some(9)),
        ]
    );
    // The grown file is not handed to a guest until the grow is repeated.
    assert!(matches!(
        store.open_volume(&id("d0"), false),
        Err(StepError::Mismatch(_))
    ));
    store
        .step(&step("d0", 1, 2, Action::Grow { length: 8 * MIB }))
        .unwrap();
    assert!(store.open_volume(&id("d0"), false).is_ok());
    // Replaying the delete's key finishes it.
    assert_eq!(
        store.step(&step("d1", 1, 7, Action::Delete)).unwrap(),
        Outcome::Replayed
    );
    assert!(!file(&dir, "d1").exists());
    // The orphan's create starts from nothing.
    store
        .step(&step("d2", 1, 1, Action::Create { length: 4 * MIB }))
        .unwrap();
    assert_eq!(fs::read(file(&dir, "d2")).unwrap()[..9], [0u8; 9]);
    store.step(&step("d2", 1, 2, Action::Delete)).unwrap();
    fs::write(file(&dir, "d3"), b"x").unwrap();
    assert_eq!(store.sweep().unwrap(), 2);
    assert!(!file(&dir, "d3").exists());
    assert!(!dir.0.join("state").join(".d9.tmp").exists());
    assert!(file(&dir, "d0").exists());
}

#[test]
fn nothing_follows_a_link() {
    let dir = TempDir::new();
    let target = TempDir::new();
    fs::write(target.0.join("victim"), b"keep").unwrap();
    {
        let _ = Store::open(&dir.0, 64 * MIB).unwrap();
    }
    std::os::unix::fs::symlink(target.0.join("victim"), file(&dir, "d0")).unwrap();
    let mut store = Store::open(&dir.0, 64 * MIB).unwrap();
    assert!(
        store
            .step(&step("d0", 1, 1, Action::Create { length: 4 * MIB }))
            .is_err()
    );
    assert_eq!(fs::read(target.0.join("victim")).unwrap(), b"keep");
    // The state directory itself may not be a link either.
    let link = target.0.join("link");
    std::os::unix::fs::symlink(&dir.0, &link).unwrap();
    drop(store);
    assert!(Store::open(&link, MIB).is_err());
}

#[test]
fn opened_for_a_guest() {
    let dir = TempDir::new();
    let mut store = Store::open(&dir.0, 64 * MIB).unwrap();
    assert!(matches!(
        store.open_volume(&id("d0"), false),
        Err(StepError::Missing)
    ));
    store
        .step(&step("d0", 1, 1, Action::Create { length: 4 * MIB }))
        .unwrap();
    let fd = store.open_volume(&id("d0"), false).unwrap();
    let f = fs::File::from(fd);
    assert_eq!(f.metadata().unwrap().len(), 4 * MIB);
    // O_DIRECT where the filesystem has it; tmpfs refuses it with EINVAL.
    match store.open_volume(&id("d0"), true) {
        Ok(_) => {}
        Err(StepError::Io(e)) => assert_eq!(e.raw_os_error(), Some(22)),
        Err(e) => panic!("{e}"),
    }
}
