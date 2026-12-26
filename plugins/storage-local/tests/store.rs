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
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use nl_storage_local::tries::{MAX_PIECES, Try};
use nl_storage_local::{
    ALIGN, Action, Beside, Key, Outcome, Record, Step, StepError, Store, VolumeId,
};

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

/// The volume's file as its owner's QEMU gets it.
fn opened(
    store: &mut Store,
    volume: &str,
    direct: bool,
) -> Result<std::os::fd::OwnedFd, StepError> {
    store
        .attach(&id(volume), &id("web-1"), 1, 1, false, direct)
        .map(|(fd, _)| fd)
}

fn file(dir: &TempDir, volume: &str) -> PathBuf {
    dir.0.join("volumes").join(format!("{volume}.raw"))
}

/// Where a create fills the volume's file.
fn filling(dir: &TempDir, volume: &str) -> PathBuf {
    dir.0.join("volumes").join(format!(".{volume}.new"))
}

fn create(length: u64) -> Action {
    Action::Create {
        length,
        owner: id("web-1"),
    }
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
            .step(&step(
                "d0",
                1,
                1,
                Action::Create {
                    length: 8 * MIB,
                    owner: id("web-1"),
                }
            ))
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
        store.step(&step(
            "d0",
            2,
            4,
            Action::Create {
                length: 8 * MIB,
                owner: id("web-1"),
            }
        )),
        Err(StepError::Deleted)
    ));
    assert!(matches!(
        opened(&mut store, "d0", false),
        Err(StepError::Deleted)
    ));
}

#[test]
fn a_late_holder_is_fenced() {
    let dir = TempDir::new();
    let mut store = Store::open(&dir.0, 64 * MIB).unwrap();
    store
        .step(&step(
            "d0",
            3,
            1,
            Action::Create {
                length: 4 * MIB,
                owner: id("web-1"),
            },
        ))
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
        store.step(&step(
            "d0",
            3,
            1,
            Action::Create {
                length: 4 * MIB,
                owner: id("web-1"),
            }
        )),
        Err(StepError::Fenced { .. })
    ));
}

#[test]
fn a_new_holder_fences_even_when_its_step_is_replayed_or_refused() {
    let dir = TempDir::new();
    let mut store = Store::open(&dir.0, 16 * MIB).unwrap();
    let create = Action::Create {
        length: 4 * MIB,
        owner: id("web-1"),
    };
    store.step(&step("d0", 3, 1, create.clone())).unwrap();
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
    let create = Action::Create {
        length: 4 * MIB,
        owner: id("web-1"),
    };
    store.step(&step("d0", 1, 1, create.clone())).unwrap();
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
    assert!(opened(&mut store, "d0", false).is_err());
    let same = Action::Grow { length: 4 * MIB };
    store.step(&step("d0", 1, 2, same)).unwrap();
    assert_eq!(fs::metadata(file(&dir, "d0")).unwrap().len(), 4 * MIB);
    assert!(opened(&mut store, "d0", false).is_ok());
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
    let s = step(
        "d0",
        1,
        9,
        Action::Create {
            length: 4 * MIB,
            owner: id("web-1"),
        },
    );
    assert_eq!(store.step(&s).unwrap(), Outcome::Applied);
    assert_eq!(store.step(&s).unwrap(), Outcome::Replayed);
    // A new key for the same create is applied again, idempotently.
    assert_eq!(
        store
            .step(&step(
                "d0",
                1,
                10,
                Action::Create {
                    length: 4 * MIB,
                    owner: id("web-1"),
                }
            ))
            .unwrap(),
        Outcome::Applied
    );
    assert!(matches!(
        store.step(&step("d0", 1, 11, Action::Create {
                length: 8 * MIB,
                owner: id("web-1"),
            })),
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
                store.step(&step(
                    "d0",
                    1,
                    1,
                    Action::Create {
                        length,
                        owner: id("web-1")
                    }
                )),
                Err(StepError::BadLength)
            ),
            "{length}"
        );
    }
    store
        .step(&step(
            "d0",
            1,
            1,
            Action::Create {
                length: 12 * MIB,
                owner: id("web-1"),
            },
        ))
        .unwrap();
    match store.step(&step(
        "d1",
        1,
        1,
        Action::Create {
            length: 8 * MIB,
            owner: id("web-1"),
        },
    )) {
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
        .step(&step(
            "d1",
            1,
            1,
            Action::Create {
                length: 16 * MIB,
                owner: id("web-1"),
            },
        ))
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
            .step(&step(
                "d0",
                1,
                1,
                Action::Create {
                    length: 4 * MIB,
                    owner: id("web-1"),
                },
            ))
            .unwrap();
        store
            .step(&step(
                "d1",
                1,
                1,
                Action::Create {
                    length: 4 * MIB,
                    owner: id("web-1"),
                },
            ))
            .unwrap();
    }
    // A create that filled its file and died before its record.
    fs::write(filling(&dir, "d2"), b"left over").unwrap();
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
        ]
    );
    // The grown file is not handed to a guest until the grow is repeated.
    assert!(matches!(
        opened(&mut store, "d0", false),
        Err(StepError::Mismatch(_))
    ));
    store
        .step(&step("d0", 1, 2, Action::Grow { length: 8 * MIB }))
        .unwrap();
    assert!(opened(&mut store, "d0", false).is_ok());
    // Replaying the delete's key finishes it.
    assert_eq!(
        store.step(&step("d1", 1, 7, Action::Delete)).unwrap(),
        Outcome::Replayed
    );
    assert!(!file(&dir, "d1").exists());
    // The next create starts from nothing.
    assert!(!filling(&dir, "d2").exists());
    store
        .step(&step(
            "d2",
            1,
            1,
            Action::Create {
                length: 4 * MIB,
                owner: id("web-1"),
            },
        ))
        .unwrap();
    assert_eq!(fs::read(file(&dir, "d2")).unwrap()[..9], [0u8; 9]);
    store.step(&step("d2", 1, 2, Action::Delete)).unwrap();
    assert_eq!(store.sweep().unwrap(), 1);
    assert!(!dir.0.join("state").join(".d9.tmp").exists());
    assert!(file(&dir, "d0").exists());
}

/// A file with no record is somebody's disk whose record was lost: no step
/// empties it but a delete of the volume, and no sweep takes it.
#[test]
fn a_file_whose_record_was_lost_is_kept() {
    let dir = TempDir::new();
    let mut store = Store::open(&dir.0, 64 * MIB).unwrap();
    store.step(&step("d0", 1, 1, create(4 * MIB))).unwrap();
    let snapshot = Action::Snapshot { name: id("s1") };
    store.step(&step("d0", 1, 2, snapshot)).unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(file(&dir, "d0"))
        .unwrap()
        .write_all(b"a guest's")
        .unwrap();
    fs::remove_file(dir.0.join("state").join("d0")).unwrap();
    drop(store);
    let mut store = Store::open(&dir.0, 64 * MIB).unwrap();
    for epoch in [1, 2] {
        assert!(matches!(
            store.step(&step("d0", epoch, 3, create(4 * MIB))),
            Err(StepError::Unrecorded)
        ));
    }
    assert_eq!(store.sweep().unwrap(), 0);
    assert_eq!(fs::read(file(&dir, "d0")).unwrap()[..9], *b"a guest's");
    let seen = store.see(&id("d0")).unwrap();
    assert_eq!((seen.record, seen.file_length), (None, Some(4 * MIB)));
    // A person who deletes it means it, its snapshots too.
    store.step(&step("d0", 2, 4, Action::Delete)).unwrap();
    assert!(!file(&dir, "d0").exists());
    assert_eq!(fs::read_dir(dir.0.join("snapshots")).unwrap().count(), 0);
}

/// A create that stopped after its record and before its file had its name is
/// finished when the store opens, or by the step's repeat.
#[test]
fn a_create_that_stopped_after_its_record_is_finished() {
    let dir = TempDir::new();
    let mut store = Store::open(&dir.0, 64 * MIB).unwrap();
    for (volume, how) in [("d0", "open"), ("d1", "repeat")] {
        store.step(&step(volume, 1, 1, create(4 * MIB))).unwrap();
        fs::rename(file(&dir, volume), filling(&dir, volume)).unwrap();
        if how == "open" {
            drop(store);
            store = Store::open(&dir.0, 64 * MIB).unwrap();
        } else {
            assert_eq!(
                store.step(&step(volume, 1, 1, create(4 * MIB))).unwrap(),
                Outcome::Replayed
            );
        }
        assert!(!filling(&dir, volume).exists());
        assert!(opened(&mut store, volume, false).is_ok());
    }
}

/// One record that can't be read keeps its own volume from being used, and
/// nothing else. Its room stays taken.
#[test]
fn a_record_that_can_not_be_read_holds_up_nobody_else() {
    let dir = TempDir::new();
    let mut store = Store::open(&dir.0, 12 * MIB).unwrap();
    store.step(&step("d0", 1, 1, create(4 * MIB))).unwrap();
    store.step(&step("d1", 1, 1, create(4 * MIB))).unwrap();
    fs::write(dir.0.join("state").join("d0"), "not a record").unwrap();
    drop(store);
    let mut store = Store::open(&dir.0, 12 * MIB).unwrap();
    assert!(store.see(&id("d0")).is_err());
    assert!(opened(&mut store, "d0", false).is_err());
    let seen: Vec<_> = store
        .probe()
        .unwrap()
        .into_iter()
        .map(|o| o.volume)
        .collect();
    assert_eq!(seen, [id("d1")]);
    assert!(opened(&mut store, "d1", false).is_ok());
    assert_eq!(store.facts().unwrap().allocated, 8 * MIB);
    assert!(matches!(
        store.step(&step("d2", 1, 1, create(8 * MIB))),
        Err(StepError::NoRoom { .. })
    ));
    store.step(&step("d2", 1, 1, create(4 * MIB))).unwrap();
    assert_eq!(store.sweep().unwrap(), 0);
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
            .step(&step(
                "d0",
                1,
                1,
                Action::Create {
                    length: 4 * MIB,
                    owner: id("web-1"),
                }
            ))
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
        opened(&mut store, "d0", false),
        Err(StepError::Missing)
    ));
    store
        .step(&step(
            "d0",
            1,
            1,
            Action::Create {
                length: 4 * MIB,
                owner: id("web-1"),
            },
        ))
        .unwrap();
    let fd = opened(&mut store, "d0", false).unwrap();
    let f = fs::File::from(fd);
    assert_eq!(f.metadata().unwrap().len(), 4 * MIB);
    drop(f);
    // O_DIRECT where the filesystem has it; tmpfs refuses it with EINVAL.
    match opened(&mut store, "d0", true) {
        Ok(_) => {}
        Err(StepError::Io(e)) => assert_eq!(e.raw_os_error(), Some(22)),
        Err(e) => panic!("{e}"),
    }
}

fn snap(dir: &TempDir, volume: &str, name: &str) -> PathBuf {
    dir.0.join("snapshots").join(format!("{volume}@{name}.raw"))
}

fn write_at(path: &PathBuf, at: u64, bytes: &[u8]) {
    use std::io::{Seek as _, SeekFrom, Write as _};
    let mut f = fs::OpenOptions::new().write(true).open(path).unwrap();
    f.seek(SeekFrom::Start(at)).unwrap();
    f.write_all(bytes).unwrap();
    f.sync_all().unwrap();
}

fn read_at(path: &PathBuf, at: u64, len: usize) -> Vec<u8> {
    use std::io::{Read as _, Seek as _, SeekFrom};
    let mut f = fs::File::open(path).unwrap();
    f.seek(SeekFrom::Start(at)).unwrap();
    let mut buf = vec![0; len];
    f.read_exact(&mut buf).unwrap();
    buf
}

fn name(s: &str) -> VolumeId {
    id(s)
}

#[test]
fn snapshot_and_roll_back() {
    let dir = TempDir::new();
    let mut store = Store::open(&dir.0, 64 * MIB).unwrap();
    store
        .step(&step(
            "d0",
            1,
            1,
            Action::Create {
                length: 16 * MIB,
                owner: id("web-1"),
            },
        ))
        .unwrap();
    write_at(&file(&dir, "d0"), MIB, b"before");
    write_at(&file(&dir, "d0"), 15 * MIB, b"end");
    store
        .step(&step("d0", 1, 2, Action::Snapshot { name: name("s1") }))
        .unwrap();
    // The copy keeps the holes: two written blocks, not 16 MiB.
    let blocks =
        std::os::unix::fs::MetadataExt::blocks(&fs::metadata(snap(&dir, "d0", "s1")).unwrap());
    assert!(blocks * 512 < MIB, "{blocks} blocks");
    assert_eq!(read_at(&snap(&dir, "d0", "s1"), MIB, 6), b"before");
    assert_eq!(read_at(&snap(&dir, "d0", "s1"), 15 * MIB, 3), b"end");
    let facts = store.facts().unwrap();
    assert_eq!(
        (facts.allocated, facts.volumes, facts.snapshots),
        (32 * MIB, 1, 1)
    );

    // Taken again under its name: nothing new.
    store
        .step(&step("d0", 1, 3, Action::Snapshot { name: name("s1") }))
        .unwrap();
    assert_eq!(record(&dir, "d0").snapshots.len(), 1);

    write_at(&file(&dir, "d0"), MIB, b"after!");
    store
        .step(&step("d0", 1, 4, Action::Grow { length: 24 * MIB }))
        .unwrap();
    store
        .step(&step(
            "d0",
            1,
            5,
            Action::RollBack {
                name: name("s1"),
                number: 1,
            },
        ))
        .unwrap();
    assert_eq!(read_at(&file(&dir, "d0"), MIB, 6), b"before");
    assert_eq!(fs::metadata(file(&dir, "d0")).unwrap().len(), 16 * MIB);
    assert_eq!(record(&dir, "d0").length, 16 * MIB);
    assert!(opened(&mut store, "d0", false).is_ok());
    let back = |name: &str, number| Action::RollBack {
        name: id(name),
        number,
    };
    assert!(matches!(
        store.step(&step("d0", 1, 6, back("s9", 2))),
        Err(StepError::NoSnapshot)
    ));
    // Asked for again under another key, as after a restart: what was written
    // since stays. The next one a person asks for is another.
    assert_eq!(record(&dir, "d0").rolled, 1);
    write_at(&file(&dir, "d0"), MIB, b"later!");
    store.step(&step("d0", 1, 9, back("s1", 1))).unwrap();
    assert_eq!(read_at(&file(&dir, "d0"), MIB, 6), b"later!");
    store.step(&step("d0", 1, 10, back("s1", 2))).unwrap();
    assert_eq!(read_at(&file(&dir, "d0"), MIB, 6), b"before");
    assert_eq!(record(&dir, "d0").rolled, 2);

    store
        .step(&step(
            "d0",
            1,
            7,
            Action::DeleteSnapshot { name: name("s1") },
        ))
        .unwrap();
    assert!(!snap(&dir, "d0", "s1").exists());
    assert!(record(&dir, "d0").snapshots.is_empty());
    // Deleting it again is not an error.
    store
        .step(&step(
            "d0",
            1,
            8,
            Action::DeleteSnapshot { name: name("s1") },
        ))
        .unwrap();
}

#[test]
fn a_volume_is_made_from_a_snapshot() {
    let dir = TempDir::new();
    let mut store = Store::open(&dir.0, 64 * MIB).unwrap();
    let create = Action::Create {
        length: 8 * MIB,
        owner: id("web-1"),
    };
    store.step(&step("d0", 1, 1, create)).unwrap();
    write_at(&file(&dir, "d0"), MIB, b"before");
    let snap = Action::Snapshot { name: name("s1") };
    store.step(&step("d0", 1, 2, snap)).unwrap();
    write_at(&file(&dir, "d0"), MIB, b"after!");

    let from = |volume: &str, snapshot: &str, length, owner: Option<&str>| {
        let (volume, snapshot, owner) = (id(volume), id(snapshot), owner.map(id));
        Action::CreateFromSnapshot {
            length,
            owner,
            volume,
            snapshot,
        }
    };
    // Larger than the snapshot, and for no VM yet: nobody is handed it.
    let made = || from("d0", "s1", 16 * MIB, None);
    store.step(&step("d1", 1, 1, made())).unwrap();
    assert_eq!(read_at(&file(&dir, "d1"), MIB, 6), b"before");
    assert_eq!(fs::metadata(file(&dir, "d1")).unwrap().len(), 16 * MIB);
    assert_eq!(record(&dir, "d1").owner, None);
    assert!(matches!(
        store.attach(&id("d1"), &id("web-1"), 5, 1, false, false),
        Err(StepError::Owner)
    ));
    // Asked for again: what is in it stays, also once a VM has it.
    write_at(&file(&dir, "d1"), MIB, b"own");
    store.step(&step("d1", 1, 2, made())).unwrap();
    let hand = Action::Hand { owner: id("db-1") };
    store.step(&step("d1", 1, 3, hand)).unwrap();
    store
        .attach(&id("d1"), &id("db-1"), 5, 1, false, false)
        .unwrap();
    assert_eq!(read_at(&file(&dir, "d1"), MIB, 3), b"own");

    // Too small for it, of no snapshot, of no volume: refused, with no file.
    for (n, action) in [
        from("d0", "s1", 4 * MIB, Some("web-1")),
        from("d0", "s2", 8 * MIB, Some("web-1")),
        from("d9", "s1", 8 * MIB, Some("web-1")),
    ]
    .into_iter()
    .enumerate()
    {
        let why = store.step(&step("d2", 1, 1, action)).unwrap_err();
        match (n, why) {
            (0, StepError::BadLength) | (1 | 2, StepError::NoSnapshot) => {}
            other => panic!("{other:?}"),
        }
        assert!(!file(&dir, "d2").exists());
    }
    // It has nothing to do with the snapshot any more.
    let gone = Action::DeleteSnapshot { name: name("s1") };
    store.step(&step("d0", 1, 3, gone)).unwrap();
    assert_eq!(read_at(&file(&dir, "d1"), MIB, 3), b"own");
}

#[test]
fn snapshots_take_room_and_go_with_their_volume() {
    let dir = TempDir::new();
    let mut store = Store::open(&dir.0, 40 * MIB).unwrap();
    store
        .step(&step(
            "d0",
            1,
            1,
            Action::Create {
                length: 16 * MIB,
                owner: id("web-1"),
            },
        ))
        .unwrap();
    store
        .step(&step("d0", 1, 2, Action::Snapshot { name: name("a") }))
        .unwrap();
    match store.step(&step("d0", 1, 3, Action::Snapshot { name: name("b") })) {
        Err(StepError::NoRoom { need, free }) => assert_eq!((need, free), (16 * MIB, 8 * MIB)),
        other => panic!("{other:?}"),
    }
    assert!(!snap(&dir, "d0", "b").exists());
    assert_eq!(fs::read_dir(dir.0.join("snapshots")).unwrap().count(), 1);
    store.step(&step("d0", 1, 4, Action::Delete)).unwrap();
    assert!(!snap(&dir, "d0", "a").exists());
    assert!(record(&dir, "d0").snapshots.is_empty());
    assert_eq!(store.facts().unwrap().allocated, 0);
}

#[test]
fn at_most_so_many_snapshots() {
    let dir = TempDir::new();
    let mut store = Store::open(&dir.0, 1 << 30).unwrap();
    store
        .step(&step(
            "d0",
            1,
            0,
            Action::Create {
                length: MIB,
                owner: id("web-1"),
            },
        ))
        .unwrap();
    for i in 0..nl_storage_local::MAX_SNAPSHOTS {
        let s = Step {
            volume: id("d0"),
            epoch: 1,
            key: Key::new(&[1, i as u8]).unwrap(),
            action: Action::Snapshot {
                name: name(&format!("s{i}")),
            },
        };
        store.step(&s).unwrap();
    }
    assert!(matches!(
        store.step(&step(
            "d0",
            1,
            9,
            Action::Snapshot {
                name: name("one-more")
            }
        )),
        Err(StepError::TooManySnapshots)
    ));
}

#[test]
fn a_sweep_removes_snapshots_no_record_keeps() {
    let dir = TempDir::new();
    let mut store = Store::open(&dir.0, 64 * MIB).unwrap();
    store
        .step(&step(
            "d0",
            1,
            1,
            Action::Create {
                length: MIB,
                owner: id("web-1"),
            },
        ))
        .unwrap();
    store
        .step(&step("d0", 1, 2, Action::Snapshot { name: name("kept") }))
        .unwrap();
    // A copy that died before its rename, one that died before its record,
    // and a roll back's copy that died before its rename.
    fs::write(dir.0.join("snapshots").join(".d0@half.tmp"), b"x").unwrap();
    fs::write(snap(&dir, "d0", "unrecorded"), b"x").unwrap();
    fs::write(dir.0.join("volumes").join(".d0.tmp"), b"x").unwrap();
    assert_eq!(store.sweep().unwrap(), 3);
    assert!(snap(&dir, "d0", "kept").exists());
    assert!(!snap(&dir, "d0", "unrecorded").exists());
    assert_eq!(fs::read_dir(dir.0.join("snapshots")).unwrap().count(), 1);
    assert!(file(&dir, "d0").exists());
}

#[test]
fn a_roll_back_that_stopped_halfway_is_finished_first() {
    let dir = TempDir::new();
    let mut store = Store::open(&dir.0, 64 * MIB).unwrap();
    store
        .step(&step(
            "d0",
            1,
            1,
            Action::Create {
                length: 4 * MIB,
                owner: id("web-1"),
            },
        ))
        .unwrap();
    write_at(&file(&dir, "d0"), 0, b"old");
    let s1 = || Action::Snapshot { name: name("s1") };
    store.step(&step("d0", 1, 2, s1())).unwrap();
    write_at(&file(&dir, "d0"), 0, b"new");
    // As a crash leaves it on either side of the rename: the record names
    // the snapshot, and the file, of the same length, may be either.
    let state = dir.0.join("state").join("d0");
    let text = fs::read_to_string(&state).unwrap();
    let rolling = text.replacen("\nkey ", "\nrolling s1\nkey ", 1);
    fs::write(&state, &rolling).unwrap();

    let refused = |r: Result<nl_storage_local::Outcome, StepError>| {
        assert!(
            matches!(&r, Err(StepError::RollingBack(n)) if n.as_str() == "s1"),
            "{r:?}"
        );
    };
    assert!(matches!(
        opened(&mut store, "d0", false),
        Err(StepError::RollingBack(_))
    ));
    refused(store.step(&step("d0", 1, 3, Action::Grow { length: 8 * MIB })));
    refused(store.step(&step(
        "d0",
        1,
        4,
        Action::Create {
            length: 4 * MIB,
            owner: id("web-1"),
        },
    )));
    refused(store.step(&step("d0", 1, 5, Action::Snapshot { name: name("s2") })));
    let gone = Action::DeleteSnapshot { name: name("s1") };
    refused(store.step(&step("d0", 1, 6, gone)));
    store.sweep().unwrap();
    assert!(snap(&dir, "d0", "s1").exists());

    store
        .step(&step(
            "d0",
            1,
            7,
            Action::RollBack {
                name: name("s1"),
                number: 1,
            },
        ))
        .unwrap();
    assert_eq!(record(&dir, "d0").rolling, None);
    assert!(opened(&mut store, "d0", false).is_ok());
    assert_eq!(read_at(&file(&dir, "d0"), 0, 3), b"old");

    fs::write(&state, &rolling).unwrap();
    store.step(&step("d0", 1, 8, Action::Delete)).unwrap();
    assert!(!file(&dir, "d0").exists());
}

#[test]
fn a_roll_back_says_so_before_it_replaces_the_file() {
    let dir = TempDir::new();
    let mut store = Store::open(&dir.0, 64 * MIB).unwrap();
    store
        .step(&step(
            "d0",
            1,
            1,
            Action::Create {
                length: MIB,
                owner: id("web-1"),
            },
        ))
        .unwrap();
    store
        .step(&step("d0", 1, 2, Action::Snapshot { name: name("s1") }))
        .unwrap();
    write_at(&file(&dir, "d0"), 0, b"new");
    // A directory where the record's temporary file goes: the record can't
    // be written, so the volume's file must not have been replaced.
    let blocker = dir.0.join("state").join(".d0.tmp");
    fs::create_dir(&blocker).unwrap();
    let back = || Action::RollBack {
        name: name("s1"),
        number: 1,
    };
    assert!(store.step(&step("d0", 1, 3, back())).is_err());
    assert_eq!(read_at(&file(&dir, "d0"), 0, 3), b"new");
    assert!(!dir.0.join("volumes").join(".d0.tmp").exists());
    fs::remove_dir(&blocker).unwrap();
    store.step(&step("d0", 1, 3, back())).unwrap();
    assert_eq!(record(&dir, "d0").rolling, None);
    assert_eq!(read_at(&file(&dir, "d0"), 0, 3), [0; 3]);
}

fn made(dir: &TempDir) -> Store {
    let mut store = Store::open(&dir.0, 64 * MIB).unwrap();
    store
        .step(&step(
            "web-1-root",
            3,
            1,
            Action::Create {
                length: 8 * MIB,
                owner: id("web-1"),
            },
        ))
        .unwrap();
    store
}

#[test]
fn a_create_for_another_owner_is_refused() {
    let dir = TempDir::new();
    let mut store = made(&dir);
    let again = Action::Create {
        length: 8 * MIB,
        owner: id("db-1"),
    };
    assert!(matches!(
        store.step(&step("web-1-root", 3, 2, again)),
        Err(StepError::Owner)
    ));
    assert_eq!(record(&dir, "web-1-root").owner, Some(id("web-1")));
}

#[test]
fn attach_hands_the_owner_its_file_at_its_epoch() {
    let dir = TempDir::new();
    let mut store = made(&dir);
    let (root, web) = (id("web-1-root"), id("web-1"));
    // Another VM: refused (L2), nothing recorded.
    assert!(matches!(
        store.attach(&root, &id("db-1"), 5, 3, false, false),
        Err(StepError::Owner)
    ));
    assert_eq!(record(&dir, "web-1-root").attach, 0);

    let (fd, length) = store.attach(&root, &web, 5, 3, false, false).unwrap();
    assert_eq!(length, 8 * MIB);
    let r = record(&dir, "web-1-root");
    assert_eq!((r.attach, r.version, r.attached), (5, 3, true));
    let mode = rustix::fs::fcntl_getfl(&fd).unwrap() & rustix::fs::OFlags::RWMODE;
    assert_eq!(mode, rustix::fs::OFlags::RDWR);
    drop(fd);

    // Read-only when the disk is (L5), to as many as ask.
    let (ro, _) = store.attach(&root, &web, 5, 4, true, false).unwrap();
    let mode = rustix::fs::fcntl_getfl(&ro).unwrap() & rustix::fs::OFlags::RWMODE;
    assert_eq!(mode, rustix::fs::OFlags::RDONLY);
    let again = store.attach(&root, &web, 5, 4, true, false).unwrap();
    assert_eq!(record(&dir, "web-1-root").version, 4);
    drop((ro, again));

    // A later holder attaches at 7: the old one at 5 is fenced (L3), and so
    // is its detach.
    store.attach(&root, &web, 7, 4, false, false).unwrap();
    assert!(matches!(
        store.attach(&root, &web, 5, 4, false, false),
        Err(StepError::Fenced { held: 7 })
    ));
    assert!(matches!(
        store.detach(&web, 5),
        Err(StepError::Fenced { held: 7 })
    ));
    assert!(record(&dir, "web-1-root").attached);
    // One by a holder elsewhere, at 9, fences what is below it here.
    assert_eq!(store.detach(&web, 9).unwrap(), 1);
    let r = record(&dir, "web-1-root");
    assert_eq!((r.attach, r.attached), (9, false));
    assert!(matches!(
        store.attach(&root, &web, 8, 4, false, false),
        Err(StepError::Fenced { held: 9 })
    ));
    assert_eq!(store.detach(&web, 9).unwrap(), 0);
}

#[test]
fn a_file_a_qemu_still_has_goes_to_nobody_else() {
    let dir = TempDir::new();
    let mut store = made(&dir);
    let (root, web) = (id("web-1-root"), id("web-1"));
    let (fd, _) = store.attach(&root, &web, 5, 3, false, false).unwrap();
    // As QEMU holds it: a copy of the descriptor, the first one closed.
    let qemu = rustix::io::dup(&fd).unwrap();
    drop(fd);
    let in_use = |r: Result<(), StepError>| assert!(matches!(r, Err(StepError::InUse)), "{r:?}");
    // A newer holder is refused, to write or to read, and fences the old one
    // all the same.
    in_use(store.attach(&root, &web, 7, 3, false, false).map(drop));
    in_use(store.attach(&root, &web, 7, 3, true, false).map(drop));
    assert_eq!(record(&dir, "web-1-root").attach, 7);
    in_use(store.detach(&web, 7).map(drop));
    assert!(record(&dir, "web-1-root").attached);
    // A snapshot of a paused VM and a grow of a running one are fine, a roll
    // back or a delete is not.
    let snap = || Action::Snapshot { name: id("s1") };
    store.step(&step("web-1-root", 3, 2, snap())).unwrap();
    let back = || Action::RollBack {
        name: id("s1"),
        number: 1,
    };
    in_use(store.step(&step("web-1-root", 3, 3, back())).map(drop));
    in_use(
        store
            .step(&step("web-1-root", 3, 4, Action::Delete))
            .map(drop),
    );
    assert!(file(&dir, "web-1-root").exists());
    drop(qemu);
    store.step(&step("web-1-root", 3, 5, back())).unwrap();
    assert_eq!(store.detach(&web, 7).unwrap(), 1);
    drop(store.attach(&root, &web, 7, 3, false, false).unwrap());
    store
        .step(&step("web-1-root", 3, 6, Action::Delete))
        .unwrap();
    assert!(!record(&dir, "web-1-root").attached);
}

#[test]
fn attach_refuses_a_volume_not_at_its_length() {
    let dir = TempDir::new();
    let mut store = made(&dir);
    // A grow interrupted before its record: the file is longer (L4).
    let f = fs::OpenOptions::new()
        .write(true)
        .open(file(&dir, "web-1-root"))
        .unwrap();
    f.set_len(16 * MIB).unwrap();
    assert!(matches!(
        store.attach(&id("web-1-root"), &id("web-1"), 5, 3, false, false),
        Err(StepError::Mismatch(_))
    ));
    assert!(matches!(
        store.attach(&id("nothing"), &id("web-1"), 5, 3, false, false),
        Err(StepError::Missing)
    ));
}

#[test]
fn a_volume_is_handed_to_the_vm_it_is_attached_to() {
    let dir = TempDir::new();
    let mut store = made(&dir);
    let (root, web, db) = (id("web-1-root"), id("web-1"), id("db-1"));
    let hand = |owner: &str| Action::Hand { owner: id(owner) };
    let in_use =
        |r: Result<Outcome, StepError>| assert!(matches!(r, Err(StepError::InUse)), "{r:?}");
    // web-1's QEMU has the file: not handed, nothing changed.
    let (fd, _) = store.attach(&root, &web, 9, 3, false, false).unwrap();
    in_use(store.step(&step("web-1-root", 3, 2, hand("db-1"))));
    assert_eq!(record(&dir, "web-1-root").owner, Some(web.clone()));
    // Handing it to its owner is a no-op, even then.
    assert_eq!(
        store
            .step(&step("web-1-root", 3, 3, hand("web-1")))
            .unwrap(),
        Outcome::Applied
    );
    drop(fd);
    store.step(&step("web-1-root", 3, 4, hand("db-1"))).unwrap();
    let r = record(&dir, "web-1-root");
    assert_eq!(
        (r.owner, r.attach, r.attached, r.length),
        (Some(db.clone()), 0, false, 8 * MIB)
    );
    // web-1 gets it no more, at any epoch (L2); db-1 does, at its own epochs.
    assert!(matches!(
        store.attach(&root, &web, 10, 3, false, false),
        Err(StepError::Owner)
    ));
    let (fd, _) = store.attach(&root, &db, 2, 1, false, false).unwrap();
    drop(fd);
    assert_eq!(store.detach(&web, 10).unwrap(), 0);
    assert_eq!(store.detach(&db, 2).unwrap(), 1);
    // The key is kept: the same step again is a replay.
    assert_eq!(
        store.step(&step("web-1-root", 3, 4, hand("db-1"))).unwrap(),
        Outcome::Replayed
    );
    // Not a volume that is gone or was never made.
    assert!(matches!(
        store.step(&step("nope", 3, 5, hand("db-1"))),
        Err(StepError::Missing)
    ));
    store
        .step(&step("web-1-root", 3, 6, Action::Delete))
        .unwrap();
    assert!(matches!(
        store.step(&step("web-1-root", 3, 7, hand("web-1"))),
        Err(StepError::Deleted)
    ));
}

/// A volume of `mib` MiB, written full, with the mark of a try. Its line goes into
/// the record as [`Store::ready`] writes it, which needs XFS.
fn of_try(dir: &TempDir, store: &mut Store, volume: &str, copy: &str, ends: u64, mib: u64) {
    make(store, volume, mib);
    fs::write(file(dir, volume), vec![7u8; (mib * MIB) as usize]).unwrap();
    let state = dir.0.join("state").join(volume);
    let text = fs::read_to_string(&state).unwrap();
    let marked = text.replace(
        "owner web-1\n",
        &format!("owner web-1\ntry {copy} {ends} runs\n"),
    );
    assert_ne!(text, marked);
    fs::write(state, marked).unwrap();
}

fn make(store: &mut Store, volume: &str, mib: u64) {
    let length = mib * MIB;
    let owner = id("web-1");
    store
        .step(&step(volume, 1, 1, Action::Create { length, owner }))
        .unwrap();
}

fn tries(store: &Store) -> Vec<Try> {
    store.tries(|_, _| Ok(3)).unwrap()
}

#[test]
fn a_try_is_promised_no_room() {
    let dir = TempDir::new();
    let mut store = Store::open(&dir.0, 10 * MIB).unwrap();
    of_try(&dir, &mut store, "t0", "shop-try", 90, 4);
    let facts = store.facts().unwrap();
    assert_eq!((facts.allocated, facts.volumes), (0, 1));
    assert!(facts.written >= 4 * MIB);
    // All of the capacity can still be promised to others.
    make(&mut store, "d0", 10);
    assert_eq!(store.facts().unwrap().allocated, 10 * MIB);
    // It can't come to a promise by the back door.
    for action in [
        Action::Grow { length: 5 * MIB },
        Action::Grow { length: 4 * MIB },
        Action::Snapshot { name: id("s") },
    ] {
        let refused = store.step(&step("t0", 1, 2, action));
        assert!(matches!(refused, Err(StepError::OfTry)), "{refused:?}");
    }
    assert!(record(&dir, "t0").of_try.is_some());
}

#[test]
fn only_a_volume_with_the_mark_is_ended() {
    let dir = TempDir::new();
    let mut store = Store::open(&dir.0, 64 * MIB).unwrap();
    make(&mut store, "d0", 4);
    fs::write(file(&dir, "d0"), vec![7u8; 4 << 20]).unwrap();
    let before = record(&dir, "d0");
    assert!(matches!(store.end_try(&id("d0")), Err(StepError::NotOfTry)));
    assert_eq!(fs::read(file(&dir, "d0")).unwrap(), vec![7u8; 4 << 20]);
    assert_eq!(record(&dir, "d0"), before);
    assert!(matches!(
        store.end_try(&id("none")),
        Err(StepError::Missing)
    ));
    assert!(tries(&store).is_empty());
}

#[test]
fn ending_a_try_gives_its_room_back_while_the_file_is_open() {
    let dir = TempDir::new();
    let mut store = Store::open(&dir.0, 64 * MIB).unwrap();
    make(&mut store, "d0", 4);
    of_try(&dir, &mut store, "t0", "shop-try", 90, 4);
    let qemu = opened(&mut store, "t0", false).unwrap();
    let listed = Try {
        copy: id("shop-try"),
        ends: 90,
        volumes: vec![(id("t0"), 3)],
    };
    assert_eq!(tries(&store), std::slice::from_ref(&listed));

    store.end_try(&id("t0")).unwrap();
    assert!(store.facts().unwrap().written < MIB);
    assert!(tries(&store).is_empty());
    assert!(record(&dir, "t0").of_try.unwrap().ended);

    // The VM writes on: the try is there again, with its time over.
    let mut guest = fs::File::from(qemu);
    guest.write_all(&[9u8; 1 << 20]).unwrap();
    guest.sync_all().unwrap();
    assert_eq!(tries(&store), [Try { ends: 0, ..listed }]);
    store.end_try(&id("t0")).unwrap();
    assert!(tries(&store).is_empty());

    // The delete waits for the VM as always, and nobody opens what is left,
    // an empty file of the right length included.
    let delete = || step("t0", 1, 9, Action::Delete);
    assert!(matches!(store.step(&delete()), Err(StepError::InUse)));
    drop(guest);
    fs::File::options()
        .write(true)
        .open(file(&dir, "t0"))
        .unwrap()
        .set_len(4 * MIB)
        .unwrap();
    assert!(matches!(
        opened(&mut store, "t0", false),
        Err(StepError::Ended)
    ));
    store.step(&delete()).unwrap();
    assert!(!file(&dir, "t0").exists());
    assert!(matches!(store.end_try(&id("t0")), Err(StepError::Deleted)));
    assert_eq!(store.facts().unwrap().volumes, 1);
}

#[test]
fn an_end_that_was_interrupted_is_finished() {
    let dir = TempDir::new();
    let mut store = Store::open(&dir.0, 64 * MIB).unwrap();
    of_try(&dir, &mut store, "t0", "shop-try", 90, 1);
    of_try(&dir, &mut store, "t1", "shop-try", 90, 1);
    of_try(&dir, &mut store, "u0", "other", 80, 1);
    store.end_try(&id("t0")).unwrap();
    // The rest of the copy is over too, and the other copy isn't.
    let found = tries(&store);
    assert_eq!(found.len(), 2);
    assert_eq!((found[0].copy.as_str(), found[0].ends), ("shop-try", 0));
    assert_eq!(found[0].volumes, [(id("t1"), 3)]);
    assert_eq!((found[1].copy.as_str(), found[1].ends), ("other", 80));
    // Written in the record and not yet emptied: found again as well.
    let state = dir.0.join("state/t1");
    let text = fs::read_to_string(&state).unwrap();
    fs::write(&state, text.replace(" runs\n", " ended\n")).unwrap();
    assert_eq!(tries(&store)[0].volumes, [(id("t1"), 3)]);
}

#[test]
fn one_bad_volume_does_not_hide_the_other_tries() {
    let dir = TempDir::new();
    let mut store = Store::open(&dir.0, 64 * MIB).unwrap();
    of_try(&dir, &mut store, "a0", "a", 90, 1);
    of_try(&dir, &mut store, "b0", "b", 90, 1);
    of_try(&dir, &mut store, "c0", "c", 90, 1);
    fs::write(dir.0.join("state/a0"), "torn").unwrap();
    fs::remove_file(file(&dir, "b0")).unwrap();
    let found = store
        .tries(|_, _| Err(std::io::Error::other("no")))
        .unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].volumes, [(id("c0"), MAX_PIECES)]);
}

/// Two services that promise from one partition: the store holds itself to
/// what the other leaves, and says what it has promised itself.
#[test]
fn the_room_of_a_partition_that_another_service_promises_from_too() {
    let dir = TempDir::new();
    let mut store = Store::open(&dir.0, 20 * MIB).unwrap();
    store.step(&step("d0", 1, 1, create(4 * MIB))).unwrap();
    let other = Arc::new(Mutex::new((None, 0)));
    let seen = other.clone();
    let beside = Beside::new(move |promised| {
        let mut other = seen.lock().unwrap();
        other.1 = promised;
        Ok(other.0)
    });
    store.share(beside).unwrap();
    assert_eq!(other.lock().unwrap().1, 4 * MIB);
    // What the other has promised isn't known yet, so nothing new is.
    assert_eq!(store.capacity().unwrap(), 4 * MIB);
    assert!(matches!(
        store.step(&step("d1", 1, 1, create(4 * MIB))),
        Err(StepError::NoRoom { free: 0, .. })
    ));
    assert_eq!(other.lock().unwrap().1, 4 * MIB);

    other.lock().unwrap().0 = Some(8 * MIB);
    assert_eq!(store.capacity().unwrap(), 12 * MIB);
    match store.step(&step("d1", 1, 1, create(12 * MIB))) {
        Err(StepError::NoRoom { need, free }) => assert_eq!((need, free), (12 * MIB, 8 * MIB)),
        got => panic!("{got:?}"),
    }
    store.step(&step("d1", 1, 1, create(8 * MIB))).unwrap();
    assert_eq!(other.lock().unwrap().1, 12 * MIB);
    store.step(&step("d1", 1, 2, Action::Delete)).unwrap();
    assert_eq!(other.lock().unwrap().1, 4 * MIB);
}

/// A backup reads a snapshot by its own descriptor, at the length the record
/// has for it, and nothing that isn't a snapshot of the volume.
#[test]
fn a_snapshot_opens_to_read_for_a_backup() {
    let dir = TempDir::new();
    let mut store = Store::open(&dir.0, 64 * MIB).unwrap();
    store.step(&step("d0", 1, 1, create(4 * MIB))).unwrap();
    write_at(&file(&dir, "d0"), MIB, b"before");
    store
        .step(&step("d0", 1, 2, Action::Snapshot { name: id("s1") }))
        .unwrap();
    write_at(&file(&dir, "d0"), MIB, b"after!");
    let (fd, length) = store.open_snapshot(&id("d0"), &id("s1")).unwrap();
    assert_eq!(length, 4 * MIB);
    let mut read = vec![0; 6];
    rustix::io::pread(&fd, &mut read, MIB).unwrap();
    assert_eq!(read, b"before");
    // Read-only.
    assert!(rustix::io::pwrite(&fd, b"x", 0).is_err());
    assert!(matches!(
        store.open_snapshot(&id("d0"), &id("s2")),
        Err(StepError::NoSnapshot)
    ));
    assert!(matches!(
        store.open_snapshot(&id("d1"), &id("s1")),
        Err(StepError::Missing)
    ));
    store
        .step(&step("d0", 1, 3, Action::DeleteSnapshot { name: id("s1") }))
        .unwrap();
    assert!(matches!(
        store.open_snapshot(&id("d0"), &id("s1")),
        Err(StepError::NoSnapshot)
    ));
}

/// A volume made from a backup: the restore writes a file out of the
/// store's sight, and only that file, at the asked length, becomes the
/// volume. Without it nothing is made; with a volume already there no file
/// is begun; and one left by a stop is gone at the next start.
#[test]
fn a_restored_file_becomes_the_volume() {
    let dir = TempDir::new();
    let mut store = Store::open(&dir.0, 64 * MIB).unwrap();
    let restored = |length| Action::CreateRestored {
        length,
        owner: Some(id("web-1")),
    };
    // No restore wrote one: refused, nothing made.
    assert!(matches!(
        store.step(&step("r0", 1, 1, restored(4 * MIB))),
        Err(StepError::Mismatch(_))
    ));
    assert!(!file(&dir, "r0").exists());

    let fd = store.restore_target(&id("r0"), 4 * MIB).unwrap();
    let staged = dir.0.join("volumes").join(".r0.restore");
    assert_eq!(fs::metadata(&staged).unwrap().len(), 4 * MIB);
    std::os::unix::fs::FileExt::write_at(&fs::File::from(fd), b"from the backup", MIB).unwrap();
    // Another length than the file's: refused, the file kept for the right one.
    assert!(matches!(
        store.step(&step("r0", 1, 2, restored(8 * MIB))),
        Err(StepError::Mismatch(_))
    ));
    assert!(staged.exists());
    assert_eq!(
        store.step(&step("r0", 1, 3, restored(4 * MIB))).unwrap(),
        Outcome::Applied
    );
    assert!(!staged.exists());
    let bytes = fs::read(file(&dir, "r0")).unwrap();
    assert_eq!(&bytes[MIB as usize..MIB as usize + 15], b"from the backup");
    assert_eq!(record(&dir, "r0").length, 4 * MIB);
    // The same step again is replayed, and the volume is not begun again.
    assert_eq!(
        store.step(&step("r0", 1, 3, restored(4 * MIB))).unwrap(),
        Outcome::Replayed
    );
    assert!(matches!(
        store.restore_target(&id("r0"), 4 * MIB),
        Err(StepError::Exists { .. })
    ));
    // Too long for the room: no file begun.
    assert!(matches!(
        store.restore_target(&id("r1"), 128 * MIB),
        Err(StepError::BadLength | StepError::NoRoom { .. })
    ));
    assert!(!dir.0.join("volumes").join(".r1.restore").exists());

    // A restore under way when the program stopped: gone at the next start.
    drop(store.restore_target(&id("r2"), 4 * MIB).unwrap());
    drop(store);
    let mut store = Store::open(&dir.0, 64 * MIB).unwrap();
    assert!(!dir.0.join("volumes").join(".r2.restore").exists());
    assert!(matches!(
        store.step(&step("r2", 1, 1, restored(4 * MIB))),
        Err(StepError::Mismatch(_))
    ));
    // Given up: the file goes.
    drop(store.restore_target(&id("r3"), 4 * MIB).unwrap());
    store.abandon_restore(&id("r3")).unwrap();
    assert!(!dir.0.join("volumes").join(".r3.restore").exists());
}

/// A restore can write for hours, so its volume's length is promised from the
/// start, once, and given back when it is given up.
#[test]
fn a_restore_is_promised_its_room() {
    let dir = TempDir::new();
    let mut store = Store::open(&dir.0, 64 * MIB).unwrap();
    let owner = || Some(id("web-1"));
    let other = Action::Create {
        length: 40 * MIB,
        owner: id("web-2"),
    };
    drop(store.restore_target(&id("r0"), 40 * MIB).unwrap());
    assert_eq!(store.facts().unwrap().allocated, 40 * MIB);
    assert!(matches!(
        store.step(&step("d0", 1, 1, other.clone())),
        Err(StepError::NoRoom { .. })
    ));
    assert!(matches!(
        store.restore_target(&id("r1"), 40 * MIB),
        Err(StepError::NoRoom { .. })
    ));
    // Begun again, and then the volume: neither is counted twice.
    drop(store.restore_target(&id("r0"), 40 * MIB).unwrap());
    let made = Action::CreateRestored {
        length: 40 * MIB,
        owner: owner(),
    };
    store.step(&step("r0", 1, 1, made)).unwrap();
    assert_eq!(store.facts().unwrap().allocated, 40 * MIB);

    drop(store.restore_target(&id("r2"), 20 * MIB).unwrap());
    store.abandon_restore(&id("r2")).unwrap();
    assert_eq!(store.facts().unwrap().allocated, 40 * MIB);
}
