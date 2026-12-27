//! Backups and restores through the repository, on real sparse files and a
//! bucket in memory.

#![cfg(all(feature = "host", target_os = "linux"))]
#![deny(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Seek as _, SeekFrom, Write as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use nl_vm_backup::repo::{
    CollectReport, GRACE, Listing, MAX_CHUNKS, Repo, RepoError, Source, Store, StoreError,
};
use nl_vm_backup::s3::Listed;
use nl_vm_backup::{CHUNK, RepoKey};

/// A bucket in memory, with a clock the test moves: each object keeps the
/// time it was last written.
#[derive(Default)]
struct Memory {
    objects: RefCell<BTreeMap<String, Vec<u8>>>,
    written: RefCell<BTreeMap<String, i64>>,
    clock: Cell<i64>,
    puts: RefCell<u32>,
    /// Ignores `If-None-Match`, as some stores do, and another machine
    /// writes this over what `put_new` wrote.
    last_wins: Option<Vec<u8>>,
    /// How long `exists` takes.
    slow: Duration,
}

impl Store for Memory {
    fn put(&self, key: &str, body: &[u8]) -> Result<(), StoreError> {
        *self.puts.borrow_mut() += 1;
        self.objects
            .borrow_mut()
            .insert(key.to_owned(), body.to_vec());
        self.written
            .borrow_mut()
            .insert(key.to_owned(), self.clock.get());
        Ok(())
    }
    fn put_new(&self, key: &str, body: &[u8]) -> Result<bool, StoreError> {
        if let Some(other) = &self.last_wins {
            self.put(key, body)?;
            return self.put(key, other).map(|()| true);
        }
        if self.objects.borrow().contains_key(key) {
            return Ok(false);
        }
        self.put(key, body).map(|()| true)
    }
    fn get(&self, key: &str, max: usize) -> Result<Option<Vec<u8>>, StoreError> {
        let got = self.objects.borrow().get(key).cloned();
        assert!(
            got.as_ref().is_none_or(|g| g.len() <= max),
            "{key} over {max}"
        );
        Ok(got)
    }
    fn exists(&self, key: &str) -> Result<bool, StoreError> {
        std::thread::sleep(self.slow);
        Ok(self.objects.borrow().contains_key(key))
    }
    fn delete(&self, key: &str) -> Result<(), StoreError> {
        self.objects.borrow_mut().remove(key);
        Ok(())
    }
    fn list(&self, prefix: &str) -> Result<Listing, StoreError> {
        Ok(Listing {
            objects: self
                .written
                .borrow()
                .iter()
                .filter(|(k, _)| k.starts_with(prefix) && self.objects.borrow().contains_key(*k))
                .map(|(k, t)| Listed {
                    key: k.clone(),
                    modified: *t,
                })
                .collect(),
            now: Some(self.clock.get()),
        })
    }
}

struct Temp(PathBuf);

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn temp(name: &str) -> Temp {
    Temp(std::env::temp_dir().join(format!("nl-vm-backup-repo-{}-{name}", std::process::id())))
}

fn disk(t: &Temp, length: u64, writes: &[(u64, &[u8])]) -> File {
    let mut f = File::create(&t.0).unwrap();
    f.set_len(length).unwrap();
    for (at, bytes) in writes {
        f.seek(SeekFrom::Start(*at)).unwrap();
        f.write_all(bytes).unwrap();
    }
    f.sync_all().unwrap();
    File::open(&t.0).unwrap()
}

fn target(t: &Temp, length: u64) -> File {
    let f = OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(&t.0)
        .unwrap();
    f.set_len(length).unwrap();
    f
}

fn later() -> Instant {
    Instant::now() + Duration::from_secs(3600)
}

const SPEC: &str = r#"{"vcpus":2,"memory_mib":2048}"#;

#[test]
fn back_up_restore_and_list() {
    let store = Memory::default();
    let key = RepoKey::new(&[3; 32]).unwrap();
    let repo = Repo::open(&store, "nl/", &key).unwrap();
    assert!(store.objects.borrow().contains_key("nl/config"));

    let (a, b) = (temp("a"), temp("b"));
    let len_a = 6 * CHUNK + 123;
    let len_b = 2 * CHUNK;
    let disks = [
        Source {
            serial: "boot".to_owned(),
            fd: disk(
                &a,
                len_a,
                &[(0, b"mbr"), (4 * CHUNK + 9, b"data"), (6 * CHUNK, b"tail")],
            ),
            length: len_a,
        },
        // The same 4 MiB as disk a's first chunk: one object for both.
        Source {
            serial: "data-1".to_owned(),
            fd: disk(&b, len_b, &[(0, b"mbr")]),
            length: len_b,
        },
    ];
    let first = repo
        .back_up("vm-1", "b-1", 1_766_534_400, SPEC, &disks, later())
        .unwrap();
    assert_eq!(first.manifest, "nl/backups/vm-1/b-1");
    assert_eq!((first.chunks, first.uploaded), (4, 3));

    // Unchanged disks: nothing but the manifest is sent again.
    let puts = *store.puts.borrow();
    let second = repo
        .back_up("vm-1", "b-2", 1_766_534_500, SPEC, &disks, later())
        .unwrap();
    assert_eq!((second.chunks, second.uploaded), (4, 0));
    assert_eq!(*store.puts.borrow(), puts + 1);

    let (ra, rb) = (temp("ra"), temp("rb"));
    let targets = [
        ("data-1".to_owned(), target(&rb, len_b)),
        ("boot".to_owned(), target(&ra, len_a)),
    ];
    let manifest = repo.restore("vm-1", "b-1", &targets, later()).unwrap();
    assert_eq!(manifest.spec, SPEC);
    assert_eq!(manifest.time, 1_766_534_400);
    assert_eq!(fs::read(&a.0).unwrap(), fs::read(&ra.0).unwrap());
    assert_eq!(fs::read(&b.0).unwrap(), fs::read(&rb.0).unwrap());
    // Holes stay holes: three chunks written of seven.
    assert!(fs::metadata(&ra.0).unwrap().blocks() * 512 <= 3 * CHUNK);

    assert_eq!(
        repo.backups().unwrap(),
        [
            ("vm-1".to_owned(), "b-1".to_owned()),
            ("vm-1".to_owned(), "b-2".to_owned())
        ]
    );
    repo.delete_backup("vm-1", "b-1").unwrap();
    assert!(matches!(
        repo.restore("vm-1", "b-1", &targets, later()),
        Err(RepoError::NoBackup)
    ));
    assert_eq!(repo.backups().unwrap().len(), 1);
}

#[test]
fn another_key_is_refused_before_anything() {
    let store = Memory::default();
    let ours = RepoKey::new(&[1; 32]).unwrap();
    Repo::open(&store, "nl", &ours).unwrap();
    let theirs = RepoKey::new(&[2; 32]).unwrap();
    let puts = *store.puts.borrow();
    assert!(matches!(
        Repo::open(&store, "nl", &theirs),
        Err(RepoError::Config)
    ));
    assert_eq!(*store.puts.borrow(), puts);
}

#[test]
fn a_config_another_machine_wrote_over_ours_is_noticed() {
    let store = Memory {
        last_wins: Some(b"format 1\nchunk 4194304\nkey 00\n".to_vec()),
        ..Memory::default()
    };
    let key = RepoKey::new(&[1; 32]).unwrap();
    assert!(matches!(
        Repo::open(&store, "nl", &key),
        Err(RepoError::Config)
    ));
}

#[test]
fn a_bad_chunk_stops_the_restore_and_names_it() {
    let store = Memory::default();
    let key = RepoKey::new(&[4; 32]).unwrap();
    let repo = Repo::open(&store, "nl", &key).unwrap();
    let a = temp("bad");
    let len = 2 * CHUNK;
    let disks = [Source {
        serial: "boot".to_owned(),
        fd: disk(&a, len, &[(CHUNK, b"x")]),
        length: len,
    }];
    repo.back_up("vm-2", "b-1", 10, SPEC, &disks, later())
        .unwrap();
    let chunk_key = store
        .objects
        .borrow()
        .keys()
        .find(|k| k.starts_with("nl/chunks/"))
        .cloned()
        .unwrap();
    let r = temp("bad-r");
    let targets = [("boot".to_owned(), target(&r, len))];

    // Altered: one bit.
    store.objects.borrow_mut().get_mut(&chunk_key).unwrap()[0] ^= 1;
    match repo.restore("vm-2", "b-1", &targets, later()) {
        Err(RepoError::Chunk(id)) => assert!(chunk_key.ends_with(&id.hex())),
        other => panic!("{other:?}"),
    }
    // Missing.
    store.objects.borrow_mut().remove(&chunk_key);
    assert!(matches!(
        repo.restore("vm-2", "b-1", &targets, later()),
        Err(RepoError::Chunk(_))
    ));
}

#[test]
fn targets_must_match_the_disks() {
    let store = Memory::default();
    let key = RepoKey::new(&[5; 32]).unwrap();
    let repo = Repo::open(&store, "nl", &key).unwrap();
    let a = temp("t");
    let len = CHUNK;
    let disks = [Source {
        serial: "boot".to_owned(),
        fd: disk(&a, len, &[(0, b"x")]),
        length: len,
    }];
    repo.back_up("vm-3", "b-1", 10, SPEC, &disks, later())
        .unwrap();
    let r = temp("t-r");
    let wrong_serial = [("other".to_owned(), target(&r, len))];
    assert!(matches!(
        repo.restore("vm-3", "b-1", &wrong_serial, later()),
        Err(RepoError::Targets(_))
    ));
    let short = [("boot".to_owned(), target(&r, len - 1))];
    assert!(matches!(
        repo.restore("vm-3", "b-1", &short, later()),
        Err(RepoError::Targets(_))
    ));
}

#[test]
fn past_the_deadline_no_manifest_is_written() {
    let store = Memory::default();
    let key = RepoKey::new(&[6; 32]).unwrap();
    let repo = Repo::open(&store, "nl", &key).unwrap();
    let a = temp("late");
    let len = CHUNK;
    let disks = [Source {
        serial: "boot".to_owned(),
        fd: disk(&a, len, &[(0, b"x")]),
        length: len,
    }];
    assert!(matches!(
        repo.back_up("vm-4", "b-1", 10, SPEC, &disks, Instant::now()),
        Err(RepoError::Deadline)
    ));
    assert!(repo.backups().unwrap().is_empty());
}

#[test]
fn no_request_starts_past_the_deadline() {
    let store = Memory {
        slow: Duration::from_millis(300),
        ..Memory::default()
    };
    let key = RepoKey::new(&[8; 32]).unwrap();
    let repo = Repo::open(&store, "nl", &key).unwrap();
    let a = temp("slow");
    let disks = [Source {
        serial: "boot".to_owned(),
        fd: disk(&a, CHUNK, &[(0, b"x")]),
        length: CHUNK,
    }];
    let puts = *store.puts.borrow();
    // The look for the chunk starts in time and ends late.
    let deadline = Instant::now() + Duration::from_millis(200);
    assert!(matches!(
        repo.back_up("vm-5", "b-1", 10, SPEC, &disks, deadline),
        Err(RepoError::Deadline)
    ));
    assert_eq!(*store.puts.borrow(), puts);
}

#[test]
fn the_most_chunks_a_backup_names_fit_the_largest_manifest() {
    // The longest `chunk` line, and the rest at its longest.
    let line = format!("chunk {} {}\n", u64::MAX, "f".repeat(64)).len() as u64;
    let rest = 2 * (64 << 10);
    assert!(MAX_CHUNKS * line + rest <= 64 << 20);
}

#[test]
fn a_target_that_does_not_fit_stops_the_restore_before_any_write() {
    let store = Memory::default();
    let key = RepoKey::new(&[9; 32]).unwrap();
    let repo = Repo::open(&store, "nl", &key).unwrap();
    let (a, b) = (temp("two-a"), temp("two-b"));
    let source = |t: &Temp, serial: &str| Source {
        serial: serial.to_owned(),
        fd: disk(t, CHUNK, &[(0, b"x")]),
        length: CHUNK,
    };
    let disks = [source(&a, "boot"), source(&b, "data")];
    repo.back_up("vm-6", "b-1", 10, SPEC, &disks, later())
        .unwrap();
    let (ra, rb) = (temp("two-ra"), temp("two-rb"));
    let targets = [
        ("boot".to_owned(), target(&ra, CHUNK)),
        ("data".to_owned(), target(&rb, CHUNK - 1)),
    ];
    assert!(matches!(
        repo.restore("vm-6", "b-1", &targets, later()),
        Err(RepoError::Targets(_))
    ));
    assert_eq!(fs::metadata(&ra.0).unwrap().blocks(), 0);
}

/// One disk into a new volume at least as long: the disk's bytes at its
/// start, the rest left as the new file has it, and a volume too small, or a
/// disk the backup hasn't, refused before any write.
#[test]
fn one_disk_restores_into_a_volume_at_least_as_long() {
    let store = Memory::default();
    let key = RepoKey::new(&[8; 32]).unwrap();
    let repo = Repo::open(&store, "nl", &key).unwrap();
    let (a, b) = (temp("one-a"), temp("one-b"));
    let len = 2 * CHUNK + 7;
    let disks = [
        Source {
            serial: "boot".to_owned(),
            fd: disk(&a, CHUNK, &[(0, b"boot")]),
            length: CHUNK,
        },
        Source {
            serial: "data".to_owned(),
            fd: disk(&b, len, &[(5, b"data"), (2 * CHUNK, b"end")]),
            length: len,
        },
    ];
    repo.back_up("vm-7", "b-1", 10, SPEC, &disks, later())
        .unwrap();

    let r = temp("one-r");
    let manifest = repo
        .restore_one("vm-7", "b-1", 1, target(&r, 3 * CHUNK), later())
        .unwrap();
    assert_eq!(manifest.disks[1].serial, "data");
    let got = fs::read(&r.0).unwrap();
    assert_eq!(got.len() as u64, 3 * CHUNK);
    assert_eq!(&got[..len as usize], &fs::read(&b.0).unwrap()[..]);
    assert!(got[len as usize..].iter().all(|b| *b == 0));

    let small = temp("one-small");
    assert!(matches!(
        repo.restore_one("vm-7", "b-1", 1, target(&small, len - 1), later()),
        Err(RepoError::Targets(_))
    ));
    assert_eq!(fs::metadata(&small.0).unwrap().blocks(), 0);
    let other = temp("one-other");
    assert!(matches!(
        repo.restore_one("vm-7", "b-1", 2, target(&other, len), later()),
        Err(RepoError::Targets(_))
    ));
    assert!(matches!(
        repo.restore_one("vm-7", "b-9", 0, target(&other, len), later()),
        Err(RepoError::NoBackup)
    ));
}

#[test]
fn bad_names_are_refused_before_any_upload() {
    let store = Memory::default();
    let key = RepoKey::new(&[7; 32]).unwrap();
    let repo = Repo::open(&store, "nl", &key).unwrap();
    let a = temp("names");
    let disks = [Source {
        serial: "boot".to_owned(),
        fd: disk(&a, CHUNK, &[(0, b"x")]),
        length: CHUNK,
    }];
    let puts = *store.puts.borrow();
    assert!(matches!(
        repo.back_up("../x", "b-1", 10, SPEC, &disks, later()),
        Err(RepoError::Format(_))
    ));
    assert!(matches!(
        repo.manifest("vm/1", "b"),
        Err(RepoError::Format(_))
    ));
    assert_eq!(*store.puts.borrow(), puts);
}

#[test]
fn collection_keeps_named_and_young_chunks() {
    let store = Memory::default();
    store.clock.set(1_000_000);
    let key = RepoKey::new(&[8; 32]).unwrap();
    let repo = Repo::open(&store, "nl", &key).unwrap();
    let (a, b) = (temp("ca"), temp("cb"));
    let len = 2 * CHUNK;
    let one = [Source {
        serial: "boot".to_owned(),
        fd: disk(&a, len, &[(0, b"kept"), (CHUNK, b"only in b-1")]),
        length: len,
    }];
    repo.back_up("vm-5", "b-1", 10, SPEC, &one, later())
        .unwrap();
    let two = [Source {
        serial: "boot".to_owned(),
        fd: disk(&b, len, &[(0, b"kept"), (CHUNK, b"only in b-2")]),
        length: len,
    }];
    repo.back_up("vm-5", "b-2", 20, SPEC, &two, later())
        .unwrap();
    let chunks = || {
        store
            .objects
            .borrow()
            .keys()
            .filter(|k| k.starts_with("nl/chunks/"))
            .count()
    };
    assert_eq!(chunks(), 3);
    // A key under chunks/ that is not a chunk is never touched.
    store.put("nl/chunks/zz/not-a-chunk", b"x").unwrap();

    repo.delete_backup("vm-5", "b-1").unwrap();
    // Unnamed now, but young.
    store.clock.set(1_000_000 + GRACE - 1);
    assert_eq!(
        repo.collect(later()).unwrap(),
        CollectReport {
            named: 2,
            young: 1,
            deleted: 0
        }
    );
    store.clock.set(1_000_000 + GRACE);
    assert_eq!(
        repo.collect(later()).unwrap(),
        CollectReport {
            named: 2,
            young: 0,
            deleted: 1
        }
    );
    assert_eq!(chunks(), 3);
    assert!(
        store
            .objects
            .borrow()
            .contains_key("nl/chunks/zz/not-a-chunk")
    );
    // b-2 still restores whole.
    let r = temp("cr");
    let targets = [("boot".to_owned(), target(&r, len))];
    repo.restore("vm-5", "b-2", &targets, later()).unwrap();
    assert_eq!(fs::read(&b.0).unwrap(), fs::read(&r.0).unwrap());
}

#[test]
fn an_unreadable_manifest_stops_collection_before_any_delete() {
    let store = Memory::default();
    let key = RepoKey::new(&[9; 32]).unwrap();
    let repo = Repo::open(&store, "nl", &key).unwrap();
    let a = temp("ua");
    let one = [Source {
        serial: "boot".to_owned(),
        fd: disk(&a, CHUNK, &[(0, b"x")]),
        length: CHUNK,
    }];
    repo.back_up("vm-6", "b-1", 10, SPEC, &one, later())
        .unwrap();
    store
        .objects
        .borrow_mut()
        .get_mut("nl/backups/vm-6/b-1")
        .unwrap()[0] ^= 1;
    store.clock.set(GRACE * 10);
    assert!(repo.collect(later()).is_err());
    assert_eq!(
        store
            .objects
            .borrow()
            .keys()
            .filter(|k| k.starts_with("nl/chunks/"))
            .count(),
        1
    );
}
