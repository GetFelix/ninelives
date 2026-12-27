#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use std::os::fd::OwnedFd;
use std::os::unix::fs::FileExt as _;

use anyhow::Result;
use nl_storage_local::{Action, Key, Step};
use nl_vm_backup::call::Outcome;

use super::*;

const MIB: u64 = 1 << 20;

/// `nl-backup` as the restorer sees it: writes the disk, or fails as told.
struct Fake {
    calls: Mutex<Vec<Vec<String>>>,
    fail: Mutex<Option<&'static str>>,
}

impl Steps for Arc<Fake> {
    async fn call(&self, _: Of, args: Vec<String>, fds: Vec<OwnedFd>) -> Result<Outcome> {
        self.calls.lock().unwrap().push(args);
        if let Some(why) = *self.fail.lock().unwrap() {
            // A restore that stops part way has written some of it.
            std::fs::File::from(fds.into_iter().next().unwrap())
                .write_at(b"half", 0)
                .unwrap();
            return Ok(Outcome {
                status: 1,
                text: format!("{why}\n"),
            });
        }
        std::fs::File::from(fds.into_iter().next().unwrap())
            .write_at(b"restored", MIB)
            .unwrap();
        Ok(Outcome {
            status: 0,
            text: "time=10\ndisk=v1-d0 4194304 1\n".to_owned(),
        })
    }
}

fn scratch(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("nl-sl-restore-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn from() -> BackupSource {
    BackupSource {
        vm: "db".to_owned(),
        id: "b-1".to_owned(),
        disk: 1,
    }
}

fn restored_file(dir: &std::path::Path, v: &str) -> std::path::PathBuf {
    dir.join("volumes").join(format!(".{v}.restore"))
}

#[tokio::test]
async fn a_restore_writes_a_file_the_create_makes_the_volume() {
    let dir = scratch("ok");
    let store = Arc::new(Mutex::new(Store::open(&dir, 64 * MIB).unwrap()));
    let fake = Arc::new(Fake {
        calls: Mutex::default(),
        fail: Mutex::new(None),
    });
    let restorer = Restorer::new(store.clone(), fake.clone());
    let v = VolumeId::new("r1").unwrap();
    restorer.restore(&v, 4 * MIB, &from()).await.unwrap();
    assert_eq!(
        fake.calls.lock().unwrap()[0],
        [
            "--timeout",
            "86400",
            "restore",
            "--vm",
            "db",
            "--backup",
            "b-1",
            "--into",
            "1=3"
        ]
    );
    assert!(restored_file(&dir, "r1").exists());
    lock(&store)
        .step(&Step {
            volume: v.clone(),
            epoch: 1,
            key: Key::new(&[1]).unwrap(),
            action: Action::CreateRestored {
                length: 4 * MIB,
                owner: Some(VolumeId::new("web-1").unwrap()),
            },
        })
        .unwrap();
    let bytes = std::fs::read(dir.join("volumes").join("r1.raw")).unwrap();
    assert_eq!(&bytes[MIB as usize..MIB as usize + 8], b"restored");
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn a_failed_restore_leaves_no_file_and_waits_before_trying_again() {
    let dir = scratch("fail");
    let store = Arc::new(Mutex::new(Store::open(&dir, 64 * MIB).unwrap()));
    let fake = Arc::new(Fake {
        calls: Mutex::default(),
        fail: Mutex::new(Some("chunk 00ab missing or altered")),
    });
    let restorer = Restorer::new(store, fake.clone());
    let v = VolumeId::new("r2").unwrap();
    let why = restorer.restore(&v, 4 * MIB, &from()).await.unwrap_err();
    assert_eq!(why, "chunk 00ab missing or altered");
    assert!(!restored_file(&dir, "r2").exists());
    // Asked again at once: the same reason, and nl-backup isn't asked.
    *fake.fail.lock().unwrap() = None;
    let again = restorer.restore(&v, 4 * MIB, &from()).await.unwrap_err();
    assert!(
        again.starts_with("chunk 00ab missing or altered"),
        "{again}"
    );
    assert_eq!(fake.calls.lock().unwrap().len(), 1);
    // A volume already made is not begun again.
    let other = VolumeId::new("r3").unwrap();
    lock(&restorer.store)
        .step(&Step {
            volume: other.clone(),
            epoch: 1,
            key: Key::new(&[1]).unwrap(),
            action: Action::Create {
                length: 4 * MIB,
                owner: VolumeId::new("web-1").unwrap(),
            },
        })
        .unwrap();
    assert!(restorer.restore(&other, 4 * MIB, &from()).await.is_err());
    assert_eq!(fake.calls.lock().unwrap().len(), 1);
    let _ = std::fs::remove_dir_all(dir);
}
