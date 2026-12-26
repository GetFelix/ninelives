//! A try ended on a disk that is full, on a small file system of its own. Mounting
//! it takes root: without it, the test says so and passes.
//!
//! It is alone in its program, and stays so: starting `mount` copies every open
//! file of the process for a moment, so in a program with other tests one of them
//! may find a file it has just closed still held.

#![cfg(target_os = "linux")]
#![deny(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::print_stderr)]

use std::fs;
use std::io::Write as _;
use std::process::Command;

use nl_storage_local::{Action, Key, Record, Step, Store, VolumeId};

const MIB: usize = 1 << 20;

/// There is no room for the record either, so the file is emptied before it.
#[test]
fn a_try_is_ended_on_a_full_disk() {
    let dir = std::env::temp_dir().join(format!("nl-full-disk-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let mounted = Command::new("mount")
        .args(["-t", "tmpfs", "-o", "size=4m", "tmpfs"])
        .arg(&dir)
        .output()
        .is_ok_and(|o| o.status.success());
    if !mounted {
        eprintln!("SKIPPED a_try_is_ended_on_a_full_disk: no tmpfs can be mounted");
        fs::remove_dir(&dir).unwrap();
        return;
    }
    let volume = VolumeId::new("t0").unwrap();
    let mut store = Store::open(&dir, 64 << 20).unwrap();
    let action = Action::Create {
        length: 2 << 20,
        owner: VolumeId::new("web-1").unwrap(),
    };
    let key = Key::new(&[1]).unwrap();
    store
        .step(&Step {
            volume: volume.clone(),
            epoch: 1,
            key,
            action,
        })
        .unwrap();
    let (file, state) = (dir.join("volumes/t0.raw"), dir.join("state/t0"));
    fs::write(&file, vec![7u8; 2 * MIB]).unwrap();
    let text = fs::read_to_string(&state).unwrap();
    let marked = text.replace("owner web-1\n", "owner web-1\ntry shop-try 90 runs\n");
    assert_ne!(text, marked);
    fs::write(&state, marked).unwrap();

    let mut rest = fs::File::create(dir.join("rest")).unwrap();
    while rest.write_all(&[1u8; 4096]).is_ok() {}
    let ended = store.end_try(&volume);
    let record = Record::decode(&fs::read_to_string(&state).unwrap()).unwrap();
    let left = fs::metadata(&file).unwrap().len();
    drop((store, rest));
    let unmounted = Command::new("umount").arg(&dir).status();
    assert!(unmounted.unwrap().success());
    fs::remove_dir(&dir).unwrap();
    ended.unwrap();
    assert_eq!((record.of_try.unwrap().ended, left), (true, 0));
}
