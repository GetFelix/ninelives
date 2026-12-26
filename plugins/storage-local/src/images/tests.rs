#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fs;
use std::os::fd::AsFd;
use std::os::unix::fs::{FileExt as _, MetadataExt as _};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use nl_vm_images::blocks::{self, ImageKey};
use nl_vm_images::parts::Parts;
use rustix::fs::{FlockOperation, flock};

use super::*;
use crate::{Action, Key, Step, StepError, Store};

const MIB: u64 = 1 << 20;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "nl-storage-local-images-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
    }

    fn root(&self) -> OwnedFd {
        rustix::fs::open(&self.0, DIR_FLAGS, Mode::empty()).unwrap()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        // Cached images are read-only; the directory's own mode lets them go.
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn ns(s: &str) -> VolumeId {
    VolumeId::new(s).unwrap()
}

/// An image of `blocks` data blocks, one zero block, and a short end, made
/// different by `seed`; and its record.
fn image(blocks: u64, seed: u8) -> (Vec<u8>, Record) {
    let mut raw: Vec<u8> = (0..blocks * BLOCK)
        .map(|i| (i % 251) as u8 ^ (seed << 1) | 1)
        .collect();
    raw.extend(vec![0u8; BLOCK as usize]);
    raw.extend(vec![seed | 1; 4096]);
    let (id, length, present) = blocks::scan(&raw[..]).unwrap();
    let key = ImageKey::random(&ring::rand::SystemRandom::new()).unwrap();
    let mut object = Vec::new();
    blocks::encrypt(&raw[..], &key, &id, &present, |b| {
        object.extend_from_slice(b);
        Ok(())
    })
    .unwrap();
    let record = Record {
        id,
        length,
        present,
        object: Parts::of(&object[..]).unwrap(),
    };
    assert!(record.check());
    (raw, record)
}

/// What `image-fetch` does to the file: writes the present blocks at their
/// places and leaves the rest holes.
fn fill(pending: &Pending, raw: &[u8], record: &Record) {
    let file = fs::File::from(pending.file().try_clone().unwrap());
    for i in 0..record.present.blocks() {
        if record.present.has(i) {
            let start = (i * BLOCK) as usize;
            let end = (start + BLOCK as usize).min(raw.len());
            file.write_all_at(&raw[start..end], start as u64).unwrap();
        }
    }
}

fn fetched(images: &mut Images, raw: &[u8], record: &Record, namespace: &str) {
    let pending = images.begin(record).unwrap();
    fill(&pending, raw, record);
    finish(images, pending, namespace).unwrap();
}

/// As a fetch ends: checked, and kept or dropped.
fn finish(images: &mut Images, pending: Pending, namespace: &str) -> Result<(), ImageError> {
    match pending.check() {
        Ok(checked) => images.finish(checked, &ns(namespace)),
        Err((pending, e)) => {
            images.abandon(pending)?;
            Err(e)
        }
    }
}

fn read_all(fd: impl AsFd) -> Vec<u8> {
    let mut out = Vec::new();
    let f = fs::File::from(fd.as_fd().try_clone_to_owned().unwrap());
    let mut at = 0u64;
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read_at(&mut buf, at).unwrap();
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
        at += n as u64;
    }
    out
}

#[test]
fn a_fetched_image_is_kept_for_its_namespace() {
    let dir = TempDir::new();
    let mut images = Images::open_dir(dir.root(), 64 * MIB).unwrap();
    let (raw, record) = image(3, 1);
    assert_eq!(images.held(&ns("acme"), &record.id).unwrap(), None);
    fetched(&mut images, &raw, &record, "acme");

    assert_eq!(
        images.held(&ns("acme"), &record.id).unwrap(),
        Some(record.length)
    );
    assert_eq!(images.held(&ns("other"), &record.id).unwrap(), None);
    let (fd, length) = images.open(&ns("acme"), &record.id).unwrap();
    assert_eq!(length, record.length);
    assert!(read_all(&fd) == raw);
    // Read-only, and the zero block is a hole.
    let path = dir.0.join("images").join(record.id.to_string());
    let meta = fs::metadata(&path).unwrap();
    assert_eq!(meta.mode() & 0o777, 0o400);
    assert!(meta.blocks() * 512 <= record.length - MIB);
    assert!(matches!(
        images.open(&ns("other"), &record.id),
        Err(ImageError::Namespace)
    ));
    let (_, other) = image(1, 2);
    assert!(matches!(
        images.open(&ns("acme"), &other.id),
        Err(ImageError::Missing)
    ));
    assert_eq!(
        images.list().unwrap(),
        vec![Cached {
            id: record.id,
            length: record.length,
            used: meta.blocks() * 512,
            namespaces: vec![ns("acme")],
        }]
    );
}

#[test]
fn bytes_that_are_not_the_image_are_not_kept() {
    let dir = TempDir::new();
    let mut images = Images::open_dir(dir.root(), 64 * MIB).unwrap();
    let (mut raw, record) = image(2, 1);
    raw[5] ^= 1;
    let pending = images.begin(&record).unwrap();
    fill(&pending, &raw, &record);
    assert!(matches!(
        finish(&mut images, pending, "acme"),
        Err(ImageError::Checksum)
    ));
    assert_eq!(images.held(&ns("acme"), &record.id).unwrap(), None);
    // Nothing left behind, not even the fetch's file.
    assert_eq!(images.names().unwrap(), Vec::<String>::new());

    // A fetch that wrote nothing is an image of zeros, which this is not.
    let pending = images.begin(&record).unwrap();
    assert!(matches!(
        finish(&mut images, pending, "acme"),
        Err(ImageError::Checksum)
    ));
}

#[test]
fn a_second_namespace_is_added_by_its_own_fetch() {
    let dir = TempDir::new();
    let mut images = Images::open_dir(dir.root(), 64 * MIB).unwrap();
    let (raw, record) = image(2, 1);
    fetched(&mut images, &raw, &record, "acme");
    let (held, _) = images.open(&ns("acme"), &record.id).unwrap();
    fetched(&mut images, &raw, &record, "beta");
    assert_eq!(
        images.namespaces(&record.id).unwrap(),
        vec![ns("acme"), ns("beta")]
    );
    // The file a VM has open is the one kept.
    let (again, _) = images.open(&ns("beta"), &record.id).unwrap();
    assert_eq!(fstat(&held).unwrap().st_ino, fstat(&again).unwrap().st_ino);
}

#[test]
fn room_comes_back_least_recently_opened_first_never_from_an_open_image() {
    let dir = TempDir::new();
    // Room for two of these images' data, not three.
    let mut images = Images::open_dir(dir.root(), 7 * MIB).unwrap();
    let (raw_a, a) = image(2, 1);
    let (raw_b, b) = image(2, 2);
    let (raw_c, c) = image(2, 3);
    fetched(&mut images, &raw_a, &a, "acme");
    fetched(&mut images, &raw_b, &b, "acme");
    // a is opened last, so b is the one to go.
    std::thread::sleep(std::time::Duration::from_millis(20));
    drop(images.open(&ns("acme"), &a.id).unwrap());
    fetched(&mut images, &raw_c, &c, "acme");
    assert!(images.held(&ns("acme"), &a.id).unwrap().is_some());
    assert_eq!(images.held(&ns("acme"), &b.id).unwrap(), None);
    assert!(images.held(&ns("acme"), &c.id).unwrap().is_some());

    // With both held open, nothing can go.
    let held_a = images.open(&ns("acme"), &a.id).unwrap();
    let _held_c = images.open(&ns("acme"), &c.id).unwrap();
    assert!(matches!(
        images.begin(&b),
        Err(ImageError::NoRoom { need, .. }) if need == 3 * MIB
    ));
    assert!(matches!(images.evict(&a.id), Err(ImageError::InUse)));
    drop(held_a);
    images.evict(&a.id).unwrap();
    assert_eq!(images.held(&ns("acme"), &a.id).unwrap(), None);
    assert!(images.namespaces(&a.id).unwrap().is_empty());
}

#[test]
fn an_image_has_one_fetch_at_a_time() {
    let dir = TempDir::new();
    let mut images = Images::open_dir(dir.root(), 64 * MIB).unwrap();
    let (raw, record) = image(2, 1);
    let first = images.begin(&record).unwrap();
    fill(&first, &raw, &record);
    // A second one neither empties the first's file nor holds it open.
    assert!(matches!(images.begin(&record), Err(ImageError::Fetching)));
    finish(&mut images, first, "acme").unwrap();
    // Ended, whichever way, the next may begin.
    let bad = images.begin(&record).unwrap();
    assert!(matches!(
        finish(&mut images, bad, "beta"),
        Err(ImageError::Checksum)
    ));
    let dropped = images.begin(&record).unwrap();
    images.abandon(dropped).unwrap();
    fetched(&mut images, &raw, &record, "beta");
    // One refused for room leaves no file behind.
    let mut small = Images::open_dir(dir.root(), MIB).unwrap();
    let (_, other) = image(2, 2);
    let _open = small.open(&ns("acme"), &record.id).unwrap();
    for _ in 0..2 {
        assert!(matches!(
            small.begin(&other),
            Err(ImageError::NoRoom { .. })
        ));
    }
}

#[test]
fn a_fetch_a_crash_left_is_removed() {
    let dir = TempDir::new();
    let mut images = Images::open_dir(dir.root(), 64 * MIB).unwrap();
    let (raw, record) = image(1, 1);
    let pending = images.begin(&record).unwrap();
    fill(&pending, &raw, &record);
    drop(pending);
    drop(images);
    let images = Images::open_dir(dir.root(), 64 * MIB).unwrap();
    assert_eq!(images.names().unwrap(), Vec::<String>::new());
}

#[test]
fn an_open_image_holds_a_shared_lock() {
    let dir = TempDir::new();
    let mut images = Images::open_dir(dir.root(), 64 * MIB).unwrap();
    let (raw, record) = image(1, 1);
    fetched(&mut images, &raw, &record, "acme");
    let (fd, _) = images.open(&ns("acme"), &record.id).unwrap();
    // Two VMs may share it.
    let (_second, _) = images.open(&ns("acme"), &record.id).unwrap();
    let path = dir.0.join("images").join(record.id.to_string());
    let other = rustix::fs::open(&path, OFlags::RDONLY, Mode::empty()).unwrap();
    assert_eq!(
        flock(&other, FlockOperation::NonBlockingLockExclusive),
        Err(Errno::WOULDBLOCK)
    );
    drop(fd);
}

fn step(volume: &str, epoch: u64, key: &str, action: Action) -> Step {
    Step {
        volume: VolumeId::new(volume).unwrap(),
        epoch,
        key: Key::new(key.as_bytes()).unwrap(),
        action,
    }
}

#[test]
fn a_volume_made_from_an_image_is_a_copy_grown_to_its_length() {
    let dir = TempDir::new();
    let mut store = Store::open(&dir.0, 1 << 30).unwrap();
    let (raw, record) = image(2, 1);
    fetched(store.images_mut(), &raw, &record, "acme");
    let make = |length| Action::CreateFromImage {
        length,
        owner: ns("web-1"),
        image: record.id,
        namespace: ns("acme"),
    };
    store
        .step(&step("web-1-root", 1, "01", make(16 * MIB)))
        .unwrap();
    let path = dir.0.join("volumes").join("web-1-root.raw");
    let mut got = fs::read(&path).unwrap();
    assert_eq!(got.len() as u64, 16 * MIB);
    assert!(got[raw.len()..].iter().all(|&b| b == 0));
    got.truncate(raw.len());
    assert!(got == raw);
    // The copy is the VM's own: writing it leaves the image as it was.
    fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .write_all_at(b"guest", 0)
        .unwrap();
    let (fd, _) = store.images().open(&ns("acme"), &record.id).unwrap();
    assert!(read_all(&fd) == raw);
    drop(fd);
    // A repeat does not copy again.
    store
        .step(&step("web-1-root", 1, "02", make(16 * MIB)))
        .unwrap();
    assert_eq!(&fs::read(&path).unwrap()[..5], b"guest");

    // A volume shorter than the image, an image not held, or one held for
    // another namespace is refused, and leaves no volume.
    assert!(matches!(
        store.step(&step("web-2-root", 1, "01", make(MIB))),
        Err(StepError::BadLength)
    ));
    let (_, other) = image(1, 2);
    assert!(matches!(
        store.step(&step(
            "web-2-root",
            1,
            "02",
            Action::CreateFromImage {
                length: 16 * MIB,
                owner: ns("web-2"),
                image: other.id,
                namespace: ns("acme"),
            }
        )),
        Err(StepError::Image(ImageError::Missing))
    ));
    assert!(matches!(
        store.step(&step(
            "web-2-root",
            1,
            "03",
            Action::CreateFromImage {
                length: 16 * MIB,
                owner: ns("web-2"),
                image: record.id,
                namespace: ns("beta"),
            }
        )),
        Err(StepError::Image(ImageError::Namespace))
    ));
    assert!(!dir.0.join("volumes").join("web-2-root.raw").exists());
}
