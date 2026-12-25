#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::cell::RefCell;
use std::io::Read as _;
use std::time::Duration;

use nl_vm_images::blocks;
use nl_vm_images::parts::Parts;

use super::*;

/// The object in memory; the first GETs that start in `bad_once` see one
/// byte changed, as a flaky path would give them.
struct Object {
    bytes: Vec<u8>,
    bad_once: RefCell<Option<u64>>,
    gets: RefCell<u32>,
}

impl Ranges for Object {
    fn get(&self, start: u64, end: u64, _: Instant) -> Result<Vec<u8>, ImageError> {
        *self.gets.borrow_mut() += 1;
        let mut out = self.bytes[start as usize..end as usize].to_vec();
        let mut bad = self.bad_once.borrow_mut();
        if *bad == Some(start) {
            out[0] ^= 0xff;
            *bad = None;
        }
        Ok(out)
    }
}

fn temp(len: u64) -> (File, std::path::PathBuf) {
    let path = std::env::temp_dir().join(format!(
        "nl-backup-image-{}-{len}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let f = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)
        .unwrap();
    f.set_len(len).unwrap();
    (f, path)
}

fn until() -> Instant {
    Instant::now() + Duration::from_secs(60)
}

/// An image with data, a zero block, data, and a short end; its object
/// encrypted under a new key; and its record, with object parts of
/// `part` bytes.
fn made(part: u64) -> (Vec<u8>, Record, ImageKey, Vec<u8>) {
    let mut raw: Vec<u8> = (0..3 * BLOCK).map(|i| (i % 251) as u8 + 1).collect();
    raw.extend(vec![0u8; BLOCK as usize]);
    raw.extend((0..BLOCK).map(|i| (i % 13) as u8 + 1));
    raw.extend(vec![7u8; 4096]);
    let (id, length, present) = blocks::scan(&raw[..]).unwrap();
    let key = ImageKey::random(&ring::rand::SystemRandom::new()).unwrap();
    let mut object = Vec::new();
    blocks::encrypt(&raw[..], &key, &id, &present, |b| {
        object.extend_from_slice(b);
        Ok(())
    })
    .unwrap();
    let parts = Parts::of_with_part(&object[..], part).unwrap();
    let record = Record {
        id,
        length,
        present,
        object: parts,
    };
    (raw, record, key, object)
}

fn read(path: &std::path::Path) -> Vec<u8> {
    let mut got = Vec::new();
    File::open(path).unwrap().read_to_end(&mut got).unwrap();
    got
}

#[test]
fn a_fetch_opens_and_writes_the_present_blocks() {
    let (raw, record, key, object) = made(3 * BLOCK);
    let source = Object {
        bytes: object,
        bad_once: RefCell::new(None),
        gets: RefCell::new(0),
    };
    let (out, path) = temp(record.length);
    let done = fetch(&source, &record, &key, &out, until()).unwrap();
    assert_eq!(done.read, record.object.length);
    // The zero block is not written.
    assert_eq!(done.written, record.length - BLOCK);
    assert_eq!(done.again, 0);
    assert!(read(&path) == raw);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn a_range_that_reads_wrong_once_is_read_again() {
    let (raw, record, key, object) = made(3 * BLOCK);
    let source = Object {
        bytes: object,
        bad_once: RefCell::new(Some(0)),
        gets: RefCell::new(0),
    };
    let (out, path) = temp(record.length);
    let done = fetch(&source, &record, &key, &out, until()).unwrap();
    assert_eq!(done.again, 1);
    assert!(read(&path) == raw);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn what_a_fetch_refuses() {
    let (_, record, key, object) = made(3 * BLOCK);
    let (out, path) = temp(record.length);
    // A block changed in the bucket: it never opens.
    let mut changed = object.clone();
    changed[(BLOCK + TAG) as usize + 9] ^= 1;
    let source = Object {
        bytes: changed,
        bad_once: RefCell::new(None),
        gets: RefCell::new(0),
    };
    assert!(matches!(
        fetch(&source, &record, &key, &out, until()),
        Err(ImageError::Refused(Refused::Block(1)))
    ));
    assert_eq!(*source.gets.borrow(), 2);
    // Another key.
    let other = ImageKey::random(&ring::rand::SystemRandom::new()).unwrap();
    let source = Object {
        bytes: object.clone(),
        bad_once: RefCell::new(None),
        gets: RefCell::new(0),
    };
    assert!(matches!(
        fetch(&source, &record, &other, &out, until()),
        Err(ImageError::Refused(Refused::Block(0)))
    ));
    // A record whose parts are not the object's.
    let mut lying = record.clone();
    lying.object.parts[0] = [0; 32];
    let source = Object {
        bytes: object,
        bad_once: RefCell::new(None),
        gets: RefCell::new(0),
    };
    assert!(matches!(
        fetch(&source, &lying, &key, &out, until()),
        Err(ImageError::Refused(Refused::Part(0)))
    ));
    std::fs::remove_file(path).unwrap();
}

#[test]
fn only_this_buckets_links() {
    let endpoint = Endpoint {
        host: "s3.example".into(),
        port: Some(9000),
        region: "us-east-1".into(),
        bucket: "nl".into(),
    };
    let good = "https://s3.example:9000/nl/images/ab?X-Amz-Date=x&X-Amz-Signature=00";
    assert_eq!(
        link_target(good, &endpoint).unwrap(),
        "/nl/images/ab?X-Amz-Date=x&X-Amz-Signature=00"
    );
    for bad in [
        "http://s3.example:9000/nl/images/ab?X-Amz-Signature=00",
        "https://s3.example/nl/images/ab?X-Amz-Signature=00",
        "https://evil.example:9000/nl/images/ab?X-Amz-Signature=00",
        "https://s3.example:9000.evil/nl/images/ab?X-Amz-Signature=00",
        "https://s3.example:9000/other/images/ab?X-Amz-Signature=00",
        "https://s3.example:9000/nl/images/ab",
        "https://s3.example:9000/nl/images/ab?X-Amz-Signature=00\r\nx: y",
        "https://s3.example:9000/nl/images/ab?X-Amz-Signature=00#f",
    ] {
        assert!(
            matches!(link_target(bad, &endpoint), Err(ImageError::Link)),
            "{bad}"
        );
    }
}
