#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::cell::RefCell;
use std::io::Read as _;
use std::time::Duration;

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

/// Parts of a range each, so a part read again is one GET.
const P: u64 = RANGE;

fn image() -> Vec<u8> {
    // Data, a stretch of zeros a range long, data again, a short end.
    let mut v: Vec<u8> = (0..RANGE).map(|i| (i % 251) as u8 + 1).collect();
    v.extend(vec![0u8; RANGE as usize]);
    v.extend((0..RANGE / 2 + 512).map(|i| (i % 13) as u8));
    v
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

#[test]
fn a_fetch_writes_the_data_ranges_and_checks_the_parts() {
    let bytes = image();
    let record = Parts::of_with_part(&bytes[..], P).unwrap();
    let object = Object {
        bytes: bytes.clone(),
        bad_once: RefCell::new(None),
        gets: RefCell::new(0),
    };
    let (out, path) = temp(record.length);
    let done = fetch(&object, &record, &out, until()).unwrap();
    assert_eq!(done.read, record.length);
    // The range of zeros is not written.
    assert_eq!(done.written, record.length - RANGE);
    assert_eq!(done.again, 0);
    let mut got = Vec::new();
    File::open(&path).unwrap().read_to_end(&mut got).unwrap();
    assert!(got == bytes);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn a_part_that_reads_wrong_once_is_read_again() {
    let bytes = image();
    let record = Parts::of_with_part(&bytes[..], P).unwrap();
    // The zero range reads wrong once: written whole on the second read.
    let object = Object {
        bytes: bytes.clone(),
        bad_once: RefCell::new(Some(RANGE)),
        gets: RefCell::new(0),
    };
    let (out, path) = temp(record.length);
    let done = fetch(&object, &record, &out, until()).unwrap();
    assert_eq!(done.again, 1);
    assert_eq!(*object.gets.borrow(), 4);
    let mut got = Vec::new();
    File::open(&path).unwrap().read_to_end(&mut got).unwrap();
    assert!(got == bytes);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn bytes_that_are_not_the_record_are_refused() {
    let bytes = image();
    let record = Parts::of_with_part(&bytes[..], P).unwrap();
    let mut other = bytes.clone();
    other[5] ^= 1;
    let object = Object {
        bytes: other,
        bad_once: RefCell::new(None),
        gets: RefCell::new(0),
    };
    let (out, path) = temp(record.length);
    match fetch(&object, &record, &out, until()) {
        Err(ImageError::Refused(Refused::Part(0))) => {}
        other => panic!("{other:?}"),
    }
    assert_eq!(*object.gets.borrow(), 2);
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
