#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;
use std::io::Write as _;
use std::sync::Mutex;

use nl_vm_images::blocks;
use nl_vm_images::links::Link;
use ring::rand::SystemRandom;

use super::*;

/// A small part size, so tests make several parts of a few blocks.
const SMALL: u64 = 3 * BLOCK + 1000;

/// A part's bytes and checksum.
type Stored = (Vec<u8>, [u8; 32]);

/// A store in memory: parts by number, with their checksums.
#[derive(Default)]
struct Fake {
    held: Mutex<BTreeMap<u32, Stored>>,
    puts: Mutex<Vec<u32>>,
}

fn number(link: &Link) -> u32 {
    link.url
        .split("partNumber=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap()
        .parse()
        .unwrap()
}

impl Bucket for Fake {
    fn create(&self, _: &Link) -> Result<String, UploadError> {
        Ok("u1".into())
    }

    fn put(&self, link: &Link, sha256: &[u8; 32], body: &[u8]) -> Result<String, UploadError> {
        let n = number(link);
        // The store checks the checksum header against the body.
        let got: [u8; 32] = ring::digest::digest(&ring::digest::SHA256, body)
            .as_ref()
            .try_into()
            .unwrap();
        if got != *sha256 {
            return Err(UploadError::Answer(400));
        }
        self.puts.lock().unwrap().push(n);
        self.held.lock().unwrap().insert(n, (body.to_vec(), got));
        Ok(format!("\"etag-{n}\""))
    }

    fn list(&self, _: &Link) -> Result<Vec<Held>, UploadError> {
        Ok(self
            .held
            .lock()
            .unwrap()
            .iter()
            .map(|(&number, (_, sum))| Held {
                number,
                etag: format!("\"etag-{number}\""),
                sha256: Some(*sum),
            })
            .collect())
    }

    fn complete(&self, _: &Link, _: &[u8]) -> Result<(), UploadError> {
        Ok(())
    }
}

/// An image file: data blocks, a zero block, more data, a short end.
fn image_file() -> (File, Vec<u8>, std::path::PathBuf) {
    let mut raw: Vec<u8> = (0..4 * BLOCK).map(|i| (i % 249) as u8 | 1).collect();
    raw.extend(vec![0u8; BLOCK as usize]);
    raw.extend((0..2 * BLOCK).map(|i| (i % 7) as u8 | 2));
    raw.extend(vec![5u8; 3000]);
    let path = std::env::temp_dir().join(format!(
        "nl-upload-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let mut f = File::create(&path).unwrap();
    f.write_all(&raw).unwrap();
    (File::open(&path).unwrap(), raw, path)
}

fn links(first: u32, total: u32) -> Granted {
    let end = (first + PARTS_PER_ANSWER).min(total);
    let mut links: Vec<Link> = (first..end)
        .map(|n| Link {
            method: "PUT".into(),
            url: format!("https://s3.example/b/k?partNumber={}&uploadId=u1", n + 1),
        })
        .collect();
    links.push(Link {
        method: "GET".into(),
        url: "https://s3.example/b/k?uploadId=u1".into(),
    });
    links.push(Link {
        method: "POST".into(),
        url: "https://s3.example/b/k?uploadId=u1".into(),
    });
    Granted {
        links,
        key: None,
        wrapped: None,
    }
}

#[test]
fn the_object_sent_is_the_one_the_record_and_the_fetch_know() {
    let (file, raw, path) = image_file();
    let (id, length, present) = blocks::scan(&raw[..]).unwrap();
    let key = ImageKey::random(&SystemRandom::new()).unwrap();
    // What the encryption of the whole image gives at once.
    let mut whole = Vec::new();
    blocks::encrypt(&raw[..], &key, &id, &present, |b| {
        whole.extend_from_slice(b);
        Ok(())
    })
    .unwrap();

    let image = Image::new(&file, id, length, &present, &key).with_part(SMALL);
    assert_eq!(image.object_len(), whole.len() as u64);
    let parts = object_parts(&image).unwrap();
    assert_eq!(parts, Parts::of_with_part(&whole[..], SMALL).unwrap());
    assert!(parts.parts.len() > 2);
    // Any range, and each part, is that object's bytes.
    for (s, e) in [
        (0, 10),
        (BLOCK + TAG - 3, BLOCK + TAG + 5),
        (5, whole.len() as u64),
    ] {
        assert!(image.object_range(s, e).unwrap() == whole[s as usize..e as usize]);
    }
    let mut joined = Vec::new();
    for n in 0..parts.parts.len() as u32 {
        joined.extend(image.part(n).unwrap());
    }
    assert!(joined == whole);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn an_image_that_changed_between_reads_is_refused() {
    let (file, raw, path) = image_file();
    let (id, length, present) = blocks::scan(&raw[..]).unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .write_all(b"x")
        .unwrap();
    let key = ImageKey::random(&SystemRandom::new()).unwrap();
    let image = Image::new(&file, id, length, &present, &key);
    assert!(matches!(object_parts(&image), Err(UploadError::Changed)));
    std::fs::remove_file(path).unwrap();
}

#[test]
fn a_batch_sends_what_the_store_lacks_and_an_upload_completes() {
    let (file, raw, path) = image_file();
    let (id, length, present) = blocks::scan(&raw[..]).unwrap();
    let key = ImageKey::random(&SystemRandom::new()).unwrap();
    let image = Image::new(&file, id, length, &present, &key).with_part(SMALL);
    let parts = object_parts(&image).unwrap();
    let total = parts.parts.len() as u32;
    let fake = Fake::default();
    let mut etags = vec![None; parts.parts.len()];
    assert_eq!(complete_body(&parts, &etags), None);
    send_batch(
        &fake,
        &image,
        &parts,
        &links(0, total),
        0,
        &mut etags,
        &mut |_| {},
    )
    .unwrap();
    assert_eq!(fake.puts.lock().unwrap().len(), total as usize);

    // Started again: nothing is sent twice.
    let mut again = vec![None; parts.parts.len()];
    send_batch(
        &fake,
        &image,
        &parts,
        &links(0, total),
        0,
        &mut again,
        &mut |_| {},
    )
    .unwrap();
    assert_eq!(fake.puts.lock().unwrap().len(), total as usize);
    assert_eq!(again, etags);

    let body = String::from_utf8(complete_body(&parts, &etags).unwrap()).unwrap();
    assert!(body.starts_with("<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>&quot;etag-1&quot;</ETag><ChecksumSHA256>"));
    assert_eq!(body.matches("<Part>").count(), total as usize);

    // A part the store holds with other bytes stops the upload.
    fake.held.lock().unwrap().get_mut(&2).unwrap().1 = [0; 32];
    let mut fresh = vec![None; parts.parts.len()];
    assert!(matches!(
        send_batch(
            &fake,
            &image,
            &parts,
            &links(0, total),
            0,
            &mut fresh,
            &mut |_| {}
        ),
        Err(UploadError::Held(2))
    ));
    // A batch whose links do not add up.
    let mut short = links(0, total);
    short.links.pop();
    assert!(matches!(
        send_batch(&fake, &image, &parts, &short, 0, &mut fresh, &mut |_| {}),
        Err(UploadError::Link)
    ));
    std::fs::remove_file(path).unwrap();
}

#[test]
fn the_stores_answers_read() {
    assert_eq!(
        parse_create(b"<?xml version=\"1.0\"?><InitiateMultipartUploadResult><Bucket>b</Bucket><Key>k</Key><UploadId>2~a&amp;b</UploadId></InitiateMultipartUploadResult>").unwrap(),
        "2~a&b"
    );
    assert!(parse_create(b"<Error><UploadId>x</UploadId></Error>").is_err());
    assert!(
        parse_create(b"<InitiateMultipartUploadResult></InitiateMultipartUploadResult>").is_err()
    );
    let sum = base64(&[7; 32]);
    let list = format!(
        "<ListPartsResult><Part><PartNumber>1</PartNumber><ETag>&quot;a&quot;</ETag><ChecksumSHA256>{sum}</ChecksumSHA256></Part><Part><PartNumber>3</PartNumber><ETag>\"c\"</ETag></Part></ListPartsResult>"
    );
    assert_eq!(
        parse_parts(list.as_bytes()).unwrap(),
        vec![
            Held {
                number: 1,
                etag: "\"a\"".into(),
                sha256: Some([7; 32]),
            },
            Held {
                number: 3,
                etag: "\"c\"".into(),
                sha256: None,
            },
        ]
    );
    assert!(parse_parts(b"<ListPartsResult><Part><PartNumber>0</PartNumber><ETag>x</ETag></Part></ListPartsResult>").is_err());
    assert!(parse_parts(b"<ListPartsResult><Part><ETag>x</ETag>").is_err());
}

#[test]
fn a_file_that_changed_since_the_record_sends_nothing() {
    let (file, raw, path) = image_file();
    let (id, length, present) = blocks::scan(&raw[..]).unwrap();
    let key = ImageKey::random(&SystemRandom::new()).unwrap();
    let image = Image::new(&file, id, length, &present, &key).with_part(SMALL);
    let parts = object_parts(&image).unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .write_all(b"x")
        .unwrap();
    let fake = Fake::default();
    let mut etags = vec![None; parts.parts.len()];
    let total = parts.parts.len() as u32;
    assert!(matches!(
        send_batch(
            &fake,
            &image,
            &parts,
            &links(0, total),
            0,
            &mut etags,
            &mut |_| {}
        ),
        Err(UploadError::Changed)
    ));
    assert!(!fake.puts.lock().unwrap().contains(&1));
    std::fs::remove_file(path).unwrap();
}
