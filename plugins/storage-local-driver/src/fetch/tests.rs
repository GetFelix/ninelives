#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fs::File;
use std::os::unix::fs::FileExt as _;
use std::sync::Mutex as StdMutex;

use nl_vm_images::blocks::{self, BLOCK, ImageKey};
use nl_vm_images::links::{Granted, Link, seal};
use nl_vm_images::parts::Parts;

use super::*;

fn temp(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("nl-sl-fetch-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A small image with one data block, a hole and a short end, and its
/// record.
fn image() -> (Vec<u8>, Record) {
    let mut raw: Vec<u8> = (0..BLOCK).map(|i| (i % 251) as u8 | 1).collect();
    raw.extend(vec![0u8; BLOCK as usize]);
    raw.extend(vec![7u8; 4096]);
    let (id, length, present) = blocks::scan(&raw[..]).unwrap();
    let key = ImageKey::random(&SystemRandom::new()).unwrap();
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
    (raw, record)
}

/// What the fake source answers and writes, and what it was asked.
struct Fake {
    record: Option<Record>,
    answer: Answer,
    /// What the step writes into the cache's file.
    writes: Vec<u8>,
    asked: StdMutex<Vec<Request>>,
    fetched: StdMutex<Vec<(Vec<u8>, Vec<u8>)>>,
}

impl ImageSource for Fake {
    async fn record(&self, _: &ImageId, _: &VolumeId) -> anyhow::Result<Option<Record>> {
        Ok(self.record.clone())
    }

    async fn ask(&self, request: Request) -> anyhow::Result<Vec<u8>> {
        self.asked.lock().unwrap().push(request.clone());
        Ok(seal(&SystemRandom::new(), &request, &self.answer).unwrap())
    }

    async fn fetch(&self, record: Vec<u8>, answer: Vec<u8>, out: OwnedFd) -> anyhow::Result<()> {
        self.fetched.lock().unwrap().push((record, answer));
        let file = File::from(out);
        // Only the blocks that hold data, as image-fetch does.
        for (i, block) in self.writes.chunks(BLOCK as usize).enumerate() {
            if block.iter().any(|b| *b != 0) {
                file.write_all_at(block, i as u64 * BLOCK).unwrap();
            }
        }
        Ok(())
    }
}

fn granted() -> Answer {
    Answer::Granted(Granted {
        links: vec![Link {
            method: "GET".into(),
            url: "https://s3.example/b/images/acme/x?X-Amz-Signature=1".into(),
        }],
        key: Some([9; 32]),
        wrapped: None,
    })
}

fn fetcher(name: &str, fake: Fake) -> Fetcher<Fake> {
    let store = Store::open(&temp(name), 1 << 30).unwrap();
    Fetcher::new(Arc::new(Mutex::new(store)), fake)
}

fn fake(record: Option<Record>, answer: Answer, writes: Vec<u8>) -> Fake {
    Fake {
        record,
        answer,
        writes,
        asked: StdMutex::new(Vec::new()),
        fetched: StdMutex::new(Vec::new()),
    }
}

fn acme() -> VolumeId {
    VolumeId::new("acme").unwrap()
}

#[tokio::test]
async fn an_image_is_fetched_kept_and_opened_for_its_namespace() {
    let (raw, record) = image();
    let id = record.id;
    let f = fetcher("ok", fake(Some(record.clone()), granted(), raw.clone()));
    f.fetch(&id, &acme()).await.unwrap();
    // nl-links was asked for a read of this image in this namespace, and
    // the step got the record and the opened answer.
    let asked = f.source.asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 1);
    assert_eq!(
        (&asked[0].what, asked[0].namespace.as_str(), asked[0].image),
        (&What::Read, "acme", id)
    );
    let (sent_record, sent_answer) = f.source.fetched.lock().unwrap()[0].clone();
    assert_eq!(
        Record::from_text(std::str::from_utf8(&sent_record).unwrap()),
        Some(record)
    );
    assert_eq!(Answer::decode(&sent_answer).unwrap(), granted());
    let store = lock(&f.store);
    let (fd, length) = store.images().open(&acme(), &id).unwrap();
    assert_eq!(length, raw.len() as u64);
    let mut back = vec![0u8; raw.len()];
    File::from(fd).read_exact_at(&mut back, 0).unwrap();
    assert_eq!(back, raw);
    // Fetched for acme only.
    assert!(
        store
            .images()
            .open(&VolumeId::new("other").unwrap(), &id)
            .is_err()
    );
}

#[tokio::test]
async fn what_is_not_the_image_is_not_kept() {
    let (mut raw, record) = image();
    let id = record.id;
    // The step writes other bytes: the cache's check removes the file, and
    // the next fetch may begin again.
    raw[0] ^= 2;
    let f = fetcher("bad", fake(Some(record.clone()), granted(), raw));
    assert!(matches!(
        f.fetch(&id, &acme()).await,
        Err(FetchError::Cache(ImageError::Checksum))
    ));
    assert!(lock(&f.store).images().open(&acme(), &id).is_err());
    assert!(matches!(
        f.fetch(&id, &acme()).await,
        Err(FetchError::Cache(ImageError::Checksum))
    ));
}

#[tokio::test]
async fn a_refusal_or_no_record_fetches_nothing() {
    let (raw, record) = image();
    let id = record.id;
    let refused = fetcher(
        "refused",
        fake(
            Some(record.clone()),
            Answer::Refused("grant".into()),
            raw.clone(),
        ),
    );
    assert!(matches!(
        refused.fetch(&id, &acme()).await,
        Err(FetchError::Refused(why)) if why == "grant"
    ));
    assert!(refused.source.fetched.lock().unwrap().is_empty());
    // An answer with no key, or two links, is not one to fetch by.
    let mut keyless = granted();
    if let Answer::Granted(g) = &mut keyless {
        g.key = None;
    }
    let f = fetcher("keyless", fake(Some(record.clone()), keyless, raw.clone()));
    assert!(matches!(
        f.fetch(&id, &acme()).await,
        Err(FetchError::Answer)
    ));
    let none = fetcher("none", fake(None, granted(), raw.clone()));
    assert!(matches!(
        none.fetch(&id, &acme()).await,
        Err(FetchError::NoRecord)
    ));
    // A record for another image is no record for this one.
    let (_, other) = {
        let mut raw = raw.clone();
        raw[1] ^= 4;
        let (id, length, present) = blocks::scan(&raw[..]).unwrap();
        (
            raw,
            Record {
                id,
                length,
                present,
                object: record.object.clone(),
            },
        )
    };
    let wrong = fetcher("wrong", fake(Some(other), granted(), raw));
    assert!(matches!(
        wrong.fetch(&id, &acme()).await,
        Err(FetchError::NoRecord)
    ));
    assert!(wrong.source.asked.lock().unwrap().is_empty());
}

#[test]
fn an_answer_opens_only_for_its_request() {
    let id = image().1.id;
    let (request, opener) = read_request(&id, &acme()).unwrap();
    let (other, _) = read_request(&id, &acme()).unwrap();
    assert_ne!(request.request, other.request);
    let sealed = seal(&SystemRandom::new(), &other, &granted()).unwrap();
    assert!(matches!(
        read(&request, opener, &sealed),
        Err(FetchError::Answer)
    ));
}

/// A step that never ends the first time, as when the claim is lost under it.
struct Stuck(Fake, StdMutex<bool>);

impl ImageSource for Stuck {
    async fn record(&self, id: &ImageId, ns: &VolumeId) -> anyhow::Result<Option<Record>> {
        self.0.record(id, ns).await
    }

    async fn ask(&self, request: Request) -> anyhow::Result<Vec<u8>> {
        self.0.ask(request).await
    }

    async fn fetch(&self, record: Vec<u8>, answer: Vec<u8>, out: OwnedFd) -> anyhow::Result<()> {
        if std::mem::take(&mut *self.1.lock().unwrap()) {
            std::future::pending::<()>().await;
        }
        self.0.fetch(record, answer, out).await
    }
}

#[tokio::test]
async fn a_fetch_dropped_halfway_leaves_nothing_in_the_way_of_the_next() {
    let (raw, record) = image();
    let id = record.id;
    let store = Store::open(&temp("dropped"), 1 << 30).unwrap();
    let source = Stuck(fake(Some(record), granted(), raw), StdMutex::new(true));
    let f = Fetcher::new(Arc::new(Mutex::new(store)), source);
    let ns = acme();
    tokio::select! {
        biased;
        ended = f.fetch(&id, &ns) => panic!("{ended:?}"),
        () = tokio::task::yield_now() => {}
    }
    f.fetch(&id, &acme()).await.unwrap();
    assert!(lock(&f.store).images().open(&acme(), &id).is_ok());
}
