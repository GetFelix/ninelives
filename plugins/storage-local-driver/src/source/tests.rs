#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fs::{self, File};
use std::io::{Seek as _, Write as _};
use std::os::unix::fs::MetadataExt as _;
use std::sync::Mutex;

use nl_storage_local::Store;
use nl_vm_backup::links::{State, Who};
use nl_vm_backup::serve::{Service, open};
use nl_vm_backup::service::Told;
use nl_vm_backup::standin::{Bucket, Links as Signing};
use nl_vm_images::blocks::BLOCK;
use nl_vm_images::library::write_entry;
use nl_vm_images::links::seal;
use nl_vm_images::{Entry, blocks};
use ring::rand::SystemRandom;

use super::*;
use crate::fetch::{FetchError, Fetcher};

fn dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("nl-sl-source-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// The library's record and `nl-links`'s answer without Felix, and the rest as
/// on a machine.
struct Machine {
    entry: Entry,
    links: Signing,
    step: BackupStep,
}

impl ImageSource for Machine {
    async fn record(&self, id: &ImageId, namespace: &VolumeId) -> Result<Option<Record>> {
        let held = *id == self.entry.id && namespace.as_str() == "team";
        let entry = write_entry(&self.entry).to_string();
        held.then(|| record(entry.as_bytes())).transpose()
    }

    async fn ask(&self, request: Request) -> Result<Vec<u8>> {
        let who = Who {
            principal: String::new(),
            machine: true,
            upload: false,
            delete: false,
        };
        let state = State::Uploaded;
        let answer = self
            .links
            .answer(&request, &who, Some(&self.entry), Some(&state));
        Ok(seal(&SystemRandom::new(), &request, &answer).unwrap())
    }

    async fn fetch(&self, record: Vec<u8>, answer: Vec<u8>, out: OwnedFd) -> Result<()> {
        self.step.fetch(record, answer, out).await
    }
}

/// From the bucket into the machine's cache, over the socket that `nl-backup`
/// serves.
#[tokio::test]
async fn an_uploaded_image_comes_into_the_cache() {
    let dir = dir("whole");
    let bucket = Bucket::start("source").unwrap();
    let mut raw = File::options()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(dir.join("raw"))
        .unwrap();
    let block: Vec<u8> = (0..BLOCK).map(|n| (n % 251) as u8 | 1).collect();
    raw.write_all(&block).unwrap();
    raw.set_len(20 * BLOCK).unwrap();
    raw.rewind().unwrap();
    let entry = bucket.upload("team", "debian-13", &raw).unwrap();

    let config = dir.join("config");
    fs::write(&config, bucket.config()).unwrap();
    let socket = dir.join("socket");
    let service = Service {
        socket: open(&socket).unwrap(),
        peer: fs::metadata("/proc/self").unwrap().uid(),
        told: Told::Config(config.to_str().unwrap().to_owned()),
    };
    std::thread::spawn(move || service.run());

    fs::create_dir(dir.join("store")).unwrap();
    let store = Store::open(&dir.join("store"), 1 << 30).unwrap();
    let store = Arc::new(Mutex::new(store));
    let id = entry.id;
    let machine = Machine {
        entry,
        links: bucket.links(),
        step: BackupStep { socket },
    };
    let fetcher = Fetcher::new(store.clone(), machine);
    let (team, other) = (VolumeId::new("team").unwrap(), VolumeId::new("b").unwrap());
    assert!(matches!(
        fetcher.fetch(&id, &other).await,
        Err(FetchError::NoRecord)
    ));
    fetcher.fetch(&id, &team).await.unwrap();
    let (fd, length) = store.lock().unwrap().images().open(&team, &id).unwrap();
    assert_eq!(length, 20 * BLOCK);
    let (back, _, _) = blocks::scan(File::from(fd)).unwrap();
    assert_eq!(back, id);

    // Why not is the driver's to say, in nl-backup's words.
    let object = bucket.objects().remove(0);
    bucket.change(&object, |bytes| bytes[70] ^= 1);
    let failed = fetcher.fetch(&id, &team).await.unwrap_err();
    assert!(failed.to_string().contains("block 0"), "{failed}");
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn without_nl_backup_a_fetch_fails_and_says_so() {
    let step = BackupStep {
        socket: PathBuf::from("/none/socket"),
    };
    let out = File::open("/dev/null").unwrap();
    // A record larger than a pipe holds waits for nobody.
    let failed = step
        .fetch(vec![b'x'; 1 << 20], Vec::new(), out.into())
        .await;
    let why = format!("{:#}", failed.unwrap_err());
    assert!(why.starts_with("nl-backup: "), "{why}");
}
