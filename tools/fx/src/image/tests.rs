#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::await_holding_refcell_ref
)]

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::sync::Mutex;

use felixd_core::output::{self, Addressed, OutputHeader};
use ninelives_reader::testing::{MemLog, run};
use ninelives_reader::walk::{Page, ReadError, Records as Coming};
use ninelives_start::writes::{Published, WriteError};
use nl_links::answer::{Links as Signing, Waiting};
use nl_links::ask::Ask as Asked;
use nl_links::records::Records;
use nl_vm_backup::image::{fetch, link_target};
use nl_vm_backup::links::State as LinkState;
use nl_vm_backup::standin::Bucket;
use nl_vm_images::library::controller::{Controller, DECISIONS, LIBRARY, Read, Settings, To};

use super::*;

const ANN: &str = "p:ann";

/// The records of `images`, by key, as `nl-links` reads them.
#[derive(Default)]
struct View(Mutex<BTreeMap<String, Vec<u8>>>);

impl Records for View {
    async fn get(&self, key: &str) -> anyhow::Result<Option<Vec<u8>>> {
        Ok(self.0.lock().unwrap().get(key).cloned())
    }
}

/// `system` in memory: admission grants what `ann` asks for, and `images` and
/// `nl-links` themselves act on it. The bucket is a real one, on this machine.
struct World {
    bucket: Bucket,
    links: Signing,
    log: RefCell<MemLog>,
    /// What nl-links answered, on the stream that is kept in memory.
    replies: Replies,
    images: RefCell<Controller>,
    view: View,
    asked: RefCell<Vec<String>>,
    /// The first request of this type gets no answer.
    lost: RefCell<Option<&'static str>>,
    /// Entries aren't in the view, which says where they are.
    large: Cell<bool>,
}

fn next(log: &MemLog, stream: &str) -> u64 {
    log.streams.get(stream).map_or(0, |s| s.len() as u64)
}

fn out(name: &str, key: &str, payload: &[u8]) -> Vec<u8> {
    let header = OutputHeader {
        input_offset: 0,
        index: 0,
    };
    let addressed = Addressed {
        name,
        key: Some(key.as_bytes()),
        payload,
    };
    output::encode_addressed(header, 2, addressed).unwrap()
}

impl World {
    fn new(name: &str) -> World {
        let bucket = Bucket::start(name).unwrap();
        let links = Signing {
            signer: tokio::sync::watch::channel(Some(Arc::new(bucket.signer()))).1,
            random: SystemRandom::new(),
            now: || {
                let now = std::time::SystemTime::now();
                let now = now.duration_since(std::time::UNIX_EPOCH).unwrap();
                now.as_secs() as i64
            },
            waiting: Waiting::default(),
        };
        World {
            bucket,
            links,
            log: RefCell::default(),
            replies: Replies::default(),
            images: RefCell::default(),
            view: View::default(),
            asked: RefCell::default(),
            lost: RefCell::default(),
            large: Cell::default(),
        }
    }

    /// Admission's decision, and what `images` does.
    fn granted(&self, request: &Value, offset: u64) -> Vec<u8> {
        let decision = json!({"format": 1, "request": offset, "id": request["key"],
            "requester": ANN, "outcome": "granted", "type": request["type"],
            "key": request["key"], "body": request["body"]});
        let payload = decision.to_string().into_bytes();
        let mut log = self.log.borrow_mut();
        let at = next(&log, DECISIONS);
        log.put(DECISIONS, at, out("out", "", &payload));
        let settings = Settings::read([]).unwrap();
        let read = Read {
            stream: DECISIONS,
            offset: at,
            at_ms: 5,
            payload: &payload,
        };
        for w in self.images.borrow_mut().step(&settings, read).unwrap() {
            let value = w.value.map(|v| v.to_string().into_bytes());
            let to = next(&log, LIBRARY);
            let named = match w.to {
                To::Out => OUT,
                To::Answers => "answers",
            };
            let written = value.clone().unwrap_or_default();
            log.put(LIBRARY, to, out(named, &w.key, &written));
            if w.to == To::Out {
                let seen = views::Entry {
                    at: to,
                    value: match &value {
                        None => ViewValue::Deleted,
                        Some(_) if self.large.get() && w.key.starts_with(ENTRY) => {
                            ViewValue::Elsewhere
                        }
                        Some(value) => ViewValue::Payload(value.clone()),
                    },
                };
                let key = views::entry_key(IMAGES, OUT, &w.key);
                let at = (names::VIEWS.to_owned(), key);
                log.caches.insert(at, seen.encode());
                let mut view = self.view.0.lock().unwrap();
                match value {
                    Some(value) => drop(view.insert(w.key, value)),
                    None => drop(view.remove(&w.key)),
                }
            }
        }
        payload
    }

    fn cluster(&self) -> Cluster<'_, World, World> {
        Cluster {
            control: self,
            intake: self,
            wait: Duration::from_secs(1),
        }
    }

    fn upload(&self, given: &Upload) -> Result<Uploaded, String> {
        let say: Say = Arc::new(|_| {});
        run(upload(&self.cluster(), given, &say))
    }

    fn given(&self, name: &str, file: &Path) -> Upload {
        Upload {
            file: file.to_owned(),
            name: Name::parse(name).unwrap(),
            kind: None,
            sha256: None,
            store_ca: Some(self.bucket.ca()),
        }
    }

    /// The image's bytes as a machine gets them.
    fn fetched(&self, namespace: &str, id: ImageId) -> Vec<u8> {
        let key = format!("{ENTRY}{namespace}/{id}");
        let entry = read_entry(&self.view.0.lock().unwrap()[&key]).unwrap();
        let there = Some((&entry, LinkState::Uploaded));
        let links = self.bucket.links();
        let read = links.granted(namespace, id, What::Read, there).unwrap();
        let tls = self.bucket.tls().unwrap();
        let at = &self.bucket.endpoint;
        let target = link_target(&read.links[0].url, at).unwrap();
        let record = entry.record();
        let from = nl_vm_backup::image::Linked::new(&tls, at, target, record.object.length);
        let path = self.bucket.pki.dir.join("fetched");
        let to = File::create(&path).unwrap();
        to.set_len(entry.length).unwrap();
        let until = Instant::now() + Duration::from_secs(30);
        fetch(&from, &record, &ImageKey(read.key.unwrap()), &to, until).unwrap();
        std::fs::read(path).unwrap()
    }

    /// A file of data, a hole and a short end.
    fn raw(&self) -> (PathBuf, Vec<u8>) {
        let mut raw: Vec<u8> = (0..BLOCK).map(|i| (i % 251) as u8 | 1).collect();
        raw.extend(vec![0; BLOCK as usize]);
        raw.extend([7; 4096]);
        let path = self.bucket.pki.dir.join("disk.raw");
        std::fs::write(&path, &raw).unwrap();
        (path, raw)
    }
}

impl Log for World {
    async fn page(&self, stream: &StreamRef, from: u64, end: u64) -> Result<Page, ReadError> {
        self.log.borrow().page(stream, from, end).await
    }

    async fn cache_get(&self, cache: &str, key: &str) -> Result<Option<Vec<u8>>, ReadError> {
        self.log.borrow().cache_get(cache, key).await
    }

    async fn tail(&self, stream: &StreamRef) -> Result<u64, ReadError> {
        self.log.borrow().tail(stream).await
    }

    async fn offset_for_time(&self, _: &StreamRef, _: u64) -> Result<Option<u64>, ReadError> {
        panic!("nothing here goes by time")
    }
}

type Replies = std::rc::Rc<RefCell<Vec<Vec<u8>>>>;

/// The replies from the one after those that were there.
struct Following(Replies, usize);

impl Live for World {
    type Records = Following;

    async fn follow(&self, stream: &StreamRef) -> Result<Following, ReadError> {
        assert_eq!(stream.name, REPLY);
        let from = self.replies.borrow().len();
        Ok(Following(self.replies.clone(), from))
    }
}

impl Coming for Following {
    async fn next(&mut self) -> Result<Vec<u8>, ReadError> {
        loop {
            let reply = self.0.borrow().get(self.1).cloned();
            match reply {
                Some(reply) => {
                    self.1 += 1;
                    return Ok(reply);
                }
                None => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        }
    }
}

impl Requests for World {
    async fn publish_typed(
        &self,
        payload: Vec<u8>,
        expected: u64,
    ) -> Result<Published, WriteError> {
        let offset = self.asked.borrow().len() as u64;
        if expected != offset {
            return Ok(Published::Refused(offset));
        }
        let request: Value = serde_json::from_slice(&payload).unwrap();
        let kind = request["type"].as_str().unwrap();
        let what = request["body"]["what"].as_str().unwrap_or("");
        self.asked.borrow_mut().push(format!("{kind} {what}"));
        if self.lost.borrow().is_some_and(|lost| kind.contains(lost)) {
            self.lost.take();
            return Ok(Published::Written(offset));
        }
        let decision = self.granted(&request, offset);
        if let Some(ask) = Asked::of_decision(&decision) {
            let reply = self.links.answer(&self.view, &ask).await.unwrap();
            self.replies.borrow_mut().push(reply);
        }
        Ok(Published::Written(offset))
    }
}

impl Caches for World {
    async fn entries(&self, cache: &str) -> Result<BTreeMap<String, Vec<u8>>, ReadError> {
        self.log.borrow().entries(cache).await
    }

    async fn version(&self, _: &str, _: &str) -> Result<Option<u64>, ReadError> {
        panic!("nothing here has a version")
    }
}

fn list_of(world: &World) -> Vec<(String, Shown)> {
    let (images, unread) = run(list(world)).unwrap();
    assert_eq!(unread, 0);
    images
}

#[test]
fn an_image_goes_up_is_listed_and_is_deleted() {
    let world = World::new("fx-image");
    let (file, raw) = world.raw();
    let given = world.given("debian-13.1", &file);
    let done = world.upload(&given).unwrap();
    assert_eq!((done.kind, done.there), (Kind::Disk, false));
    assert_eq!(done.length, raw.len() as u64);
    assert!(world.fetched("default", done.id) == raw);
    let images = list_of(&world);
    assert_eq!(images[0].0, "default/debian-13.1");
    let text = listed(&images, 0);
    let short = &done.id.to_string()[..12];
    assert_eq!(
        text,
        format!("default/debian-13.1  disk     2.0 MiB  {short}  uploaded\n")
    );
    assert!(uploaded(&done, false).contains("--image default/debian-13.1"));

    // Again it is there already, and nothing is asked for.
    let asked = world.asked.borrow().len();
    assert!(world.upload(&given).unwrap().there);
    assert_eq!(world.asked.borrow().len(), asked);
    // Its name is taken for another one, and its bytes are under one name.
    let other = world.bucket.pki.dir.join("other.raw");
    std::fs::write(&other, [1; 512]).unwrap();
    let taken = world.upload(&world.given("debian-13.1", &other));
    assert!(taken.unwrap_err().contains("is another image"));
    let twice = world.upload(&world.given("debian", &file)).unwrap_err();
    assert!(twice.contains("already, as default/debian-13.1"), "{twice}");

    let name = given.name.clone();
    let ca = world.bucket.ca();
    let gone = run(delete(&world.cluster(), &name, Some(&ca))).unwrap();
    assert_eq!(gone, done.id);
    assert!(world.bucket.objects().is_empty());
    assert!(list_of(&world).is_empty());
    let again = run(delete(&world.cluster(), &name, Some(&ca))).unwrap_err();
    assert!(again.contains("has no image default/debian-13.1"));
}

#[test]
fn an_upload_that_stopped_goes_on() {
    let world = World::new("fx-image-again");
    let (file, raw) = world.raw();
    let given = world.given("team/a", &file);
    // An entry too large for the view is read where the view says.
    world.large.set(true);
    world.lost.replace(Some("upload-links"));
    let stopped = world.upload(&given).unwrap_err();
    assert!(stopped.contains("the same command again"), "{stopped}");
    assert_eq!(world.bucket.uploads(), 0);
    // Its record is there, and none of its parts.
    world.lost.replace(Some("image/create"));
    world.upload(&given).unwrap_err();
    assert_eq!(world.bucket.uploads(), 1);
    let done = world.upload(&given).unwrap();
    assert!(world.fetched("team", done.id) == raw);
    assert_eq!(world.bucket.objects().len(), 1);
}

#[test]
fn an_upload_that_never_ended_is_deleted_with_its_parts() {
    let world = World::new("fx-image-abort");
    let (file, _) = world.raw();
    let given = world.given("a", &file);
    // The store has another key than nl-links, for all it knows.
    let object = world.bucket.pki.dir.join("ca.pem");
    let ca = std::fs::read(&object).unwrap();
    let other = std::fs::read(world.bucket.pki.dir.join("other.pem")).unwrap();
    std::fs::write(&object, &other).unwrap();
    let untrusted = world.upload(&given).unwrap_err();
    assert!(untrusted.contains("--store-ca"), "{untrusted}");
    std::fs::write(&object, &ca).unwrap();
    world.lost.replace(Some("finish"));
    world.upload(&given).unwrap_err();
    let state = &list_of(&world)[0].1.state;
    assert!(matches!(state, State::Uploading(_)));
    // The store ended it, and fx didn't hear from the library.
    let ended = world.upload(&given).unwrap_err();
    assert!(ended.contains("fx image delete"), "{ended}");
    run(delete(&world.cluster(), &given.name, Some(&object))).unwrap();
    assert!(world.bucket.objects().is_empty());
    assert_eq!(world.bucket.uploads(), 0);
    assert!(!world.upload(&given).unwrap().there);
}

#[test]
fn a_qcow2_is_converted_and_remembers_what_it_was() {
    let world = World::new("fx-image-qcow2");
    let dir = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../plugins/vm-images/testdata"
    );
    let file = Path::new(dir).join("v3-16k-compressed.qcow2");
    let packed = std::fs::read(&file).unwrap();
    let sum = digest::digest(&digest::SHA256, &packed);
    let sum = <[u8; 32]>::try_from(sum.as_ref()).unwrap();
    let mut given = world.given("small", &file);
    given.sha256 = Some([1; 32]);
    let wrong = world.upload(&given).unwrap_err();
    assert!(wrong.contains("not the one given"), "{wrong}");
    assert!(world.asked.borrow().is_empty());
    given.sha256 = Some(sum);
    let done = world.upload(&given).unwrap();
    let mut raw = Vec::new();
    let mut image = Qcow2::open(File::open(&file).unwrap()).unwrap().raw();
    image.read_to_end(&mut raw).unwrap();
    assert!(world.fetched("default", done.id) == raw);
    let view = world.view.0.lock().unwrap();
    let entry = &view[&format!("{ENTRY}default/{}", done.id)];
    let source = read_entry(entry).unwrap().source.unwrap();
    assert_eq!(source.sha256, sum);
    assert_eq!(source.length, packed.len() as u64);
}

#[test]
fn what_is_no_image_is_refused_before_anything_is_asked() {
    let world = World::new("fx-image-refused");
    let dir = world.bucket.pki.dir.clone();
    let with = |bytes: &[u8]| {
        let file = dir.join("file");
        std::fs::write(&file, bytes).unwrap();
        world.upload(&world.given("a", &file)).unwrap_err()
    };
    assert!(with(&[]).contains("0 bytes"));
    assert!(with(&[1; 100]).contains("whole blocks of 512"));
    assert!(with(&[0; 1024]).contains("nothing but zeros"));
    assert!(with(b"QFI\xfbjunk").contains("file: "));
    let missing = world.upload(&world.given("a", Path::new("/none/a")));
    assert!(missing.unwrap_err().contains("/none/a: "));
    assert!(world.asked.borrow().is_empty());
}

/// An ISO is known by its volume descriptor.
#[test]
fn an_iso_is_one_by_its_bytes() {
    let dir = std::env::temp_dir().join(format!("fx-iso-{}", std::process::id()));
    let mut bytes = vec![0; 40 << 10];
    bytes[0x8001..0x8006].copy_from_slice(b"CD001");
    std::fs::write(&dir, &bytes).unwrap();
    let kind = |given| ready(&dir, given, None).unwrap().kind;
    assert_eq!(kind(None), Kind::Iso);
    assert_eq!(kind(Some(Kind::Disk)), Kind::Disk);
    std::fs::remove_file(&dir).unwrap();
}

fn parsed(args: &str) -> Result<Given, String> {
    let env = |name: &str| {
        let value = match name {
            "FX_BROKERS" => "127.0.0.1:1",
            "FX_SERVER_NAME" | "FX_TENANT" => "a",
            "FX_TOKEN_FILE" | "FX_CA_FILE" => "/none",
            "FX_STORE_CA" => "/ca",
            _ => return None,
        };
        Some(value.to_owned())
    };
    let args: Vec<String> = args.split_whitespace().map(str::to_owned).collect();
    match parse(&args, &env)? {
        Command::Image(given) => Ok(*given),
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_command_line() {
    let hex = "ab".repeat(32);
    let given = format!("upload d.qcow2 --name lib/debian --kind disk --sha256 {hex} --json");
    let given = parsed(&given).unwrap();
    assert!(given.json);
    let Ask::Upload(upload) = given.ask else {
        panic!()
    };
    assert_eq!(upload.name.key(), "lib_debian");
    assert_eq!(upload.sha256, Some([0xab; 32]));
    assert_eq!(upload.store_ca, Some(PathBuf::from("/ca")));
    assert_eq!(parsed("list").unwrap().ask, Ask::List);
    let delete = Ask::Delete {
        name: Name::parse("default/a").unwrap(),
        store_ca: Some(PathBuf::from("/b")),
    };
    assert_eq!(parsed("delete a --store-ca /b").unwrap().ask, delete);
    for (bad, why) in [
        ("upload f", "--name"),
        ("upload f --name a_b", "a_b"),
        ("upload f --name A", "is not an image's name"),
        ("upload f --name a --kind cd", "disk or iso"),
        ("upload f --name a --sha256 12", "64 hex"),
        ("list --name a", "--name is not for fx image list"),
        ("delete a --kind iso", "--kind is not for"),
        ("list more", "give fx image"),
        ("upload f --name a --name b", "given twice"),
        ("flatten oci out.erofs --arch riscv64", "amd64 or arm64"),
        ("flatten oci out.erofs --kind iso", "--kind is not for"),
    ] {
        let said = parsed(bad).unwrap_err();
        assert!(said.contains(why), "{bad}: {said}");
    }
    let flat = parsed("flatten ./oci ./out.erofs --arch arm64 --json").unwrap();
    assert!(flat.json);
    assert_eq!(
        flat.ask,
        Ask::Flatten(Flatten {
            oci_dir: PathBuf::from("./oci"),
            output: PathBuf::from("./out.erofs"),
            arch: nl_vm_images::flat::Arch::Aarch64,
        })
    );
    let flat_x86 = parsed("flatten ./oci ./out.erofs --arch amd64").unwrap();
    assert_eq!(
        flat_x86.ask,
        Ask::Flatten(Flatten {
            oci_dir: PathBuf::from("./oci"),
            output: PathBuf::from("./out.erofs"),
            arch: nl_vm_images::flat::Arch::X86_64,
        })
    );
}
