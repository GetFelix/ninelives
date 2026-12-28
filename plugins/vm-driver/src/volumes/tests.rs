#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use felixd_driver::actions::{ActionKey, Verdict};
use nl_storage_local::Part as Clones;
use nl_storage_local::attach::wire::{Open, Reason, Request};
use nl_storage_local::attach::{Service, listen};
use nl_storage_local::{Action, Key, Step, Store, VolumeId};
use nl_vm_qemu::{Disk, Provider, Source, VmId, VmSpec};
use rustix::fs::{OFlags, fcntl_getfl, fstat};

use super::StorageLocal;
use crate::qemu::{Fenced, Volumes};

const MIB: u64 = 1 << 20;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "nl-vm-driver-volumes-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// storage-local's attach service on its own thread, as in the image.
struct Running {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    volumes: StorageLocal,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            t.join().unwrap();
        }
    }
}

/// A store with `volumes` (id, owner VM, length), and its attach service
/// for this test's uid.
fn running(dir: &TempDir, volumes: &[(&str, &str, u64)], uid: Option<u32>) -> Running {
    running_with(dir, volumes, uid, |_| {})
}

/// As [`running`], with `prepare` run on the store first (an image put in
/// its cache).
fn running_with(
    dir: &TempDir,
    volumes: &[(&str, &str, u64)],
    uid: Option<u32>,
    prepare: impl FnOnce(&mut Store),
) -> Running {
    let root = dir.0.join("store");
    fs::create_dir(&root).unwrap();
    let mut store = Store::open(&root, 64 * MIB).unwrap();
    prepare(&mut store);
    for (n, (volume, owner, length)) in volumes.iter().enumerate() {
        store
            .step(&Step {
                volume: VolumeId::new(volume).unwrap(),
                epoch: 1,
                key: Key::new(&[u8::try_from(n).unwrap()]).unwrap(),
                action: Action::Create {
                    length: *length,
                    owner: VolumeId::new(owner).unwrap(),
                },
            })
            .unwrap();
    }
    let socket = dir.0.join("attach");
    let uid = uid.unwrap_or_else(|| fs::metadata(&dir.0).unwrap().uid());
    let mut service = Service::new(listen(&socket).unwrap(), uid);
    let stop = Arc::new(AtomicBool::new(false));
    let stopping = stop.clone();
    let thread = std::thread::spawn(move || {
        while !stopping.load(Ordering::Relaxed) {
            store.look(0).unwrap();
            service
                .turn(&mut store, Some(Duration::from_millis(20)))
                .unwrap();
        }
    });
    Running {
        stop,
        thread: Some(thread),
        volumes: StorageLocal::with_template(socket, template(dir)),
    }
}

/// A stand-in for OVMF's empty store: 9000 bytes, none of its head zero.
fn template(dir: &TempDir) -> PathBuf {
    let p = dir.0.join("vars-template");
    if !p.exists() {
        let bytes: Vec<u8> = (0..9000u32).map(|i| (i % 251) as u8 + 1).collect();
        fs::write(&p, bytes).unwrap();
    }
    p
}

fn read_vars(vars: &std::os::fd::OwnedFd, n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    let got = rustix::io::pread(vars, &mut buf, 0).unwrap();
    buf.truncate(got);
    buf
}

fn spec() -> VmSpec {
    VmSpec {
        id: VmId::new("web-1").unwrap(),
        vcpus: 1,
        memory_mib: 256,
        disks: vec![
            Disk {
                bus: nl_vm_qemu::Bus::Virtio,
                source: Source::Volume("web-1-root".into()),
                serial: "root".into(),
                read_only: false,
                boot: true,
            },
            Disk {
                bus: nl_vm_qemu::Bus::Virtio,
                source: Source::Volume("web-1-iso".into()),
                serial: "iso".into(),
                read_only: true,
                boot: false,
            },
        ],
        nics: vec![],
        firmware: nl_vm_qemu::Firmware::Uefi {
            vars: "web-1-vars".into(),
        },
        cloud_init: None,
        app: None,
    }
}

const WEB: [(&str, &str, u64); 3] = [
    ("web-1-vars", "web-1", MIB),
    ("web-1-root", "web-1", 4 * MIB),
    ("web-1-iso", "web-1", 2 * MIB),
];

fn key() -> ActionKey {
    felixd_driver::actions::Intent {
        resource: "vm/web-1".to_owned(),
        epoch: 5,
        desired_version: 3,
        step: "open-disks".to_owned(),
    }
    .key(0)
}

fn fenced(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.downcast_ref::<Fenced>().is_some())
}

/// The tests' filesystem may not take O_DIRECT (tmpfs doesn't): the disks
/// are then refused, which says nothing about the driver.
fn direct_works(dir: &TempDir) -> bool {
    let p = dir.0.join("probe");
    fs::write(&p, [0u8; 4096]).unwrap();
    let ok = rustix::fs::open(
        &p,
        OFlags::RDONLY | OFlags::DIRECT,
        rustix::fs::Mode::empty(),
    )
    .is_ok();
    fs::remove_file(&p).unwrap();
    ok
}

#[tokio::test]
async fn open_start_and_close_through_storage_local() {
    let dir = TempDir::new();
    if !direct_works(&dir) {
        return;
    }
    let s = running(&dir, &WEB, None);
    let v = &s.volumes;
    let vm = spec().id;
    assert_eq!(v.opened(&vm).await.unwrap(), None);
    assert_eq!(v.open(&spec(), 3, 5, &key()).await.unwrap(), Verdict::Done);
    assert_eq!(v.opened(&vm).await.unwrap(), Some(3));
    assert_eq!(v.open_vms().await.unwrap(), std::slice::from_ref(&vm));

    let (vars, disks) = v.fds(&spec(), 3, 5).await.unwrap();
    let vars = vars.unwrap();
    assert_eq!(fstat(&vars).unwrap().st_size, 1 << 20);
    // The first start fills the vars store from the firmware's template.
    assert_eq!(read_vars(&vars, 9000), fs::read(template(&dir)).unwrap());
    let sizes: Vec<i64> = disks.iter().map(|d| fstat(d).unwrap().st_size).collect();
    assert_eq!(sizes, [4 << 20, 2 << 20]);
    // L5: the read-only disk can't be written through its descriptor, and
    // the disks come with O_DIRECT for QEMU's cache.direct=on.
    let modes: Vec<OFlags> = disks.iter().map(|d| fcntl_getfl(d).unwrap()).collect();
    assert_eq!(modes[0] & OFlags::RWMODE, OFlags::RDWR);
    assert_eq!(modes[1] & OFlags::RWMODE, OFlags::RDONLY);
    assert!(modes.iter().all(|m| m.contains(OFlags::DIRECT)));
    assert!(!fcntl_getfl(&vars).unwrap().contains(OFlags::DIRECT));

    // While QEMU holds them, no second start and no close (L6).
    let again = v.fds(&spec(), 3, 5).await.unwrap_err();
    assert!(
        again.to_string().contains("still has the volume"),
        "{again:#}"
    );
    let held = v.close(&vm, 5, &key()).await.unwrap_err();
    assert!(!fenced(&held));
    drop((vars, disks));

    // With BIOS there is no store: not opened, and the disks as they were.
    let bios = VmSpec {
        firmware: nl_vm_qemu::Firmware::Bios,
        ..spec()
    };
    assert_eq!(v.open(&bios, 4, 5, &key()).await.unwrap(), Verdict::Done);
    let (vars, disks) = v.fds(&bios, 4, 5).await.unwrap();
    assert!(vars.is_none());
    let sizes: Vec<i64> = disks.iter().map(|d| fstat(d).unwrap().st_size).collect();
    assert_eq!(sizes, [4 << 20, 2 << 20]);
    drop(disks);

    // A holder from before is fenced; this one closes.
    assert!(fenced(&v.close(&vm, 4, &key()).await.unwrap_err()));
    assert_eq!(v.close(&vm, 5, &key()).await.unwrap(), Verdict::Done);
    assert_eq!(v.opened(&vm).await.unwrap(), None);
    assert!(v.open_vms().await.unwrap().is_empty());
}

#[tokio::test]
async fn the_vars_store_is_filled_once_and_never_half() {
    let dir = TempDir::new();
    let s = running(&dir, &[("web-1-vars", "web-1", MIB)], None);
    let one = VmSpec {
        disks: vec![],
        ..spec()
    };
    let fill = |vars: &std::os::fd::OwnedFd| super::fill_vars(vars, &template(&dir)).unwrap();
    // No disks, which check() refuses but the volumes don't ask about:
    // only the vars store is opened.
    let (vars, _) = s.volumes.fds(&one, 1, 2).await.unwrap();
    let vars = vars.unwrap();
    let want = fs::read(template(&dir)).unwrap();
    assert_eq!(read_vars(&vars, 9000), want);
    // The guest has written its variables: the next start keeps them.
    rustix::io::pwrite(&vars, b"guest", 5000).unwrap();
    assert!(!fill(&vars));
    assert_eq!(&read_vars(&vars, 5005)[5000..], b"guest");
    // A copy stopped after its tail, before its head: copied again whole.
    rustix::io::pwrite(&vars, &[0u8; 4096], 0).unwrap();
    assert!(fill(&vars));
    assert_eq!(read_vars(&vars, 9000), want);
}

#[tokio::test]
async fn a_newer_holder_fences_an_older_one() {
    let dir = TempDir::new();
    let s = running(&dir, &WEB, None);
    let v = &s.volumes;
    // A close at 7 here is what a VM that moved gets from its new holder.
    assert_eq!(v.close(&spec().id, 7, &key()).await.unwrap(), Verdict::Done);
    let e = v.open(&spec(), 3, 5, &key()).await.unwrap_err();
    assert!(fenced(&e), "{e:#}");
    let e = v.fds(&spec(), 3, 6).await.unwrap_err();
    assert!(fenced(&e), "{e:#}");
}

#[tokio::test]
async fn another_vms_volume_is_refused() {
    let dir = TempDir::new();
    let s = running(
        &dir,
        &[
            ("web-1-vars", "web-1", MIB),
            ("web-1-root", "db-1", MIB),
            ("web-1-iso", "web-1", MIB),
        ],
        None,
    );
    let e = s.volumes.open(&spec(), 3, 5, &key()).await.unwrap_err();
    assert!(!fenced(&e));
    assert!(e.to_string().contains("another VM's volume"), "{e:#}");
}

#[tokio::test]
async fn the_wrong_uid_gets_nothing() {
    let dir = TempDir::new();
    let me = fs::metadata(&dir.0).unwrap().uid();
    let s = running(&dir, &WEB, Some(me.wrapping_add(1)));
    let e = s.volumes.opened(&spec().id).await.unwrap_err();
    assert!(e.to_string().contains("without a reply"), "{e:#}");
}

#[tokio::test]
async fn a_missing_socket_is_an_error_not_a_hang() {
    let dir = TempDir::new();
    let v = StorageLocal::new(dir.0.join("nothing-here"));
    assert!(v.open_vms().await.is_err());
}

#[tokio::test]
async fn a_disk_taken_off_the_vm_is_closed_and_the_rest_opened() {
    let dir = TempDir::new();
    if !direct_works(&dir) {
        return;
    }
    let s = running(&dir, &WEB, None);
    let v = &s.volumes;
    let vm = VmId::new("web-1").unwrap();
    v.open(&spec(), 1, 5, &key()).await.unwrap();
    let mut fewer = spec();
    fewer.disks.truncate(1);
    v.open(&fewer, 2, 5, &key()).await.unwrap();
    assert_eq!(v.opened(&vm).await.unwrap(), Some(2));
    let attached: Vec<String> = v
        .attached()
        .await
        .unwrap()
        .iter()
        .map(|e| e.volume.as_str().to_owned())
        .collect();
    assert_eq!(attached, ["web-1-root", "web-1-vars"]);
}

#[tokio::test]
async fn volumes_open_for_two_versions_count_for_the_older() {
    let dir = TempDir::new();
    if !direct_works(&dir) {
        return;
    }
    let s = running(&dir, &WEB, None);
    let v = &s.volumes;
    let vm = VmId::new("web-1").unwrap();
    v.open(&spec(), 1, 5, &key()).await.unwrap();
    // The vars store opens for version 2, then a disk that isn't there.
    let mut missing = spec();
    missing.disks.push(Disk {
        bus: nl_vm_qemu::Bus::Virtio,
        source: Source::Volume("web-1-gone".into()),
        serial: "gone".into(),
        read_only: false,
        boot: false,
    });
    missing.disks.swap(0, 2);
    assert!(v.open(&missing, 2, 5, &key()).await.is_err());
    assert_eq!(v.opened(&vm).await.unwrap(), Some(1));
}

/// An image as `image-fetch` leaves it in the cache, fetched for
/// `namespace`: 3 blocks of bytes, then a block of zeros. Returns its id.
fn cache_image(store: &mut Store, namespace: &str) -> String {
    use nl_vm_images::blocks::{BLOCK, object_len, scan};
    use nl_vm_images::parts::Parts;
    use nl_vm_images::record::Record;
    let mut raw: Vec<u8> = (0..3 * BLOCK).map(|i| (i % 251) as u8 | 1).collect();
    raw.extend(vec![0u8; BLOCK as usize]);
    let (id, length, present) = scan(&raw[..]).unwrap();
    // The cache keeps the record's parts, and checks the bytes it reads
    // back against the id; the object itself is never read here.
    let object = vec![0u8; object_len(length, &present) as usize];
    let record = Record {
        id,
        length,
        present,
        object: Parts::of(&object[..]).unwrap(),
    };
    let images = store.images_mut();
    let pending = images.begin(&record).unwrap();
    let file = fs::File::from(pending.file().try_clone().unwrap());
    std::os::unix::fs::FileExt::write_all_at(&file, &raw, 0).unwrap();
    images
        .finish(
            pending.check().map_err(|(_, e)| e).unwrap(),
            &VolumeId::new(namespace).unwrap(),
        )
        .unwrap();
    id.to_string()
}

fn with_image(id: &str, namespace: &str) -> VmSpec {
    let mut s = spec();
    s.disks[1].source = Source::Image {
        id: id.to_owned(),
        namespace: namespace.to_owned(),
    };
    s
}

#[tokio::test]
async fn an_image_disk_is_the_cached_image_read_only() {
    let dir = TempDir::new();
    if !direct_works(&dir) {
        return;
    }
    let mut id = String::new();
    let r = running_with(&dir, &WEB[..2], None, |store| {
        id = cache_image(store, "system");
    });
    let spec = with_image(&id, "system");
    assert_eq!(
        r.volumes.open(&spec, 3, 5, &key()).await.unwrap(),
        Verdict::Done
    );
    let (_vars, disks) = r.volumes.fds(&spec, 3, 5).await.unwrap();
    assert_eq!(disks.len(), 2);
    let image = &disks[1];
    assert_eq!(fstat(image).unwrap().st_size, 4 << 20);
    let flags = fcntl_getfl(image).unwrap();
    assert!(!flags.contains(OFlags::WRONLY) && !flags.contains(OFlags::RDWR));
    // Only the volumes count as the VM's: the image has no epoch.
    assert_eq!(r.volumes.opened(&spec.id).await.unwrap(), Some(3));
}

#[tokio::test]
async fn an_image_not_here_or_not_fetched_for_the_namespace_is_refused() {
    let dir = TempDir::new();
    if !direct_works(&dir) {
        return;
    }
    let mut id = String::new();
    let r = running_with(&dir, &WEB[..2], None, |store| {
        id = cache_image(store, "acme");
    });
    let other = with_image(&id, "globex");
    let e = r.volumes.fds(&other, 3, 5).await.unwrap_err();
    assert!(
        format!("{e:#}").contains("was not fetched for that namespace"),
        "{e:#}"
    );
    let missing = with_image(&"ab".repeat(32), "acme");
    let e = r.volumes.open(&missing, 3, 5, &key()).await.unwrap_err();
    assert!(
        format!("{e:#}").contains("not in this machine's cache"),
        "{e:#}"
    );
    assert!(!fenced(&e));
}

/// A copy's messages as storage-local answers them. Whether this file system
/// clones is no matter: what is asked before a clone is the same.
#[tokio::test]
async fn a_copys_part_goes_to_storage_local_and_a_refusal_comes_back() {
    let dir = TempDir::new();
    let run = running(
        &dir,
        &[("web-root", "web", 4 * MIB), ("other", "db", 4 * MIB)],
        None,
    );
    let v = &run.volumes;
    let web = VmId::new("web").unwrap();
    assert_eq!(v.epoch(&web).await.unwrap(), 0);
    let id = |id: &str| VolumeId::new(id).unwrap();
    let mut part = Clones {
        vm: id("web"),
        epoch: 0,
        owner: id("try-web"),
        copy: id("try"),
        ends: 900,
        volumes: vec![(id("other"), id("t-0"))],
    };
    assert_eq!(v.ready(&part).await.unwrap(), Some(Reason::Owner));
    part.volumes = vec![(id("web-root"), id("t-0"))];
    match v.ready(&part).await.unwrap() {
        None => assert!(matches!(
            v.clone_ready(&part).await.unwrap(),
            None | Some(Reason::NoClones)
        )),
        // A machine with a full disk.
        no => assert_eq!(no, Some(Reason::Room)),
    }
    let open = v.ask(Request::Open(Open {
        vm: id("web"),
        volume: id("web-root"),
        epoch: 7,
        version: 3,
        read_only: false,
        direct: false,
    }));
    drop(open.await.unwrap());
    assert_eq!(v.epoch(&web).await.unwrap(), 7);
    part.volumes[0].1 = id("t-1");
    assert_eq!(v.ready(&part).await.unwrap(), Some(Reason::InUse));
    assert!(v.standing().await.unwrap().is_empty());
}

/// A served disk's service as the VM driver sees it: each request a line of
/// JSON, an open answered with a socket a disk is offered on, or refused while
/// `refuses` holds the volume.
struct Fake {
    socket: PathBuf,
    asked: Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
    refuses: Arc<std::sync::Mutex<Option<&'static str>>>,
}

impl Fake {
    fn new(dir: &TempDir, name: &str) -> Self {
        use std::io::{BufRead as _, Write as _};
        let socket = dir.0.join(name);
        let nbd = dir.0.join(format!("{name}.nbd"));
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let disk = std::os::unix::net::UnixListener::bind(&nbd).unwrap();
        // The disk's socket takes connections and holds them, as the service's.
        std::thread::spawn(move || {
            let mut held = Vec::new();
            while let Ok((c, _)) = disk.accept() {
                held.push(c);
            }
        });
        let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
        let refuses = Arc::new(std::sync::Mutex::new(None));
        let (log, no) = (asked.clone(), refuses.clone());
        std::thread::spawn(move || {
            while let Ok((conn, _)) = listener.accept() {
                let mut line = String::new();
                std::io::BufReader::new(&conn).read_line(&mut line).unwrap();
                let ask: serde_json::Value = serde_json::from_str(&line).unwrap();
                let volume = ask.pointer("/open/volume").and_then(|v| v.as_str());
                let reply = match volume {
                    Some(v) if *no.lock().unwrap() == Some(v) => {
                        serde_json::json!({"refused": {"reason": "not-newest-start"}})
                    }
                    Some(v) => {
                        serde_json::json!({"opened": {"socket": nbd, "export": v, "length": 8 * MIB}})
                    }
                    None => serde_json::json!("closed"),
                };
                log.lock().unwrap().push(ask);
                (&conn).write_all(format!("{reply}\n").as_bytes()).unwrap();
            }
        });
        Self {
            socket,
            asked,
            refuses,
        }
    }

    fn asked(&self) -> Vec<serde_json::Value> {
        std::mem::take(&mut *self.asked.lock().unwrap())
    }
}

fn served(by: Provider, volume: &str, start: u64) -> Disk {
    Disk {
        bus: nl_vm_qemu::Bus::Virtio,
        source: Source::Served {
            by,
            volume: volume.into(),
            start,
        },
        serial: volume.into(),
        read_only: false,
        boot: false,
    }
}

fn close(volume: &str, start: u64) -> serde_json::Value {
    serde_json::json!({"close": {"volume": volume, "start": start}})
}

/// A disk that another service opens is asked of that service for its start,
/// handed to QEMU as a connection, and closed with the VM.
#[tokio::test]
async fn a_served_disk_is_a_connection_to_its_start() {
    let dir = TempDir::new();
    if !direct_works(&dir) {
        return;
    }
    let (two, boxes) = (Fake::new(&dir, "two"), Fake::new(&dir, "boxes"));
    let s = running(&dir, &WEB[..2], None);
    let v = s.volumes.clone();
    let v = v.with_service(Provider::Replicated, &two.socket);
    let v = v.with_service(Provider::Box, &boxes.socket);
    let mut web = spec();
    web.disks[1] = served(Provider::Replicated, "v1f-d1", 3);
    web.disks.push(served(Provider::Box, "v20", 7));
    let vm = web.id.clone();
    assert_eq!(v.open(&web, 3, 5, &key()).await.unwrap(), Verdict::Done);
    assert_eq!(v.opened(&vm).await.unwrap(), Some(3));
    let uid = fs::metadata(&dir.0).unwrap().uid();
    assert_eq!(
        (two.asked(), boxes.asked()),
        (
            vec![serde_json::json!({"open": {"volume": "v1f-d1", "start": 3, "uid": uid}})],
            vec![serde_json::json!({"open": {"volume": "v20", "start": 7, "uid": uid}})]
        )
    );
    let (vars, disks) = v.fds(&web, 3, 5).await.unwrap();
    assert!(vars.is_some());
    let socket = |d| {
        rustix::fs::FileType::from_raw_mode(fstat(d).unwrap().st_mode)
            == rustix::fs::FileType::Socket
    };
    assert_eq!(
        disks.iter().map(socket).collect::<Vec<_>>(),
        [false, true, true]
    );
    drop((vars, disks));
    two.asked();
    boxes.asked();
    assert_eq!(v.close(&vm, 5, &key()).await.unwrap(), Verdict::Done);
    assert_eq!(
        (two.asked(), boxes.asked()),
        (vec![close("v1f-d1", 3)], vec![close("v20", 7)])
    );
    assert_eq!(v.opened(&vm).await.unwrap(), None);
}

/// A VM with BIOS whose disks are all served has nothing in storage-local. The
/// next run of the driver knows of it all the same, and closes its disks.
#[tokio::test]
async fn another_run_of_the_driver_closes_what_the_last_one_opened() {
    let dir = TempDir::new();
    let boxes = Fake::new(&dir, "boxes");
    let s = running(&dir, &[], None);
    let file = dir.0.join(super::SERVED);
    let driver = || {
        let v = s.volumes.clone().keeping(file.clone()).unwrap();
        v.with_service(Provider::Box, &boxes.socket)
    };
    let mut web = spec();
    web.firmware = nl_vm_qemu::Firmware::Bios;
    web.disks = vec![served(Provider::Box, "v20", 7)];
    let vm = web.id.clone();
    let v = driver();
    v.open(&web, 3, 5, &key()).await.unwrap();
    drop(v);
    let v = driver();
    assert_eq!(v.opened(&vm).await.unwrap(), Some(3));
    assert_eq!(v.epoch(&vm).await.unwrap(), 5);
    assert_eq!(v.open_vms().await.unwrap(), std::slice::from_ref(&vm));
    // A disk that the entry names no longer is closed, and the other opened.
    boxes.asked();
    web.disks = vec![served(Provider::Box, "v21", 8)];
    v.open(&web, 4, 5, &key()).await.unwrap();
    let asked = boxes.asked();
    assert_eq!(asked[0], close("v20", 7));
    assert_eq!(asked[1]["open"]["volume"], "v21");
    drop(v);
    let v = driver();
    v.close(&vm, 5, &key()).await.unwrap();
    assert_eq!(boxes.asked(), [close("v21", 8)]);
    assert!(driver().open_vms().await.unwrap().is_empty());
    fs::write(&file, "{").unwrap();
    assert!(s.volumes.clone().keeping(file.clone()).is_err());
}

/// A refusal says why. What was opened before it is known, not as open for the
/// entry, and is closed with the VM.
#[tokio::test]
async fn a_served_disk_that_is_refused_says_why() {
    let dir = TempDir::new();
    let boxes = Fake::new(&dir, "boxes");
    let s = running(&dir, &[], None);
    let v = s.volumes.clone().with_service(Provider::Box, &boxes.socket);
    let mut web = spec();
    web.firmware = nl_vm_qemu::Firmware::Bios;
    web.disks = vec![
        served(Provider::Box, "v20", 7),
        served(Provider::Box, "v21", 8),
    ];
    *boxes.refuses.lock().unwrap() = Some("v21");
    let e = v.open(&web, 3, 5, &key()).await.unwrap_err();
    assert!(
        e.to_string()
            .contains("storage-box refused it: not-newest-start"),
        "{e:#}"
    );
    assert_eq!(v.opened(&web.id).await.unwrap(), Some(0));
    *boxes.refuses.lock().unwrap() = None;
    v.open(&web, 3, 5, &key()).await.unwrap();
    assert_eq!(v.opened(&web.id).await.unwrap(), Some(3));
    boxes.asked();
    v.close(&web.id, 5, &key()).await.unwrap();
    assert_eq!(boxes.asked(), [close("v20", 7), close("v21", 8)]);
}

/// AAVMF's store is 64 MiB, zeros but for its head: those aren't written, so
/// the volume takes no more room than what is in it.
#[test]
fn a_stores_zeros_stay_a_hole() {
    let dir = TempDir::new();
    let (template, vars) = (dir.0.join("template"), dir.0.join("vars"));
    let length = nl_vm_qemu::Board::Virt.vars_bytes();
    fs::write(&template, vec![7u8; 9000]).unwrap();
    for p in [&template, &vars] {
        let f = fs::File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(p);
        f.unwrap().set_len(length).unwrap();
    }
    let open = || {
        fs::File::options()
            .read(true)
            .write(true)
            .open(&vars)
            .unwrap()
    };
    assert!(super::fill_vars(&open().into(), &template).unwrap());
    let meta = fs::metadata(&vars).unwrap();
    assert_eq!(meta.len(), length);
    assert!(meta.blocks() * 512 < 1 << 20, "{} blocks", meta.blocks());
    assert!(fs::read(&vars).unwrap() == fs::read(&template).unwrap());
    // It is the VM's own from then on.
    assert!(!super::fill_vars(&open().into(), &template).unwrap());
}
