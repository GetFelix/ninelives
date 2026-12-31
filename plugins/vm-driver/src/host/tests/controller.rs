//! The placement controller and both drivers together, without a broker: what
//! the controller writes is what the drivers read, and what they say is what it
//! takes. A new field on one side that the other doesn't know fails here.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use felixd_driver::actions::ActionKey;
use felixd_driver::claim::State;
use felixd_driver::desired::Desired;
use felixd_driver::observed::{Event, Observed};
use felixd_driver::reconcile::Next;
use nl_driver_host::{Config, HostPlugin, SYSTEM, list_key, machine_event, placed_keys, placement};
use nl_storage_local::{Part, StepError, Store, VolumeId};
use nl_storage_local_driver::plugin::{StoreVolumes, VolumePlugin};
use nl_vm_placement::controller::{
    Controller, DECISIONS, IMAGES, NETWORKS, NotTaken, Read, Settings, To, principal,
};
use nl_vm_placement::pick::{MOST_MS, QUIET_MS};
use serde_json::{Value, json};

use super::*;
use crate::copy;

const ISSUER: &str = "https://issuer.example";
const INC: &str = "0123456789abcdef0123456789abcdef";

/// VMs that run as they are told to. A copy of one is made at once, by the store.
#[derive(Default)]
struct Vms {
    runs: Mutex<BTreeMap<String, (VmSpec, u64)>>,
    open: Mutex<BTreeMap<String, u64>>,
    copies: Mutex<BTreeMap<String, copy::Seen>>,
    store: Option<Arc<Mutex<Store>>>,
    /// Why no VM starts.
    refuses: Mutex<Option<&'static str>>,
}

impl Vms {
    fn spec(&self, vm: &str) -> Option<VmSpec> {
        let runs = self.runs.lock().unwrap();
        runs.get(vm).map(|r| r.0.clone())
    }

    fn clones(&self, ask: &copy::Ask) -> Result<(), StepError> {
        let mut store = self.store.as_ref().unwrap().lock().unwrap();
        store.look(0)?;
        for part in &ask.vms {
            let id = |vm: &VmId| VolumeId::new(vm.as_str()).unwrap();
            let part = Part {
                vm: id(&part.vm),
                epoch: 0,
                owner: id(&part.of_copy),
                copy: ask.copy.clone(),
                ends: ask.ends,
                volumes: part.volumes.clone(),
            };
            store.ready(&part)?;
            store.clone_ready(&part)?;
        }
        Ok(())
    }
}

impl Hypervisor for Vms {
    async fn see(&self, vm: &VmId) -> Result<Seen> {
        let runs = self.runs.lock().unwrap().get(vm.as_str()).cloned();
        Ok(Seen {
            restarted: None,
            qemu: runs
                .as_ref()
                .map_or(Qemu::Absent, |(_, v)| Qemu::Running { version: *v }),
            crashes: 0,
            disks_open: self.open.lock().unwrap().get(vm.as_str()).copied(),
            spec: runs.map(|(spec, _)| spec),
            stands: false,
            by_guest: false,
            full: false,
            attach_refused: None,
            last_exit: None,
            now: 0,
        })
    }
    async fn running(&self) -> Result<Vec<VmId>> {
        Ok(Vec::new())
    }
    async fn open_disks(&self, spec: &VmSpec, v: u64, _: u64, _: &ActionKey) -> Result<Verdict> {
        self.open
            .lock()
            .unwrap()
            .insert(spec.id.as_str().to_owned(), v);
        Ok(Verdict::Done)
    }
    async fn start(&self, spec: &VmSpec, v: u64, _: u64, _: &ActionKey) -> Result<Verdict> {
        if self.refuses.lock().unwrap().is_some() {
            return Ok(Verdict::Failed);
        }
        let mut runs = self.runs.lock().unwrap();
        runs.insert(spec.id.as_str().to_owned(), (spec.clone(), v));
        Ok(Verdict::Done)
    }
    async fn power_down(&self, vm: &VmId, _: &ActionKey) -> Result<Verdict> {
        self.runs.lock().unwrap().remove(vm.as_str());
        Ok(Verdict::Done)
    }
    async fn kill(&self, _: &VmId, _: &ActionKey) -> Result<Verdict> {
        Ok(Verdict::Failed)
    }
    async fn drain(&self, vm: &VmId, _: u64, _: &ActionKey) -> Result<Verdict> {
        self.open.lock().unwrap().remove(vm.as_str());
        Ok(Verdict::Done)
    }
    async fn probe(&self, _: &VmId, _: &Intent, _: &ActionKey) -> Result<Verdict> {
        Ok(Verdict::Unknown)
    }
    fn why(&self, _: &VmId) -> Option<String> {
        self.refuses.lock().unwrap().map(str::to_owned)
    }
    fn see_copy(&self, key: &str) -> copy::Seen {
        let copies = self.copies.lock().unwrap();
        copies.get(key).cloned().unwrap_or_default()
    }
    fn let_go(&self, key: &str) {
        self.copies.lock().unwrap().remove(key);
    }
    async fn copy(&self, key: &str, _: &str, ask: &copy::Ask) -> Verdict {
        let state = match self.clones(ask) {
            Ok(()) => copy::State::Done(12),
            Err(e) => copy::State::GaveUp(e.to_string()),
        };
        let seen = copy::Seen {
            state,
            holds: false,
        };
        self.copies.lock().unwrap().insert(key.to_owned(), seen);
        Verdict::Done
    }
}

fn config() -> Config {
    Config {
        host: "a".to_owned(),
        owner: "driver-1".to_owned(),
        incarnation: INC.to_owned(),
        tenant: "ninelives".to_owned(),
        namespace: "machines".to_owned(),
        control: SYSTEM.to_owned(),
        place: placement(),
        timing: felixd_core::lease::LeaseTiming {
            ttl: std::time::Duration::from_secs(15),
        },
        state: PathBuf::new(),
    }
}

/// The controller, and its view `desired` as a driver finds it.
#[derive(Default)]
struct Cluster {
    controller: Controller,
    offset: u64,
    desired: BTreeMap<String, Desired>,
    answers: Vec<Value>,
    out: BTreeMap<String, Value>,
    /// The keys each driver has had to do with.
    known: BTreeSet<String>,
}

impl Cluster {
    fn read(
        &mut self,
        stream: &str,
        key: &str,
        payload: &[u8],
        who: Option<&str>,
    ) -> Result<(), NotTaken> {
        self.offset += 1;
        let read = Read {
            stream,
            offset: self.offset,
            key: key.as_bytes(),
            payload,
            publisher: who,
            at_ms: self.offset,
        };
        let settings = Settings::read([("issuer", ISSUER)]).unwrap();
        for w in self.controller.step(&settings, read)? {
            let version = self.offset;
            match (w.to, w.value) {
                (To::Desired, Some(value)) => {
                    self.desired.insert(w.key, Desired::Set { version, value });
                }
                (To::Desired, None) => {
                    let version = Some(version);
                    self.desired.insert(w.key, Desired::Deleted { version });
                }
                (To::Answers, Some(value)) => {
                    self.answers.push(serde_json::from_slice(&value).unwrap());
                }
                (To::Out, Some(value)) => {
                    let value = serde_json::from_slice(&value).unwrap();
                    self.out.insert(w.key, value);
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn asked(&mut self, kind: &str, name: &str, body: Value) {
        let decision = json!({"format": 1, "request": 900, "id": name, "requester": "p:ann",
            "reads": 14, "outcome": "granted", "type": format!("ninelives:{kind}@1"),
            "key": name, "body": body});
        let payload = decision.to_string();
        self.read(DECISIONS, name, payload.as_bytes(), None)
            .unwrap();
    }

    /// `plugin`'s driver publishes `event`, signed in as itself.
    fn said(&mut self, plugin: &str, event: &Event) -> Result<(), NotTaken> {
        let who = principal(ISSUER, "a", INC, plugin).unwrap();
        self.read(
            &felixd_driver::observed::events(plugin),
            &event.resource,
            &event.encode(),
            Some(&who),
        )
    }

    async fn has<P: HostPlugin>(&mut self, plugin: &P) {
        let has = plugin.has().await.unwrap();
        let event = machine_event(&config(), plugin.name(), 1, has);
        self.said(plugin.name(), &event).unwrap();
    }

    /// What the record `key` says that a machine refuses.
    fn refused(&self, key: &str) -> Option<&str> {
        self.out[key].get("refused")?.as_str()
    }

    /// What the driver of `plugin` does until it has nothing more to do or a step
    /// is refused, and says of each resource.
    async fn driver<P: HostPlugin>(&mut self, plugin: &P) {
        let list = self.desired.get(&list_key("a", plugin.name()));
        let placed = list.map_or_else(BTreeSet::new, |l| placed_keys(plugin, l).unwrap());
        self.known.extend(placed.iter().cloned());
        let of = format!("{}.", plugin.name());
        let known: Vec<String> = self.known.iter().cloned().collect();
        for key in known.iter().filter(|k| k.starts_with(&of)) {
            let desired = self.desired.get(key).cloned();
            let on = placed.contains(key);
            let mut steps = 0;
            let seen = loop {
                let seen = plugin.see(key).await.unwrap();
                match plugin.next(key, desired.as_ref(), &seen, &State::Held, 0, on) {
                    Next::Step(step) => {
                        steps += 1;
                        assert!(steps < 10, "{key} has no end");
                        let version = match &desired {
                            Some(Desired::Set { version, .. }) => *version,
                            _ => 0,
                        };
                        let k = ActionKey {
                            resource: key.clone(),
                            desired_version: version,
                            step: step.clone(),
                            intent: self.offset + steps,
                        };
                        let act = plugin.act(key, &step, desired.as_ref(), version, 2, &k);
                        if act.await.unwrap() != Verdict::Done {
                            break seen;
                        }
                    }
                    // A deleted volume's driver waits: its status says so.
                    _ => break seen,
                }
            };
            let event = Event {
                resource: key.clone(),
                observed: Observed {
                    status: plugin.status(&seen),
                    acted_on: 0,
                    epoch: 2,
                    host: "a".to_owned(),
                },
            };
            self.said(plugin.name(), &event).unwrap();
        }
    }
}

/// The controller counts on two words from a machine in that time, its clock
/// follows them, and an outage right before one of them makes none quiet.
#[test]
fn a_machine_speaks_twice_before_it_counts_as_quiet() {
    let every = u64::try_from(nl_driver_host::CHECK.as_millis()).unwrap();
    assert!(2 * every < QUIET_MS && QUIET_MS <= 3 * every);
    assert!(every < MOST_MS && every + MOST_MS < QUIET_MS);
}

#[tokio::test]
async fn a_vm_by_request_runs_and_goes() {
    let dir = std::env::temp_dir().join(format!("nl-vm-controller-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let volumes = VolumePlugin::new(
        StoreVolumes(Arc::new(Mutex::new(Store::open(&dir, 8 << 30).unwrap()))),
        "a".to_owned(),
    );
    let vms = VmPlugin::new(Vms::default(), machine());
    let mut c = Cluster::default();

    let web = json!({"vcpus": 2, "memory_mib": 1024, "on": ["ssd"],
        "disks": [{"size_gib": 1, "boot": true}]});
    // Before a driver said what the machine has, no VM goes there and nothing
    // else it says counts.
    c.asked("vm/create", "early", web.clone());
    assert_eq!(c.answers.pop().unwrap()["outcome"], "refused");
    let early = Event {
        resource: "vm-qemu.vm.web".to_owned(),
        observed: Observed {
            status: json!({"here": true}),
            acted_on: 0,
            epoch: 1,
            host: "a".to_owned(),
        },
    };
    assert!(c.said("vm-qemu", &early).is_err());

    c.has(&vms).await;
    c.has(&volumes).await;
    assert_eq!(c.controller.placement().counts(), [1, 0, 0, 0]);

    c.asked("vm/create", "web", web);
    assert_eq!(c.answers.pop().unwrap()["outcome"], "placed");
    c.driver(&volumes).await;
    c.driver(&vms).await;
    let runs = vms.host.spec("web").unwrap();
    assert_eq!((runs.vcpus, runs.memory_mib), (2, 1024));

    c.asked("vm/delete", "web", json!({"volumes": "delete"}));
    c.driver(&vms).await;
    assert_eq!(vms.host.spec("web"), None);
    c.driver(&volumes).await;
    assert_eq!(c.answers.pop().unwrap()["outcome"], "deleted");
    assert_eq!(
        volumes.volumes.0.lock().unwrap().facts().unwrap().volumes,
        0
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Whose VM doesn't start learns why, and where it is told no longer once it does.
#[tokio::test]
async fn what_a_machine_refuses_is_in_the_vms_record() {
    let dir = std::env::temp_dir().join(format!("nl-vm-refused-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let store = Arc::new(Mutex::new(Store::open(&dir, 8 << 30).unwrap()));
    let volumes = VolumePlugin::new(StoreVolumes(store), "a".to_owned());
    let vms = VmPlugin::new(Vms::default(), machine());
    let mut c = Cluster::default();
    c.has(&vms).await;
    c.has(&volumes).await;

    // A disk from an image that the machine can't fetch.
    let image = json!({"format": 1, "id": "ab".repeat(32), "kind": "disk", "length": 1 << 20,
        "state": "uploaded"});
    let image = image.to_string();
    c.read(IMAGES, "image/lib/debian", image.as_bytes(), None)
        .unwrap();
    let from = json!([{"size_gib": 1, "boot": true, "image": "lib/debian"}]);
    let ask = |disks: &Value| json!({"vcpus": 1, "memory_mib": 512, "disks": disks});
    c.asked("vm/create", "db", ask(&from));
    c.driver(&volumes).await;
    let why = "its image: this machine fetches no images";
    assert_eq!(c.refused("volume/db-disk0"), Some(why));
    let of_disk = format!("its disk db-disk0: {why}");
    assert_eq!(c.refused("vm/db"), Some(&*of_disk));

    // Its disk is there, and the pool has no place for it.
    *vms.host.refuses.lock().unwrap() = Some("no free slot in the pool");
    c.asked(
        "vm/create",
        "web",
        ask(&json!([{"size_gib": 1, "boot": true}])),
    );
    c.driver(&volumes).await;
    assert_eq!(c.refused("vm/web"), None);
    c.driver(&vms).await;
    assert_eq!(c.refused("vm/web"), Some("no free slot in the pool"));
    // One starts later, and the other one doesn't.
    *vms.host.refuses.lock().unwrap() = None;
    c.driver(&vms).await;
    assert!(vms.host.spec("web").is_some());
    assert_eq!(c.refused("vm/web"), None);
    assert_eq!(c.refused("vm/db"), Some(&*of_disk));
    // The disk is taken away: nothing is refused for the VM any more.
    let empty = ask(&json!([{"size_gib": 1, "boot": true, "name": "empty"}]));
    c.asked("vm/reconfigure", "db", empty);
    assert_eq!(c.refused("vm/db"), None);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A volume is snapshotted, put back and copied while its VM is off, on a real
/// store, and never while the VM has it open.
#[tokio::test]
async fn a_volumes_snapshots_come_and_go_by_request() {
    use std::os::unix::fs::FileExt as _;

    let dir = std::env::temp_dir().join(format!("nl-vm-snapshots-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let store = Arc::new(Mutex::new(Store::open(&dir, 8 << 30).unwrap()));
    let volumes = VolumePlugin::new(StoreVolumes(store.clone()), "a".to_owned());
    let vms = VmPlugin::new(Vms::default(), machine());
    let mut c = Cluster::default();
    c.has(&vms).await;
    c.has(&volumes).await;
    let id = |c: &Cluster, volume: &str| {
        let key = format!("volume/{volume}");
        c.out[&key]["id"].as_str().unwrap().to_owned()
    };
    let file = |id: &str| {
        let path = dir.join("volumes").join(format!("{id}.raw"));
        let file = std::fs::File::options().read(true).write(true).open(path);
        file.unwrap()
    };
    let holds = |id: &str| {
        let mut buf = [0; 3];
        file(id).read_exact_at(&mut buf, 0).unwrap();
        buf
    };
    let said = |c: &mut Cluster| -> Vec<String> {
        let said = c.answers.drain(..);
        let word = |a: &Value| {
            a.get("word")
                .unwrap_or(&a["outcome"])
                .as_str()
                .map(str::to_owned)
        };
        said.map(|a| word(&a).unwrap()).collect()
    };

    let db = json!({"vcpus": 1, "memory_mib": 512,
        "disks": [{"size_gib": 1, "boot": true, "name": "data"}]});
    c.asked("vm/create", "db", db);
    c.driver(&volumes).await;
    c.driver(&vms).await;
    let data = id(&c, "data");
    let volume = VolumeId::new(&data).unwrap();
    let vm = VolumeId::new("db").unwrap();
    let qemu = store
        .lock()
        .unwrap()
        .attach(&volume, &vm, 2, 1, false, false)
        .unwrap();
    file(&data).write_all_at(b"one", 0).unwrap();
    c.driver(&volumes).await;
    assert_eq!(said(&mut c), ["placed"]);

    // Running, then told to stop and still at it.
    let name = json!({"name": "before"});
    c.asked("volume/snapshot", "data", name.clone());
    c.asked("vm/stop", "db", json!({"how": "clean"}));
    c.asked("volume/snapshot", "data", name.clone());
    assert_eq!(said(&mut c), ["running", "changed", "running"]);
    c.driver(&vms).await;
    drop(qemu);
    store.lock().unwrap().detach(&vm, 2).unwrap();
    c.driver(&volumes).await;

    c.asked("volume/snapshot", "data", name.clone());
    c.driver(&volumes).await;
    assert_eq!(said(&mut c), ["taking", "taken"]);
    file(&data).write_all_at(b"two", 0).unwrap();
    // Started again before the roll back is done: the VM waits for it.
    c.asked("volume/rollback", "data", name.clone());
    c.asked("vm/start", "db", json!({}));
    c.driver(&vms).await;
    assert_eq!(vms.host.spec("db"), None);
    c.driver(&volumes).await;
    assert_eq!(holds(&data), *b"one");
    c.driver(&vms).await;
    assert!(vms.host.spec("db").is_some());
    assert_eq!(said(&mut c), ["restoring", "changed", "restored"]);

    // Another volume from it, for which the VM needn't stop.
    let from = json!({"size_gib": 2, "from": "data/before"});
    c.asked("volume/create", "copy", from);
    c.driver(&volumes).await;
    let copy = id(&c, "copy");
    assert_eq!(holds(&copy), *b"one");
    assert_eq!(file(&copy).metadata().unwrap().len(), 2 << 30);
    c.asked("volume/delete-snapshot", "data", name);
    c.driver(&volumes).await;
    assert_eq!(said(&mut c), ["made", "deleting", "deleted"]);
    assert_eq!(c.out["volume/data"].get("snapshots"), None);
    let web = json!({"vcpus": 1, "memory_mib": 512,
        "disks": [{"volume": "copy", "boot": true}]});
    c.asked("vm/create", "web", web);
    c.driver(&volumes).await;
    c.driver(&vms).await;
    assert!(vms.host.spec("web").is_some());
    let facts = store.lock().unwrap().facts().unwrap();
    assert_eq!((facts.volumes, facts.snapshots), (4, 0));
    let _ = std::fs::remove_dir_all(&dir);
}

/// An XFS on a sparse file, unmounted at the end. Mounting one takes root and
/// mkfs.xfs.
struct Xfs(PathBuf);

impl Xfs {
    fn new() -> Option<Self> {
        let p = std::env::temp_dir().join(format!("nl-vm-copies-{}", std::process::id()));
        std::fs::create_dir_all(p.join("at")).unwrap();
        let image = std::fs::File::create(p.join("image")).unwrap();
        image.set_len(8 << 30).unwrap();
        let ran = |program: &str, args: &[&str]| {
            let mut run = std::process::Command::new(program);
            let run = run.args(args).current_dir(&p).output();
            run.is_ok_and(|o| o.status.success())
        };
        let made = ran("mkfs.xfs", &["-q", "-m", "reflink=1", "image"])
            && ran("mount", &["-o", "loop", "image", "at"]);
        if made {
            return Some(Self(p));
        }
        let _ = std::fs::remove_dir_all(&p);
        let must = std::env::var_os("NL_XFS").is_some();
        assert!(!must, "no XFS can be mounted");
        None
    }
}

impl Drop for Xfs {
    fn drop(&mut self) {
        let _ = std::process::Command::new("umount")
            .arg(self.0.join("at"))
            .status();
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// An app of one VM is copied, and the copy goes when its time is over. Where the
/// disk can't make clones, nothing of it is left.
#[tokio::test]
async fn an_apps_copy_comes_and_goes() {
    let plain = std::env::temp_dir().join(format!("nl-vm-no-copies-{}", std::process::id()));
    std::fs::create_dir_all(&plain).unwrap();
    let xfs = Xfs::new();
    let clones = xfs.as_ref().map(|xfs| xfs.0.join("at"));
    for (dir, can) in [(Some(&plain), false), (clones.as_ref(), true)] {
        let Some(dir) = dir else { continue };
        copied(dir, can).await;
    }
    let _ = std::fs::remove_dir_all(&plain);
}

async fn copied(dir: &std::path::Path, can: bool) {
    let store = Arc::new(Mutex::new(Store::open(dir, 7 << 30).unwrap()));
    let volumes = VolumePlugin::new(StoreVolumes(store.clone()), "a".to_owned());
    let host = Vms {
        store: Some(store.clone()),
        ..Vms::default()
    };
    let vms = VmPlugin::new(host, machine());
    let mut c = Cluster::default();
    c.has(&vms).await;
    c.has(&volumes).await;
    let network = |c: &mut Cluster, name: &str, vlan: u16, copy: Value| {
        let mut network = json!({"format": 1, "vlan": vlan});
        if copy.is_string() {
            network["copy"] = copy;
        }
        let payload = network.to_string();
        let key = format!("network/{name}");
        c.read(NETWORKS, &key, payload.as_bytes(), None).unwrap();
    };
    network(&mut c, "shop-net", 120, Value::Null);
    network(&mut c, "office", 0, Value::Null);
    let db = json!({"vcpus": 1, "memory_mib": 512,
        "disks": [{"size_gib": 1, "boot": true}, {"size_gib": 1}],
        "nics": [{"network": "shop-net"}, {"network": "office"}],
        "cloud_init": {"user": "ops"}});
    c.asked("vm/create", "shop-db", db);
    c.driver(&volumes).await;
    c.driver(&vms).await;
    let was = vms.host.spec("shop-db").unwrap();
    c.answers.clear();

    let ask = json!({"ends": 5_000, "networks": {"shop-net": "try-net"},
        "vms": {"try-db": {"of": "shop-db"}}});
    c.asked("vm/copy", "try", ask);
    assert_eq!(c.answers.pop().unwrap()["outcome"], "copying");
    network(&mut c, "try-net", 4097, json!("try"));
    c.driver(&vms).await;
    let answer = c.answers.pop().unwrap();
    if can {
        assert_eq!(
            (&answer["outcome"], &answer["still_ms"]),
            (&json!("copied"), &json!(12))
        );
        c.driver(&volumes).await;
        c.driver(&vms).await;
        let now = vms.host.spec("try-db").unwrap();
        assert_eq!(now.nics.len(), 2);
        assert_eq!((now.nics[0].vlan, now.nics[1].vlan), (Some(4097), None));
        for (now, was) in now.nics.iter().zip(&was.nics) {
            assert_eq!(now.mac, was.mac);
        }
        let serials =
            |s: &VmSpec| -> Vec<String> { s.disks.iter().map(|d| d.serial.clone()).collect() };
        assert_eq!(serials(&now), serials(&was));
        let told = |s: &VmSpec| {
            let seed = s.cloud_init.as_ref().unwrap();
            seed.meta_data(&s.id)
        };
        assert_eq!(told(&now), told(&was));
        // Its time is over: storage-local ends it by itself, and the VM goes.
        assert_eq!(store.lock().unwrap().facts().unwrap().volumes, 6);
        store.lock().unwrap().look(5_000).unwrap();
        c.driver(&volumes).await;
        c.driver(&vms).await;
        assert_eq!(vms.host.spec("try-db"), None);
    } else {
        assert_eq!(
            (&answer["outcome"], &answer["word"]),
            (&json!("refused"), &json!("given_up"))
        );
        c.driver(&vms).await;
    }
    assert_eq!(
        vms.host.see_copy("vm-qemu.copy.c9.a"),
        copy::Seen::default()
    );
    assert!(vms.host.copies.lock().unwrap().is_empty());
    c.driver(&volumes).await;
    assert_eq!(c.controller.placement().counts(), [1, 3, 1, 2]);
    assert_eq!(store.lock().unwrap().facts().unwrap().volumes, 3);
    assert_eq!(c.answers, Vec::<Value>::new());
    assert_eq!(vms.host.spec("shop-db"), Some(was));
}
