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
use nl_storage_local::Store;
use nl_storage_local_driver::plugin::{StoreVolumes, VolumePlugin};
use nl_vm_placement::controller::{Controller, DECISIONS, NotTaken, Read, Settings, To, principal};
use nl_vm_placement::pick::{MOST_MS, QUIET_MS};
use serde_json::{Value, json};

use super::*;

const ISSUER: &str = "https://issuer.example";
const INC: &str = "0123456789abcdef0123456789abcdef";

/// One VM at most, that runs as it is told to.
#[derive(Default)]
struct OneVm {
    runs: Mutex<Option<(VmSpec, u64)>>,
    open: Mutex<Option<u64>>,
}

impl Hypervisor for OneVm {
    async fn see(&self, _: &VmId) -> Result<Seen> {
        let runs = self.runs.lock().unwrap().clone();
        Ok(Seen {
            qemu: runs
                .as_ref()
                .map_or(Qemu::Absent, |(_, v)| Qemu::Running { version: *v }),
            crashes: 0,
            disks_open: *self.open.lock().unwrap(),
            spec: runs.map(|(spec, _)| spec),
            stands: false,
            now: 0,
        })
    }
    async fn running(&self) -> Result<Vec<VmId>> {
        Ok(Vec::new())
    }
    async fn open_disks(&self, _: &VmSpec, v: u64, _: u64, _: &ActionKey) -> Result<Verdict> {
        *self.open.lock().unwrap() = Some(v);
        Ok(Verdict::Done)
    }
    async fn start(&self, spec: &VmSpec, v: u64, _: u64, _: &ActionKey) -> Result<Verdict> {
        *self.runs.lock().unwrap() = Some((spec.clone(), v));
        Ok(Verdict::Done)
    }
    async fn power_down(&self, _: &VmId, _: &ActionKey) -> Result<Verdict> {
        *self.runs.lock().unwrap() = None;
        Ok(Verdict::Done)
    }
    async fn kill(&self, _: &VmId, _: &ActionKey) -> Result<Verdict> {
        Ok(Verdict::Failed)
    }
    async fn drain(&self, _: &VmId, _: u64, _: &ActionKey) -> Result<Verdict> {
        *self.open.lock().unwrap() = None;
        Ok(Verdict::Done)
    }
    async fn probe(&self, _: &VmId, _: &Intent, _: &ActionKey) -> Result<Verdict> {
        Ok(Verdict::Unknown)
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

    /// What the driver of `plugin` does until it has nothing more to do, and
    /// says of each resource.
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
                        assert_eq!(act.await.unwrap(), Verdict::Done, "{key} {step}");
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
    assert!(2 * every < QUIET_MS && QUIET_MS < 3 * every);
    assert!(every < MOST_MS && every + MOST_MS < QUIET_MS);
}

#[tokio::test]
async fn a_vm_by_request_runs_and_goes() {
    let dir = std::env::temp_dir().join(format!("nl-vm-controller-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let volumes = VolumePlugin {
        volumes: StoreVolumes(Arc::new(Mutex::new(Store::open(&dir, 8 << 30).unwrap()))),
        host: "a".to_owned(),
    };
    let vms = VmPlugin::new(OneVm::default(), machine());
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
    let runs = vms.host.runs.lock().unwrap().clone().unwrap().0;
    assert_eq!((runs.vcpus, runs.memory_mib), (2, 1024));

    c.asked("vm/delete", "web", json!({"volumes": "delete"}));
    c.driver(&vms).await;
    assert!(vms.host.runs.lock().unwrap().is_none());
    c.driver(&volumes).await;
    assert_eq!(c.answers.pop().unwrap()["outcome"], "deleted");
    assert_eq!(
        volumes.volumes.0.lock().unwrap().facts().unwrap().volumes,
        0
    );
    let _ = std::fs::remove_dir_all(&dir);
}
