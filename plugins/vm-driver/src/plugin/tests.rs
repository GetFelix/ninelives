#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::sync::{Arc, Mutex as StdMutex};

use felix_client::ConditionalWrite;
use felixd_driver::actions::{ActionLog, Log, Record};
use felixd_driver::claim::Claim as FClaim;
use felixd_driver::observed::{Entry, Events, Observed, Reporter};
use felixd_driver::reconcile::{Resource, Round};
use tokio::sync::{Mutex, watch};

use super::*;

const VM: &str = "vm-qemu.vm.vm-1";

pub(crate) fn machine() -> Machine {
    let labels = ["ssd".to_owned()].into();
    let keep = crate::machine::Keep::default();
    Machine::new(8, "MemTotal: 8388608 kB\n", None, keep, labels).unwrap()
}

fn spec_json(power: &str, vcpus: u16) -> Vec<u8> {
    format!(
        r#"{{"format":1,"power":"{power}","spec":{{"vcpus":{vcpus},"memory_mib":256,"vars":"web-1-vars","disks":[{{"volume":"web-1-boot","serial":"boot","boot":true}}]}}}}"#
    )
    .into_bytes()
}

fn set(version: u64, power: &str) -> Option<desired::Desired> {
    Some(desired::Desired::Set {
        version,
        value: spec_json(power, 1),
    })
}

fn seen(qemu: Qemu) -> Seen {
    Seen {
        qemu,
        crashes: 0,
        disks_open: Some(3),
        spec: None,
        restarted: Some(0),
        stands: false,
        by_guest: false,
        full: false,
        attach_refused: None,
        last_exit: None,
        now: 1_000,
    }
}

#[test]
fn decisions() {
    let held = State::Held;
    let d = |desired: Option<desired::Desired>, q: Qemu, placed: bool| {
        decide(VM, desired.as_ref(), &seen(q), &held, 0, placed).1
    };
    assert_eq!(
        d(set(3, "on"), Qemu::Absent, true),
        Next::Step("start".to_owned())
    );
    assert_eq!(
        d(set(3, "on"), Qemu::Running { version: 3 }, true),
        Next::Settled
    );
    assert_eq!(
        d(set(3, "off"), Qemu::Running { version: 3 }, true),
        Next::Step("power-down".to_owned())
    );
    // Nothing read yet: wait.
    assert_eq!(d(None, Qemu::Running { version: 3 }, true), Next::Wait);
    // Off the index: stopped first, then released.
    assert_eq!(
        d(set(3, "on"), Qemu::Running { version: 3 }, false),
        Next::Step("power-down".to_owned())
    );
    // Its volumes are open here still: closed before the claim goes.
    assert_eq!(
        d(set(3, "on"), Qemu::Absent, false),
        Next::Step("drain".to_owned())
    );
    let closed = Seen {
        disks_open: None,
        ..seen(Qemu::Absent)
    };
    assert_eq!(
        decide(VM, set(3, "on").as_ref(), &closed, &held, 3, false).1,
        Next::Release
    );
    // Deleted while still listed: stopped, but the claim stays.
    assert_eq!(
        d(
            Some(desired::Desired::Deleted { version: None }),
            Qemu::Absent,
            true
        ),
        Next::Wait
    );
    // A timed wait: QEMU stopping since 500, at 1000, grace 120 s.
    assert_eq!(
        d(set(3, "off"), Qemu::Stopping { since: 500 }, true),
        Next::WaitFor(Duration::from_millis(
            500 + nl_vm_qemu::STOP_GRACE_MS - 1_000
        ))
    );
    // A spec this build refuses: nothing.
    let bad = Some(desired::Desired::Set {
        version: 4,
        value: b"{}".to_vec(),
    });
    assert_eq!(d(bad, Qemu::Running { version: 3 }, true), Next::Wait);
    // Not a VM's key: nothing.
    assert_eq!(
        decide(
            "storage-local.volume.d0",
            set(3, "on").as_ref(),
            &seen(Qemu::Absent),
            &held,
            0,
            true
        )
        .1,
        Next::Wait
    );
    // In doubt: nothing, even with the VM wanted off.
    assert_eq!(
        decide(
            VM,
            set(3, "off").as_ref(),
            &seen(Qemu::Running { version: 3 }),
            &State::InDoubt,
            0,
            true
        )
        .1,
        Next::Wait
    );
}

/// F5: a newer entry never restarts a running VM, whether it changes the
/// machine (more vCPUs here), only its seed, or the host can't say what its
/// QEMU runs (#476). The entry's version counts as acted on, and its spec is
/// what the VM's next start takes.
#[test]
fn a_newer_entry_waits_for_the_next_start() {
    let entry = |version, vcpus| desired::Desired::Set {
        version,
        value: spec_json("on", vcpus),
    };
    let running = |vcpus| {
        let id = vm(VM).unwrap();
        Seen {
            spec: Some(
                wire::vm_desired(&id, 3, &spec_json("on", vcpus))
                    .unwrap()
                    .spec,
            ),
            ..seen(Qemu::Running { version: 3 })
        }
    };
    let d = |entry: &desired::Desired, seen: &Seen| {
        decide(VM, Some(entry), seen, &State::Held, 3, true).1
    };
    assert_eq!(d(&entry(4, 1), &running(1)), Next::Settled);
    assert_eq!(d(&entry(4, 2), &running(1)), Next::Settled);
    let unknown = seen(Qemu::Running { version: 3 });
    assert_eq!(d(&entry(4, 1), &unknown), Next::Settled);
    assert_eq!(d(&entry(3, 1), &unknown), Next::Settled);
    let mut seeded = running(1);
    seeded.spec.as_mut().unwrap().cloud_init = Some(nl_vm_qemu::CloudInit {
        user: "ops".to_owned(),
        ssh_keys: vec![],
        host_name: "a".to_owned(),
        instance: None,
        networks: vec![],
    });
    assert_eq!(d(&entry(4, 1), &seeded), Next::Settled);
    // Volumes open for an older version are asked for again.
    assert_eq!(
        d(&entry(4, 1), &seen(Qemu::Absent)),
        Next::Step("open-disks".to_owned())
    );
    // Off and stopped is as wanted too.
    assert_eq!(
        d(&set(4, "off").unwrap(), &seen(Qemu::Absent)),
        Next::Settled
    );
}

/// volumes-and-networks.md, "Attaching while a VM runs": an entry that only
/// adds a data disk is given to the running VM, once; one QEMU could not take
/// waits for the next start, as any other change does.
#[test]
fn an_added_disk_is_given_to_the_running_vm() {
    let boot = r#"{"volume":"web-1-boot","serial":"boot","boot":true}"#;
    let data = r#"{"volume":"web-1-data","serial":"data"}"#;
    let entry = |version, disks: &[&str]| {
        desired::Desired::Set {
        version,
        value: format!(
            r#"{{"format":1,"power":"on","spec":{{"vcpus":1,"memory_mib":256,"vars":"web-1-vars","disks":[{}]}}}}"#,
            disks.join(",")
        )
        .into_bytes(),
    }
    };
    let id = vm(VM).unwrap();
    let boot_only = format!(
        r#"{{"format":1,"power":"on","spec":{{"vcpus":1,"memory_mib":256,"vars":"web-1-vars","disks":[{boot}]}}}}"#
    );
    let running = Seen {
        spec: Some(wire::vm_desired(&id, 3, boot_only.as_bytes()).unwrap().spec),
        ..seen(Qemu::Running { version: 3 })
    };
    let d = |entry: &desired::Desired, seen: &Seen| {
        decide(VM, Some(entry), seen, &State::Held, 3, true).1
    };
    assert_eq!(
        d(&entry(4, &[boot, data]), &running),
        Next::Step("attach".to_owned())
    );
    // One put before another, or on a bus with no hot-plug, waits.
    assert_eq!(d(&entry(4, &[data, boot]), &running), Next::Settled);
    let scsi = r#"{"volume":"web-1-data","serial":"data","bus":"scsi"}"#;
    assert_eq!(d(&entry(4, &[boot, scsi]), &running), Next::Settled);
    // Refused for this version: not asked again, but a newer one is.
    let refused = Seen {
        attach_refused: Some(4),
        ..running.clone()
    };
    assert_eq!(d(&entry(4, &[boot, data]), &refused), Next::Settled);
    assert_eq!(
        d(&entry(5, &[boot, data]), &refused),
        Next::Step("attach".to_owned())
    );
}

/// A host whose VM is absent until a start, and records each call.
#[derive(Default)]
struct FakeHost {
    qemu: StdMutex<Option<Qemu>>,
    calls: StdMutex<Vec<String>>,
    /// Its volumes were closed.
    closed: StdMutex<bool>,
    /// Whether an outgoing live migration is active for any VM.
    outgoing_migration: StdMutex<bool>,
}

impl Hypervisor for FakeHost {
    async fn see(&self, _: &VmId) -> Result<Seen> {
        let mut seen = seen(self.qemu.lock().unwrap().unwrap_or(Qemu::Absent));
        if *self.closed.lock().unwrap() {
            seen.disks_open = None;
        }
        Ok(seen)
    }
    async fn running(&self) -> Result<Vec<VmId>> {
        Ok(Vec::new())
    }
    async fn open_disks(&self, spec: &VmSpec, v: u64, e: u64, k: &ActionKey) -> Result<Verdict> {
        self.calls
            .lock()
            .unwrap()
            .push(match &spec.disks[0].source {
                nl_vm_qemu::Source::Volume(volume) => format!("open {volume} v{v} e{e} {k}"),
                nl_vm_qemu::Source::Image { id, .. } => format!("open image {id} v{v} e{e} {k}"),
                nl_vm_qemu::Source::Served { volume, start, .. } => {
                    format!("open {volume} at {start} v{v} e{e} {k}")
                }
            });
        Ok(Verdict::Done)
    }
    async fn start(&self, spec: &VmSpec, v: u64, e: u64, k: &ActionKey) -> Result<Verdict> {
        self.calls.lock().unwrap().push(format!(
            "start {} vcpus {} v{v} e{e} {k}",
            spec.id.as_str(),
            spec.vcpus
        ));
        *self.qemu.lock().unwrap() = Some(Qemu::Running { version: v });
        Ok(Verdict::Done)
    }
    async fn start_incoming_entry(
        &self,
        spec: &VmSpec,
        _entry: &[u8],
        v: u64,
        e: u64,
        k: &ActionKey,
    ) -> Result<Verdict> {
        self.calls.lock().unwrap().push(format!(
            "start-incoming {} vcpus {} v{v} e{e} {k}",
            spec.id.as_str(),
            spec.vcpus
        ));
        *self.qemu.lock().unwrap() = Some(Qemu::Starting {
            since: 1_000,
            version: v,
        });
        Ok(Verdict::Done)
    }
    fn has_active_outgoing_migration(&self, _id: &VmId) -> bool {
        *self.outgoing_migration.lock().unwrap()
    }
    async fn power_down(&self, _: &VmId, k: &ActionKey) -> Result<Verdict> {
        self.calls.lock().unwrap().push(format!("power-down {k}"));
        *self.qemu.lock().unwrap() = Some(Qemu::Exited {
            at: 1_000,
            asked: true,
        });
        Ok(Verdict::Done)
    }
    async fn kill(&self, _: &VmId, k: &ActionKey) -> Result<Verdict> {
        self.calls.lock().unwrap().push(format!("kill {k}"));
        Ok(Verdict::Done)
    }
    async fn drain(&self, _: &VmId, e: u64, k: &ActionKey) -> Result<Verdict> {
        self.calls.lock().unwrap().push(format!("drain e{e} {k}"));
        *self.closed.lock().unwrap() = true;
        Ok(Verdict::Done)
    }
    async fn probe(&self, _: &VmId, i: &Intent, k: &ActionKey) -> Result<Verdict> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("probe {} {k}", i.step));
        Ok(Verdict::Unknown)
    }
}

/// A stream in memory; a clone shares it.
#[derive(Default, Clone)]
struct Stream(Arc<StdMutex<Vec<Vec<u8>>>>);

impl Log for Stream {
    async fn tail(&self) -> Result<u64> {
        Ok(self.0.lock().unwrap().len() as u64)
    }
    async fn read(&self, from: u64, end: u64) -> Result<Vec<(u64, Vec<u8>)>> {
        let r = self.0.lock().unwrap();
        Ok((from..end.min(r.len() as u64))
            .map(|at| (at, r[at as usize].clone()))
            .collect())
    }
    async fn append_if(&self, payload: Vec<u8>, expected: u64) -> Result<ConditionalWrite> {
        let mut r = self.0.lock().unwrap();
        let tail = r.len() as u64;
        if tail != expected {
            return Ok(ConditionalWrite::Refused { tail });
        }
        r.push(payload);
        Ok(ConditionalWrite::Written { offset: tail })
    }
}

/// An entry's value and version.
type Held = Option<(Vec<u8>, u64)>;

/// An observed entry in memory; a clone shares it.
#[derive(Default, Clone)]
struct Cell(Arc<StdMutex<Held>>);

impl Entry for Cell {
    fn key(&self) -> &str {
        VM
    }
    async fn get(&self) -> Result<Option<(Vec<u8>, u64)>> {
        Ok(self.0.lock().unwrap().clone())
    }
    async fn put_if(&self, value: Vec<u8>, read: Option<u64>) -> Result<bool> {
        let mut c = self.0.lock().unwrap();
        if c.as_ref().map(|(_, v)| *v) != read {
            return Ok(false);
        }
        *c = Some((value, read.unwrap_or(0) + 1));
        Ok(true)
    }
}

struct Sink;

impl Events for Sink {
    async fn publish(&self, _: &str, _: Vec<u8>) -> Result<u64> {
        Ok(0)
    }
}

/// The desired cache in memory, as read again before a destructive step.
#[derive(Default, Clone)]
struct Source(Arc<StdMutex<Option<Versioned>>>);

/// A desired entry's version and value.
type Versioned = (u64, Vec<u8>);

impl desired::Source for Source {
    async fn get(&self, _: &str) -> Result<desired::Found> {
        let held = self.0.lock().unwrap().clone();
        Ok(held.map_or(desired::Found::Absent, |(version, value)| {
            desired::Found::Set { version, value }
        }))
    }
}

async fn resource(
    stream: &Stream,
    cell: &Cell,
    source: &Source,
    plugin: &Arc<VmPlugin<FakeHost>>,
    state: &watch::Sender<State>,
) -> Resource<VmPlugin<FakeHost>, Stream, Cell, Sink, Source> {
    let host = FClaim::for_tests("h1.vm-qemu", 1, true);
    let (log, _) = ActionLog::open(stream.clone(), &host, "h1").await.unwrap();
    Resource::new(
        plugin.clone(),
        source.clone(),
        Arc::new(Mutex::new(log)),
        cell.clone(),
        Arc::new(Reporter {
            host: "h1".to_owned(),
            events: Sink,
        }),
        FClaim::for_tests(VM, 7, true),
        state.subscribe(),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn a_vm_starts_reports_and_stops_through_the_loop() {
    let stream = Stream::default();
    let cell = Cell::default();
    let plugin = Arc::new(VmPlugin::new(FakeHost::default(), machine()));
    let state = watch::channel(State::Held).0;
    let source = Source::default();
    *source.0.lock().unwrap() = Some((3, spec_json("on", 2)));
    let mut vm = resource(&stream, &cell, &source, &plugin, &state).await;

    vm.desired = Some(desired::Desired::Set {
        version: 3,
        value: spec_json("on", 2),
    });
    assert_eq!(
        vm.round().await.unwrap(),
        Round::Took {
            step: "start".to_owned(),
            verdict: Verdict::Done
        }
    );
    {
        let calls = plugin.host.calls.lock().unwrap();
        // The spec started is the one decided at version 3, under the
        // claim's epoch and the intent's key.
        assert!(
            calls[0].starts_with(&format!("start vm-1 vcpus 2 v3 e7 {VM}/3/start/")),
            "{calls:?}"
        );
    }
    assert_eq!(vm.round().await.unwrap(), Round::Waited(None));
    let observed = Observed::decode(&cell.0.lock().unwrap().as_ref().unwrap().0).unwrap();
    assert_eq!(observed.acted_on, 3);
    assert_eq!(observed.status["state"], "running");
    assert_eq!(observed.status["version"], 3);

    // Taken off the host's index: powered down, its volumes closed, then
    // finished.
    vm.placed = false;
    assert_eq!(
        vm.round().await.unwrap(),
        Round::Took {
            step: "power-down".to_owned(),
            verdict: Verdict::Done
        }
    );
    assert_eq!(
        vm.round().await.unwrap(),
        Round::Took {
            step: "drain".to_owned(),
            verdict: Verdict::Done
        }
    );
    assert_eq!(vm.round().await.unwrap(), Round::Finished);

    let steps: Vec<String> = stream
        .0
        .lock()
        .unwrap()
        .iter()
        .filter_map(|b| match Record::decode(b).unwrap() {
            Record::Intent(i) => Some(i.step),
            _ => None,
        })
        .collect();
    assert_eq!(steps, ["start", "power-down", "drain"]);
}

#[tokio::test]
async fn in_doubt_nothing_is_taken() {
    let stream = Stream::default();
    let cell = Cell::default();
    let plugin = Arc::new(VmPlugin::new(FakeHost::default(), machine()));
    *plugin.host.qemu.lock().unwrap() = Some(Qemu::Running { version: 3 });
    let state = watch::channel(State::InDoubt).0;
    let mut vm = resource(&stream, &cell, &Source::default(), &plugin, &state).await;
    vm.desired = set(4, "off");
    vm.placed = false;
    assert_eq!(vm.round().await.unwrap(), Round::Waited(None));
    assert!(plugin.host.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_start_or_an_open_needs_the_entry_at_its_version() {
    let plugin = VmPlugin::new(FakeHost::default(), machine());
    let key = Intent {
        resource: VM.to_owned(),
        epoch: 1,
        desired_version: 9,
        step: "start".to_owned(),
    }
    .key(0);
    let at8 = desired::Desired::Set {
        version: 8,
        value: spec_json("on", 1),
    };
    assert!(plugin.act(VM, "start", None, 9, 1, &key).await.is_err());
    assert!(
        plugin
            .act(VM, "start", Some(&at8), 9, 1, &key)
            .await
            .is_err()
    );
    // Opening the disks needs the entry too, for the volumes it names.
    assert!(
        plugin
            .act(VM, "open-disks", None, 9, 1, &key)
            .await
            .is_err()
    );
    assert!(
        plugin
            .act(VM, "open-disks", Some(&at8), 9, 1, &key)
            .await
            .is_err()
    );
    assert!(plugin.act(VM, "reboot", None, 9, 1, &key).await.is_err());
    assert!(plugin.host.calls.lock().unwrap().is_empty());
    let at9 = desired::Desired::Set {
        version: 9,
        value: spec_json("on", 1),
    };
    plugin
        .act(VM, "open-disks", Some(&at9), 9, 1, &key)
        .await
        .unwrap();
    assert_eq!(
        plugin.host.calls.lock().unwrap()[0],
        format!("open web-1-boot v9 e1 {key}")
    );
    assert!(plugin.destructive("power-down") && plugin.destructive("kill"));
    assert!(!plugin.destructive("start") && !plugin.destructive("drain"));
}

#[tokio::test]
async fn a_deleted_entry_stops_the_vm_only_once_read_again() {
    let stream = Stream::default();
    let cell = Cell::default();
    let plugin = Arc::new(VmPlugin::new(FakeHost::default(), machine()));
    *plugin.host.qemu.lock().unwrap() = Some(Qemu::Running { version: 3 });
    let state = watch::channel(State::Held).0;
    // The second read finds the entry still there: a cache behind said it
    // was gone.
    let source = Source::default();
    *source.0.lock().unwrap() = Some((3, spec_json("on", 1)));
    let mut vm = resource(&stream, &cell, &source, &plugin, &state).await;
    vm.desired = Some(desired::Desired::Deleted { version: None });
    assert!(matches!(vm.round().await.unwrap(), Round::Waited(_)));
    assert!(plugin.host.calls.lock().unwrap().is_empty());
}

/// F6: a VM whose guest powered itself off is not started again for the
/// entry it was acted on at, wanted on or not; an entry newer than that
/// (a start, once placement has turned it off) starts it.
#[test]
fn a_guest_off_by_itself_waits_for_a_newer_entry() {
    let off = Seen {
        by_guest: true,
        ..seen(Qemu::Exited {
            at: 900,
            asked: true,
        })
    };
    let d = |entry: Option<desired::Desired>, acted| {
        decide(VM, entry.as_ref(), &off, &State::Held, acted, true).1
    };
    assert_eq!(d(set(3, "on"), 3), Next::Settled);
    assert_eq!(d(set(4, "off"), 3), Next::Settled);
    assert_eq!(d(set(5, "on"), 4), Next::Step("open-disks".to_owned()));
    // A crash, by contrast, is started again after its wait.
    let crashed = seen(Qemu::Exited {
        at: 900,
        asked: false,
    });
    assert_ne!(
        decide(VM, set(3, "on").as_ref(), &crashed, &State::Held, 3, true).1,
        Next::Settled
    );
}

/// A restart asked for in the entry stops the QEMU that runs from an entry with
/// fewer; one whose entry the host doesn't know is left running.
#[test]
fn a_restart_is_a_power_down_first() {
    let held = State::Held;
    let mut value: serde_json::Value = serde_json::from_slice(&spec_json("on", 1)).unwrap();
    value["restarts"] = 1.into();
    let asked = Some(desired::Desired::Set {
        version: 4,
        value: value.to_string().into_bytes(),
    });
    let running = seen(Qemu::Running { version: 3 });
    assert_eq!(
        decide(VM, asked.as_ref(), &running, &held, 3, true).1,
        Next::Step("power-down".to_owned())
    );
    for restarted in [Some(1), None] {
        let seen = Seen {
            restarted,
            ..running.clone()
        };
        assert_eq!(
            decide(VM, asked.as_ref(), &seen, &held, 3, true).1,
            Next::Settled,
            "{restarted:?}"
        );
    }
}

#[tokio::test]
async fn migration_incoming_dispatch_and_source_suppression() {
    let plugin = VmPlugin::new(FakeHost::default(), machine());

    // 1. A VM desired entry carrying a `migration` block dispatches `start_incoming_entry`
    //    so QEMU launches with `-incoming defer`.
    let mut entry: serde_json::Value = serde_json::from_slice(&spec_json("on", 1)).unwrap();
    entry["migration"] = serde_json::json!({
        "from": "node-a",
        "to": "node-b",
        "start": 7,
        "target_addr": "10.0.0.2:7440"
    });
    let desired = desired::Desired::Set {
        version: 3,
        value: entry.to_string().into_bytes(),
    };
    let key = ActionKey {
        resource: VM.to_owned(),
        desired_version: 3,
        step: "start".to_owned(),
        intent: 1,
    };
    assert_eq!(
        plugin
            .act(VM, "start", Some(&desired), 3, 4, &key)
            .await
            .unwrap(),
        Verdict::Done
    );
    let calls = plugin.host.calls.lock().unwrap().clone();
    assert!(
        calls
            .iter()
            .any(|c| c.starts_with("start-incoming vm-1 vcpus 1 v3 e4")),
        "expected start-incoming call, got {calls:?}"
    );

    // 2. While an outgoing live migration is active on the source host, leaving the host's
    //    `vms` list does NOT trigger cold `power-down` (suppresses until handover completes).
    *plugin.host.qemu.lock().unwrap() = Some(Qemu::Running { version: 3 });
    *plugin.host.outgoing_migration.lock().unwrap() = true;
    let current = plugin.see(VM).await.unwrap();
    assert_eq!(
        plugin.next(VM, Some(&desired), &current, &State::Held, 3, false),
        Next::Wait
    );

    // Once outgoing migration finishes (or rolls back), normal unplaced power-down resumes.
    *plugin.host.outgoing_migration.lock().unwrap() = false;
    assert_eq!(
        plugin.next(VM, Some(&desired), &current, &State::Held, 3, false),
        Next::Step("power-down".to_owned())
    );
}
