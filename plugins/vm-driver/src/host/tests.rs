#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

use super::*;

#[test]
fn keys_from_a_host_entry() {
    let set = desired::Desired::Set {
        version: 4,
        value: br#"{"format":1,"vms":["vm-b","vm-a"]}"#.to_vec(),
    };
    let keys: Vec<String> = placed_keys(&set).unwrap().into_iter().collect();
    assert_eq!(keys, ["vm-qemu.vm.vm-a", "vm-qemu.vm.vm-b"]);
    assert!(placed_keys(&desired::Desired::Deleted).unwrap().is_empty());
    let bad = desired::Desired::Set {
        version: 5,
        value: b"{}".to_vec(),
    };
    assert!(placed_keys(&bad).is_err());
    assert_eq!(host_claim_key("node-3"), "node-3.vm-qemu");
}

use std::sync::Mutex as StdMutex;

use felixd_driver::actions::{Intent, Verdict};
use nl_vm_qemu::{VmId, VmSpec};

use crate::plugin::Seen;

const KEY: &str = "vm-qemu.vm.web-1";

/// One VM's host side: running, or gone.
struct MoveHost {
    qemu: StdMutex<Qemu>,
    disks_open: StdMutex<Option<u64>>,
    calls: StdMutex<Vec<String>>,
    /// Whether a drain stops the VM, or fails.
    drains: StdMutex<bool>,
}

impl MoveHost {
    fn running() -> Self {
        Self {
            qemu: StdMutex::new(Qemu::Running { version: 3 }),
            disks_open: StdMutex::new(Some(3)),
            calls: StdMutex::new(Vec::new()),
            drains: StdMutex::new(true),
        }
    }
    fn gone(&self) {
        *self.qemu.lock().unwrap() = Qemu::Absent;
        *self.disks_open.lock().unwrap() = None;
    }
    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

impl Hypervisor for MoveHost {
    async fn see(&self, _: &VmId) -> Result<Seen> {
        Ok(Seen {
            qemu: *self.qemu.lock().unwrap(),
            crashes: 0,
            disks_open: *self.disks_open.lock().unwrap(),
            spec: None,
            now: 0,
        })
    }
    async fn running(&self) -> Result<Vec<VmId>> {
        Ok(Vec::new())
    }
    async fn open_disks(&self, _: &VmSpec, _: u64, _: u64, _: &ActionKey) -> Result<Verdict> {
        Ok(Verdict::Done)
    }
    async fn start(&self, _: &VmSpec, _: u64, _: u64, _: &ActionKey) -> Result<Verdict> {
        Ok(Verdict::Done)
    }
    async fn power_down(&self, _: &VmId, _: &ActionKey) -> Result<Verdict> {
        Ok(Verdict::Done)
    }
    async fn kill(&self, _: &VmId, _: &ActionKey) -> Result<Verdict> {
        Ok(Verdict::Done)
    }
    async fn drain(&self, _: &VmId, epoch: u64, key: &ActionKey) -> Result<Verdict> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("drain e{epoch} {key}"));
        if !*self.drains.lock().unwrap() {
            return Ok(Verdict::Failed);
        }
        self.gone();
        Ok(Verdict::Done)
    }
    async fn probe(&self, _: &VmId, _: &Intent, _: &ActionKey) -> Result<Verdict> {
        Ok(Verdict::Unknown)
    }
}

/// Claims in memory, and a loop that stops the VM when it is not placed.
struct FakeVms {
    host: Arc<VmPlugin<Arc<MoveHost>>>,
    lease: StdMutex<Option<Lease>>,
    /// Loops that fail before one runs.
    failures: StdMutex<u32>,
    runs: StdMutex<u32>,
}

impl Hypervisor for Arc<MoveHost> {
    async fn see(&self, vm: &VmId) -> Result<Seen> {
        self.as_ref().see(vm).await
    }
    async fn running(&self) -> Result<Vec<VmId>> {
        self.as_ref().running().await
    }
    async fn open_disks(&self, spec: &VmSpec, v: u64, e: u64, k: &ActionKey) -> Result<Verdict> {
        self.as_ref().open_disks(spec, v, e, k).await
    }
    async fn start(&self, spec: &VmSpec, v: u64, e: u64, k: &ActionKey) -> Result<Verdict> {
        self.as_ref().start(spec, v, e, k).await
    }
    async fn power_down(&self, vm: &VmId, k: &ActionKey) -> Result<Verdict> {
        self.as_ref().power_down(vm, k).await
    }
    async fn kill(&self, vm: &VmId, k: &ActionKey) -> Result<Verdict> {
        self.as_ref().kill(vm, k).await
    }
    async fn drain(&self, vm: &VmId, e: u64, k: &ActionKey) -> Result<Verdict> {
        self.as_ref().drain(vm, e, k).await
    }
    async fn probe(&self, vm: &VmId, i: &Intent, k: &ActionKey) -> Result<Verdict> {
        self.as_ref().probe(vm, i, k).await
    }
}

impl Vms for FakeVms {
    type Held = u64;

    async fn claim(&self, _: &str) -> Result<Option<u64>> {
        let mut lease = self.lease.lock().unwrap();
        if lease.is_some() {
            return Ok(None);
        }
        *lease = Some(Lease::held("node-1/driver-2", 4));
        Ok(Some(4))
    }

    async fn holder(&self, _: &str) -> Result<Option<Lease>> {
        Ok(self.lease.lock().unwrap().clone())
    }

    async fn run_held(
        &self,
        _: u64,
        mut placed: watch::Receiver<bool>,
        mut stop: watch::Receiver<bool>,
    ) -> Result<bool> {
        *self.runs.lock().unwrap() += 1;
        {
            let mut failures = self.failures.lock().unwrap();
            if *failures > 0 {
                *failures -= 1;
                // A loop that failed keeps its claim until it lapses; here
                // it lapses at once.
                *self.lease.lock().unwrap() = None;
                anyhow::bail!("Felix out of reach");
            }
        }
        loop {
            if *stop.borrow_and_update() {
                return Ok(false);
            }
            if !*placed.borrow_and_update() {
                self.host
                    .host
                    .calls
                    .lock()
                    .unwrap()
                    .push("power-down".into());
                self.host.host.gone();
                *self.lease.lock().unwrap() = None;
                return Ok(true);
            }
            tokio::select! {
                Ok(()) = placed.changed() => {}
                Ok(()) = stop.changed() => {}
            }
        }
    }
}

fn fake(lease: Option<Lease>, failures: u32) -> (Arc<FakeVms>, Arc<MoveHost>) {
    let host = Arc::new(MoveHost::running());
    let vms = Arc::new(FakeVms {
        host: Arc::new(VmPlugin::new(host.clone())),
        lease: StdMutex::new(lease),
        failures: StdMutex::new(failures),
        runs: StdMutex::new(0),
    });
    (vms, host)
}

async fn task(
    vms: &Arc<FakeVms>,
    placed: bool,
) -> (watch::Sender<bool>, tokio::task::JoinHandle<String>) {
    let (placed_tx, placed_rx) = watch::channel(placed);
    // Never stopped: a dropped sender leaves `stop` false.
    let (_, stop_rx) = watch::channel(false);
    let handle = tokio::spawn(vm_task(
        vms.clone(),
        vms.host.clone(),
        "node-1".to_owned(),
        KEY.to_owned(),
        placed_rx,
        stop_rx,
    ));
    (placed_tx, handle)
}

#[tokio::test(start_paused = true)]
async fn a_vm_taken_off_while_the_driver_was_down_is_stopped() {
    // Restarted: the list no longer has the VM, but it runs here.
    let mut roster = Roster::default();
    assert!(roster.list(BTreeSet::new()).is_empty());
    let orders = roster.running([KEY.to_owned()]);
    assert_eq!(orders, [(KEY.to_owned(), false)]);
    let (vms, host) = fake(None, 0);
    let (_placed, handle) = task(&vms, false).await;
    assert_eq!(handle.await.unwrap(), KEY);
    assert_eq!(host.calls(), ["power-down"]);
    assert_eq!(*host.qemu.lock().unwrap(), Qemu::Absent);
}

#[tokio::test(start_paused = true)]
async fn a_failed_loop_is_tried_again_until_the_vm_is_stopped() {
    let (vms, host) = fake(None, 2);
    let (_placed, handle) = task(&vms, false).await;
    assert_eq!(handle.await.unwrap(), KEY);
    assert_eq!(*vms.runs.lock().unwrap(), 3);
    assert_eq!(host.calls(), ["power-down"]);
}

#[tokio::test(start_paused = true)]
async fn a_vm_another_driver_claimed_is_drained_without_the_claim() {
    // Cut off: the claim went to the VM's new host, at a higher epoch.
    let (vms, host) = fake(Some(Lease::held("node-2/driver-1", 9)), 0);
    let (_placed, handle) = task(&vms, false).await;
    assert_eq!(handle.await.unwrap(), KEY);
    assert_eq!(
        host.calls(),
        [format!("drain e9 {KEY}/0/drain/{UNCLAIMED}")]
    );
    assert_eq!(*vms.runs.lock().unwrap(), 0);
}

#[tokio::test(start_paused = true)]
async fn still_listed_here_but_claimed_elsewhere_is_drained_and_waits() {
    let (vms, host) = fake(Some(Lease::held("node-2/driver-1", 9)), 0);
    let (placed, handle) = task(&vms, true).await;
    tokio::time::sleep(RECLAIM * 3).await;
    assert_eq!(
        host.calls().len(),
        1,
        "drained once, then nothing runs here"
    );
    assert!(!handle.is_finished());
    // Taken off the list: nothing here, so the task ends.
    placed.send(false).unwrap();
    assert_eq!(handle.await.unwrap(), KEY);
}

#[tokio::test(start_paused = true)]
async fn a_fenced_vm_is_drained_whatever_the_claim() {
    let (vms, host) = fake(None, 0);
    *host.qemu.lock().unwrap() = Qemu::Fenced;
    let (_placed, handle) = task(&vms, false).await;
    assert_eq!(handle.await.unwrap(), KEY);
    assert_eq!(
        host.calls(),
        [format!("drain e0 {KEY}/0/drain/{UNCLAIMED}")]
    );
    assert_eq!(*vms.runs.lock().unwrap(), 0);
}

#[tokio::test(start_paused = true)]
async fn its_own_lapsing_claim_is_waited_out_not_drained() {
    // Its own, or one an earlier run of the driver on this host left.
    for owner in ["node-1/driver-2", "node-1/driver-1"] {
        let (vms, host) = fake(Some(Lease::held(owner, 4)), 0);
        let (_placed, handle) = task(&vms, false).await;
        tokio::time::sleep(RECLAIM * 2).await;
        assert!(host.calls().is_empty(), "{owner}");
        // The lease lapses: claimed, stopped, released.
        *vms.lease.lock().unwrap() = None;
        assert_eq!(handle.await.unwrap(), KEY);
        assert_eq!(host.calls(), ["power-down"]);
    }
}

#[tokio::test(start_paused = true)]
async fn a_driver_that_restarts_leaves_its_running_vms_alone() {
    // Listed, running, and the lease the last run held has not lapsed.
    let (vms, host) = fake(Some(Lease::held("node-1/driver-1", 4)), 0);
    let (_placed, handle) = task(&vms, true).await;
    tokio::time::sleep(RECLAIM * 2).await;
    *vms.lease.lock().unwrap() = None;
    tokio::time::sleep(RECLAIM * 2).await;
    assert_eq!(*vms.runs.lock().unwrap(), 1);
    assert!(host.calls().is_empty());
    assert_eq!(*host.qemu.lock().unwrap(), Qemu::Running { version: 3 });
    assert!(!handle.is_finished());
}

#[test]
fn only_a_claim_with_an_epoch_on_another_host_says_what_runs_here_is_stale() {
    assert!(held_elsewhere(&Lease::held("node-2/driver-1", 9), "node-1"));
    // Still being made.
    assert!(!held_elsewhere(&Lease::claim("node-2/driver-1"), "node-1"));
    assert!(!held_elsewhere(
        &Lease::held("node-1/driver-1", 9),
        "node-1"
    ));
    // A host's name that starts with this one's is another host.
    assert!(held_elsewhere(
        &Lease::held("node-12/driver-1", 9),
        "node-1"
    ));
}

#[tokio::test(start_paused = true)]
async fn a_drain_that_does_nothing_is_tried_again_after_a_while() {
    let (vms, host) = fake(Some(Lease::held("node-2/driver-1", 9)), 0);
    *host.drains.lock().unwrap() = false;
    let (_placed, _handle) = task(&vms, false).await;
    tokio::time::sleep(RECLAIM * 3 + RECLAIM / 2).await;
    assert_eq!(host.calls().len(), 4);
}

#[test]
fn a_vm_listed_again_while_its_task_ends_gets_a_new_task() {
    let mut roster = Roster::default();
    let a: BTreeSet<String> = [KEY.to_owned()].into();
    assert_eq!(roster.list(a.clone()), [(KEY.to_owned(), true)]);
    let placed = roster.started(KEY, true);
    // Taken off: the task is told.
    assert!(roster.list(BTreeSet::new()).is_empty());
    assert!(!*placed.borrow());
    // Listed again before it ended: the same task is told, no second one.
    assert!(roster.list(a).is_empty());
    assert!(*placed.borrow());
    // It ended anyway (it had released already): a new one starts.
    assert_eq!(roster.ended(KEY), Some((KEY.to_owned(), true)));
    // Not listed when it ends: none.
    let _ = roster.started(KEY, true);
    let _ = roster.list(BTreeSet::new());
    assert_eq!(roster.ended(KEY), None);
    assert!(roster.is_empty());
}

#[test]
fn running_vms_with_a_task_or_listed_get_none() {
    let mut roster = Roster::default();
    let _ = roster.list([KEY.to_owned()].into());
    let _ = roster.started("vm-qemu.vm.db", false);
    let orders = roster.running([KEY, "vm-qemu.vm.db", "vm-qemu.vm.old"].map(String::from));
    assert_eq!(orders, [("vm-qemu.vm.old".to_owned(), false)]);
}

#[test]
fn what_runs_here() {
    let seen = |qemu, disks_open| Seen {
        qemu,
        crashes: 0,
        disks_open,
        spec: None,
        now: 0,
    };
    assert!(!runs_here(&seen(Qemu::Absent, None)));
    assert!(!runs_here(&seen(Qemu::Exited { at: 1, asked: true }, None)));
    assert!(runs_here(&seen(
        Qemu::Exited { at: 1, asked: true },
        Some(2)
    )));
    assert!(runs_here(&seen(Qemu::Fenced, None)));
    assert!(runs_here(&seen(Qemu::Running { version: 1 }, None)));
}

fn keys(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| format!("vm-qemu.vm.{n}")).collect()
}

#[test]
fn a_vm_off_the_list_is_stopped_only_once_a_second_read_leaves_it_off() {
    // #478: web-1 ran here; a list that lags behind leaves it off.
    let mut stops = Stops::default();
    let list = keys(&["db"]);
    let here: Vec<String> = keys(&["web-1"]).into_iter().collect();
    let doubtful = stops.doubtful(&list, &keys(&[]), &here);
    assert_eq!(doubtful, keys(&["web-1"]));
    // No second read yet, or one that found the list older or gone: it
    // counts as listed and runs on.
    assert_eq!(
        stops.follow(&list, doubtful.clone(), None),
        keys(&["db", "web-1"])
    );
    // A second read that names it (placed here again): runs on.
    let again = keys(&["db", "web-1"]);
    assert_eq!(
        stops.follow(&list, doubtful.clone(), Some(&again)),
        keys(&["db", "web-1"])
    );
    // One that leaves it off too: stopped, and not asked about again.
    assert_eq!(stops.follow(&list, doubtful, Some(&list)), keys(&["db"]));
    assert!(stops.doubtful(&list, &keys(&[]), &here).is_empty());
    // Listed again later: forgotten, and asked about afresh if it goes off.
    let _ = stops.follow(&keys(&["db", "web-1"]), BTreeSet::new(), None);
    assert_eq!(stops.doubtful(&list, &keys(&[]), &here), keys(&["web-1"]));
    // Its task ended: the same.
    let _ = stops.follow(&list, keys(&["web-1"]), Some(&list));
    stops.ended("vm-qemu.vm.web-1");
    assert_eq!(stops.doubtful(&list, &keys(&[]), &here), keys(&["web-1"]));
}

#[test]
fn a_vm_taken_off_the_list_is_doubtful_too() {
    let stops = Stops::default();
    let listed = keys(&["db", "web-1"]);
    assert_eq!(
        stops.doubtful(&keys(&["db"]), &listed, &[]),
        keys(&["web-1"])
    );
}

#[test]
fn the_list_version_is_kept_and_only_raised() {
    let dir = std::env::temp_dir().join(format!("nl-vm-floor-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("host-list");
    assert_eq!(read_floor(&path).unwrap(), 0);
    raise_floor(&path, 7).unwrap();
    raise_floor(&path, 5).unwrap();
    assert_eq!(read_floor(&path).unwrap(), 7);
    std::fs::write(&path, "seven").unwrap();
    assert!(read_floor(&path).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

struct Lagging(StdMutex<Option<(u64, Vec<u8>)>>);

impl desired::Source for Lagging {
    async fn get(&self, _: &str) -> Result<Option<(u64, Vec<u8>)>> {
        Ok(self.0.lock().unwrap().clone())
    }
}

#[tokio::test]
async fn a_second_read_counts_only_at_no_lower_version() {
    let source = Lagging(StdMutex::new(Some((
        4,
        br#"{"format":1,"vms":["db"]}"#.to_vec(),
    ))));
    assert_eq!(read_again(&source, "k", 5, false).await, None);
    assert_eq!(
        read_again(&source, "k", 4, false).await,
        Some(keys(&["db"]))
    );
    *source.0.lock().unwrap() = None;
    assert_eq!(read_again(&source, "k", 4, false).await, None);
    assert_eq!(read_again(&source, "k", 4, true).await, Some(keys(&[])));
}
