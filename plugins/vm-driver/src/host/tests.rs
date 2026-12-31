#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

use std::sync::Arc;

use felixd_core::lease::Lease;
use felixd_driver::desired;
use tokio::sync::watch;

use nl_driver_host::Roster;

use super::*;
use crate::plugin::tests::machine;

mod controller;

#[test]
fn keys_from_a_host_entry() {
    let set = desired::Desired::Set {
        version: 4,
        value: br#"{"format":1,"vms":["vm-b","vm-a"]}"#.to_vec(),
    };
    let plugin = VmPlugin::new(Arc::new(MoveHost::running()), machine());
    let keys: Vec<String> = placed_keys(&plugin, &set).unwrap().into_iter().collect();
    assert_eq!(keys, ["vm-qemu.vm.vm-a", "vm-qemu.vm.vm-b"]);
    let copy = |name: &str| {
        let value = format!(r#"{{"format":1,"vms":["vm-a"],"copies":["{name}"]}}"#);
        let value = value.into_bytes();
        placed_keys(&plugin, &desired::Desired::Set { version: 4, value })
    };
    let keys: Vec<String> = copy("try.node-3").unwrap().into_iter().collect();
    assert_eq!(keys, ["vm-qemu.copy.try.node-3", "vm-qemu.vm.vm-a"]);
    assert!(copy("try/node-3").is_err());
    assert!(
        placed_keys(&plugin, &desired::Desired::Deleted { version: None })
            .unwrap()
            .is_empty()
    );
    let bad = desired::Desired::Set {
        version: 5,
        value: b"{}".to_vec(),
    };
    assert!(placed_keys(&plugin, &bad).is_err());
    assert_eq!(host_claim_key("node-3", plugin.name()), "node-3.vm-qemu");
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
            restarted: None,
            qemu: *self.qemu.lock().unwrap(),
            crashes: 0,
            disks_open: *self.disks_open.lock().unwrap(),
            spec: None,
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

impl Resources for FakeVms {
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
        host: Arc::new(VmPlugin::new(host.clone(), machine())),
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
    let handle = tokio::spawn(resource_task(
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

#[tokio::test(start_paused = true)]
async fn a_drain_that_does_nothing_is_tried_again_after_a_while() {
    let (vms, host) = fake(Some(Lease::held("node-2/driver-1", 9)), 0);
    *host.drains.lock().unwrap() = false;
    let (_placed, _handle) = task(&vms, false).await;
    tokio::time::sleep(RECLAIM * 3 + RECLAIM / 2).await;
    assert_eq!(host.calls().len(), 4);
}

#[test]
fn what_runs_here() {
    let seen = |qemu, disks_open| Seen {
        restarted: None,
        qemu,
        crashes: 0,
        disks_open,
        spec: None,
        stands: false,
        by_guest: false,
        full: false,
        attach_refused: None,
        last_exit: None,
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
