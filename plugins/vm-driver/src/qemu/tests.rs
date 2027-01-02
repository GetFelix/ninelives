#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::io::{BufRead as _, BufReader};
use std::sync::Arc;

use nl_vm_qemu::{Addressing, CloudInit, Disk, Mac, Nic, Source};

use super::*;

const GREETING: &str = r#"{"QMP": {"version": {"qemu": {"micro": 2, "minor": 2, "major": 8}, "package": ""}, "capabilities": []}}"#;

/// What the fake QEMU was asked, and its exit.
#[derive(Default)]
pub(super) struct Qemus {
    starts: Mutex<Vec<(u16, Vec<String>, usize)>>,
    exits: Mutex<BTreeMap<u16, oneshot::Sender<Exit>>>,
    powerdowns: Mutex<u32>,
    killed: Mutex<Vec<u16>>,
    busy: Mutex<Vec<u16>>,
    refuse: Mutex<bool>,
    /// The socket ends once the start is sent.
    ends: Mutex<bool>,
    /// The slot the next starts go to, or a new one each.
    slot: Mutex<Option<u16>>,
    /// Kills that leave QEMU running.
    unkillable: Mutex<bool>,
    /// Each start's console socket, as QEMU would hold it.
    consoles: Mutex<Vec<OwnedFd>>,
    /// Each app VM's channel socket, the same way.
    channels: Mutex<Vec<OwnedFd>>,
    /// Every QMP command, by name, in order.
    pub(super) commands: Mutex<Vec<String>>,
    /// Each start's limits, in order.
    limits: Mutex<Vec<Limits>>,
    /// Slots whose cgroup still holds a process with no launcher to say
    /// so: left out of `busy` (#473).
    orphans: Mutex<Vec<u16>>,
    /// Slots emptied before a start, in order.
    resets: Mutex<Vec<u16>>,
    /// Slots out of use until the next boot, and whether a start in one
    /// leaves a QEMU there all the same.
    lost: Mutex<BTreeMap<u16, bool>>,
    /// The slots whose guest stands still, since QMP's `stop`.
    pub(super) paused: Mutex<BTreeSet<u16>>,
    /// How long a `stop` flushes before QEMU answers it.
    pub(super) flush: Mutex<Duration>,
    /// QEMU hangs up in place of its next answers to these commands.
    pub(super) hang_up: Mutex<Vec<String>>,
    /// Slots whose guest a write with no room on the host stopped
    /// (`io-error`), each with how many more `cont`s still find none.
    pub(super) full: Mutex<BTreeMap<u16, u32>>,
    /// Commands QEMU answers with an error.
    pub(super) refused: Mutex<Vec<String>>,
}

#[derive(Clone, Default)]
pub(super) struct FakeLauncher(pub(super) Arc<Qemus>);

impl FakeLauncher {
    fn exit(&self, slot: u16, exit: Exit) {
        self.0.busy.lock().unwrap().retain(|s| *s != slot);
        if let Some(tx) = self.0.exits.lock().unwrap().remove(&slot) {
            let _ = tx.send(exit);
        }
    }
}

/// QEMU's QMP on the listening socket it was passed: one session at a
/// time, as QEMU does.
fn serve_qmp(listener: OwnedFd, qemus: Arc<Qemus>, slot: u16, launcher: FakeLauncher) {
    let listener = UnixListener::from(listener);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let _ = writeln!(stream, "{GREETING}");
            let reader = BufReader::new(stream.try_clone().unwrap());
            for line in reader.lines() {
                let Ok(line) = line else { break };
                let v: serde_json::Value = serde_json::from_str(&line).unwrap();
                let id = v["id"].clone();
                qemus
                    .commands
                    .lock()
                    .unwrap()
                    .push(v["execute"].as_str().unwrap().to_owned());
                let command = v["execute"].as_str().unwrap();
                match command {
                    "stop" => {
                        qemus.paused.lock().unwrap().insert(slot);
                        let flush = *qemus.flush.lock().unwrap();
                        std::thread::sleep(flush);
                    }
                    "cont" if qemus.full.lock().unwrap().contains_key(&slot) => {
                        let mut full = qemus.full.lock().unwrap();
                        let left = full.get_mut(&slot).unwrap();
                        if *left == 0 {
                            full.remove(&slot);
                        } else {
                            *left -= 1;
                        }
                    }
                    "cont" if !qemus.hang_up.lock().unwrap().iter().any(|c| c == "cont") => {
                        qemus.paused.lock().unwrap().remove(&slot);
                    }
                    _ => {}
                }
                {
                    let mut hang_up = qemus.hang_up.lock().unwrap();
                    if let Some(at) = hang_up.iter().position(|c| c == command) {
                        hang_up.remove(at);
                        break;
                    }
                }
                let reply = match command {
                    _ if qemus.refused.lock().unwrap().iter().any(|c| c == command) => {
                        serde_json::json!({"error": {"class": "GenericError", "desc": "no"}, "id": id})
                    }
                    "query-status" => {
                        let paused = qemus.paused.lock().unwrap().contains(&slot);
                        let full = qemus.full.lock().unwrap().contains_key(&slot);
                        let status = match (full, paused) {
                            (true, _) => "io-error",
                            (_, true) => "paused",
                            _ => "running",
                        };
                        let paused = paused || full;
                        serde_json::json!({"return": {"status": status, "running": !paused}, "id": id})
                    }
                    "system_powerdown" => {
                        *qemus.powerdowns.lock().unwrap() += 1;
                        // The guest shuts down a moment later.
                        let l = launcher.clone();
                        std::thread::spawn(move || {
                            std::thread::sleep(std::time::Duration::from_millis(50));
                            l.exit(slot, Exit::Code(0));
                        });
                        serde_json::json!({"return": {}, "id": id})
                    }
                    "query-blockstats" => serde_json::json!({"return": [
                        {"qdev": "/machine/system.flash0", "stats": {"rd_bytes": 4096, "wr_bytes": 0}},
                        {"qdev": "/machine/peripheral-anon/device[0]/virtio-backend",
                         "stats": {"rd_bytes": 1000 + u64::from(slot), "wr_bytes": 200}},
                    ], "id": id}),
                    _ => serde_json::json!({"return": {}, "id": id}),
                };
                if writeln!(stream, "{reply}").is_err() {
                    break;
                }
            }
        }
    });
}

impl Launcher for FakeLauncher {
    async fn start(
        &self,
        args: Vec<String>,
        mut fds: Vec<OwnedFd>,
        limits: Limits,
        note: Note,
        pick: Pick,
    ) -> Result<(u16, oneshot::Receiver<Exit>), PoolError> {
        self.0.limits.lock().unwrap().push(limits);
        let busy = self.0.busy.lock().unwrap().clone();
        let slot = match &pick {
            Pick::Slot(s) if busy.contains(s) => return Err(PoolError::Full),
            Pick::Slot(s) => *s,
            Pick::Any { except } => match *self.0.slot.lock().unwrap() {
                Some(s) => s,
                None => {
                    let first = self.0.starts.lock().unwrap().len() as u16;
                    (first..u16::MAX)
                        .find(|s| !except.contains(s) && !busy.contains(s))
                        .ok_or(PoolError::Full)?
                }
            },
        };
        note(slot).map_err(|e| PoolError::Note(e.to_string()))?;
        if matches!(pick, Pick::Any { .. }) {
            self.0.resets.lock().unwrap().push(slot);
        }
        if *self.0.ends.lock().unwrap() {
            self.0.busy.lock().unwrap().push(slot);
            return Err(PoolError::Closed);
        }
        if let Some(started) = self.0.lost.lock().unwrap().get(&slot) {
            if *started {
                self.0.orphans.lock().unwrap().push(slot);
            }
            return Err(PoolError::Refused(Reason::Lost, 0));
        }
        if *self.0.refuse.lock().unwrap() {
            return Err(PoolError::Refused(crate::pool::Reason::Setup, 13));
        }
        let app = args.iter().any(|a| a.contains("name=ninelives.app.0"));
        if args.windows(2).any(|w| w == ["-incoming", "defer"]) {
            self.0.paused.lock().unwrap().insert(slot);
        }
        self.0.starts.lock().unwrap().push((slot, args, fds.len()));
        let (tx, rx) = oneshot::channel();
        self.0.exits.lock().unwrap().insert(slot, tx);
        self.0.busy.lock().unwrap().push(slot);
        serve_qmp(fds.remove(0), self.0.clone(), slot, self.clone());
        self.0.consoles.lock().unwrap().push(fds.remove(0));
        // After the firmware's variables, for a VM with an app.
        if app {
            self.0.channels.lock().unwrap().push(fds.remove(1));
        }
        Ok((slot, rx))
    }
    async fn busy(&self) -> Result<Vec<u16>, PoolError> {
        Ok(self.0.busy.lock().unwrap().clone())
    }
    async fn adopt(&self, slot: u16) -> Result<oneshot::Receiver<Exit>, PoolError> {
        let (tx, rx) = oneshot::channel();
        self.0.exits.lock().unwrap().insert(slot, tx);
        Ok(rx)
    }
    fn kill(&self, slot: u16) -> Result<()> {
        self.0.killed.lock().unwrap().push(slot);
        if *self.0.unkillable.lock().unwrap() {
            return Ok(());
        }
        self.0.orphans.lock().unwrap().retain(|s| *s != slot);
        self.exit(slot, Exit::Signal(9));
        Ok(())
    }
    fn slots(&self) -> u16 {
        16
    }
    fn populated(&self, slot: u16) -> Result<bool> {
        Ok(self.0.busy.lock().unwrap().contains(&slot)
            || self.0.orphans.lock().unwrap().contains(&slot))
    }
}

#[derive(Default)]
pub(super) struct FakeVolumes {
    open: Mutex<BTreeMap<String, u64>>,
    /// The highest epoch seen: lower ones are refused, as storage-local
    /// refuses them.
    fence: Mutex<u64>,
    /// What was asked for copies, in order: `ready` or `clone`, and the VM with
    /// its epoch.
    pub(super) copied: Mutex<Vec<String>>,
    /// What is refused of that, and why.
    pub(super) no: Mutex<Option<(String, Refusal)>>,
    /// Called at each clone.
    pub(super) at_clone: Mutex<Option<Box<dyn Fn() + Send>>>,
    /// The VMs that have to stand still for want of room.
    pub(super) low: Mutex<Vec<VmId>>,
    /// The exact `(source, snapshot)` volume pairs sent in each `snapshot()` call.
    pub(super) snap_pairs: Mutex<Vec<Vec<(String, String)>>>,
}

fn null() -> OwnedFd {
    std::fs::File::open("/dev/null").unwrap().into()
}

impl FakeVolumes {
    fn copy(&self, what: &str, part: &Clones) -> Option<Refusal> {
        let asked = format!("{what} {}@{}", part.vm, part.epoch);
        let no = self.no.lock().unwrap().clone();
        self.copied.lock().unwrap().push(asked.clone());
        no.filter(|(of, _)| asked.starts_with(of))
            .map(|(_, why)| why)
    }
    fn check(&self, epoch: u64) -> Result<()> {
        let mut fence = self.fence.lock().unwrap();
        if epoch < *fence {
            return Err(anyhow::Error::new(Fenced));
        }
        *fence = epoch;
        Ok(())
    }
}

impl Volumes for FakeVolumes {
    async fn open(&self, spec: &VmSpec, v: u64, e: u64, _: &ActionKey) -> Result<Verdict> {
        self.check(e)?;
        self.open
            .lock()
            .unwrap()
            .insert(spec.id.as_str().to_owned(), v);
        Ok(Verdict::Done)
    }
    async fn opened(&self, vm: &VmId) -> Result<Option<u64>> {
        Ok(self.open.lock().unwrap().get(vm.as_str()).copied())
    }
    async fn disk(&self, _: &VmId, _: &nl_vm_qemu::Disk, _: u64, e: u64) -> Result<OwnedFd> {
        self.check(e)?;
        Ok(null())
    }
    async fn fds(&self, spec: &VmSpec, _: u64, e: u64) -> Result<(Option<OwnedFd>, Vec<OwnedFd>)> {
        self.check(e)?;
        let vars = spec.firmware.vars().map(|_| null());
        Ok((vars, spec.disks.iter().map(|_| null()).collect()))
    }
    async fn close(&self, vm: &VmId, e: u64, _: &ActionKey) -> Result<Verdict> {
        if let Err(refused) = self.check(e) {
            // A newer holder's now: storage-local took them from this one.
            self.open.lock().unwrap().remove(vm.as_str());
            return Err(refused);
        }
        self.open.lock().unwrap().remove(vm.as_str());
        Ok(Verdict::Done)
    }
    async fn epoch(&self, vm: &VmId) -> Result<u64> {
        let open = self.open.lock().unwrap().contains_key(vm.as_str());
        Ok(if open { *self.fence.lock().unwrap() } else { 0 })
    }
    async fn ready(&self, part: &Clones) -> Result<Option<Refusal>> {
        Ok(self.copy("ready", part))
    }
    async fn clone_ready(&self, part: &Clones) -> Result<Option<Refusal>> {
        if let Some(at) = &*self.at_clone.lock().unwrap() {
            at();
        }
        Ok(self.copy("clone", part))
    }
    async fn snapshot(&self, snaps: &nl_storage_local::Snaps) -> Result<Option<Refusal>> {
        if let Some(at) = &*self.at_clone.lock().unwrap() {
            at();
        }
        let pairs = snaps
            .volumes
            .iter()
            .map(|(from, to)| (from.as_str().to_owned(), to.as_str().to_owned()))
            .collect();
        self.snap_pairs.lock().unwrap().push(pairs);
        let asked = format!("snapshot {}@{}", snaps.vm, snaps.epoch);
        let no = self.no.lock().unwrap().clone();
        self.copied.lock().unwrap().push(asked.clone());
        Ok(no
            .filter(|(of, _)| asked.starts_with(of))
            .map(|(_, why)| why))
    }
    async fn standing(&self) -> Result<Vec<VmId>> {
        Ok(self.low.lock().unwrap().clone())
    }
    async fn open_vms(&self) -> Result<Vec<VmId>> {
        Ok(self
            .open
            .lock()
            .unwrap()
            .keys()
            .map(|k| VmId::new(k).unwrap())
            .collect())
    }
}

pub(super) struct FakeTaps;

impl Taps for FakeTaps {
    async fn open(&self, spec: &VmSpec, _: u64) -> Result<Vec<OwnedFd>> {
        Ok(spec.nics.iter().map(|_| null()).collect())
    }
    async fn close(&self, _: &VmId, _: u64) -> Result<()> {
        Ok(())
    }
}

pub(super) fn spec() -> VmSpec {
    VmSpec {
        id: VmId::new("web-1").unwrap(),
        vcpus: 2,
        memory_mib: 1024,
        disks: vec![Disk {
            bus: nl_vm_qemu::Bus::Virtio,
            source: Source::Volume("web-1-root".into()),
            serial: "root".into(),
            read_only: false,
            boot: true,
        }],
        nics: vec![Nic {
            mac: Mac::new([0x52, 0x54, 0, 0, 0, 1]).unwrap(),
            vlan: Some(120),
            security_groups: Vec::new(),
            firewall: Vec::new(),
        }],
        firmware: nl_vm_qemu::Firmware::Uefi {
            vars: "web-1-vars".into(),
        },
        cloud_init: Some(CloudInit {
            user: "nl".into(),
            ssh_keys: vec![],
            host_name: "web-1".into(),
            instance: None,
            networks: vec![Addressing::Dhcp],
        }),
        app: None,
    }
}

fn run_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nl-vm-driver-qemu-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

pub(super) type Host = QemuHost<FakeLauncher, FakeVolumes, FakeTaps>;

pub(super) fn host(name: &str) -> (Host, FakeLauncher) {
    let launcher = FakeLauncher::default();
    let h = QemuHost::new(
        launcher.clone(),
        FakeVolumes::default(),
        FakeTaps,
        run_dir(name),
    );
    // A fresh run directory and pool: nothing to adopt.
    h.adopted.store(true, std::sync::atomic::Ordering::Release);
    (h, launcher)
}

pub(super) fn key(step: &str) -> ActionKey {
    ActionKey {
        resource: "vm-qemu.vm.web-1".into(),
        desired_version: 3,
        step: step.into(),
        intent: 1,
    }
}

async fn eventually(h: &Host, want: impl Fn(&Qemu) -> bool) -> Seen {
    for _ in 0..200 {
        let seen = h.see(&spec().id).await.unwrap();
        if want(&seen.qemu) {
            return seen;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("never reached");
}

#[tokio::test]
async fn start_runs_powers_down_and_exits() {
    let (h, launcher) = host("start");
    let id = spec().id;
    assert_eq!(h.see(&id).await.unwrap().qemu, Qemu::Absent);
    assert_eq!(
        h.open_disks(&spec(), 3, 5, &key("open-disks"))
            .await
            .unwrap(),
        Verdict::Done
    );
    assert_eq!(
        h.start(&spec(), 3, 5, &key("start")).await.unwrap(),
        Verdict::Done
    );
    // The fds in the pool's order: control, console, vars, the disk, the
    // seed, the tap; and the command line names them so.
    let starts = launcher.0.starts.lock().unwrap().clone();
    assert_eq!(starts.len(), 1);
    assert_eq!(starts[0].2, 6);
    assert_eq!(starts[0].1, nl_vm_qemu::args(&spec()).unwrap());
    // It answers QMP: running, with the spec it was started with.
    let seen = eventually(&h, |q| matches!(q, Qemu::Running { version: 3 })).await;
    assert_eq!(seen.spec, Some(spec()));
    assert_eq!(seen.disks_open, Some(3));
    assert_eq!(h.running().await.unwrap(), std::slice::from_ref(&id));
    // The same start again is done; a start for another version is not.
    assert_eq!(
        h.start(&spec(), 3, 5, &key("start")).await.unwrap(),
        Verdict::Done
    );
    assert_eq!(
        h.start(&spec(), 4, 5, &key("start")).await.unwrap(),
        Verdict::Failed
    );

    assert_eq!(
        h.power_down(&id, &key("power-down")).await.unwrap(),
        Verdict::Done
    );
    assert_eq!(*launcher.0.powerdowns.lock().unwrap(), 1);
    let seen = eventually(&h, |q| matches!(q, Qemu::Exited { asked: true, .. })).await;
    assert_eq!(seen.crashes, 0);
    assert!(!h.dir(&id).join("record").exists());
}

#[tokio::test]
async fn an_exit_nobody_asked_for_is_a_crash() {
    let (h, launcher) = host("crash");
    let id = spec().id;
    h.start(&spec(), 3, 5, &key("start")).await.unwrap();
    launcher.exit(0, Exit::Signal(11));
    let seen = eventually(&h, |q| matches!(q, Qemu::Exited { asked: false, .. })).await;
    assert_eq!(seen.crashes, 1);
    // Started again and crashed again: two in a row.
    h.start(&spec(), 3, 5, &key("start")).await.unwrap();
    launcher.exit(0, Exit::Code(1));
    let seen = eventually(&h, |q| matches!(q, Qemu::Exited { asked: false, .. })).await;
    assert_eq!(seen.crashes, 2);
    let _ = id;
}

#[tokio::test]
async fn kill_ends_the_slot() {
    let (h, launcher) = host("kill");
    // Killed at the end of a power-down: asked. By itself, as for not
    // answering in time: a crash, or it would start again at once for ever.
    let id = spec().id;
    h.start(&spec(), 3, 5, &key("start")).await.unwrap();
    assert_eq!(h.kill(&id, &key("kill")).await.unwrap(), Verdict::Done);
    assert_eq!(*launcher.0.killed.lock().unwrap(), [0]);
    let seen = h.see(&id).await.unwrap();
    assert!(matches!(seen.qemu, Qemu::Exited { asked: false, .. }));
    assert_eq!(seen.crashes, 1);
    // Nothing to kill: done.
    assert_eq!(h.kill(&id, &key("kill")).await.unwrap(), Verdict::Done);
    assert_eq!(*launcher.0.killed.lock().unwrap(), [0]);

    h.start(&spec(), 3, 5, &key("start")).await.unwrap();
    h.vms.lock().unwrap().get_mut("web-1").unwrap().stopping = Some(1);
    assert_eq!(h.kill(&id, &key("kill")).await.unwrap(), Verdict::Done);
    let seen = h.see(&id).await.unwrap();
    assert!(matches!(seen.qemu, Qemu::Exited { asked: true, .. }));
    assert_eq!(seen.crashes, 0);
}

#[tokio::test]
async fn a_refused_epoch_is_fenced_and_drained() {
    let (h, launcher) = host("fenced");
    let id = spec().id;
    h.open_disks(&spec(), 3, 5, &key("open-disks"))
        .await
        .unwrap();
    h.start(&spec(), 3, 5, &key("start")).await.unwrap();
    // A newer holder opened the volumes elsewhere at epoch 7.
    h.volumes.check(7).unwrap();
    assert_eq!(
        h.open_disks(&spec(), 4, 5, &key("open-disks"))
            .await
            .unwrap(),
        Verdict::Failed
    );
    assert_eq!(h.see(&id).await.unwrap().qemu, Qemu::Fenced);
    assert!(h.running().await.unwrap().contains(&id));
    // The host loop drains it without a claim, at epoch 0: what the newer
    // holder has is not this host's to close, and that ends the drain.
    assert_eq!(h.drain(&id, 0, &key("drain")).await.unwrap(), Verdict::Done);
    assert_eq!(*launcher.0.killed.lock().unwrap(), [0]);
    let seen = h.see(&id).await.unwrap();
    assert_eq!((seen.qemu, seen.disks_open), (Qemu::Absent, None));
    assert!(!h.dir(&id).exists());
    assert!(h.running().await.unwrap().is_empty());
}

#[tokio::test]
async fn a_refused_start_fails_and_leaves_nothing() {
    let (h, launcher) = host("refused");
    let id = spec().id;
    *launcher.0.refuse.lock().unwrap() = true;
    assert_eq!(
        h.start(&spec(), 3, 5, &key("start")).await.unwrap(),
        Verdict::Failed
    );
    assert_eq!(h.see(&id).await.unwrap().qemu, Qemu::Absent);
    assert!(!h.dir(&id).join("record").exists());
}

#[tokio::test]
async fn a_restarted_driver_adopts_what_still_runs() {
    let (h, launcher) = host("adopt");
    let id = spec().id;
    h.start(&spec(), 3, 5, &key("start")).await.unwrap();
    eventually(&h, |q| matches!(q, Qemu::Running { .. })).await;
    let run = h.run.clone();
    drop(h);
    // A new driver, the same pool and run directory: QMP answers on the
    // same socket, so it runs; the spec it was started with is not known.
    let h2: Host = QemuHost::new(
        launcher.clone(),
        FakeVolumes::default(),
        FakeTaps,
        run.clone(),
    );
    assert_eq!(h2.adopt().await.unwrap(), std::slice::from_ref(&id));
    let seen = eventually(&h2, |q| matches!(q, Qemu::Running { version: 3 })).await;
    assert_eq!(seen.spec, None);
    let intent = Intent {
        resource: "vm-qemu.vm.web-1".into(),
        epoch: 5,
        desired_version: 3,
        step: "start".into(),
    };
    assert_eq!(
        h2.probe(&id, &intent, &key("start")).await.unwrap(),
        Verdict::Done
    );
    // Its exit still reaches the new driver.
    launcher.exit(0, Exit::Code(0));
    eventually(&h2, |q| matches!(q, Qemu::Exited { .. })).await;

    // A record whose slot no longer runs: it ended while no driver
    // watched.
    std::fs::create_dir_all(run.join("db-1")).unwrap();
    std::fs::write(run.join("db-1/record"), record_text(9, 2, 4)).unwrap();
    let h3: Host = QemuHost::new(launcher, FakeVolumes::default(), FakeTaps, run.clone());
    let adopted = h3.adopt().await.unwrap();
    let db = VmId::new("db-1").unwrap();
    assert!(adopted.contains(&db));
    assert!(matches!(
        h3.see(&db).await.unwrap().qemu,
        Qemu::Exited { asked: false, .. }
    ));
    assert!(!run.join("db-1/record").exists());
}

pub(super) fn again(launcher: &FakeLauncher, run: &Path) -> Host {
    QemuHost::new(
        launcher.clone(),
        FakeVolumes::default(),
        FakeTaps,
        run.to_owned(),
    )
}

#[tokio::test]
async fn a_driver_that_ends_right_after_a_start_leaves_word_of_it() {
    let (h, launcher) = host("ends");
    *launcher.0.ends.lock().unwrap() = true;
    assert!(h.start(&spec(), 3, 5, &key("start")).await.is_err());
    let h2 = again(&launcher, &h.run);
    assert_eq!(h2.adopt().await.unwrap(), [spec().id]);
    assert!(matches!(
        h2.see(&spec().id).await.unwrap().qemu,
        Qemu::Starting { version: 3, .. }
    ));
}

#[tokio::test]
async fn a_busy_slot_no_record_explains_stops_the_driver() {
    let (h, launcher) = host("unexplained");
    launcher.0.busy.lock().unwrap().push(4);
    assert!(h.adopt().await.is_err());
    launcher.0.busy.lock().unwrap().clear();
    std::fs::create_dir_all(h.run.join("db-1")).unwrap();
    std::fs::write(h.run.join("db-1/record"), "slot 1\n").unwrap();
    assert!(h.adopt().await.is_err());
    std::fs::write(h.run.join("db-1/record"), record_text(1, 2, 3)).unwrap();
    assert_eq!(h.adopt().await.unwrap().len(), 1);
}

#[tokio::test]
async fn a_slot_used_again_is_the_new_vms_alone() {
    let (h, launcher) = host("reused");
    *launcher.0.slot.lock().unwrap() = Some(2);
    let web = spec().id;
    let db = VmSpec {
        id: VmId::new("db-1").unwrap(),
        ..spec()
    };
    h.start(&spec(), 3, 5, &key("start")).await.unwrap();
    // web-1 ends. Its disks are still here, so its slot stays its own
    // (decision 0017): db-1 is not started there.
    launcher.exit(2, Exit::Signal(11));
    assert_eq!(
        h.start(&db, 1, 6, &key("start")).await.unwrap(),
        Verdict::Failed
    );
    assert!(launcher.0.resets.lock().unwrap().eq(&[2]));
    // Once web-1 is drained from here, db-1 starts in its slot, emptied
    // first.
    assert_eq!(
        h.drain(&web, 5, &key("drain")).await.unwrap(),
        Verdict::Done
    );
    h.start(&db, 1, 6, &key("start")).await.unwrap();
    assert!(launcher.0.resets.lock().unwrap().eq(&[2, 2]));
    assert!(!h.dir(&web).join("record").exists());
    // A driver that starts now takes the slot for db-1's.
    let h2 = again(&launcher, &h.run);
    assert_eq!(h2.adopt().await.unwrap(), std::slice::from_ref(&db.id));
    // Killing web-1 leaves db-1 alone, and seeing web-1's end leaves
    // db-1's record.
    assert_eq!(h.kill(&web, &key("kill")).await.unwrap(), Verdict::Done);
    assert!(launcher.0.killed.lock().unwrap().is_empty());
    assert!(h.dir(&db.id).join("record").exists());
}

#[tokio::test]
async fn a_slot_freed_with_no_exit_is_an_end() {
    let (h, launcher) = host("freed");
    let id = spec().id;
    h.start(&spec(), 3, 5, &key("start")).await.unwrap();
    // The channel ends while the slot is busy: as running still.
    drop(launcher.0.exits.lock().unwrap().remove(&0));
    assert!(!matches!(
        h.see(&id).await.unwrap().qemu,
        Qemu::Exited { .. }
    ));
    launcher.0.busy.lock().unwrap().clear();
    assert!(matches!(
        h.see(&id).await.unwrap().qemu,
        Qemu::Exited { asked: false, .. }
    ));
}

#[tokio::test(start_paused = true)]
async fn nothing_is_closed_under_a_qemu_that_is_still_there() {
    let (h, launcher) = host("still-there");
    let id = spec().id;
    h.open_disks(&spec(), 3, 5, &key("open-disks"))
        .await
        .unwrap();
    h.start(&spec(), 3, 5, &key("start")).await.unwrap();
    *launcher.0.unkillable.lock().unwrap() = true;
    assert_eq!(
        h.drain(&id, 5, &key("drain")).await.unwrap(),
        Verdict::Unknown
    );
    assert_eq!(h.volumes.opened(&id).await.unwrap(), Some(3));
    let intent = Intent {
        resource: "vm-qemu.vm.web-1".into(),
        epoch: 5,
        desired_version: 3,
        step: "drain".into(),
    };
    let probe = async || h.probe(&id, &intent, &key("drain")).await.unwrap();
    assert_eq!(probe().await, Verdict::Unknown);
    // Gone, but its volumes are open: the drain is not done.
    launcher.exit(0, Exit::Signal(9));
    assert_eq!(probe().await, Verdict::Failed);
    assert_eq!(h.drain(&id, 5, &key("drain")).await.unwrap(), Verdict::Done);
    assert_eq!(probe().await, Verdict::Done);
}

#[tokio::test]
async fn a_crash_after_a_long_run_is_the_first() {
    let (mut h, launcher) = host("steady");
    let id = spec().id;
    h.crashes.lock().unwrap().insert("web-1".into(), 5);
    h.start(&spec(), 3, 5, &key("start")).await.unwrap();
    h.clock = h.clock.checked_sub(STEADY).unwrap();
    launcher.exit(0, Exit::Signal(11));
    assert_eq!(h.see(&id).await.unwrap().crashes, 1);
}

#[test]
fn records() {
    assert_eq!(parse_record(&record_text(3, 17, 4)), Some((3, 17, 4)));
    assert_eq!(parse_record("slot 1\nversion 2\n"), None);
    assert_eq!(parse_record("slot x\nversion 2\nepoch 1\n"), None);
    assert_eq!(parse_record("slot 1\nversion 2\nepoch 1\nmore 3\n"), None);
}

#[test]
fn the_seed_is_sealed_and_read_only() {
    let fd = seed(&spec()).unwrap().unwrap();
    let mut file = std::fs::File::from(fd);
    assert!(file.write_all(b"x").is_err());
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut file, &mut bytes).unwrap();
    let s = spec();
    assert_eq!(bytes, s.cloud_init.as_ref().unwrap().image(&s.id, &s.nics));
}

#[tokio::test]
async fn a_vm_whose_launcher_died_is_not_started_twice() {
    // #473: an earlier driver started web-1 in slot 4; its slot's launcher
    // died, so `busy` leaves the slot out, but QEMU still runs there.
    let (h, launcher) = host("orphan");
    std::fs::create_dir_all(h.run.join("web-1")).unwrap();
    std::fs::write(h.run.join("web-1/record"), record_text(4, 3, 5)).unwrap();
    launcher.0.orphans.lock().unwrap().push(4);
    let h2 = again(&launcher, &h.run);
    assert_eq!(h2.adopt().await.unwrap(), [spec().id]);
    // Not ended: no crash, no new start.
    assert!(matches!(
        h2.see(&spec().id).await.unwrap().qemu,
        Qemu::Starting { version: 3, .. }
    ));
    assert!(h2.dir(&spec().id).join("record").exists());
    h2.start(&spec(), 3, 5, &key("start")).await.unwrap();
    assert!(launcher.0.starts.lock().unwrap().is_empty());
    // A kill reaches it through the slot's cgroup, and only then is it
    // gone.
    assert_eq!(
        h2.kill(&spec().id, &key("kill")).await.unwrap(),
        Verdict::Done
    );
    assert_eq!(*launcher.0.killed.lock().unwrap(), [4]);
    assert!(matches!(
        h2.see(&spec().id).await.unwrap().qemu,
        Qemu::Exited { .. }
    ));
}

#[tokio::test]
async fn a_launcher_that_dies_while_the_driver_runs_leaves_the_vm_orphaned() {
    let (h, launcher) = host("orphan-live");
    h.start(&spec(), 3, 5, &key("start")).await.unwrap();
    eventually(&h, |q| matches!(q, Qemu::Running { .. })).await;
    // The slot's launcher dies: the slot leaves `busy` and no exit comes,
    // but QEMU still runs in it.
    let slot = launcher.0.starts.lock().unwrap()[0].0;
    launcher.0.busy.lock().unwrap().retain(|s| *s != slot);
    launcher.0.orphans.lock().unwrap().push(slot);
    launcher.0.exits.lock().unwrap().remove(&slot);
    assert!(matches!(
        h.see(&spec().id).await.unwrap().qemu,
        Qemu::Running { version: 3 }
    ));
    // Asked to start again, it starts nothing.
    h.start(&spec(), 3, 5, &key("start-again")).await.unwrap();
    assert_eq!(launcher.0.starts.lock().unwrap().len(), 1);
    // Once its cgroup is empty, it is gone.
    launcher.0.orphans.lock().unwrap().clear();
    assert!(matches!(
        h.see(&spec().id).await.unwrap().qemu,
        Qemu::Exited { asked: false, .. }
    ));
}

#[tokio::test]
async fn a_lost_run_directory_still_checks_the_slots() {
    // #474: no run directory, but a slot still runs a child or holds a
    // process: the driver refuses to go on rather than start a VM again.
    let launcher = FakeLauncher::default();
    let run = run_dir("no-run-dir");
    std::fs::remove_dir_all(&run).ok();
    launcher.0.busy.lock().unwrap().push(2);
    let h: Host = QemuHost::new(
        launcher.clone(),
        FakeVolumes::default(),
        FakeTaps,
        run.clone(),
    );
    assert!(h.adopt().await.is_err());
    launcher.0.busy.lock().unwrap().clear();
    launcher.0.orphans.lock().unwrap().push(7);
    assert!(h.adopt().await.is_err());
    launcher.0.orphans.lock().unwrap().clear();
    assert!(h.adopt().await.unwrap().is_empty());
}

#[tokio::test]
async fn nothing_starts_before_the_host_has_adopted() {
    let launcher = FakeLauncher::default();
    let run = run_dir("not-adopted");
    let h: Host = QemuHost::new(
        launcher.clone(),
        FakeVolumes::default(),
        FakeTaps,
        run.clone(),
    );
    assert!(h.start(&spec(), 3, 5, &key("start")).await.is_err());
    assert!(launcher.0.starts.lock().unwrap().is_empty());
    // `open` adopts first.
    let (h, found) = QemuHost::open(launcher.clone(), FakeVolumes::default(), FakeTaps, run)
        .await
        .unwrap();
    assert!(found.is_empty());
    h.start(&spec(), 3, 5, &key("start")).await.unwrap();
    assert_eq!(launcher.0.starts.lock().unwrap().len(), 1);
}

#[test]
fn cgroup_events_read() {
    assert_eq!(events_populated("populated 1\nfrozen 0\n"), Some(true));
    assert_eq!(events_populated("frozen 0\npopulated 0\n"), Some(false));
    assert_eq!(events_populated("frozen 0\n"), None);
}

#[tokio::test]
async fn a_power_down_qmp_does_not_hear_still_counts_as_asked() {
    // #475: QEMU answered once, then its QMP is out of reach.
    let (h, _launcher) = host("powerdown-hangs");
    h.start(&spec(), 3, 5, &key("start")).await.unwrap();
    eventually(&h, |q| matches!(q, Qemu::Running { .. })).await;
    std::fs::remove_file(h.dir(&spec().id).join("qmp.sock")).unwrap();
    assert!(h.power_down(&spec().id, &key("power-down")).await.is_err());
    // Stopping from the ask, so the kill after the grace follows.
    assert!(matches!(
        h.see(&spec().id).await.unwrap().qemu,
        Qemu::Stopping { .. }
    ));
}

#[test]
fn a_connect_to_a_socket_that_does_not_accept_gives_up() {
    use rustix::net::{
        AddressFamily, SocketAddrUnix, SocketFlags, SocketType, bind, listen, socket_with,
    };
    let dir = run_dir("connect-limit");
    let path = dir.join("qmp.sock");
    let fd = socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    bind(&fd, &SocketAddrUnix::new(&path).unwrap()).unwrap();
    listen(&fd, 0).unwrap();
    // Fill the backlog; nothing ever accepts.
    let mut held = Vec::new();
    let started = Instant::now();
    let refused = loop {
        match connect_within(&path, Duration::from_millis(200)) {
            Ok(s) => held.push(s),
            Err(e) => break e,
        }
        assert!(held.len() < 64, "the backlog never filled");
    };
    assert!(
        refused.to_string().contains("no connection within"),
        "{refused}"
    );
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn a_restarted_driver_knows_the_spec_its_qemu_runs() {
    // #476: the entry a start was read from is kept beside the record.
    let (h, launcher) = host("kept-entry");
    let entry = br#"{"format":1,"power":"on","spec":{"vcpus":2,"memory_mib":256,"vars":"web-1-vars","disks":[{"volume":"web-1-boot","serial":"boot","boot":true}]}}"#;
    let kept = crate::wire::vm_desired(&spec().id, 3, entry).unwrap().spec;
    h.start_entry(&kept, entry, 3, 5, &key("start"))
        .await
        .unwrap();
    eventually(&h, |q| matches!(q, Qemu::Running { .. })).await;
    let h2 = again(&launcher, &h.run);
    h2.adopt().await.unwrap();
    let seen = eventually(&h2, |q| matches!(q, Qemu::Running { version: 3 })).await;
    assert_eq!(seen.spec, Some(kept.clone()));
    // And the restarts of that entry (vm/restart@1), none here: so a restart
    // asked before it ran is still carried out after the driver's restart.
    assert_eq!(seen.restarted, Some(0));
    assert_eq!(h.see(&spec().id).await.unwrap().restarted, Some(0));
    // An entry kept for another version than the record's tells nothing.
    std::fs::write(h.dir(&spec().id).join("entry"), entry_text(9, entry)).unwrap();
    let h3 = again(&launcher, &h.run);
    h3.adopt().await.unwrap();
    let seen = h3.see(&spec().id).await.unwrap();
    assert_eq!((seen.spec, seen.restarted), (None, None));
}

/// volumes-and-networks.md, "Attaching while a VM runs": the added disk goes
/// to the running QEMU, which then counts as running the newer entry, also
/// for a driver that restarts; one QEMU won't take is left for the next start.
#[tokio::test]
async fn an_added_disk_is_given_to_the_running_qemu() {
    let (h, launcher) = host("attach");
    let entry = |disks: &str| {
        format!(
            r#"{{"format":1,"power":"on","spec":{{"vcpus":2,"memory_mib":256,"vars":"web-1-vars","disks":[{{"volume":"web-1-boot","serial":"boot","boot":true}}{disks}]}}}}"#
        )
        .into_bytes()
    };
    let spec_of = |version, entry: &[u8]| {
        crate::wire::vm_desired(&spec().id, version, entry)
            .unwrap()
            .spec
    };
    let (three, four) = (
        entry(""),
        entry(r#",{"volume":"web-1-data","serial":"data"}"#),
    );
    h.start_entry(&spec_of(3, &three), &three, 3, 5, &key("start"))
        .await
        .unwrap();
    eventually(&h, |q| matches!(q, Qemu::Running { version: 3 })).await;
    launcher.0.commands.lock().unwrap().clear();
    let wanted = spec_of(4, &four);
    assert_eq!(
        h.attach(&wanted, &four, 4, 5, &key("attach"))
            .await
            .unwrap(),
        Verdict::Done
    );
    let asked = launcher.0.commands.lock().unwrap().clone();
    for step in ["add-fd", "blockdev-add", "device_add"] {
        assert!(asked.iter().any(|c| c == step), "{asked:?}");
    }
    let seen = h.see(&spec().id).await.unwrap();
    assert_eq!(seen.qemu, Qemu::Running { version: 4 });
    assert_eq!(seen.spec, Some(wanted.clone()));
    // The same step again went through already.
    assert_eq!(
        h.attach(&wanted, &four, 4, 5, &key("attach"))
            .await
            .unwrap(),
        Verdict::Done
    );
    let h2 = again(&launcher, &h.run);
    h2.adopt().await.unwrap();
    let seen = eventually(&h2, |q| matches!(q, Qemu::Running { version: 4 })).await;
    assert_eq!(seen.spec, Some(wanted));
    // QEMU refuses the next one: it waits, and is not asked again.
    launcher
        .0
        .refused
        .lock()
        .unwrap()
        .push("device_add".to_owned());
    let five = entry(
        r#",{"volume":"web-1-data","serial":"data"},{"volume":"web-1-logs","serial":"logs"}"#,
    );
    assert_eq!(
        h2.attach(&spec_of(5, &five), &five, 5, 5, &key("attach"))
            .await
            .unwrap(),
        Verdict::Failed
    );
    let seen = h2.see(&spec().id).await.unwrap();
    assert_eq!(seen.qemu, Qemu::Running { version: 4 });
    assert_eq!(seen.attach_refused, Some(5));
}

#[tokio::test]
async fn a_vm_keeps_its_slot_while_its_disks_are_here() {
    // #477: started again after an exit, and after a driver restart, it
    // goes back to its own slot, not emptied; a new VM passes it over.
    let (h, launcher) = host("kept-slot");
    let db = VmSpec {
        id: VmId::new("db-1").unwrap(),
        ..spec()
    };
    h.start(&spec(), 3, 5, &key("start")).await.unwrap();
    launcher.exit(0, Exit::Signal(11));
    eventually(&h, |q| matches!(q, Qemu::Exited { .. })).await;
    let h2 = again(&launcher, &h.run);
    h2.adopt().await.unwrap();
    h2.start(&db, 1, 6, &key("start")).await.unwrap();
    assert_eq!(
        h2.start(&spec(), 3, 7, &key("start")).await.unwrap(),
        Verdict::Done
    );
    let slots: Vec<u16> = launcher
        .0
        .starts
        .lock()
        .unwrap()
        .iter()
        .map(|s| s.0)
        .collect();
    assert_eq!(slots, [0, 1, 0]);
    assert!(launcher.0.resets.lock().unwrap().eq(&[0, 1]));
}

#[tokio::test]
async fn a_lost_slot_is_left_by_a_vm_that_never_ran_in_it() {
    let (h, launcher) = host("lost-slot");
    let start = async || h.start(&spec(), 3, 5, &key("start")).await.unwrap();
    // Slot 0's launcher is gone when the VM first starts.
    launcher.0.lost.lock().unwrap().insert(0, false);
    *launcher.0.slot.lock().unwrap() = Some(0);
    assert_eq!(start().await, Verdict::Failed);
    let dir = h.dir(&spec().id);
    assert!(!dir.join("record").exists() && !dir.join("slot").exists());
    *launcher.0.slot.lock().unwrap() = Some(1);
    assert_eq!(start().await, Verdict::Done);
    // Slot 1's goes once the VM has run there: it keeps the slot, and
    // starts in no other.
    launcher.exit(1, Exit::Signal(11));
    eventually(&h, |q| matches!(q, Qemu::Exited { .. })).await;
    launcher.0.lost.lock().unwrap().insert(1, false);
    *launcher.0.slot.lock().unwrap() = Some(2);
    assert_eq!(start().await, Verdict::Failed);
    assert_eq!(start().await, Verdict::Failed);
    assert_eq!(launcher.0.starts.lock().unwrap().len(), 1);
    assert_eq!(std::fs::read_to_string(dir.join("slot")).unwrap(), "1\n");
}

#[tokio::test]
async fn a_launcher_that_dies_after_it_started_qemu_leaves_the_vm_there() {
    let (h, launcher) = host("lost-mid-start");
    launcher.0.lost.lock().unwrap().insert(0, true);
    assert_eq!(
        h.start(&spec(), 3, 5, &key("start")).await.unwrap(),
        Verdict::Done
    );
    assert!(h.dir(&spec().id).join("record").exists());
    // Asked again, it starts no second one, and a kill reaches it.
    h.start(&spec(), 3, 5, &key("start")).await.unwrap();
    assert!(launcher.0.starts.lock().unwrap().is_empty());
    h.kill(&spec().id, &key("kill")).await.unwrap();
    assert_eq!(*launcher.0.killed.lock().unwrap(), [0]);
    assert!(matches!(
        h.see(&spec().id).await.unwrap().qemu,
        Qemu::Exited { .. }
    ));
}

#[tokio::test]
async fn the_console_is_only_a_running_vms() {
    use nl_vm_console::wire::{Reason, Request, Which};
    use std::io::{Read as _, Write as _};

    let (h, launcher) = host("console");
    assert!(h.console_vms().is_empty());
    let ask = |which| Request {
        vm: "web-1".into(),
        which,
    };
    assert_eq!(
        h.console(&ask(Which::Serial)).unwrap_err(),
        Reason::NotRunning
    );
    h.open_disks(&spec(), 3, 5, &key("open-disks"))
        .await
        .unwrap();
    h.start(&spec(), 3, 5, &key("start")).await.unwrap();
    eventually(&h, |q| matches!(q, Qemu::Running { version: 3 })).await;
    // The proxy reads its in stream now.
    assert_eq!(h.console_vms(), vec!["web-1".to_owned()]);
    // The serial console is a connection to the socket QEMU holds.
    let mut console = UnixStream::from(h.console(&ask(Which::Serial)).unwrap());
    let qemu = UnixListener::from(launcher.0.consoles.lock().unwrap().remove(0));
    let (mut guest, _) = qemu.accept().unwrap();
    guest.write_all(b"login: ").unwrap();
    let mut buf = [0u8; 7];
    console.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"login: ");
    // The screen: a socket pair, the other end given to QEMU over QMP.
    h.console(&ask(Which::Screen)).unwrap();
    let commands = launcher.0.commands.lock().unwrap().clone();
    assert!(
        commands.ends_with(&[
            "qmp_capabilities".into(),
            "getfd".into(),
            "add_client".into()
        ]),
        "{commands:?}"
    );
    assert_eq!(
        h.console(&Request {
            vm: "web-2".into(),
            which: Which::Serial
        })
        .unwrap_err(),
        Reason::NotRunning
    );
    // Not once it is asked to stop.
    h.power_down(&spec().id, &key("power-down")).await.unwrap();
    assert_eq!(
        h.console(&ask(Which::Serial)).unwrap_err(),
        Reason::NotRunning
    );
    assert!(h.console_vms().is_empty());
}

#[tokio::test]
async fn the_app_channel_is_nl_guest_s_alone() {
    use nl_vm_console::driver::Host as _;
    use nl_vm_console::wire::{Reason, Request, Which};
    use std::io::{Read as _, Write as _};

    let (h, launcher) = host("app");
    let mut app = spec();
    app.cloud_init = None;
    app.app = Some(nl_vm_qemu::App {
        description: br#"{"format":1}"#.to_vec(),
    });
    let ask = |which| Request {
        vm: "web-1".into(),
        which,
    };
    let apps = AppHost(&h);
    assert_eq!(
        apps.console(&ask(Which::App)).unwrap_err(),
        Reason::NotRunning
    );
    h.open_disks(&app, 3, 5, &key("open-disks")).await.unwrap();
    h.start(&app, 3, 5, &key("start")).await.unwrap();
    eventually(&h, |q| matches!(q, Qemu::Running { version: 3 })).await;
    let args = launcher.0.starts.lock().unwrap()[0].1.clone();
    assert!(
        args.iter()
            .any(|a| a == "virtio-blk-pci,drive=app,serial=app")
    );
    assert_eq!(apps.running(), vec!["web-1".to_owned()]);
    // The console socket never hands the channel out, and the app socket
    // hands out nothing else.
    assert_eq!(h.console(&ask(Which::App)).unwrap_err(), Reason::NotRunning);
    assert_eq!(
        apps.console(&ask(Which::Serial)).unwrap_err(),
        Reason::NotRunning
    );
    assert_eq!(
        apps.console(&ask(Which::Screen)).unwrap_err(),
        Reason::NotRunning
    );
    // The channel is a connection to the socket QEMU holds for the port.
    let mut channel = UnixStream::from(apps.console(&ask(Which::App)).unwrap());
    let qemu = UnixListener::from(launcher.0.channels.lock().unwrap().remove(0));
    let (mut guest, _) = qemu.accept().unwrap();
    guest.write_all(b"hello").unwrap();
    let mut buf = [0u8; 5];
    channel.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"hello");
    h.power_down(&app.id, &key("power-down")).await.unwrap();
    assert!(apps.running().is_empty());
    assert_eq!(
        apps.console(&ask(Which::App)).unwrap_err(),
        Reason::NotRunning
    );
}

#[tokio::test]
async fn a_vm_without_an_app_has_no_channel() {
    use nl_vm_console::driver::Host as _;
    let (h, launcher) = host("no-app");
    h.open_disks(&spec(), 3, 5, &key("open-disks"))
        .await
        .unwrap();
    h.start(&spec(), 3, 5, &key("start")).await.unwrap();
    eventually(&h, |q| matches!(q, Qemu::Running { version: 3 })).await;
    assert!(AppHost(&h).running().is_empty());
    assert!(launcher.0.channels.lock().unwrap().is_empty());
}

/// A guest that QEMU held still since a write found no room on the machine
/// (F4): it reads as such, not as one that simply runs, and the driver lets
/// it go on to try the write again every FULL_AGAIN, not at each look. Once
/// there is room it goes on, and reads as running again.
#[tokio::test]
async fn a_guest_held_for_a_full_disk_goes_on_once_there_is_room() {
    let (h, launcher) = host("full");
    let id = spec().id;
    h.start(&spec(), 3, 5, &key("start")).await.unwrap();
    eventually(&h, |q| matches!(q, Qemu::Running { .. })).await;
    let conts = || {
        launcher
            .0
            .commands
            .lock()
            .unwrap()
            .iter()
            .filter(|c| *c == "cont")
            .count()
    };
    // The disk fills, and the first two tries find no room either.
    launcher.0.full.lock().unwrap().insert(0, 2);
    let seen = h.see(&id).await.unwrap();
    assert!(seen.full);
    assert!(matches!(seen.qemu, Qemu::Running { .. }), "{:?}", seen.qemu);
    assert_eq!(conts(), 1);
    // Not again until FULL_AGAIN has passed since that try.
    assert!(h.see(&id).await.unwrap().full);
    assert_eq!(conts(), 1);
    // FULL_AGAIN later, and still no room: held again.
    h.full.lock().unwrap().clear();
    assert!(h.see(&id).await.unwrap().full);
    assert_eq!(conts(), 2);
    // There is room by the next try: it goes on, and nothing was killed.
    h.full.lock().unwrap().clear();
    let seen = h.see(&id).await.unwrap();
    assert!(!seen.full);
    assert_eq!(conts(), 3);
    assert!(launcher.0.full.lock().unwrap().is_empty());
    assert!(!h.see(&id).await.unwrap().full);
    assert_eq!(conts(), 3);
    assert!(launcher.0.killed.lock().unwrap().is_empty());
}

/// A planned reboot of the machine (F7): the init's `SIGTERM` reaches the
/// driver, and every guest gets the power button, not the slots' kill at
/// the deadline. Their exits are asked for, not crashes, and nothing starts
/// again while the machine goes down, whatever asks.
#[tokio::test]
async fn at_shutdown_every_guest_gets_the_power_button_and_nothing_starts() {
    let (h, launcher) = host("shutdown");
    let mut other = spec();
    other.id = VmId::new("web-2").unwrap();
    for s in [spec(), other.clone()] {
        assert_eq!(
            h.start(&s, 3, 5, &key("start")).await.unwrap(),
            Verdict::Done
        );
    }
    eventually(&h, |q| matches!(q, Qemu::Running { .. })).await;
    let mut asked = h.shut_down().await;
    asked.sort();
    assert_eq!(asked, ["web-1", "web-2"]);
    assert_eq!(*launcher.0.powerdowns.lock().unwrap(), 2);
    assert!(launcher.0.killed.lock().unwrap().is_empty());
    for _ in 0..200 {
        if h.left().await.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(h.left().await.is_empty());
    let seen = h.see(&spec().id).await.unwrap();
    assert!(
        matches!(seen.qemu, Qemu::Exited { asked: true, .. }),
        "{:?}",
        seen.qemu
    );
    assert_eq!(seen.crashes, 0);
    // The host loop's own restart, or a late step, starts nothing.
    let again = h.start(&spec(), 3, 5, &key("start")).await;
    assert!(again.is_err(), "{again:?}");
    assert_eq!(launcher.0.starts.lock().unwrap().len(), 2);
    // A second press has nobody left to ask.
    assert!(h.shut_down().await.is_empty());
}

/// F6: QEMU that exits 0 with nobody asking had its guest power off. It is
/// no crash, and reads as stopped by its guest.
#[tokio::test]
async fn a_guest_that_powers_itself_off_is_no_crash() {
    let (h, launcher) = host("guest-off");
    h.start(&spec(), 3, 5, &key("start")).await.unwrap();
    eventually(&h, |q| matches!(q, Qemu::Running { .. })).await;
    launcher.exit(0, Exit::Code(0));
    let seen = eventually(&h, |q| matches!(q, Qemu::Exited { .. })).await;
    assert!(
        matches!(seen.qemu, Qemu::Exited { asked: true, .. }),
        "{:?}",
        seen.qemu
    );
    assert!(seen.by_guest);
    assert_eq!(seen.crashes, 0);
    // Started again later, then a crash: that one counts, and isn't the guest's.
    h.start(&spec(), 4, 5, &key("start")).await.unwrap();
    launcher.exit(0, Exit::Code(1));
    let seen = eventually(&h, |q| matches!(q, Qemu::Exited { asked: false, .. })).await;
    assert!(!seen.by_guest);
    assert_eq!(seen.crashes, 1);
}

/// A stop leaves QEMU's state as it is, so a guest that the driver holds still
/// reads as held for a full disk. It isn't let go on.
#[tokio::test]
async fn a_guest_the_driver_holds_is_not_let_go_on_for_a_full_disk() {
    let (h, launcher) = host("full-held");
    let id = spec().id;
    h.start(&spec(), 3, 5, &key("start")).await.unwrap();
    eventually(&h, |q| matches!(q, Qemu::Running { .. })).await;
    launcher.0.full.lock().unwrap().insert(0, 0);
    h.stands.lock().unwrap().insert(id.as_str().to_owned());
    assert!(h.see(&id).await.unwrap().full);
    let conts = launcher.0.commands.lock().unwrap().clone();
    assert!(!conts.iter().any(|c| c == "cont"), "{conts:?}");
    h.stands.lock().unwrap().clear();
    assert!(!h.see(&id).await.unwrap().full);
}

/// A forced stop kills QEMU at once, and its exit was asked for: no crash,
/// no power button, and nothing starts it again.
#[tokio::test]
async fn a_forced_stop_is_no_crash() {
    let (h, launcher) = host("force-off");
    let id = spec().id;
    h.start(&spec(), 3, 5, &key("start")).await.unwrap();
    eventually(&h, |q| matches!(q, Qemu::Running { .. })).await;
    assert_eq!(
        h.force_off(&id, &key("force-off")).await.unwrap(),
        Verdict::Done
    );
    assert_eq!(*launcher.0.powerdowns.lock().unwrap(), 0);
    let seen = eventually(&h, |q| matches!(q, Qemu::Exited { asked: true, .. })).await;
    assert_eq!(seen.crashes, 0);
}

/// 0017: each start sets its slot's limits from the spec, and the live
/// launcher writes them into the slot's group before the start is sent.
#[tokio::test]
async fn each_start_limits_its_slot_from_the_spec() {
    let (h, launcher) = host("limits");
    let mut s = spec();
    s.vcpus = 4;
    s.memory_mib = 2048;
    h.start(&s, 1, 1, &key("start")).await.unwrap();
    let limits = launcher.0.limits.lock().unwrap().clone();
    // 2048 + 512 + 128 MiB, 5 CPUs' worth of each period, 256 + 4 threads.
    assert_eq!(
        limits,
        [Limits {
            memory: 2688 << 20,
            cpu_quota_us: 500_000,
            pids: 260,
            io: None,
        }]
    );
    let dir = std::env::temp_dir().join(format!("nl-vm-driver-limits-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("7")).unwrap();
    limits[0].write(&dir, 7).unwrap();
    let read = |f: &str| std::fs::read_to_string(dir.join("7").join(f)).unwrap();
    assert_eq!(read("memory.max"), (2688u64 << 20).to_string());
    assert_eq!(read("cpu.max"), "500000 100000");
    assert_eq!(read("pids.max"), "260");
    assert!(!dir.join("7/io.max").exists());

    // With an IoLimit configured (T91), write() writes cgroup v2 io.max too.
    let io = IoLimit {
        major: 259,
        minor: 0,
        rbps: 128 << 20,
        wbps: 64 << 20,
        riops: 2000,
        wiops: 1000,
    };
    limits[0].with_io(Some(io)).write(&dir, 7).unwrap();
    assert_eq!(
        read("io.max"),
        "259:0 rbps=134217728 wbps=67108864 riops=2000 wiops=1000"
    );

    // A slot with no group: the error names the file.
    let e = limits[0].write(&dir, 8).unwrap_err();
    assert!(e.to_string().contains("8/memory.max"), "{e}");
    std::fs::remove_dir_all(&dir).unwrap();
    // A small guest's memory still gets QEMU's own beside it, rounded up.
    s.memory_mib = 130;
    s.vcpus = 1;
    assert_eq!(Limits::of(&s).memory, (130 + 512 + 9) << 20);
}

/// figures.md: a running VM's slot and vCPUs, its disks' bytes from QMP and
/// its taps' from their counters; a stopping one has none.
#[tokio::test]
async fn a_running_vms_figures() {
    let (h, _launcher) = host("figures");
    let id = spec().id;
    h.start(&spec(), 3, 5, &key("start")).await.unwrap();
    eventually(&h, |q| matches!(q, Qemu::Running { .. })).await;
    let net = h.run.join("net");
    for (tap, tx, rx) in [("nlt1a2b", "300\n", "40\n"), ("nlt3c", "5\n", "6\n")] {
        std::fs::create_dir_all(net.join(tap).join("statistics")).unwrap();
        std::fs::write(net.join(tap).join("statistics/tx_bytes"), tx).unwrap();
        std::fs::write(net.join(tap).join("statistics/rx_bytes"), rx).unwrap();
    }
    // The fake's taps are no tun devices, so the start knows no names and
    // the VM has no network figures; the file here names two.
    assert!(!h.dir(&id).join("taps").exists());
    assert_eq!(h.figures(&net).await[0].network, None);
    std::fs::write(h.dir(&id).join("taps"), "nlt1a2b\nnlt3c").unwrap();
    let figures = h.figures(&net).await;
    let slot = figures[0].slot;
    assert_eq!(
        figures,
        [Figures {
            vm: id.as_str().to_owned(),
            slot,
            vcpus: Some(spec().vcpus),
            disks: Some((1000 + u64::from(slot), 200)),
            network: Some((305, 46)),
        }]
    );
    // A name that isn't a tap's, or a counter that can't be read: no
    // network figures, never a short sum or a path out of the directory.
    for names in ["../etc\n", "nlt1a2b\nnlt9"] {
        std::fs::write(h.dir(&id).join("taps"), names).unwrap();
        assert_eq!(h.figures(&net).await[0].network, None, "{names}");
    }
    h.power_down(&id, &key("power-down")).await.unwrap();
    assert!(h.figures(&net).await.is_empty());
}

#[test]
fn a_taps_name_is_net_bridges() {
    for good in ["nlt0", "nlt0123456789ab"] {
        assert!(is_tap_name(good), "{good}");
    }
    for bad in [
        "nlt",
        "eth0",
        "nlt../x",
        "nltg",
        "nlt0123456789abc",
        "nlb120",
    ] {
        assert!(!is_tap_name(bad), "{bad}");
    }
}

#[tokio::test]
async fn incoming_defer_start_waits_for_handover_and_enforces_epoch_fence() {
    let (h, launcher) = host("incoming-defer");
    let id = spec().id;
    let verdict = h
        .start_incoming_entry(&spec(), b"{}", 3, 5, &key("start-incoming"))
        .await
        .unwrap();
    assert_eq!(verdict, Verdict::Done);

    // 1. QEMU was spawned with `-incoming defer`.
    let starts = launcher.0.starts.lock().unwrap().clone();
    assert_eq!(starts.len(), 1);
    assert!(
        starts[0].1.windows(2).any(|w| w == ["-incoming", "defer"]),
        "expected `-incoming defer` in QEMU args: {:?}",
        starts[0].1
    );

    // 2. While awaiting migration handover, `see()` reports `Qemu::Starting` and
    //    never issues QMP `cont` prematurely.
    let seen = h.see(&id).await.unwrap();
    assert!(
        matches!(seen.qemu, Qemu::Starting { version: 3, .. }),
        "expected Qemu::Starting, got {:?}",
        seen.qemu
    );
    assert!(
        !launcher
            .0
            .commands
            .lock()
            .unwrap()
            .iter()
            .any(|c| c == "cont"),
        "target must not resume before handover"
    );

    // 3. A stale epoch is rejected without resuming the guest.
    let err = h.migrate_incoming_cont(&id, 4).await.unwrap_err();
    assert!(
        err.to_string().contains("epoch mismatch"),
        "unexpected error: {err:#}"
    );
    assert!(
        !launcher
            .0
            .commands
            .lock()
            .unwrap()
            .iter()
            .any(|c| c == "cont")
    );

    // 4. Matching epoch issues QMP `cont` and transitions the VM to `Qemu::Running`.
    h.migrate_incoming_cont(&id, 5).await.unwrap();
    assert!(
        launcher
            .0
            .commands
            .lock()
            .unwrap()
            .iter()
            .any(|c| c == "cont"),
        "expected QMP cont after handover"
    );
    let seen = h.see(&id).await.unwrap();
    assert_eq!(seen.qemu, Qemu::Running { version: 3 });

    // Clean shutdown.
    h.power_down(&id, &key("power-down")).await.unwrap();
}
