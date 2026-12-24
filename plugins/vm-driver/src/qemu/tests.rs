#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::io::{BufRead as _, BufReader};
use std::sync::Arc;

use nl_vm_qemu::{Addressing, CloudInit, Disk, Mac, Nic};

use super::*;

const GREETING: &str = r#"{"QMP": {"version": {"qemu": {"micro": 2, "minor": 2, "major": 8}, "package": ""}, "capabilities": []}}"#;

/// What the fake QEMU was asked, and its exit.
#[derive(Default)]
struct Qemus {
    starts: Mutex<Vec<(u16, Vec<String>, usize)>>,
    exits: Mutex<BTreeMap<u16, oneshot::Sender<Exit>>>,
    powerdowns: Mutex<u32>,
    killed: Mutex<Vec<u16>>,
    busy: Mutex<Vec<u16>>,
    refuse: Mutex<bool>,
}

#[derive(Clone, Default)]
struct FakeLauncher(Arc<Qemus>);

impl FakeLauncher {
    fn exit(&self, slot: u16, exit: Exit) {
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
                let reply = match v["execute"].as_str().unwrap() {
                    "query-status" => {
                        serde_json::json!({"return": {"status": "running", "running": true}, "id": id})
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
    ) -> Result<(u16, oneshot::Receiver<Exit>), PoolError> {
        if *self.0.refuse.lock().unwrap() {
            return Err(PoolError::Refused(crate::pool::Reason::Setup, 13));
        }
        let slot = self.0.starts.lock().unwrap().len() as u16;
        self.0.starts.lock().unwrap().push((slot, args, fds.len()));
        let (tx, rx) = oneshot::channel();
        self.0.exits.lock().unwrap().insert(slot, tx);
        self.0.busy.lock().unwrap().push(slot);
        serve_qmp(fds.remove(0), self.0.clone(), slot, self.clone());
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
    async fn kill(&self, slot: u16) -> Result<()> {
        self.0.killed.lock().unwrap().push(slot);
        self.exit(slot, Exit::Signal(9));
        Ok(())
    }
}

#[derive(Default)]
struct FakeVolumes {
    open: Mutex<BTreeMap<String, u64>>,
    /// The highest epoch seen: lower ones are refused, as storage-local
    /// refuses them.
    fence: Mutex<u64>,
}

fn null() -> OwnedFd {
    std::fs::File::open("/dev/null").unwrap().into()
}

impl FakeVolumes {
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
    async fn open(&self, vm: &VmId, v: u64, e: u64, _: &ActionKey) -> Result<Verdict> {
        self.check(e)?;
        self.open.lock().unwrap().insert(vm.as_str().to_owned(), v);
        Ok(Verdict::Done)
    }
    async fn opened(&self, vm: &VmId) -> Result<Option<u64>> {
        Ok(self.open.lock().unwrap().get(vm.as_str()).copied())
    }
    async fn fds(&self, spec: &VmSpec, e: u64) -> Result<(OwnedFd, Vec<OwnedFd>)> {
        self.check(e)?;
        Ok((null(), spec.disks.iter().map(|_| null()).collect()))
    }
    async fn close(&self, vm: &VmId, _: u64, _: &ActionKey) -> Result<Verdict> {
        self.open.lock().unwrap().remove(vm.as_str());
        Ok(Verdict::Done)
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

struct FakeTaps;

impl Taps for FakeTaps {
    async fn open(&self, spec: &VmSpec, _: u64) -> Result<Vec<OwnedFd>> {
        Ok(spec.nics.iter().map(|_| null()).collect())
    }
    async fn close(&self, _: &VmId, _: u64) -> Result<()> {
        Ok(())
    }
}

fn spec() -> VmSpec {
    VmSpec {
        id: VmId::new("web-1").unwrap(),
        vcpus: 2,
        memory_mib: 1024,
        disks: vec![Disk {
            serial: "root".into(),
            read_only: false,
            boot: true,
        }],
        nics: vec![Nic {
            mac: Mac::new([0x52, 0x54, 0, 0, 0, 1]).unwrap(),
        }],
        cloud_init: Some(CloudInit {
            user: "nl".into(),
            ssh_keys: vec![],
            host_name: "web-1".into(),
            networks: vec![Addressing::Dhcp],
        }),
    }
}

fn run_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nl-vm-driver-qemu-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

type Host = QemuHost<FakeLauncher, FakeVolumes, FakeTaps>;

fn host(name: &str) -> (Host, FakeLauncher) {
    let launcher = FakeLauncher::default();
    (
        QemuHost::new(
            launcher.clone(),
            FakeVolumes::default(),
            FakeTaps,
            run_dir(name),
        ),
        launcher,
    )
}

fn key(step: &str) -> ActionKey {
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
        h.open_disks(&id, 3, 5, &key("open-disks")).await.unwrap(),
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
    launcher.exit(1, Exit::Code(1));
    let seen = eventually(&h, |q| matches!(q, Qemu::Exited { asked: false, .. })).await;
    assert_eq!(seen.crashes, 2);
    let _ = id;
}

#[tokio::test]
async fn kill_ends_the_slot() {
    let (h, launcher) = host("kill");
    let id = spec().id;
    h.start(&spec(), 3, 5, &key("start")).await.unwrap();
    assert_eq!(h.kill(&id, &key("kill")).await.unwrap(), Verdict::Done);
    assert_eq!(*launcher.0.killed.lock().unwrap(), [0]);
    let seen = eventually(&h, |q| matches!(q, Qemu::Exited { asked: true, .. })).await;
    assert_eq!(seen.crashes, 0);
    // Nothing to kill: done.
    assert_eq!(h.kill(&id, &key("kill")).await.unwrap(), Verdict::Done);
}

#[tokio::test]
async fn a_refused_epoch_is_fenced_and_drained() {
    let (h, launcher) = host("fenced");
    let id = spec().id;
    h.open_disks(&id, 3, 5, &key("open-disks")).await.unwrap();
    h.start(&spec(), 3, 5, &key("start")).await.unwrap();
    // A newer holder opened the volumes elsewhere at epoch 7.
    h.volumes.check(7).unwrap();
    assert_eq!(
        h.open_disks(&id, 4, 5, &key("open-disks")).await.unwrap(),
        Verdict::Failed
    );
    assert_eq!(h.see(&id).await.unwrap().qemu, Qemu::Fenced);
    assert!(h.running().await.unwrap().contains(&id));
    assert_eq!(h.drain(&id, 7, &key("drain")).await.unwrap(), Verdict::Done);
    assert_eq!(*launcher.0.killed.lock().unwrap(), [0]);
    let seen = eventually(&h, |q| matches!(q, Qemu::Exited { .. })).await;
    assert_eq!(seen.disks_open, None);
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
