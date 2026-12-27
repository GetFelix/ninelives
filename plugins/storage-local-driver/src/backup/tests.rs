#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fs;
use std::io::Read as _;

use nl_storage_local::Store;

use super::*;

const HOST: &str = "h1";

fn dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("nl-sl-backup-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// A step as `nl-backup` got it: its command line, and what came on each
/// descriptor.
#[derive(Debug, Clone)]
struct Called {
    of: Of,
    args: Vec<String>,
    read: Vec<Vec<u8>>,
}

/// `nl-backup` on this machine: it reads every descriptor whole, as a backup
/// does, and answers with `status`. The bucket is its own tests' to try.
#[derive(Default)]
struct Fake {
    called: Mutex<Vec<Called>>,
    status: Mutex<u8>,
}

impl Steps for Arc<Fake> {
    async fn call(&self, of: Of, args: Vec<String>, fds: Vec<OwnedFd>) -> Result<Outcome> {
        let read = fds
            .into_iter()
            .map(|fd| {
                let mut bytes = Vec::new();
                std::fs::File::from(fd).read_to_end(&mut bytes).unwrap();
                bytes
            })
            .collect();
        self.called.lock().unwrap().push(Called { of, args, read });
        let status = *self.status.lock().unwrap();
        let text = if status == 0 {
            ""
        } else {
            "the bucket said no\n"
        };
        Ok(Outcome {
            status,
            text: text.to_owned(),
        })
    }
}

/// A machine: its store, and the plugin over it with a fake `nl-backup`.
struct Machine {
    dir: PathBuf,
    nl_backup: Arc<Fake>,
    plugin: BackupPlugin<Arc<Fake>>,
}

fn machine(name: &str) -> Machine {
    let dir = dir(name);
    fs::create_dir(dir.join("store")).unwrap();
    let store = Store::open(&dir.join("store"), 1 << 30).unwrap();
    let nl_backup = Arc::new(Fake::default());
    let plugin = BackupPlugin {
        store: Arc::new(Mutex::new(store)),
        steps: nl_backup.clone(),
        host: HOST.to_owned(),
        dir: steps_dir(&dir.join("state")),
    };
    Machine {
        dir,
        nl_backup,
        plugin,
    }
}

impl Machine {
    /// A volume of `vm`'s with some bytes in it.
    fn volume(&self, id: &str, vm: &str) {
        let id = VolumeId::new(id).unwrap();
        let step = Step {
            volume: id.clone(),
            epoch: 1,
            key: Key::new(format!("make-{id}").as_bytes()).unwrap(),
            action: Action::Create {
                length: 8 << 20,
                owner: VolumeId::new(vm).unwrap(),
            },
        };
        lock(&self.plugin.store).step(&step).unwrap();
        let file = self.dir.join("store/volumes").join(format!("{id}.raw"));
        let mut bytes = fs::read(&file).unwrap();
        bytes[..11].copy_from_slice(b"hello there");
        fs::write(&file, bytes).unwrap();
    }

    /// One round of the host loop for `step`: what `next` says, taken.
    async fn round(&self, step: &str, desired: Option<&Desired>, placed: bool) -> Next {
        let resource = format!("{STEP}{step}");
        let seen = self.plugin.see(&resource).await.unwrap();
        let next = self
            .plugin
            .next(&resource, desired, &seen, &State::Held, 0, placed);
        if let Next::Step(what) = &next {
            let key = ActionKey {
                resource: resource.clone(),
                desired_version: 1,
                step: what.clone(),
                intent: 1,
            };
            self.plugin
                .act(&resource, what, desired, 1, 1, &key)
                .await
                .unwrap();
        }
        next
    }

    async fn status(&self, step: &str) -> Value {
        let seen = self.plugin.see(&format!("{STEP}{step}")).await.unwrap();
        self.plugin.status(&seen)
    }

    /// Takes `step` from its first round to its end: started, the go, run.
    async fn run(&self, step: &str, what: Value) -> Value {
        // The host loop asks before it has read the entry.
        assert_eq!(self.round(step, None, true).await, Next::Wait);
        let waiting = desired(&what, false);
        assert_eq!(
            self.round(step, Some(&waiting), true).await,
            Next::Step("start".into())
        );
        assert_eq!(self.status(step).await["state"], "started");
        // Nothing more until the controller says go.
        assert_eq!(
            self.round(step, Some(&waiting), true).await,
            Next::WaitFor(WAIT)
        );
        let go = desired(&what, true);
        assert_eq!(
            self.round(step, Some(&go), true).await,
            Next::Step("run".into())
        );
        assert_eq!(self.round(step, Some(&go), true).await, Next::Settled);
        self.status(step).await
    }

    fn snapshots(&self) -> usize {
        lock(&self.plugin.store)
            .probe()
            .unwrap()
            .into_iter()
            .filter_map(|seen| seen.record)
            .map(|r| r.snapshots.len())
            .sum()
    }
}

fn desired(what: &Value, go: bool) -> Desired {
    let mut entry = json!({"format": 1, "host": HOST, "what": what, "deadline_s": 3600});
    if go {
        entry["go"] = json!(true);
        entry["started_s"] = json!(1_800_000_000);
    }
    Desired::Set {
        version: 1,
        value: entry.to_string().into_bytes(),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stopped_vm_is_backed_up_then_pruned_then_collected() {
    let m = machine("whole");
    m.volume("web-disk0", "web");
    m.volume("web-disk1", "web");
    m.volume("db-disk0", "db");
    let what = json!({"kind": "back_up", "vm": "web", "backup": "b-7-0"});
    let status = m.run("b-7-0", what).await;
    assert_eq!(status, json!({"state": "backed_up"}), "{status}");
    let called = m.nl_backup.called.lock().unwrap().clone();
    assert_eq!(called.len(), 1);
    assert!(called.iter().all(|c| matches!(&c.of, Of::Step(_))));
    let args = called[0].args.join(" ");
    assert_eq!(
        args,
        "--timeout 3600 back-up --vm web --backup b-7-0 --time 1800000000 --spec-fd 3 \
         --disk web-disk0=4 --disk web-disk1=5"
    );
    // The spec, then each disk as it was at the snapshot, whole.
    let spec: Value = serde_json::from_slice(&called[0].read[0]).unwrap();
    assert_eq!(
        spec["disks"][1],
        json!({"serial": "web-disk1", "length": 8 << 20})
    );
    for disk in &called[0].read[1..] {
        assert_eq!(disk.len(), 8 << 20);
        assert_eq!(&disk[..11], b"hello there");
    }
    // The snapshots were only for the read.
    assert_eq!(m.snapshots(), 0);

    // Off the list: its file goes, then the step is let go of.
    assert_eq!(
        m.round("b-7-0", None, false).await,
        Next::Step("forget".into())
    );
    assert_eq!(m.round("b-7-0", None, false).await, Next::Release);

    let what = json!({"kind": "prune", "vm": "web", "backups": ["b-1-0", "b-2-0"]});
    assert_eq!(m.run("p-9", what).await, json!({"state": "pruned"}));
    let what = json!({"kind": "collect"});
    assert_eq!(m.run("c-a", what).await, json!({"state": "collected"}));
    let called = m.nl_backup.called.lock().unwrap().clone();
    let lines: Vec<String> = called[1..].iter().map(|c| c.args.join(" ")).collect();
    assert_eq!(
        lines,
        [
            "--timeout 3600 delete --vm web --backup b-1-0",
            "--timeout 3600 delete --vm web --backup b-2-0",
            "--timeout 3600 collect",
        ]
    );
    let _ = fs::remove_dir_all(&m.dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn what_nl_backup_refuses_is_the_steps_reason_and_its_snapshots_go() {
    let m = machine("no");
    m.volume("web-disk0", "web");
    *m.nl_backup.status.lock().unwrap() = 1;
    let what = json!({"kind": "back_up", "vm": "web", "backup": "b-3-0"});
    let status = m.run("b-3-0", what).await;
    assert_eq!(
        status,
        json!({"state": "failed", "reason": "the bucket said no"})
    );
    assert_eq!(m.snapshots(), 0);
    let _ = fs::remove_dir_all(&m.dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_running_vm_or_one_with_no_volume_here_is_not_backed_up() {
    let m = machine("refused");
    m.volume("web-disk0", "web");
    let id = VolumeId::new("web-disk0").unwrap();
    let vm = VolumeId::new("web").unwrap();
    let open = lock(&m.plugin.store)
        .attach(&id, &vm, 1, 1, false, false)
        .unwrap();
    let what = json!({"kind": "back_up", "vm": "web", "backup": "b-1-0"});
    let status = m.run("b-1-0", what).await;
    assert_eq!(status["state"], "failed");
    assert!(
        status["reason"].as_str().unwrap().contains("running"),
        "{status}"
    );
    let what = json!({"kind": "back_up", "vm": "db", "backup": "b-2-0"});
    let status = m.run("b-2-0", what).await;
    assert_eq!(status["state"], "failed");
    assert!(m.nl_backup.called.lock().unwrap().is_empty());
    // It stops, and its volume stays attached to it.
    drop(open);
    let seen = lock(&m.plugin.store).see(&id).unwrap();
    assert!(seen.record.unwrap().attached);
    let what = json!({"kind": "back_up", "vm": "web", "backup": "b-3-0"});
    assert_eq!(m.run("b-3-0", what).await["state"], "backed_up");
    assert_eq!(m.snapshots(), 0);
    let _ = fs::remove_dir_all(&m.dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_step_for_another_machine_or_off_the_list_does_nothing() {
    let m = machine("other");
    let mut entry = json!({"format": 1, "host": "h2", "deadline_s": 3600, "go": true,
        "started_s": 1, "what": {"kind": "collect"}});
    let theirs = Desired::Set {
        version: 1,
        value: entry.to_string().into_bytes(),
    };
    assert_eq!(m.round("c-1", Some(&theirs), true).await, Next::Release);
    entry["host"] = json!(HOST);
    let ours = Desired::Set {
        version: 1,
        value: entry.to_string().into_bytes(),
    };
    assert_eq!(m.round("c-1", Some(&ours), false).await, Next::Release);
    assert_eq!(m.status("c-1").await["state"], "waiting");
    let _ = fs::remove_dir_all(&m.dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_run_under_way_when_the_program_stopped_ends_unknown() {
    let m = machine("unknown");
    let what = json!({"kind": "collect"});
    m.round("c-2", Some(&desired(&what, false)), true).await;
    // As if the program stopped in the middle of the run.
    let kept = Kept {
        started: true,
        ran: true,
        ..Kept::default()
    };
    m.plugin.keep("c-2", &kept).unwrap();
    let intent = Intent {
        resource: format!("{STEP}c-2"),
        epoch: 1,
        desired_version: 1,
        step: "run".to_owned(),
    };
    let key = intent.key(1);
    assert_eq!(
        m.plugin.probe(&intent, &key).await.unwrap(),
        Verdict::Unknown
    );
    assert_eq!(m.status("c-2").await, json!({"state": "unknown"}));
    let go = desired(&what, true);
    assert_eq!(m.round("c-2", Some(&go), true).await, Next::Settled);
    let _ = fs::remove_dir_all(&m.dir);
}

#[test]
fn a_list_names_steps_and_nothing_else() {
    let plugin = BackupPlugin {
        store: Arc::new(Mutex::new(Store::open(&dir("list"), 1 << 20).unwrap())),
        steps: Arc::new(Fake::default()),
        host: HOST.to_owned(),
        dir: PathBuf::new(),
    };
    let keys = plugin
        .list(br#"{"format": 1, "steps": ["b-1-0", "c-2"]}"#)
        .unwrap();
    assert_eq!(
        keys.into_iter().collect::<Vec<_>>(),
        ["vm-backup.step.b-1-0", "vm-backup.step.c-2"]
    );
    for bad in [
        &br#"{"format": 2, "steps": []}"#[..],
        br#"{"format": 1, "steps": ["../x"]}"#,
        br#"{"format": 1}"#,
    ] {
        assert!(plugin.list(bad).is_err());
    }
}
