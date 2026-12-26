//! A network, a volume and a VM made, changed and deleted through fx on a real
//! broker: NineLives' admission and the `ipam` and `vm-placement` controllers
//! run as felixd workloads, and two drivers stand in for one machine's vm-qemu
//! and storage-local. scripts/fx_e2e.py starts the cluster and runs this with
//! `NL_FX_E2E` and fx's settings set; without them it says so and passes.
//!
//! Every step is checked from the records too, not only from what fx says:
//! admission's decisions, the controllers' outputs and the view the drivers
//! follow.
//!
//! The drivers do what the real ones say they did, and nothing else: they read
//! their machine's list and each entry in vm-placement's view `desired`, as
//! felixd-driver does, and publish an event on `obs.<plugin>` as the
//! machine's driver principal for each change, with the statuses of
//! vm-driver's and storage-local-driver's `wire::status`. They claim nothing
//! and start no QEMU. A real driver writes the resource's `observed` entry
//! with its claim's lease token; these hold no claim, so the operator writes
//! the same entry for them.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use felix_client::{AckMode, Client};
use felixd_core::output::{self, Record};
use felixd_core::views::{Entry, Value as ViewValue};
use ninelives_reader::conn::{Conn, broker};
use ninelives_reader::felix::{self, Felix};
use ninelives_reader::path::StreamRef;
use ninelives_reader::walk::{self, Log};
use serde_json::{Value, json};

const SYSTEM: &str = "system";
const VIEWS: &str = "views";
/// How long a controller has to act on what it was told.
const WITHIN: Duration = Duration::from_secs(60);
/// How often the drivers look at the view.
const LOOK: Duration = Duration::from_millis(250);
/// How often a driver says again what its machine has, as driver-host does
/// every two minutes.
const SAY_AGAIN: Duration = Duration::from_secs(60);

// --- the cluster's settings -------------------------------------------------

struct Setup {
    conn: Conn,
    drivers: Vec<DriverSetup>,
    /// The programs of the image path, when they are to run too.
    services: Option<Value>,
}

#[derive(Clone)]
struct DriverSetup {
    host: String,
    incarnation: String,
    plugin: String,
    principal: String,
    conn: Conn,
    has: Value,
}

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

fn conn(token_file: &str) -> Conn {
    Conn {
        brokers: env("FX_BROKERS")
            .split(',')
            .map(|b| broker(b).unwrap())
            .collect(),
        server_name: env("FX_SERVER_NAME"),
        tenant: env("FX_TENANT"),
        namespace: SYSTEM.to_owned(),
        token_file: token_file.into(),
        ca_file: env("FX_CA_FILE").into(),
        identity: None,
        timeout: Duration::from_secs(30),
    }
}

fn setup() -> Option<Setup> {
    let file = std::env::var("NL_FX_E2E").ok()?;
    let given: Value = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
    let drivers = given["drivers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| DriverSetup {
            host: d["host"].as_str().unwrap().to_owned(),
            incarnation: d["incarnation"].as_str().unwrap().to_owned(),
            plugin: d["plugin"].as_str().unwrap().to_owned(),
            principal: d["principal"].as_str().unwrap().to_owned(),
            conn: conn(d["token_file"].as_str().unwrap()),
            has: d["has"].clone(),
        })
        .collect();
    Some(Setup {
        conn: conn(&env("FX_TOKEN_FILE")),
        drivers,
        services: given.get("services").cloned(),
    })
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

// --- the drivers ------------------------------------------------------------

/// One machine's driver of one plugin.
struct Driver {
    setup: DriverSetup,
    client: Arc<Client>,
    /// Writes the `observed` entries that a claim's lease token would.
    operator: Arc<Client>,
    /// The status last said of each resource.
    said: BTreeMap<String, Value>,
    /// When it last said what its machine has.
    has_said: Option<Instant>,
}

impl Driver {
    async fn view(&self, key: &str) -> Option<Entry> {
        let key = format!("vm-placement/desired/{key}");
        let c = &self.setup.conn;
        let got = self
            .client
            .cache_get(&c.tenant, SYSTEM, VIEWS, &key)
            .await
            .unwrap_or_else(|e| panic!("{} reading {key}: {e:#}", self.setup.plugin));
        got.map(|bytes| Entry::decode(&bytes).unwrap())
    }

    async fn publish(&mut self, resource: &str, status: Value, acted_on: u64) {
        if self.said.get(resource) == Some(&status) {
            return;
        }
        // felixd-driver's observed::Event, format 1.
        let event = json!({"format": 1, "value": {"resource": resource, "observed": {
            "status": status, "acted_on": acted_on, "epoch": 1, "host": self.setup.host}}});
        let c = &self.setup.conn;
        self.client
            .publish_batch_keyed(
                &c.tenant,
                SYSTEM,
                &format!("obs.{}", self.setup.plugin),
                resource.as_bytes().to_vec().into(),
                vec![event.to_string().into_bytes()],
                AckMode::PerBatch,
            )
            .await
            .unwrap_or_else(|e| panic!("{} publishing about {resource}: {e:#}", self.setup.plugin));
        // felixd-driver's Observed, format 1.
        let entry = json!({"format": 1, "value": event["value"]["observed"]});
        self.operator
            .cache_put(
                &c.tenant,
                SYSTEM,
                "observed",
                resource,
                entry.to_string().into_bytes().into(),
                None,
            )
            .await
            .unwrap_or_else(|e| panic!("writing {resource}'s observed entry: {e:#}"));
        self.said.insert(resource.to_owned(), status);
    }

    /// Says what the machine has, as driver-host's `machine_event`.
    async fn say_has(&mut self) {
        if self.has_said.is_some_and(|at| at.elapsed() < SAY_AGAIN) {
            return;
        }
        let mut has = self.setup.has.clone();
        has["incarnation"] = json!(self.setup.incarnation);
        let resource = format!("{}.host.{}", self.setup.plugin, self.setup.host);
        self.said.remove(&resource);
        self.publish(&resource, has, 0).await;
        self.has_said = Some(Instant::now());
    }

    /// The names on the machine's list in the view, and the list's version.
    async fn listed(&self, field: &str) -> Vec<String> {
        let key = format!("{}.host.{}", self.setup.plugin, self.setup.host);
        match self.view(&key).await.map(|e| e.value) {
            Some(ViewValue::Payload(bytes)) => {
                let list: Value = serde_json::from_slice(&bytes).unwrap();
                list[field]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap().to_owned())
                    .collect()
            }
            Some(ViewValue::Elsewhere) => panic!("{key} is too large for the view"),
            Some(ViewValue::Deleted) | None => Vec::new(),
        }
    }

    async fn look(&mut self) {
        self.say_has().await;
        match self.setup.plugin.as_str() {
            "storage-local" => self.look_volumes().await,
            "vm-qemu" => self.look_vms().await,
            other => panic!("no stand-in for {other}"),
        }
    }

    /// storage-local-driver's `wire::status` of each volume listed: present at
    /// the length asked for, or deleted once its entry is.
    async fn look_volumes(&mut self) {
        let host = self.setup.host.clone();
        for id in self.listed("volumes").await {
            let key = format!("storage-local.volume.{id}");
            let Some(entry) = self.view(&key).await else {
                continue;
            };
            let status = match entry.value {
                ViewValue::Payload(bytes) => {
                    let want: Value = serde_json::from_slice(&bytes).unwrap();
                    json!({"state": "present", "length": want["length"], "owner": want["owner"],
                        "attached": null, "hosts": [host]})
                }
                ViewValue::Deleted => json!({"state": "deleted", "hosts": [host]}),
                ViewValue::Elsewhere => panic!("{key} is too large for the view"),
            };
            self.publish(&key, status, entry.at).await;
        }
    }

    /// vm-driver's `wire::status` of each VM: running or stopped as its power
    /// says while it is listed, and nothing of it here once it isn't.
    async fn look_vms(&mut self) {
        let listed = self.listed("vms").await;
        let known: Vec<String> = self
            .said
            .keys()
            .filter_map(|k| k.strip_prefix("vm-qemu.vm."))
            .map(str::to_owned)
            .collect();
        for name in &listed {
            let key = format!("vm-qemu.vm.{name}");
            let Some(entry) = self.view(&key).await else {
                continue;
            };
            let status = match entry.value {
                ViewValue::Payload(bytes) => {
                    let want: Value = serde_json::from_slice(&bytes).unwrap();
                    match want["power"].as_str() {
                        Some("on") => json!({"state": "running", "version": 1, "here": true}),
                        _ => json!({"state": "stopped", "here": true}),
                    }
                }
                ViewValue::Deleted => json!({"state": "stopped", "here": false}),
                ViewValue::Elsewhere => panic!("{key} is too large for the view"),
            };
            self.publish(&key, status, entry.at).await;
        }
        for name in known.iter().filter(|n| !listed.contains(n)) {
            let key = format!("vm-qemu.vm.{name}");
            self.publish(&key, json!({"state": "stopped", "here": false}), 0)
                .await;
        }
    }
}

/// Runs the drivers until `stop`, on a thread of their own.
fn drivers(
    setups: Vec<DriverSetup>,
    operator: Conn,
    stop: Arc<AtomicBool>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        runtime().block_on(async move {
            let operator = felix::client(&operator).await.unwrap();
            let mut drivers = Vec::new();
            for setup in setups {
                let client = felix::client(&setup.conn).await.unwrap();
                drivers.push(Driver {
                    setup,
                    client,
                    operator: operator.clone(),
                    said: BTreeMap::new(),
                    has_said: None,
                });
            }
            while !stop.load(Ordering::Relaxed) {
                for driver in &mut drivers {
                    driver.look().await;
                }
                tokio::time::sleep(LOOK).await;
            }
        });
    })
}

// --- fx ---------------------------------------------------------------------

struct Said {
    status: i32,
    stdout: String,
    stderr: String,
}

impl Said {
    fn json(&self) -> Value {
        serde_json::from_str(&self.stdout)
            .unwrap_or_else(|e| panic!("not JSON ({e}): {}\n{}", self.stdout, self.stderr))
    }
}

fn fx(args: &[&str]) -> Said {
    let out = Command::new(env!("CARGO_BIN_EXE_fx"))
        .args(args)
        .output()
        .unwrap();
    let said = Said {
        status: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    };
    eprintln!(
        "$ fx {}\n{}{}exit {}",
        args.join(" "),
        said.stdout,
        said.stderr,
        said.status
    );
    said
}

/// `fx <line> --json`, which must exit with `status`. The line is split at
/// spaces.
fn fx_json(line: &str, status: i32) -> Value {
    let mut args: Vec<&str> = line.split_whitespace().collect();
    args.push("--json");
    let said = fx(&args);
    assert_eq!(said.status, status, "fx {line}");
    said.json()
}

/// A request fx says was done by its controller, with that outcome.
fn done(line: &str, outcome: &str) -> Value {
    let said = fx_json(line, 0);
    assert_eq!(said["outcome"], outcome, "{said}");
    said
}

/// A request fx says was refused, by whom and with which word.
fn refused(line: &str, by: &str, word: &str) -> Value {
    let said = fx_json(line, 1);
    assert_eq!(said["outcome"], "refused", "{said}");
    assert_eq!(said["by"], by, "{said}");
    match by {
        "admission" => assert!(
            said["reason"] == word || said["word"] == word,
            "admission said {} / {}, not {word}",
            said["reason"],
            said["word"]
        ),
        _ => assert_eq!(said["word"], word, "{said}"),
    }
    said
}

// --- the records ------------------------------------------------------------

struct Records {
    felix: Felix,
}

/// One output of a workload: its name, key and payload.
#[derive(Debug, Clone)]
struct Out {
    name: String,
    key: String,
    payload: Vec<u8>,
}

impl Records {
    async fn outputs(&self, stream: &str) -> Vec<Out> {
        let stream = StreamRef::named(stream);
        let tail = walk::served(|| self.felix.tail(&stream)).await.unwrap();
        let records = walk::read(&self.felix, &stream, 0, tail).await.unwrap();
        records
            .iter()
            .filter_map(|r| match output::decode(&r.payload).ok()? {
                Record::Output(_, a) => Some(Out {
                    name: a.name.to_owned(),
                    key: String::from_utf8_lossy(a.key.unwrap_or_default()).into_owned(),
                    payload: a.payload.to_vec(),
                }),
                _ => None,
            })
            .collect()
    }

    /// The latest output named `name` keyed `key` on `stream`, as JSON, or
    /// `None` if there is none or it deleted the key.
    async fn latest(&self, stream: &str, name: &str, key: &str) -> Option<Value> {
        let found = self.outputs(stream).await;
        let last = found
            .iter()
            .rev()
            .find(|o| o.name == name && o.key == key)?;
        (!last.payload.is_empty()).then(|| serde_json::from_slice(&last.payload).unwrap())
    }

    /// Admission's decision on the request at `request` on `sys.intake`.
    async fn decision(&self, request: u64) -> Value {
        let found = self.outputs("wl.admission.out").await;
        let decisions: Vec<Value> = found
            .iter()
            .filter_map(|o| serde_json::from_slice::<Value>(&o.payload).ok())
            .filter(|d| d["request"] == request)
            .collect();
        assert_eq!(decisions.len(), 1, "decisions of {request}: {decisions:?}");
        decisions[0].clone()
    }

    /// The controller's answer to the decision at `decision`.
    async fn answer(&self, stream: &str, decision: u64) -> Value {
        self.latest(stream, "answers", &decision.to_string())
            .await
            .unwrap_or_else(|| panic!("no answer to {decision} on {stream}"))
    }

    /// vm-placement's view entry of `key`, as JSON, or `None` without one.
    async fn view(&self, key: &str) -> Option<Value> {
        let key = format!("vm-placement/desired/{key}");
        let bytes = self.felix.cache_get(VIEWS, &key).await.unwrap()?;
        match Entry::decode(&bytes).unwrap().value {
            ViewValue::Payload(p) => Some(serde_json::from_slice(&p).unwrap()),
            ViewValue::Deleted => None,
            ViewValue::Elsewhere => panic!("{key} is elsewhere"),
        }
    }

    async fn until<T, F, Fut>(&self, what: &str, mut check: F) -> T
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Option<T>>,
    {
        let started = Instant::now();
        loop {
            if let Some(found) = check().await {
                return found;
            }
            assert!(started.elapsed() < WITHIN, "{what}: not within {WITHIN:?}");
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    }
}

fn offset(said: &Value, field: &str) -> u64 {
    said[field]
        .as_u64()
        .unwrap_or_else(|| panic!("no {field}: {said}"))
}

// --- the test ---------------------------------------------------------------

#[test]
fn a_network_a_volume_and_a_vm_through_fx_on_a_broker() {
    let Some(setup) = setup() else {
        eprintln!(
            "skipped: NL_FX_E2E is not set; scripts/fx_e2e.py starts a cluster and runs this"
        );
        return;
    };
    if setup.services.is_some() {
        eprintln!("skipped: this cluster is for the images' test");
        return;
    }
    let stop = Arc::new(AtomicBool::new(false));
    let machine = setup.drivers[0].host.clone();
    for d in &setup.drivers {
        assert_eq!(d.host, machine, "one machine");
        assert_eq!(d.principal.len(), 64, "{}", d.principal);
    }
    let drivers = drivers(setup.drivers.clone(), setup.conn.clone(), stop.clone());
    let rt = runtime();
    let records = Records {
        felix: rt.block_on(Felix::connect(&setup.conn)).unwrap(),
    };
    let r = &records;

    // A network, and a volume by itself: on no machine until a VM has it.
    let net = done(
        "network create e2e-net --subnet 10.20.0.0/24 --pool 10.20.0.10-10.20.0.99",
        "written",
    );
    assert_eq!(
        rt.block_on(r.decision(offset(&net, "intake")))["outcome"],
        "granted"
    );
    let network = rt
        .block_on(r.latest("wl.ipam.out", "out", "network/e2e-net"))
        .expect("the network's record");
    assert_eq!(network["subnet"], "10.20.0.0/24", "{network}");

    let vol = done("volume create e2e-data --size 2GiB", "made");
    assert!(vol["answer"]["host"].is_null(), "{vol}");
    let data = rt
        .block_on(r.latest("wl.vm-placement.out", "out", "volume/e2e-data"))
        .expect("the volume's record");
    assert_eq!(data["length"], 2u64 << 30, "{data}");
    assert!(data["host"].is_null() && data["vm"].is_null(), "{data}");

    // A VM with a new boot disk, that volume and a card on the network.
    let vm = done(
        "vm create e2e-vm --vcpus 2 --memory 1GiB --disk new:4GiB --disk e2e-data --network e2e-net",
        "placed",
    );
    assert_eq!(vm["answer"]["host"], machine.as_str(), "{vm}");
    // Its entry is written once the machine's storage-local says its volumes are there.
    let entry = rt.block_on(r.until("e2e-vm's entry in the view", || r.view("vm-qemu.vm.e2e-vm")));
    let disks = entry["spec"]["disks"].as_array().unwrap().clone();
    assert!(disks.len() >= 2, "{entry}");
    let data = rt
        .block_on(r.latest("wl.vm-placement.out", "out", "volume/e2e-data"))
        .unwrap();
    assert_eq!(
        (&data["vm"], &data["host"]),
        (&json!("e2e-vm"), &json!(machine)),
        "{data}"
    );
    let data_id = data["id"].as_str().unwrap().to_owned();
    assert!(
        disks.iter().any(|d| d["volume"] == data_id.as_str()),
        "{data_id} not in {entry}"
    );
    let file = rt
        .block_on(r.view(&format!("storage-local.volume.{data_id}")))
        .expect("the volume's file");
    assert_eq!(
        (&file["host"], &file["length"]),
        (&json!(machine), &json!(2u64 << 30))
    );
    let list = rt
        .block_on(r.view(&format!("vm-qemu.host.{machine}")))
        .unwrap();
    assert_eq!(list["vms"], json!(["e2e-vm"]), "{list}");
    // The card's address, from the network's pool.
    let lease = rt.block_on(r.until("e2e-vm's lease", || {
        r.latest("wl.ipam.out", "out", "lease/e2e-vm/0")
    }));
    let address = lease["address"].as_str().unwrap_or_default().to_owned();
    assert!(address.starts_with("10.20.0."), "{lease}");

    done("vm start e2e-vm", "changed");
    rt.block_on(r.until("e2e-vm on", || async {
        r.view("vm-qemu.vm.e2e-vm")
            .await
            .filter(|e| e["power"] == "on")
    }));

    // What fx lists is what the controllers recorded and the drivers said.
    let running = format!("running on {machine}");
    rt.block_on(r.until("fx ls /vm says e2e-vm runs", || async {
        let vms = fx_json("ls /vm", 0);
        let entries = vms["entries"].as_array().unwrap();
        let says = entries.iter().find(|e| e["name"] == "e2e-vm")?["says"].clone();
        says.as_str()?.contains(&running).then_some(())
    }));
    let vols = fx_json("ls /vol", 0);
    let text = vols.to_string();
    assert!(
        text.contains("e2e-data") && text.contains(&data_id),
        "{vols}"
    );
    let nets = fx_json("ls /net", 0);
    assert!(nets.to_string().contains("e2e-net"), "{nets}");
    let leases = fx_json("ls /net/e2e-net/leases", 0);
    assert!(leases.to_string().contains(&address), "{leases}");

    // Refused: over the machine's memory, without a grant, a volume that
    // another VM has, and a change made after the description was read.
    let big = refused(
        "vm create e2e-big --vcpus 1 --memory 64GiB --disk new:1GiB",
        "vm-placement",
        "no_room",
    );
    let answer = rt.block_on(r.answer("wl.vm-placement.out", offset(&big, "decision")));
    assert_eq!(answer["outcome"], "refused", "{answer}");
    let stranger = refused(
        "vm create stranger --vcpus 1 --memory 512MiB --disk new:1GiB",
        "admission",
        "no_grant",
    );
    let decision = rt.block_on(r.decision(offset(&stranger, "intake")));
    assert_eq!(decision["outcome"], "rejected", "{decision}");
    assert!(rt.block_on(r.view("vm-qemu.vm.stranger")).is_none());

    done(
        "vm create e2e-vm2 --vcpus 1 --memory 512MiB --disk new:1GiB",
        "placed",
    );
    refused("volume attach e2e-data e2e-vm2", "vm-placement", "attached");
    let data = rt
        .block_on(r.latest("wl.vm-placement.out", "out", "volume/e2e-data"))
        .unwrap();
    assert_eq!(data["vm"], "e2e-vm", "{data}");

    // Detached and attached again: the volume's record says whose it is.
    done("volume detach e2e-data e2e-vm", "changed");
    rt.block_on(r.until("e2e-data detached", || async {
        r.latest("wl.vm-placement.out", "out", "volume/e2e-data")
            .await
            .filter(|d| d["vm"].is_null())
    }));
    done("volume attach e2e-data e2e-vm", "changed");
    rt.block_on(r.until("e2e-data attached", || async {
        r.latest("wl.vm-placement.out", "out", "volume/e2e-data")
            .await
            .filter(|d| d["vm"] == "e2e-vm")
    }));

    // A reconfigure with `if`: the description as described, then again with
    // the same `if` once something else has changed the VM.
    let described = fx_json("vm describe e2e-vm", 0);
    let then = offset(&described, "if").to_string();
    let mut body = described["body"].clone();
    body["memory_mib"] = json!(2048);
    let dir = std::env::temp_dir().join(format!("fx-e2e-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("e2e-vm.json");
    std::fs::write(&file, body.to_string()).unwrap();
    let file = file.to_str().unwrap();
    assert!(!file.contains(char::is_whitespace), "{file}");
    let reconfigure = format!("vm reconfigure e2e-vm -f {file} --if {then}");
    done(&reconfigure, "changed");
    rt.block_on(r.until("e2e-vm with 2 GiB", || async {
        r.view("vm-qemu.vm.e2e-vm")
            .await
            .filter(|e| e["spec"]["memory_mib"] == 2048)
    }));
    refused(&reconfigure, "admission", "changed_since");
    done("vm reconfigure e2e-vm --vcpus 3", "changed");
    rt.block_on(r.until("e2e-vm with 3 vCPUs", || async {
        r.view("vm-qemu.vm.e2e-vm")
            .await
            .filter(|e| e["spec"]["vcpus"] == 3)
    }));

    done("vm stop e2e-vm", "changed");
    rt.block_on(r.until("e2e-vm off", || async {
        r.view("vm-qemu.vm.e2e-vm")
            .await
            .filter(|e| e["power"] == "off")
    }));

    // Deleted with their volumes, then the network.
    for name in ["e2e-vm", "e2e-vm2"] {
        let deleting = done(&format!("vm delete {name} --volumes delete"), "deleting");
        let decision = offset(&deleting, "decision");
        rt.block_on(r.until(&format!("{name} deleted"), || async {
            let all = r.outputs("wl.vm-placement.out").await;
            all.iter()
                .rev()
                .find(|o| {
                    o.name == "answers"
                        && o.key == decision.to_string()
                        && serde_json::from_slice::<Value>(&o.payload)
                            .is_ok_and(|a| a["outcome"] == "deleted")
                })
                .map(|_| ())
        }));
        assert!(rt.block_on(r.view(&format!("vm-qemu.vm.{name}"))).is_none());
    }
    // The volumes made for them went with them; a volume made by itself is
    // only detached, and goes by its own delete.
    for made_for in ["e2e-vm-disk0", "e2e-vm2-disk0"] {
        let key = format!("volume/{made_for}");
        let left = rt.block_on(r.latest("wl.vm-placement.out", "out", &key));
        assert!(left.is_none(), "{made_for} is still recorded: {left:?}");
    }
    let data = rt
        .block_on(r.latest("wl.vm-placement.out", "out", "volume/e2e-data"))
        .expect("e2e-data kept");
    assert!(data["vm"].is_null(), "{data}");
    done("volume delete e2e-data", "deleting");
    rt.block_on(r.until("e2e-data deleted", || async {
        r.latest("wl.vm-placement.out", "out", "volume/e2e-data")
            .await
            .is_none()
            .then_some(())
    }));
    assert!(
        rt.block_on(r.view(&format!("storage-local.volume.{data_id}")))
            .is_none()
    );
    let vols = fx_json("ls /vol", 0);
    assert!(!vols.to_string().contains("e2e-"), "{vols}");
    let list = rt.block_on(r.view(&format!("vm-qemu.host.{machine}")));
    assert!(
        list.as_ref().is_none_or(|l| l["vms"] == json!([])),
        "{list:?}"
    );
    rt.block_on(r.until("e2e-vm's lease released", || async {
        r.latest("wl.ipam.out", "out", "lease/e2e-vm/0")
            .await
            .is_none()
            .then_some(())
    }));
    done("network delete e2e-net", "deleted");
    rt.block_on(r.until("e2e-net gone", || async {
        r.latest("wl.ipam.out", "out", "network/e2e-net")
            .await
            .is_none()
            .then_some(())
    }));
    let nets = fx_json("ls /net", 0);
    assert!(!nets.to_string().contains("e2e-net"), "{nets}");

    stop.store(true, Ordering::Relaxed);
    drivers.join().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

// --- images -----------------------------------------------------------------

/// A disk image from this computer to a VM's disk, by its name (vm-images.md):
/// `fx image upload` to a bucket, by links that `nl-links` signs, and onto the
/// machine by `nl-storage-local` and `nl-backup serve`, the programs
/// themselves. The bucket is a stand-in in this process, and so is QEMU.
#[cfg(target_os = "linux")]
mod images {
    use std::fs::{self, File};
    use std::io::Write as _;
    use std::os::unix::fs::{FileExt as _, MetadataExt as _};
    use std::path::{Path, PathBuf};
    use std::process::Child;

    use nl_vm_backup::standin::Bucket;

    use super::*;

    const MIB: usize = 1 << 20;

    /// The programs, stopped when the test ends, however it does.
    struct Programs(Vec<Child>);

    impl Drop for Programs {
        fn drop(&mut self) {
            for child in &mut self.0 {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    struct Machine {
        dir: PathBuf,
        programs: PathBuf,
        out: PathBuf,
        host: String,
        incarnation: String,
    }

    impl Machine {
        fn start(&self, name: &str, token_file: &str, args: &[&str]) -> Child {
            let log = File::create(self.out.join(format!("{name}.log"))).unwrap();
            Command::new(self.programs.join(name))
                .args(args)
                .env_clear()
                .env("FELIX_BROKERS", env("FX_BROKERS"))
                .env("FELIX_SERVER_NAME", env("FX_SERVER_NAME"))
                .env("FELIX_AUTH_TENANT", env("FX_TENANT"))
                .env("FELIX_CA_FILE", env("FX_CA_FILE"))
                .env("FELIX_AUTH_TOKEN_FILE", token_file)
                .env("FELIXD_NODE_ID", &self.host)
                .env("NINELIVES_INCARNATION", &self.incarnation)
                .stdout(log.try_clone().unwrap())
                .stderr(log)
                .spawn()
                .unwrap()
        }

        fn file(&self, name: &str, text: &str) -> String {
            let path = self.dir.join(name);
            fs::write(&path, text).unwrap();
            path.to_str().unwrap().to_owned()
        }

        fn path(&self, name: &str) -> String {
            self.dir.join(name).to_str().unwrap().to_owned()
        }
    }

    /// 21 MiB: bytes, zeroes and bytes, and an end that is no whole block.
    fn disk(path: &Path) -> Vec<u8> {
        let mut bytes: Vec<u8> = (0..9 * MIB).map(|n| (n % 251) as u8 | 1).collect();
        bytes.resize(17 * MIB, 0);
        bytes.extend((0..4 * MIB + 4096).map(|n| (n % 241) as u8 | 2));
        File::create(path).unwrap().write_all(&bytes).unwrap();
        bytes
    }

    /// The volume's file under the store, by its id.
    fn volume(root: &Path, id: &str) -> Option<PathBuf> {
        let mut look = vec![root.to_owned()];
        while let Some(dir) = look.pop() {
            for entry in fs::read_dir(dir).ok()?.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    look.push(path);
                } else if entry.metadata().is_ok_and(|m| m.len() >= 1 << 30)
                    && path.to_string_lossy().contains(id)
                {
                    return Some(path);
                }
            }
        }
        None
    }

    /// The file has the image's bytes at its start, and zeroes after them.
    fn filled(path: &Path, image: &[u8]) {
        let file = File::open(path).unwrap();
        assert_eq!(file.metadata().unwrap().len(), 1 << 30);
        let mut start = vec![0; image.len()];
        file.read_exact_at(&mut start, 0).unwrap();
        assert!(start == image, "{path:?} isn't the image");
        let mut rest = vec![1; 2 * MIB];
        file.read_exact_at(&mut rest, image.len() as u64).unwrap();
        assert!(rest.iter().all(|b| *b == 0), "{path:?} has more");
        // What the image has no bytes for takes no room.
        assert!(file.metadata().unwrap().blocks() * 512 < 16 << 20);
    }

    #[test]
    fn an_image_from_a_file_to_a_vm_by_its_name() {
        let Some(setup) = setup() else {
            eprintln!("skipped: NL_FX_E2E is not set");
            return;
        };
        let Some(services) = setup.services.clone() else {
            eprintln!("skipped: scripts/fx_e2e.py was run without --services");
            return;
        };
        let text = |value: &Value| value.as_str().unwrap().to_owned();
        let of = |plugin: &str| {
            let found = setup.drivers.iter().find(|d| d.plugin == plugin);
            found.unwrap().clone()
        };
        let (vms, volumes) = (of("vm-qemu"), of("storage-local"));
        let out = PathBuf::from(text(&services["out"]));
        let machine = Machine {
            dir: out.join("machine"),
            programs: text(&services["dir"]).into(),
            out,
            host: volumes.host.clone(),
            incarnation: volumes.incarnation.clone(),
        };
        let root = machine.dir.join("volumes");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(machine.dir.join("state")).unwrap();

        // The bucket, whose key only nl-links has.
        let bucket = Bucket::start("fx-e2e").unwrap();
        let at = &bucket.endpoint;
        let access = machine.file("access", "AKIDEXAMPLE\n");
        let secret = machine.file("secret", "not-a-secret\n");
        let key = machine.file("images-key", &format!("{}\n", "07".repeat(32)));
        let links = format!(
            "endpoint {}\nport {}\nregion {}\nbucket {}\nprefix c\naccess-key-file {access}\n\
             secret-key-file {secret}\nimages-key-file {key}\n",
            at.host,
            at.port.unwrap(),
            at.region,
            at.bucket
        );
        let links = machine.file("links", &links);
        let backup = machine.file("backup", &bucket.config());
        let (steps, attach) = (machine.path("steps"), machine.path("attach"));
        let uid = fs::metadata("/proc/self").unwrap().uid().to_string();
        let links_token = text(&services["links_token_file"]);
        let token = volumes.conn.token_file.to_str().unwrap();
        let _programs = Programs(vec![
            machine.start("nl-links", &links_token, &["--bucket", &links]),
            machine.start(
                "nl-backup",
                "",
                &[
                    "serve", "--config", &backup, "--socket", &steps, "--peer", &uid,
                ],
            ),
            machine.start(
                "nl-storage-local",
                token,
                &[
                    "--state",
                    &machine.path("state"),
                    "--vm-driver",
                    "65534",
                    "--root",
                    root.to_str().unwrap(),
                    "--attach",
                    &attach,
                    "--namespace",
                    SYSTEM,
                    "--backup",
                    &steps,
                ],
            ),
        ]);
        let stop = Arc::new(AtomicBool::new(false));
        let qemu = drivers(vec![vms], setup.conn.clone(), stop.clone());
        let rt = runtime();
        let records = Records {
            felix: rt.block_on(Felix::connect(&setup.conn)).unwrap(),
        };
        let r = &records;

        // Uploaded, by somebody with a grant on `e2e/`.
        let file = machine.dir.join("disk.raw");
        let bytes = disk(&file);
        let ca = bucket.ca();
        let (file, ca) = (file.to_str().unwrap(), ca.to_str().unwrap());
        let upload = format!("image upload {file} --name e2e/disk --store-ca {ca}");
        let up = fx_json(&upload, 0);
        let entry = rt
            .block_on(r.latest("wl.images.out", "out", "image/e2e/disk"))
            .expect("the image's record");
        assert_eq!(entry["state"], "uploaded", "{up} {entry}");
        assert_eq!(entry["length"], bytes.len(), "{entry}");
        let id = text(&entry["id"]);
        assert_eq!(bucket.objects(), [format!("c/images/e2e/{id}")]);
        let list = fx_json("image list", 0).to_string();
        assert!(list.contains("e2e/disk") || list.contains("disk"), "{list}");
        // Again: it's there, and nothing is sent.
        let sent = bucket.log().len();
        fx_json(&upload, 0);
        assert_eq!(bucket.log().len(), sent, "{:?}", bucket.log());
        // Nobody without a grant.
        let stranger = upload.replace("e2e/disk", "other/disk");
        let said = fx_json(&stranger, 1).to_string();
        assert!(said.contains("no_grant"), "{said}");

        // A volume made from it by itself, on the machine. Its file comes with
        // the VM that has it.
        let host = &machine.host;
        done(
            &format!("volume create e2e-root --size 1GiB --image e2e/disk --machine {host}"),
            "made",
        );
        let made = rt
            .block_on(r.latest("wl.vm-placement.out", "out", "volume/e2e-root"))
            .unwrap();
        done(
            "vm create e2e-vm --vcpus 1 --memory 512MiB --disk e2e-root",
            "placed",
        );
        let there = |id: String| {
            let resource = format!("storage-local.volume.{id}");
            async move {
                let bytes = r.felix.cache_get("observed", &resource).await.unwrap()?;
                let seen: Value = serde_json::from_slice(&bytes).unwrap();
                (seen["value"]["status"]["state"] == "present").then_some(seen)
            }
        };
        let volume_id = text(&made["id"]);
        rt.block_on(r.until("e2e-root filled", || there(volume_id.clone())));
        let on_disk = volume(&root, &volume_id).expect("the volume's file");
        filled(&on_disk, &bytes);
        let fetched = bucket.log().len();
        assert!(fetched > sent, "nothing was fetched");

        // A VM from it in one request, whose disk comes from what the machine
        // has now.
        done(
            "vm create e2e-vm2 --vcpus 1 --memory 512MiB --disk new:1GiB --image e2e/disk",
            "placed",
        );
        let running = format!("running on {host}");
        rt.block_on(r.until("both VMs run", || async {
            let vms = fx_json("ls /vm", 0).to_string();
            (vms.matches(&running).count() == 2).then_some(())
        }));
        let boot = rt
            .block_on(r.latest("wl.vm-placement.out", "out", "volume/e2e-vm2-disk0"))
            .unwrap();
        filled(&volume(&root, &text(&boot["id"])).unwrap(), &bytes);
        assert_eq!(bucket.log().len(), fetched, "fetched again");

        // Deleted from the library: gone from the bucket, no new disk is made
        // from it, and those made stay.
        fx_json(&format!("image delete e2e/disk --store-ca {ca}"), 0);
        assert!(bucket.objects().is_empty(), "{:?}", bucket.objects());
        refused(
            "volume create e2e-late --size 1GiB --image e2e/disk",
            "vm-placement",
            "no_image",
        );
        filled(&on_disk, &bytes);

        for vm in ["e2e-vm", "e2e-vm2"] {
            done(&format!("vm delete {vm} --volumes delete"), "deleting");
        }
        // It was made by itself, so it stays until it is deleted itself.
        rt.block_on(r.until("e2e-root detached", || async {
            r.latest("wl.vm-placement.out", "out", "volume/e2e-root")
                .await
                .filter(|v| v["vm"].is_null())
        }));
        done("volume delete e2e-root", "deleting");
        rt.block_on(r.until("the volume gone", || async {
            fs::metadata(&on_disk).is_err().then_some(())
        }));

        stop.store(true, Ordering::Relaxed);
        qemu.join().unwrap();
    }
}
