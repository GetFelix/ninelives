//! A network, a volume and VMs made, changed and deleted through fx on a real
//! broker: NineLives' admission and the `ipam`, `vm-placement` and `images`
//! controllers run as felixd workloads, and two drivers stand in for one
//! machine's vm-qemu and storage-local. scripts/fx_e2e.py starts the cluster
//! and runs this with `NL_FX_E2E` and fx's settings set; without them it says
//! so and passes.
//!
//! Beside the network, the volume and the VM: a VM made from an image by its
//! name, and refused one that isn't there; a second person given a grant with
//! `fx grant`, making a VM inside it and refused outside it, and refused again
//! once `fx revoke` takes it away; a stop with a time of its own and a forced
//! one; and a disk the machine refuses to make, with its reason in the
//! records and in `fx ls /vol`.
//!
//! Every step is checked from the records too, not only from what fx says:
//! admission's decisions, the controllers' outputs, the copy of the tenant's
//! rules admission decides by, and the view the drivers follow.
//!
//! The drivers do what the real ones say they did, and nothing else: they read
//! their machine's list and each entry in vm-placement's view `desired`, as
//! felixd-driver does, and publish an event on `obs.<plugin>` as the
//! machine's driver principal for each change, with the statuses of
//! vm-driver's and storage-local-driver's `wire::status`. They claim nothing
//! and start no QEMU. A real driver writes the resource's `observed` entry
//! with its claim's lease token; these hold no claim, so the operator writes
//! the same entry for them. storage-local's refuses to make a volume of
//! [`REFUSED_LENGTH`], as storage-local-driver says a step it refused.
//!
//! `fx image upload` needs a bucket and a machine that gives out links to it,
//! and there is neither here, so the test publishes on `sys.intake` what the
//! command does: `image/create@1` with the image's entry, and `image/finish@1`.
//! The stand-in machine never fetches it.

#![deny(unsafe_code)]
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

use felix_client::{AckMode, Client, ConditionalWrite};
use felixd_core::output::{self, Record};
use felixd_core::rules::Rules;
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
/// The length of a volume the stand-in storage-local refuses to make, and
/// why.
const REFUSED_LENGTH: u64 = 3 << 30;
const REFUSED_WHY: &str = "the stand-in machine makes no volume of 3 GiB";

// --- the cluster's settings -------------------------------------------------

struct Setup {
    conn: Conn,
    drivers: Vec<DriverSetup>,
    /// The second person: a principal as `fx login` prints one, and its
    /// broker token.
    person: String,
    person_token: String,
    /// How the person signs in again: the development tokens' listener.
    sign_in: Value,
    /// `fx grant`'s settings for the control plane, as an operator's.
    control_plane: Vec<String>,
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
    let cp = &given["control_plane"];
    let control_plane = [
        ("--control-plane", "address"),
        ("--token-file", "token_file"),
        ("--ca-file", "ca_file"),
    ]
    .into_iter()
    .flat_map(|(flag, field)| [flag.to_owned(), cp[field].as_str().unwrap().to_owned()])
    .collect();
    Some(Setup {
        conn: conn(&env("FX_TOKEN_FILE")),
        drivers,
        person: given["person"]["principal"].as_str().unwrap().to_owned(),
        person_token: given["person"]["token_file"].as_str().unwrap().to_owned(),
        sign_in: given["person"]["sign_in"].clone(),
        control_plane,
    })
}

/// The person signs in again: a new broker token from the development
/// tokens' listener, written to `file`. A plain HTTP/1.1 POST on loopback.
fn sign_in_again(sign_in: &Value, file: &std::path::Path) {
    use std::io::{Read as _, Write as _};
    use std::os::unix::fs::OpenOptionsExt as _;
    let body = sign_in["body"].to_string();
    let request = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nX-Felix-Bootstrap-Token: {}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        sign_in["path"].as_str().unwrap(),
        sign_in["address"].as_str().unwrap(),
        sign_in["bootstrap_token"].as_str().unwrap(),
        body.len()
    );
    let mut tcp = std::net::TcpStream::connect(sign_in["address"].as_str().unwrap()).unwrap();
    tcp.write_all(request.as_bytes()).unwrap();
    let mut answer = String::new();
    tcp.read_to_string(&mut answer).unwrap();
    let (head, json) = answer.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("HTTP/1.1 200"), "{answer}");
    let got: Value = serde_json::from_str(json).unwrap_or_else(|e| panic!("{e}: {answer}"));
    // fx reads only a token file nobody else can.
    let mut out = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(file)
        .unwrap();
    out.write_all(got["felix_token"].as_str().unwrap().as_bytes())
        .unwrap();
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
                    if want["length"] == REFUSED_LENGTH {
                        json!({"state": "absent", "hosts": [host], "why": REFUSED_WHY})
                    } else {
                        json!({"state": "present", "length": want["length"], "owner": want["owner"],
                            "attached": null, "hosts": [host]})
                    }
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

/// fx with `vars` in its environment beside the run's.
fn fx_with(args: &[&str], vars: &[(&str, &str)]) -> Said {
    let out = Command::new(env!("CARGO_BIN_EXE_fx"))
        .args(args)
        .envs(vars.iter().copied())
        .output()
        .unwrap();
    let said = Said {
        status: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    };
    let vars: String = vars.iter().map(|(k, v)| format!("{k}={v} ")).collect();
    eprintln!(
        "$ {vars}fx {}\n{}{}exit {}",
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
    fx_json_with(line, status, &[])
}

fn fx_json_with(line: &str, status: i32, vars: &[(&str, &str)]) -> Value {
    let mut args: Vec<&str> = line.split_whitespace().collect();
    args.push("--json");
    let said = fx_with(&args, vars);
    assert_eq!(said.status, status, "fx {line}");
    said.json()
}

/// A request fx says was done by its controller, with that outcome.
fn done(line: &str, outcome: &str) -> Value {
    done_with(line, outcome, &[])
}

fn done_with(line: &str, outcome: &str, vars: &[(&str, &str)]) -> Value {
    let said = fx_json_with(line, 0, vars);
    assert_eq!(said["outcome"], outcome, "{said}");
    said
}

/// A request fx says was refused, by whom and with which word.
fn refused(line: &str, by: &str, word: &str) -> Value {
    refused_with(line, by, word, &[])
}

fn refused_with(line: &str, by: &str, word: &str, vars: &[(&str, &str)]) -> Value {
    let said = fx_json_with(line, 1, vars);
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

    /// The tail of `stream`.
    async fn tail(&self, stream: &str) -> u64 {
        let stream = StreamRef::named(stream);
        walk::served(|| self.felix.tail(&stream)).await.unwrap()
    }

    /// The latest whole copy of the tenant's rules on `sys.grants`, the
    /// ledger admission is handed its copies from.
    async fn rules(&self) -> Option<Rules> {
        let stream = StreamRef::named(felixd_core::names::GRANTS);
        let tail = self.tail(felixd_core::names::GRANTS).await;
        let records = walk::read(&self.felix, &stream, 0, tail).await.unwrap();
        let mut parts = felixd_core::rules::Assembler::default();
        records
            .iter()
            .filter_map(|r| parts.push(Rules::decode(&r.payload).ok()?))
            .last()
    }

    /// Waits until admission has a copy of the rules in which `who` holds
    /// `grant` on `key` as `holds` says: the copy is on the ledger, and a
    /// record after `intake` on `sys.intake`, where the copier hands it to
    /// admission.
    async fn rules_say(&self, who: &str, grant: &str, key: &str, holds: bool, intake: u64) {
        let object = format!("stream:{}/{SYSTEM}.sys/ask.{grant}={key}", env("FX_TENANT"));
        self.until(
            &format!("a copy of the rules where {grant} on {key} is {holds}"),
            || async {
                let rules = self.rules().await?;
                let handed = self.tail(felixd_core::names::INTAKE).await > intake;
                (handed && rules.holds(who, "stream.publish", &object) == holds).then_some(())
            },
        )
        .await;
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

/// Publishes a typed request on `sys.intake`, at its tail, and returns its
/// offset: what fx does for the requests it has commands for.
async fn ask(client: &Client, kind: &str, key: &str, body: Value) -> u64 {
    let request = json!({"format": 2, "type": kind, "key": key, "body": body});
    let mut expected = u64::MAX;
    loop {
        let wrote = client
            .publish_if(
                &env("FX_TENANT"),
                &format!("{SYSTEM}.sys"),
                felixd_core::names::INTAKE,
                None,
                vec![request.to_string().into_bytes()],
                expected,
            )
            .await
            .unwrap();
        match wrote {
            ConditionalWrite::Written { offset } => return offset,
            ConditionalWrite::Refused { tail } => expected = tail,
        }
    }
}

/// An image's entry as `fx image upload` asks for it (vm-images.md): a disk
/// of one MiB, its one block present, in one part. Nothing is checked against
/// bytes until a machine fetches it, which the stand-in never does.
fn image_entry(id: &str) -> Value {
    json!({
        "id": id, "kind": "disk", "length": 1u64 << 20,
        // One block of one, present; the wrapped key: nonce, key and tag.
        "present": "AQ==", "key": "A".repeat(80),
        "part": 256u64 << 20, "parts": ["0".repeat(64)],
        "upload": "e2e-upload-1",
    })
}

fn offset(said: &Value, field: &str) -> u64 {
    said[field]
        .as_u64()
        .unwrap_or_else(|| panic!("no {field}: {said}"))
}

// --- the test ---------------------------------------------------------------

#[test]
#[allow(clippy::too_many_lines)]
fn a_network_a_volume_and_a_vm_through_fx_on_a_broker() {
    let Some(setup) = setup() else {
        eprintln!(
            "skipped: NL_FX_E2E is not set; scripts/fx_e2e.py starts a cluster and runs this"
        );
        return;
    };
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

    // An image, by its name in the namespace e2e.
    let client = rt.block_on(felix::client(&setup.conn)).unwrap();
    let image_id = "e2e0".repeat(16);
    for (kind, body) in [
        ("ninelives:image/create@1", image_entry(&image_id)),
        ("ninelives:image/finish@1", json!({"id": image_id})),
    ] {
        let at = rt.block_on(ask(&client, kind, "e2e_debian", body));
        let decision = rt.block_on(r.until(&format!("a decision on {kind}"), || async {
            let all = r.outputs("wl.admission.out").await;
            all.iter()
                .filter_map(|o| serde_json::from_slice::<Value>(&o.payload).ok())
                .find(|d| d["request"] == at)
        }));
        assert_eq!(decision["outcome"], "granted", "{decision}");
    }
    let image = rt.block_on(r.until("e2e/debian uploaded", || async {
        r.latest("wl.images.out", "out", "image/e2e/debian")
            .await
            .filter(|i| i["state"] == "uploaded")
    }));
    assert_eq!(
        (&image["id"], &image["kind"]),
        (&json!(image_id), &json!("disk")),
        "{image}"
    );

    // A VM with a new boot disk filled from the image, that volume and a card
    // on the network.
    let vm = done(
        "vm create e2e-vm --vcpus 2 --memory 1GiB --image e2e/debian --disk new:4GiB --disk e2e-data \
         --network e2e-net",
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
    let boot = rt
        .block_on(r.latest("wl.vm-placement.out", "out", "volume/e2e-vm-disk0"))
        .expect("the boot disk's record");
    assert_eq!(boot["image"], "e2e/debian", "{boot}");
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
    assert!(text.contains("from image e2e/debian"), "{vols}");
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
    // An image that isn't there, and one in a namespace without a grant to
    // read its images.
    refused(
        "vm create e2e-noimage --vcpus 1 --memory 512MiB --image e2e/nothing --disk new:2GiB",
        "vm-placement",
        "no_image",
    );
    refused(
        "vm create e2e-libimage --vcpus 1 --memory 512MiB --image lib/debian-13 --disk new:2GiB",
        "admission",
        "no_grant",
    );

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

    // A stop with a time of its own, a start that takes it away, and a
    // forced stop: each beside the off power, for the machine's driver.
    let off_with = |stop: Value| async move {
        r.view("vm-qemu.vm.e2e-vm")
            .await
            .filter(|e| e["power"] == "off" && e["stop"] == stop)
    };
    done("vm stop e2e-vm --within 30", "changed");
    rt.block_on(r.until("e2e-vm off within 30 s", || {
        off_with(json!({"how": "clean", "within_s": 30}))
    }));
    done("vm start e2e-vm", "changed");
    rt.block_on(r.until("e2e-vm on, the stop gone", || async {
        r.view("vm-qemu.vm.e2e-vm")
            .await
            .filter(|e| e["power"] == "on" && e.get("stop").is_none())
    }));
    done("vm stop e2e-vm --force", "changed");
    rt.block_on(r.until("e2e-vm forced off", || off_with(json!({"how": "forced"}))));
    rt.block_on(r.until("fx ls /vm says e2e-vm is stopped", || async {
        let vms = fx_json("ls /vm", 0);
        let entries = vms["entries"].as_array().unwrap();
        let says = entries.iter().find(|e| e["name"] == "e2e-vm")?["says"].clone();
        says.as_str()?
            .contains(&format!("stopped on {machine}"))
            .then_some(())
    }));

    // A second person, with a grant to make the VMs whose names begin
    // e2e-alice-: refused outside it, and inside it once fx revoke takes it
    // away. Admission decides by its copy of the tenant's rules, which the
    // agent hands it within its poll.
    let alice = setup.person.as_str();
    let as_alice = [("FX_TOKEN_FILE", setup.person_token.as_str())];
    let cp = setup.control_plane.join(" ");
    let intake = rt.block_on(r.tail(felixd_core::names::INTAKE));
    let granted = fx_json(
        &format!("grant {alice} vm.create e2e-alice-.* --yes {cp}"),
        0,
    );
    assert_eq!(granted["done"], "granted", "{granted}");
    assert_eq!(
        granted["rule"]["object"],
        format!(
            "stream:{}/system.sys/ask.vm.create=e2e-alice-.*",
            env("FX_TENANT")
        ),
        "{granted}"
    );
    let list = fx_json(&format!("grant list {alice} {cp}"), 0);
    assert!(list.to_string().contains("e2e-alice-.*"), "{list}");
    rt.block_on(r.rules_say(alice, "vm.create", "e2e-alice-1", true, intake));
    let theirs = done_with(
        "vm create e2e-alice-1 --vcpus 1 --memory 512MiB --disk new:1GiB",
        "placed",
        &as_alice,
    );
    let decision = rt.block_on(r.decision(offset(&theirs, "intake")));
    assert_eq!(decision["requester"], alice, "{decision}");
    let record = rt
        .block_on(r.latest("wl.vm-placement.out", "out", "vm/e2e-alice-1"))
        .expect("e2e-alice-1's record");
    assert_eq!(record["owner"], alice, "{record}");
    refused_with(
        "vm create e2e-bob-1 --vcpus 1 --memory 512MiB --disk new:1GiB",
        "admission",
        "no_grant",
        &as_alice,
    );
    let intake = rt.block_on(r.tail(felixd_core::names::INTAKE));
    let revoked = fx_json(
        &format!("revoke {alice} vm.create e2e-alice-.* --yes {cp}"),
        0,
    );
    assert_eq!(revoked["done"], "revoked", "{revoked}");
    rt.block_on(r.rules_say(alice, "vm.create", "e2e-alice-2", false, intake));
    // Felix ended their sessions and their token with the rule: they sign
    // in again, and are refused.
    let again = std::path::Path::new(&setup.person_token).with_extension("again.jwt");
    sign_in_again(&setup.sign_in, &again);
    let again = again.to_str().unwrap();
    refused_with(
        "vm create e2e-alice-2 --vcpus 1 --memory 512MiB --disk new:1GiB",
        "admission",
        "no_grant",
        &[("FX_TOKEN_FILE", again)],
    );

    // A disk its machine won't make: the VM is placed, and the machine's
    // reason is in the records of the disk and the VM, and in fx ls /vol.
    done(
        "vm create e2e-vm3 --vcpus 1 --memory 512MiB --disk new:3GiB",
        "placed",
    );
    rt.block_on(
        r.until("the machine's reason in the disk's record", || async {
            r.latest("wl.vm-placement.out", "out", "volume/e2e-vm3-disk0")
                .await
                .filter(|d| d["refused"] == REFUSED_WHY)
        }),
    );
    rt.block_on(
        r.until("the machine's reason in the VM's record", || async {
            r.latest("wl.vm-placement.out", "out", "vm/e2e-vm3")
                .await
                .filter(|v| v["refused"] == format!("its disk e2e-vm3-disk0: {REFUSED_WHY}"))
        }),
    );
    let vols = fx_json("ls /vol", 0);
    assert!(
        vols.to_string()
            .contains(&format!("its machine refuses: {REFUSED_WHY}")),
        "{vols}"
    );
    assert!(rt.block_on(r.view("vm-qemu.vm.e2e-vm3")).is_none());

    // Deleted with their volumes, then the network.
    for name in ["e2e-vm", "e2e-vm2", "e2e-alice-1", "e2e-vm3"] {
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
    for made_for in [
        "e2e-vm-disk0",
        "e2e-vm2-disk0",
        "e2e-alice-1-disk0",
        "e2e-vm3-disk0",
    ] {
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
