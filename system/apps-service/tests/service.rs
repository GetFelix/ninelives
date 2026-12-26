//! What the service answers, over a log in memory.

#![deny(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use felixd_core::lease::Lease;
use felixd_core::service::{Perform, Reply};
use felixd_core::views::{Entry, Value as Held};
use felixd_service::Target;
use ninelives_reader::testing::{MemLog, claim, output, run};
use ninelives_reader::walk::ReadError;
use ninelives_start::writes::{Intake, Published, WriteError};
use nl_apps_service::look::look;
use nl_apps_service::service::{Connect, Open, Service, code};
use nl_library::carry::{ASK, LOOK, Watched, write_asked};
use nl_library::view;
use serde_json::{Value, json};
use tokio::runtime::Handle;

const ENTRY: &[u8] = include_bytes!("../../../library/entries/getfelix/threshold-alert.toml");

fn watched(manifest: &str, programs: &Value) -> Watched {
    let body = json!({"n": 5, "app": "shop", "entry": "getfelix/threshold-alert", "version": "1.0.0",
        "manifest": manifest, "programs": programs});
    Watched::read(body.to_string().as_bytes()).unwrap()
}

fn in_cache(log: &mut MemLog, cache: &str, key: &str, value: Vec<u8>) {
    log.caches.insert((cache.to_owned(), key.to_owned()), value);
}

/// `id` with `behind` records that it hasn't read, held by a node.
fn workload(log: &mut MemLog, id: &str, behind: u64) {
    let input = format!("in.{id}");
    for at in 0..=behind {
        log.put(&input, at, b"1".to_vec());
    }
    let spec = json!({"module": "a".repeat(64), "input": input,
        "output": format!("wl.{id}.out"), "state": "running"});
    log.cache
        .insert(id.to_owned(), spec.to_string().into_bytes());
    log.put(&format!("wl.{id}.out"), 0, claim(1, None, "node-a"));
    log.put(&format!("wl.{id}.out"), 1, output(1, 0, b"x"));
    in_cache(log, "leases", id, Lease::held("node-a", 1).encode());
}

/// What the cluster's library holds under `name`, and the manifest's hash.
fn entry(log: &mut MemLog, name: &str) -> String {
    let entry = nl_library::read(ENTRY).unwrap();
    let mut shown = view::json(&entry, &view::State::Offered, "2026-12-26T00:00:00Z");
    let hash = {
        use std::fmt::Write as _;
        let mut hex = String::new();
        for byte in sha256(ENTRY) {
            write!(hex, "{byte:02x}").unwrap();
        }
        hex
    };
    shown["manifest"] = json!({"sha256": hash, "text": std::str::from_utf8(ENTRY).unwrap()});
    let value = Held::Payload(shown.to_string().into_bytes());
    let key = format!("library/entry/getfelix/{name}");
    in_cache(log, "views", &key, Entry { at: 4, value }.encode());
    hash
}

fn sha256(bytes: &[u8]) -> Vec<u8> {
    use sha2::Digest as _;
    sha2::Sha256::digest(bytes).to_vec()
}

fn seen(log: &MemLog, watched: &Watched, name: &str) -> Option<String> {
    run(look(log, &MemLog::default(), watched)).unwrap()[name].clone()
}

#[test]
fn a_workload_is_healthy_by_its_entrys_rule() {
    let mut log = MemLog::default();
    let hash = entry(&mut log, "threshold-alert");
    let shop = |hash: &str| watched(hash, &json!({"shop-a": {"is": "workload", "under": 9}}));
    let see = |log: &MemLog, hash: &str| seen(log, &shop(hash), "shop-a");
    assert_eq!(see(&log, &hash).unwrap(), "it hasn't been made yet");
    workload(&mut log, "shop-a", 3);
    assert_eq!(see(&log, &hash), None);
    // The rule of the entry is `behind < 100`.
    workload(&mut log, "shop-a", 300);
    let why = see(&log, &hash).unwrap();
    assert!(
        why.contains("records behind, and healthy at < 100"),
        "{why}"
    );
    // Another manifest's rule isn't this version's. An older version's is.
    assert_eq!(see(&log, &"0".repeat(64)), None);
    let key = "library/entry/getfelix/threshold-alert".to_owned();
    log.caches.remove(&("views".to_owned(), key));
    assert_eq!(see(&log, &hash), None);
    entry(&mut log, "threshold-alert@1.0.0");
    assert!(see(&log, &hash).is_some());
    // Nobody holds it.
    log.caches
        .remove(&("leases".to_owned(), "shop-a".to_owned()));
    assert_eq!(see(&log, &hash).unwrap(), "waiting");
}

#[test]
fn a_vm_is_healthy_once_it_runs_as_it_is_asked_to() {
    let mut log = MemLog::default();
    // The drivers write where every machine is a node, and nowhere else.
    let mut machines = MemLog::default();
    // A workload may have the VM's name.
    workload(&mut log, "shop-db", 0);
    let shop = watched(
        &"0".repeat(64),
        &json!({"shop-db": {"is": "vm", "under": 9}}),
    );
    let see = |log: &MemLog, machines: &MemLog| {
        run(look(log, machines, &shop)).unwrap()["shop-db"].clone()
    };
    assert_eq!(see(&log, &machines).unwrap(), "it is on no machine yet");
    let wants = |log: &mut MemLog, at, value| {
        let key = "vm-placement/desired/vm-qemu.vm.shop-db";
        in_cache(log, "views", key, Entry { at, value }.encode());
    };
    wants(&mut log, 7, Held::Payload(b"{}".to_vec()));
    assert_eq!(
        see(&log, &machines).unwrap(),
        "its machine hasn't said anything of it"
    );
    let says = |log: &mut MemLog, state: &str, acted_on: u64| {
        let value = json!({"format": 1, "value": {"status": {"state": state, "here": true},
            "acted_on": acted_on, "epoch": 1, "host": "node-a"}});
        let value = value.to_string().into_bytes();
        in_cache(log, "observed", "vm-qemu.vm.shop-db", value);
    };
    says(&mut log, "running", 7);
    let why = see(&log, &machines).unwrap();
    assert_eq!(why, "its machine hasn't said anything of it");
    says(&mut machines, "starting", 7);
    assert_eq!(see(&log, &machines).unwrap(), "starting");
    says(&mut machines, "running", 6);
    assert_eq!(see(&log, &machines).unwrap(), "it runs as it did before");
    says(&mut machines, "running", 7);
    assert_eq!(see(&log, &machines), None);
    says(&mut machines, "crashed", 7);
    assert_eq!(see(&log, &machines).unwrap(), "crashed");
    wants(&mut log, 8, Held::Deleted);
    assert_eq!(see(&log, &machines).unwrap(), "it is on no machine yet");
}

/// That Felix can't be read says nothing about a program.
#[test]
fn a_look_that_fails_is_no_finding() {
    let programs = json!({"shop-a": {"is": "workload", "under": 9},
        "shop-db": {"is": "vm", "under": 9}});
    let shop = watched(&"0".repeat(64), &programs);
    let mut log = MemLog::default();
    workload(&mut log, "shop-a", 0);
    assert!(run(look(&log, &log, &shop)).is_ok());
    for cache in ["views", "workloads", "leases"] {
        log.refused = vec![cache.to_owned()];
        assert!(run(look(&log, &log, &shop)).is_err(), "{cache}");
    }
}

/// What became of one write.
#[derive(Clone, Copy)]
enum Write {
    Lands,
    Lost,
    Refused,
}

#[derive(Default)]
struct Shared {
    requests: Vec<Value>,
    writes: VecDeque<Write>,
    connected: u32,
}

/// `sys.intake` in memory. Its tail begins at 40.
struct Requests(Arc<Mutex<Shared>>);

impl Intake for Requests {
    async fn put_module(&self, _: &str, _: Vec<u8>) -> Result<(), WriteError> {
        panic!("the service stores no module");
    }

    async fn publish_request(
        &self,
        payload: Vec<u8>,
        expected: u64,
    ) -> Result<Published, WriteError> {
        let mut shared = self.0.lock().unwrap();
        let tail = 40 + shared.requests.len() as u64;
        if expected != tail {
            return Ok(Published::Refused(tail));
        }
        match shared.writes.pop_front().unwrap_or(Write::Lands) {
            Write::Refused => {
                let why = ReadError::NotReady("no leader".to_owned());
                return Err(WriteError::NotWritten(why));
            }
            Write::Lost => return Err(WriteError::Unknown("no answer".to_owned())),
            Write::Lands => {}
        }
        shared
            .requests
            .push(serde_json::from_slice(&payload).unwrap());
        Ok(Published::Written(tail))
    }
}

struct Cluster(Arc<Mutex<Shared>>);

impl Connect for Cluster {
    type Log = MemLog;
    type Intake = Requests;

    async fn connect(&self) -> Result<Open<MemLog, Requests>, String> {
        self.0.lock().unwrap().connected += 1;
        let intake = Requests(Arc::clone(&self.0));
        let mut log = MemLog::default();
        workload(&mut log, "shop-a", 0);
        Ok(Open {
            log,
            machines: MemLog::default(),
            intake,
        })
    }
}

fn call(kind: &str, body: &Value) -> Perform {
    Perform {
        kind: kind.to_owned(),
        credential: None,
        tenant: "t".to_owned(),
        domain: "system/apps".to_owned(),
        epoch: 3,
        key: "system/apps/7/0".to_owned(),
        target: None,
        deadline: u64::MAX,
        answer_by: None,
        body: body.to_string().into_bytes(),
    }
}

fn step() -> Value {
    json!({"n": 7, "key": "shop", "body": {"update": 9, "do": "change", "program": "shop-a"}})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn it_asks_for_steps_and_nothing_else_and_only_for_apps() {
    let shared = Arc::new(Mutex::new(Shared::default()));
    let cluster = Cluster(Arc::clone(&shared));
    let service = Arc::new(Service::new("t", "system", cluster, Handle::current()));
    let perform = |call: Perform| {
        let service = Arc::clone(&service);
        async move {
            let done = tokio::task::spawn_blocking(move || service.perform(&call));
            done.await.unwrap()
        }
    };
    let why = |reply: Reply| match reply {
        Reply::Error { code, .. } => code,
        other => panic!("{other:?}"),
    };

    let asked = perform(call(ASK, &step())).await;
    assert_eq!(asked, Reply::Ok(write_asked(7, 40)));
    let only = json!({"format": 2, "type": "ninelives:app/step@1", "key": "shop",
        "body": step()["body"]});
    assert_eq!(shared.lock().unwrap().requests, [only]);

    // Not for another workload or tenant, and no other type or kind.
    let mut other = call(ASK, &step());
    other.domain = "default/apps".to_owned();
    assert_eq!(why(perform(other).await), code::NOT_OURS);
    let mut other = call(ASK, &step());
    other.tenant = "u".to_owned();
    assert_eq!(why(perform(other).await), code::NOT_OURS);
    let mut typed = step();
    typed["type"] = json!("ninelives:vm/delete@1");
    assert_eq!(why(perform(call(ASK, &typed)).await), code::NOT_OURS);
    let kind = "ninelives:bmc/power@0.1.0";
    assert_eq!(why(perform(call(kind, &step())).await), code::NOT_OURS);
    assert_eq!(shared.lock().unwrap().requests.len(), 1);

    // What a program sees of a write that failed, and of one that may not have.
    shared.lock().unwrap().writes = [Write::Lost, Write::Refused].into();
    assert_eq!(why(perform(call(ASK, &step())).await), code::UNKNOWN);
    assert_eq!(why(perform(call(ASK, &step())).await), code::FAILED);
    assert_eq!(shared.lock().unwrap().connected, 2);
    let asked = perform(call(ASK, &step())).await;
    assert_eq!(asked, Reply::Ok(write_asked(7, 41)));
    assert_eq!(shared.lock().unwrap().connected, 3);

    let look = json!({"n": 8, "app": "shop", "entry": "getfelix/shop", "version": "1.0.0",
        "manifest": "0".repeat(64), "programs": {"shop-a": {"is": "workload", "under": 9},
        "shop-b": {"is": "vm", "under": 9}}});
    let Reply::Ok(found) = perform(call(LOOK, &look)).await else {
        panic!("it didn't look");
    };
    let found: Value = serde_json::from_slice(&found).unwrap();
    let expected = json!({"n": 8, "found": {"shop-a": null, "shop-b": "it is on no machine yet"}});
    assert_eq!(found, expected);

    // One that was replaced is told so.
    let mut late = call(ASK, &step());
    late.epoch = 2;
    assert_eq!(perform(late).await, Reply::Fenced { at: 3 });
}
