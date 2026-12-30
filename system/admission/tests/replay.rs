//! Runs the built module in felixd's runtime: it decides as the rules do
//! natively, does so again from any snapshot, takes over the state of felixd's
//! own admission, and stays within the fuel that `felixd init` gives a step.

#![deny(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::print_stderr
)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;
use std::sync::OnceLock;

use felixd_core::admission::{Decision, FUEL_PER_CALL, Outcome, Owners, TypedRequest};
use felixd_core::guest_settings::GuestSettings;
use felixd_core::revocations::Grant;
use felixd_core::rules::Rules;
use felixd_runtime::{Compiled, Emit, Input, Limits, Runtime, Stepped, Workload};
use nl_admission::{TYPES, step_at};
use serde_json::{Value, json};

const ANA: &str = "p:ana";
const COPIER: &str = "p:copier";

/// The runtime and the module, built and compiled once.
fn built() -> &'static (Runtime, Compiled) {
    static BUILT: OnceLock<(Runtime, Compiled)> = OnceLock::new();
    BUILT.get_or_init(|| {
        let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        // A target directory of its own, so this build never waits on the one
        // running the tests.
        let target = std::env::var_os("CARGO_TARGET_DIR")
            .map_or_else(|| manifest.join("target"), PathBuf::from)
            .join("replay-wasm");
        let status = Command::new(env!("CARGO"))
            .current_dir(&manifest)
            .args(["build", "--release", "--quiet", "--locked", "--lib"])
            .args(["--target", "wasm32-unknown-unknown", "--target-dir"])
            .arg(&target)
            .status()
            .expect("run cargo to build the module");
        assert!(status.success(), "building the module failed");
        let module = target.join("wasm32-unknown-unknown/release/nl_admission.wasm");
        let core = std::fs::read(module).expect("read the built module");
        let component = wit_component::ComponentEncoder::default()
            .module(&core)
            .expect("a workload module")
            .validate(true)
            .encode()
            .expect("wrap the module as a component");
        eprintln!("the component is {} bytes", component.len());
        let runtime = Runtime::new().unwrap();
        let compiled = runtime.compile(&component).unwrap();
        (runtime, compiled)
    })
}

fn load() -> Workload {
    let (runtime, compiled) = built();
    let settings = [
        ("copiers".to_owned(), COPIER.to_owned()),
        ("namespace".to_owned(), "system".to_owned()),
    ];
    let settings = GuestSettings::try_from(BTreeMap::from(settings)).unwrap();
    let limits = Limits {
        fuel_per_call: FUEL_PER_CALL,
        ..Limits::default()
    };
    runtime
        .instantiate(compiled, limits, &settings.into())
        .unwrap()
}

type Record = (&'static str, Vec<u8>);

fn run(module: &mut Workload, offset: u64, (who, payload): &Record) -> Vec<Decision> {
    let stepped = module.step(Input {
        stream: "sys.intake",
        incarnation: 0,
        offset,
        timestamp_micros: at(offset),
        key: None,
        payload,
        publisher: Some(who),
        response: None,
        asker: None,
        step_offset: offset,
    });
    let Stepped::Outputs(outputs) = stepped.unwrap() else {
        panic!("admission rejects no input");
    };
    let decision = |emit: Emit| match emit {
        Emit::Record(record) => {
            assert_eq!(record.name, "out");
            let decision = Decision::decode(&record.payload).unwrap();
            assert_eq!(
                record.key.as_deref().unwrap_or_default(),
                decision.id.as_bytes()
            );
            decision
        }
        other => panic!("not a record: {other:?}"),
    };
    outputs.into_iter().map(decision).collect()
}

fn native(owners: &mut Owners, offset: u64, (who, payload): &Record) -> Vec<Decision> {
    let copiers = [COPIER.to_owned()];
    step_at(
        owners,
        offset,
        at(offset),
        Some(who),
        payload,
        &copiers,
        Some("system"),
    )
}

fn at(offset: u64) -> u64 {
    (1_798_243_200 + offset) * 1_000_000
}

fn rules(more: usize) -> Record {
    let grant = |who: &str, object: String| Grant {
        subject: who.to_owned(),
        object,
        action: "stream.publish".to_owned(),
    };
    let all = TYPES
        .iter()
        .flat_map(|t| std::iter::once(&t.grant).chain(t.also));
    let anas = all.map(|name| grant(ANA, format!("stream:t/ns.sys/ask.{name}=.*")));
    let others = (0..more).map(|i| grant(&format!("p:{i}"), format!("stream:t/ns/s-{i}")));
    let grants: Vec<Grant> = anas.chain(others).collect();
    (COPIER, Rules::of("t", "ns", &grants, &[]).encode())
}

fn ask(kind: &str, key: &str, body: Value) -> Record {
    let kind = format!("ninelives:{kind}@1");
    (ANA, TypedRequest::new(&kind, key, body).encode())
}

fn vm() -> Value {
    json!({
        "vcpus": 2, "memory_mib": 2048, "nics": [{"network": "office"}],
        "disks": [{"size_gib": 20, "image": "public/debian-13", "boot": true}],
    })
}

fn app(name: &str, workloads: usize) -> Value {
    let workload = |i: usize| {
        let id = format!("{name}-{i}");
        let spec = json!({
            "module": "ab".repeat(32), "input": format!("wl.{id}.in"), "output": format!("wl.{id}.out"),
            "state": "running",
            "limits": {"fuel_per_call": 50_000_000, "max_memory_bytes": 1 << 26},
            "settings": {"above": "80", "for": "3m"},
            "labels": {"library.publisher": "getfelix", "library.entry": "shop"},
        });
        json!({"workload": {
            "format": 1, "id": id, "spec": spec, "module_bytes": 1000, "replication_factor": 3,
        }})
    };
    let mut items: Vec<Value> = (0..workloads).map(workload).collect();
    items.push(json!({
        "type": "ninelives:vm/create@1", "key": format!("{name}-db"), "body": vm(),
    }));
    json!({
        "entry": "getfelix/shop", "version": "1.0.0",
        "manifest": format!("sha256:{}", "a".repeat(64)), "items": items,
    })
}

/// A day in a small cluster, refusals and nonsense included.
fn day() -> Vec<Record> {
    let network = json!({
        "kind": "private", "subnet": "10.20.0.0/24", "pool": ["10.20.0.10", "10.20.0.250"],
    });
    let stop = json!({
        "boot": "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0", "deadline": 1_798_243_500,
    });
    let offer = json!({"version": "1.0.0", "manifest": format!("sha256:{}", "c".repeat(64))});
    let alert = json!({"of": "vm/*", "figure": "cpu", "above": 900, "tell": "oncall"});
    // As a person's device writes it, with a byte for the certificate and one for
    // the signature, which the core machines check.
    let signature = [
        "00000006706572736f6e01",
        "000000006b2ed400",
        "00000001",
        "0000000130",
        "0000000130",
    ];
    let end = json!({"version": 1, "signature": signature.concat()});
    vec![
        ask("vm/create", "early", vm()),
        rules(0),
        ask("network/create", "office", network),
        ask("vm/create", "db", vm()),
        ask("vm/create", "db", json!({"vcpus": 2})),
        (ANA, b"not a request".to_vec()),
        ask("app/start", "shop", app("shop", 3)),
        ask("app/start", "shop", app("shop", 3)),
        ask("node/reboot", "core-1", stop.clone()),
        ask("node/reboot", "core-2", stop),
        ask("library/offer", "acme_importer", offer),
        ask("alert/set", "busy", alert),
        ask("app/stop", "shop", json!({})),
        ask("app/start", "shop", app("shop", 3)),
        ask("vm/delete", "db", json!({"volumes": "keep"})),
        ask("app/update", "shop", app("shop", 4)),
        ask(
            "app/step",
            "shop",
            json!({"update": 15, "do": "change", "program": "shop-3"}),
        ),
        ("p:ben", ask("vm/create", "his", vm()).1),
        ask(
            "quota/set",
            "everyone",
            json!({"vms": 2, "volumes_gib": 100}),
        ),
        ask("credential/end", "nas-login", end),
    ]
}

#[test]
fn the_module_decides_as_the_rules_do_from_any_snapshot() {
    let day = day();
    let mut owners = Owners::default();
    let mut module = load();
    let mut snapshots = Vec::new();
    let mut decided = Vec::new();
    for (offset, record) in (0..).zip(&day) {
        snapshots.push(module.snapshot().unwrap());
        let one = run(&mut module, offset, record);
        assert_eq!(one, native(&mut owners, offset, record), "at {offset}");
        decided.push(one);
    }
    let refused = |d: &&Decision| matches!(d.outcome, Outcome::Rejected { .. });
    let all: Vec<&Decision> = decided.iter().flatten().collect();
    assert_eq!(all.iter().filter(|d| refused(d)).count(), 6, "{all:#?}");
    // The app's own, its four programs, and its VM's start the second time.
    assert_eq!([decided[6].len(), decided[13].len()], [5, 6]);
    assert_eq!([decided[15].len(), decided[16].len()], [1, 2]);
    assert_eq!(module.snapshot().unwrap(), [owners.encode()]);
    for (from, snapshot) in snapshots.iter().enumerate() {
        let mut again = load();
        let chunks: Vec<&[u8]> = snapshot.iter().map(Vec::as_slice).collect();
        again.restore(&chunks).unwrap();
        for (offset, record) in (0..).zip(&day).skip(from) {
            let at = usize::try_from(offset).unwrap();
            assert_eq!(run(&mut again, offset, record), decided[at], "{from}");
        }
    }
}

/// A cluster whose admission was felixd's goes on from its state, which has
/// the owners of its workloads and none of the rest.
#[test]
fn it_goes_on_from_felixds_own_admission() {
    let mut owners = Owners::default();
    owners.workloads.insert("shop-0".to_owned(), ANA.to_owned());
    let mut module = load();
    module.restore(&[&owners.encode()]).unwrap();
    for (offset, record) in [rules(0), ask("app/start", "shop", app("shop", 1))]
        .iter()
        .enumerate()
    {
        let offset = u64::try_from(offset).unwrap();
        assert_eq!(
            run(&mut module, offset, record),
            native(&mut owners, offset, record)
        );
    }
}

/// 200 apps of a VM and four workloads each, and 2,000 more grants.
#[test]
fn a_large_cluster_stays_within_the_fuel_of_a_step() {
    let mut module = load();
    let mut offset = 0;
    let mut most = BTreeMap::new();
    let mut run = |module: &mut Workload, what: &'static str, record: &Record| {
        offset += 1;
        let decided = run(module, offset, record);
        let most = most.entry(what).or_insert(0);
        *most = module.step_fuel().max(*most);
        decided
    };
    run(&mut module, "rules", &rules(2000));
    for i in 0..200 {
        let name = format!("app-{i}");
        let decided = run(
            &mut module,
            "app/start",
            &ask("app/start", &name, app(&name, 4)),
        );
        assert_eq!(decided.len(), 6, "{decided:?}");
    }
    run(
        &mut module,
        "app/stop",
        &ask("app/stop", "app-7", json!({})),
    );
    let whole = run(
        &mut module,
        "largest app",
        &ask("app/start", "big", app("big", 31)),
    );
    assert_eq!(whole.len(), 33);
    // 30 programs go and 30 come, each tried.
    let mut next = app("big", 61);
    next["items"].as_array_mut().unwrap().drain(1..31);
    let update = ask("app/update", "big", next);
    let decided = run(&mut module, "largest update", &update);
    let Outcome::Granted { .. } = decided[0].outcome else {
        panic!("{decided:?}");
    };
    let step = json!({"update": decided[0].request, "do": "change", "program": "big-31"});
    let decided = run(&mut module, "app/step", &ask("app/step", "big", step));
    assert_eq!(decided.len(), 2, "{decided:?}");
    run(&mut module, "vm/create", &ask("vm/create", "db", vm()));
    let state = module.snapshot().unwrap();
    let state: usize = state.iter().map(Vec::len).sum();
    eprintln!("the most of {FUEL_PER_CALL} for each: {most:#?}; {state} bytes of state");
    for (what, fuel) in most {
        assert!(fuel < FUEL_PER_CALL / 4, "{what} takes {fuel}");
    }
}
