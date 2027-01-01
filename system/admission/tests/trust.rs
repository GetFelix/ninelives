//! Tenant trust-class policy enforcement (#348):
//! - Operator-managed `ninelives:trust/set@1` / `trust/delete@1` and static
//!   `trust` guest setting (`TrustPolicy`).
//! - VM (`vm/create`, `vm/reconfigure`, `vm/migrate`), volume (`volume/create`),
//!   app (`app/start`, `app/update`, `app/step`), and `felixd` Wasm workload
//!   enforcement.
//! - Wasm component replay + snapshot parity in `felixd-runtime`.
//! - End-to-end two-class placement & label movement across `nl-admission`,
//!   `nl-vm-placement`, and `felixd_core` (`Claims::Labelled` + `spec.on`).

#![deny(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::print_stderr
)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::process::Command;
use std::sync::OnceLock;

use felixd_core::admission::{
    Decision, FUEL_PER_CALL, Outcome, Owners, Reason, Request, TypedRequest,
};
use felixd_core::guest_settings::GuestSettings;
use felixd_core::labels::{self as felix_labels, Labels};
use felixd_core::node::Claims;
use felixd_core::revocations::Grant;
use felixd_core::rules::Rules;
use felixd_core::spec::{Limits as SpecLimits, WorkloadSpec, WorkloadState};
use felixd_runtime::{Compiled, Emit, Input, Limits, Runtime, Stepped, Workload};
use nl_admission::{TYPES, TrustPolicy, step_with};
use nl_vm_placement::pick::PLUGINS;
use nl_vm_placement::{
    Cause, Input as PlaceInput, Machine, Of, Outcome as PlaceOutcome, Output as PlaceOutput,
    Placement, Reason as PlaceReason, placement,
};
use serde_json::{Value, json};

const OP: &str = "p:op";
const ANA: &str = "p:ana";
const BEN: &str = "p:ben";
const CAROL: &str = "p:carol";
const DAVE: &str = "p:dave";
const ASKER: &str = "p:asks";
const COPIER: &str = "p:copier";
const NOW: u64 = 1_798_243_200;

struct Harness {
    owners: Owners,
    offset: u64,
    policy: TrustPolicy,
    home: Option<String>,
}

impl Harness {
    fn new(grants: &[(&str, &[&str])]) -> Self {
        let grants: Vec<Grant> = grants
            .iter()
            .flat_map(|(who, grants)| {
                grants.iter().map(|grant| Grant {
                    subject: (*who).to_owned(),
                    object: format!("stream:t/ns.sys/ask.{grant}"),
                    action: "stream.publish".to_owned(),
                })
            })
            .collect();
        let mut h = Self {
            owners: Owners::default(),
            offset: 0,
            policy: TrustPolicy::default(),
            home: Some("ns".to_owned()),
        };
        let copy = Rules::of("t", "ns", &grants, &[]);
        assert_eq!(h.step(COPIER, &copy.encode()), []);
        h
    }

    /// Standard multi-tenant harness: OP holds `trust.set` and `machine.labels`,
    /// tenants hold VM/volume/app grants (not `trust.set`), ASKER holds `app.step`.
    fn multi_tenant() -> Self {
        let tenant_grants: Vec<String> = TYPES
            .iter()
            .flat_map(|t| std::iter::once(&t.grant).chain(t.also))
            .filter(|g| **g != "trust.set" && **g != "app.step" && **g != "machine.labels")
            .map(|g| format!("{g}=.*"))
            .collect();
        let tenant_refs: Vec<&str> = tenant_grants.iter().map(String::as_str).collect();
        let op_grants = ["trust.set=.*", "machine.labels=.*"];
        let ask_grants = ["app.step=.*"];
        Self::new(&[
            (OP, &op_grants),
            (ANA, &tenant_refs),
            (BEN, &tenant_refs),
            (CAROL, &tenant_refs),
            (DAVE, &tenant_refs),
            (ASKER, &ask_grants),
        ])
    }

    fn with_policy(mut self, policy: TrustPolicy) -> Self {
        self.policy = policy;
        self
    }

    fn step(&mut self, who: &str, payload: &[u8]) -> Vec<Decision> {
        self.offset += 1;
        step_with(
            &mut self.owners,
            self.offset,
            (NOW + self.offset) * 1_000_000,
            Some(who),
            payload,
            &[COPIER.to_owned()],
            self.home.as_deref(),
            &self.policy,
        )
    }

    fn all(&mut self, who: &str, kind: &str, key: &str, body: Value) -> Vec<Decision> {
        let kind = format!("ninelives:{kind}@1");
        self.step(who, &TypedRequest::new(&kind, key, body).encode())
    }

    fn ask(&mut self, who: &str, kind: &str, key: &str, body: Value) -> String {
        word(&self.all(who, kind, key, body)[0])
    }
}

fn word(decision: &Decision) -> String {
    match &decision.outcome {
        Outcome::Granted { .. } | Outcome::Accepted { .. } => "ok".to_owned(),
        Outcome::Rejected {
            reason: Reason::Refused,
            word,
            ..
        } => word.clone().unwrap(),
        Outcome::Rejected { reason, .. } => reason.to_string(),
        other => panic!("{other:?}"),
    }
}

fn vm_on(labels: &[&str]) -> Value {
    json!({
        "vcpus": 2,
        "memory_mib": 2048,
        "disks": [{"size_gib": 20, "boot": true}],
        "nics": [{"network": "office"}],
        "on": labels,
    })
}

fn workload_request(
    id: &str,
    state: WorkloadState,
    on: &[(&str, &str)],
    ns: Option<&str>,
) -> Request {
    let on_map: Labels = on
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    let spec = WorkloadSpec {
        module: "ab".repeat(32),
        inputs: vec![format!("wl.{id}.in")],
        output: format!("wl.{id}.out"),
        snapshot_every: 100,
        snapshot_every_ms: None,
        snapshot_every_fuel: None,
        keep_snapshots: None,
        archive_every: None,
        keep_archive: None,
        restart_intensity: None,
        upgrades: Vec::new(),
        change: None,
        settings: Default::default(),
        names: Default::default(),
        reads_output: BTreeMap::new(),
        state,
        group: None,
        limits: SpecLimits::default(),
        effects: Default::default(),
        skips: BTreeSet::new(),
        reads: 0,
        abi: None,
        on: on_map,
        labels: Labels::new(),
        render: false,
        view: None,
        answers: None,
        start_from: None,
        owner: None,
        failure: None,
        record: None,
    };
    let req = Request::new(id, spec, 1024, 3);
    match ns {
        Some(ns) => req.in_namespace(ns),
        None => req,
    }
}

fn app_with(items: &[Value]) -> Value {
    json!({
        "entry": "getfelix/shop",
        "version": "1.0.0",
        "manifest": format!("sha256:{}", "a".repeat(64)),
        "items": items,
    })
}

fn app_workload_item(id: &str, on: &[(&str, &str)]) -> Value {
    let on_map: BTreeMap<&str, &str> = on.iter().copied().collect();
    json!({
        "workload": {
            "format": 1,
            "id": id,
            "spec": {
                "module": "ab".repeat(32),
                "input": format!("wl.{id}.in"),
                "output": format!("wl.{id}.out"),
                "snapshot_every": 100,
                "limits": {"fuel_per_call": 50_000_000, "max_memory_bytes": 1 << 26, "snapshot_fuel": 500_000_000},
                "state": "running",
                "on": on_map,
            },
            "module_bytes": 1000,
            "replication_factor": 3,
        }
    })
}

fn app_vm_item(key: &str, labels: &[&str]) -> Value {
    json!({
        "type": "ninelives:vm/create@1",
        "key": key,
        "body": vm_on(labels),
    })
}

#[test]
fn trust_set_and_delete_validation_and_grants() {
    let mut h = Harness::multi_tenant();
    let hex_principal = "6d".repeat(32);

    // Non-operator cannot set or delete trust classes.
    assert_eq!(
        h.ask(ANA, "trust/set", "everyone", json!({"class": "trusted"})),
        "no_grant"
    );

    // Invalid keys.
    assert_eq!(
        h.ask(OP, "trust/set", "ns.-bad", json!({"class": "untrusted"})),
        "invalid_key"
    );
    assert_eq!(
        h.ask(OP, "trust/set", "ns.", json!({"class": "untrusted"})),
        "invalid_key"
    );
    assert_eq!(
        h.ask(OP, "trust/set", "-leading", json!({"class": "untrusted"})),
        "invalid_key"
    );

    // Invalid bodies: empty, unknown field, non-exclusive label, conflicting labels, invalid principals.
    for bad in [
        json!({}),
        json!({"class": "untrusted", "extra": true}),
        json!({"labels": ["ssd"]}),
        json!({"labels": ["trust=a", "trust=b"]}),
        json!({"class": "a", "labels": ["trust=b"]}),
        json!({"class": "Bad_Name"}),
        json!({"class": "untrusted", "principals": []}),
    ] {
        assert_eq!(
            h.ask(OP, "trust/set", "acme", bad.clone()),
            "invalid_body",
            "expected invalid_body for {bad}"
        );
    }

    // `principals` is forbidden on `everyone`, `ns.*`, and 64-hex keys.
    for key in ["everyone", "ns.sandbox", hex_principal.as_str()] {
        assert_eq!(
            h.ask(
                OP,
                "trust/set",
                key,
                json!({"class": "untrusted", "principals": [BEN]})
            ),
            "invalid_body",
            "principals must be forbidden on {key}"
        );
    }

    // Valid rules: 64-hex principal, named tenant with principals, namespace, everyone.
    assert_eq!(
        h.ask(
            OP,
            "trust/set",
            &hex_principal,
            json!({"class": "untrusted"})
        ),
        "ok"
    );
    assert_eq!(
        h.ask(
            OP,
            "trust/set",
            "acme",
            json!({"class": "untrusted", "labels": ["tenant=acme"], "principals": [BEN]})
        ),
        "ok"
    );
    assert_eq!(
        h.ask(OP, "trust/set", "ns.sandbox", json!({"class": "sandbox"})),
        "ok"
    );
    assert_eq!(
        h.ask(OP, "trust/set", "everyone", json!({"class": "trusted"})),
        "ok"
    );

    // Delete works and rejects missing entries with `no_such`.
    assert_eq!(h.ask(OP, "trust/delete", "missing", json!({})), "no_such");
    assert_eq!(h.ask(OP, "trust/delete", "acme", json!({})), "ok");
    assert_eq!(h.ask(OP, "trust/delete", "acme", json!({})), "no_such");
}

#[test]
fn two_trust_classes_enforce_vm_create_reconfigure_and_migrate() {
    let mut h = Harness::multi_tenant();
    assert_eq!(
        h.ask(
            OP,
            "trust/set",
            "trusted-team",
            json!({"class": "trusted", "principals": [ANA]})
        ),
        "ok"
    );
    assert_eq!(
        h.ask(
            OP,
            "trust/set",
            "untrusted-team",
            json!({"class": "untrusted", "principals": [BEN]})
        ),
        "ok"
    );
    assert_eq!(
        h.ask(
            OP,
            "trust/set",
            "acme",
            json!({"class": "untrusted", "labels": ["tenant=acme"], "principals": [CAROL]})
        ),
        "ok"
    );

    // Ana (trusted): must carry trust=trusted, cannot omit or claim another exclusive label.
    assert_eq!(h.ask(ANA, "vm/create", "a1", vm_on(&[])), "trust_class");
    assert_eq!(
        h.ask(ANA, "vm/create", "a1", vm_on(&["trust=untrusted"])),
        "trust_class"
    );
    assert_eq!(
        h.ask(
            ANA,
            "vm/create",
            "a1",
            vm_on(&["trust=trusted", "tenant=acme"])
        ),
        "trust_class"
    );
    assert_eq!(
        h.ask(ANA, "vm/create", "a1", vm_on(&["trust=trusted", "ssd"])),
        "ok"
    );

    // Ben (untrusted): must carry trust=untrusted, cannot claim trust=trusted.
    assert_eq!(h.ask(BEN, "vm/create", "b1", vm_on(&[])), "trust_class");
    assert_eq!(
        h.ask(BEN, "vm/create", "b1", vm_on(&["trust=trusted"])),
        "trust_class"
    );
    assert_eq!(
        h.ask(BEN, "vm/create", "b1", vm_on(&["trust=untrusted"])),
        "ok"
    );

    // Carol (untrusted + tenant=acme): must carry BOTH exclusive labels.
    assert_eq!(
        h.ask(CAROL, "vm/create", "c1", vm_on(&["trust=untrusted"])),
        "trust_class"
    );
    assert_eq!(
        h.ask(CAROL, "vm/create", "c1", vm_on(&["tenant=acme"])),
        "trust_class"
    );
    assert_eq!(
        h.ask(
            CAROL,
            "vm/create",
            "c1",
            vm_on(&["trust=untrusted", "tenant=acme", "ssd"])
        ),
        "ok"
    );

    // Dave (unclassified): allowed unlabelled / non-exclusive labels, refused any exclusive label.
    assert_eq!(h.ask(DAVE, "vm/create", "d1", vm_on(&["ssd"])), "ok");
    for forbidden in [
        "trust=untrusted",
        "trust=trusted",
        "tenant=acme",
        "dedicated=gpu",
    ] {
        assert_eq!(
            h.ask(DAVE, "vm/create", "d2", vm_on(&[forbidden])),
            "trust_class",
            "unclassified tenant must not claim {forbidden}"
        );
    }

    // Reconfigure: Ben cannot drop or switch trust=untrusted, can add non-exclusive label.
    assert_eq!(
        h.ask(BEN, "vm/reconfigure", "b1", vm_on(&[])),
        "trust_class"
    );
    assert_eq!(
        h.ask(BEN, "vm/reconfigure", "b1", vm_on(&["trust=trusted"])),
        "trust_class"
    );
    assert_eq!(
        h.ask(
            BEN,
            "vm/reconfigure",
            "b1",
            vm_on(&["trust=untrusted", "ssd"])
        ),
        "ok"
    );

    // Migrate: Ben can migrate his trust=untrusted VM; Ana (trust=trusted) cannot migrate Ben's VM.
    assert_eq!(h.ask(BEN, "vm/migrate", "b1", json!({})), "ok");
    assert_eq!(h.ask(ANA, "vm/migrate", "b1", json!({})), "trust_class");
    assert_eq!(h.ask(DAVE, "vm/migrate", "b1", json!({})), "trust_class");

    // If Dave is later placed into `trust=untrusted`, migrating his old unlabelled VM `d1` is
    // refused until `d1` is reconfigured with `trust=untrusted`.
    assert_eq!(
        h.ask(
            OP,
            "trust/set",
            "dave-untrusted",
            json!({"class": "untrusted", "principals": [DAVE]})
        ),
        "ok"
    );
    assert_eq!(h.ask(DAVE, "vm/migrate", "d1", json!({})), "trust_class");
    assert_eq!(
        h.ask(DAVE, "vm/reconfigure", "d1", vm_on(&["trust=untrusted"])),
        "ok"
    );
    assert_eq!(h.ask(DAVE, "vm/migrate", "d1", json!({})), "ok");
}

#[test]
fn volumes_enforce_trust_classes_except_external_storage_boxes() {
    let mut h = Harness::multi_tenant();
    assert_eq!(
        h.ask(
            OP,
            "trust/set",
            "untrusted-team",
            json!({"class": "untrusted", "principals": [BEN]})
        ),
        "ok"
    );

    // Ben: machine-placed 1-copy and 2-copy volumes require trust=untrusted.
    assert_eq!(
        h.ask(BEN, "volume/create", "v1", json!({"size_gib": 20})),
        "trust_class"
    );
    assert_eq!(
        h.ask(
            BEN,
            "volume/create",
            "v1",
            json!({"size_gib": 20, "copies": 2, "on": {"labels": ["trust=trusted"]}})
        ),
        "trust_class"
    );
    assert_eq!(
        h.ask(
            BEN,
            "volume/create",
            "v1",
            json!({"size_gib": 20, "copies": 2, "on": {"labels": ["trust=untrusted", "ssd"]}})
        ),
        "ok"
    );

    // Unclassified Dave cannot claim Ben's exclusive label on a volume.
    assert_eq!(
        h.ask(
            DAVE,
            "volume/create",
            "v2",
            json!({"size_gib": 10, "on": {"labels": ["trust=untrusted"]}})
        ),
        "trust_class"
    );

    // External storage box volume is not placed on a worker machine and does not take `on`.
    assert_eq!(
        h.ask(
            BEN,
            "volume/create",
            "v-nas",
            json!({"size_gib": 20, "storage": {"name": "nas"}})
        ),
        "ok"
    );
}

#[test]
fn apps_enforce_trust_classes_on_vms_and_wasm_workloads_atomically() {
    let mut h = Harness::multi_tenant();
    assert_eq!(
        h.ask(
            OP,
            "trust/set",
            "untrusted-team",
            json!({"class": "untrusted", "principals": [BEN]})
        ),
        "ok"
    );

    // App with VM missing trust=untrusted is refused atomically.
    let before = h.owners.clone();
    let bad_vm_app = app_with(&[
        app_workload_item("shop-api", &[("trust", "untrusted")]),
        app_vm_item("shop-db", &[]),
    ]);
    assert_eq!(h.ask(BEN, "app/start", "shop", bad_vm_app), "trust_class");
    assert_eq!(h.owners, before);

    // App with Wasm workload missing trust=untrusted or claiming trust=trusted is refused atomically.
    let bad_wl_app = app_with(&[
        app_workload_item("shop-api", &[]),
        app_vm_item("shop-db", &["trust=untrusted"]),
    ]);
    assert_eq!(h.ask(BEN, "app/start", "shop", bad_wl_app), "trust_class");
    assert_eq!(h.owners, before);

    let cross_wl_app = app_with(&[
        app_workload_item("shop-api", &[("trust", "trusted")]),
        app_vm_item("shop-db", &["trust=untrusted"]),
    ]);
    assert_eq!(h.ask(BEN, "app/start", "shop", cross_wl_app), "trust_class");
    assert_eq!(h.owners, before);

    // App with matching trust=untrusted on BOTH VM and Wasm workload succeeds.
    let good_app = app_with(&[
        app_workload_item("shop-api", &[("trust", "untrusted")]),
        app_vm_item("shop-db", &["trust=untrusted"]),
    ]);
    let decisions = h.all(BEN, "app/start", "shop", good_app);
    assert_eq!(decisions.len(), 3);
    assert!(decisions.iter().all(|d| word(d) == "ok"));

    // Update adding a Wasm workload without trust=untrusted is refused before any step.
    let bad_update = app_with(&[
        app_workload_item("shop-api", &[("trust", "untrusted")]),
        app_workload_item("shop-worker", &[]),
        app_vm_item("shop-db", &["trust=untrusted"]),
    ]);
    assert_eq!(h.ask(BEN, "app/update", "shop", bad_update), "trust_class");

    // Valid update accepted, then operator moves Ben to `trust=sandbox` before `app/step`:
    // `app/step` refuses starting the old-class workload under Ben's new trust class.
    let ok_update = app_with(&[
        app_workload_item("shop-api", &[("trust", "untrusted")]),
        app_workload_item("shop-worker", &[("trust", "untrusted")]),
        app_vm_item("shop-db", &["trust=untrusted"]),
    ]);
    let upd = h.all(BEN, "app/update", "shop", ok_update);
    assert_eq!(word(&upd[0]), "ok");
    let update_offset = upd[0].request;

    assert_eq!(
        h.ask(
            OP,
            "trust/set",
            "untrusted-team",
            json!({"class": "sandbox", "principals": [BEN]})
        ),
        "ok"
    );
    assert_eq!(
        h.ask(
            ASKER,
            "app/step",
            "shop",
            json!({"update": update_offset, "do": "change", "program": "shop-worker"})
        ),
        "trust_class"
    );
}

#[test]
fn direct_wasm_workloads_enforce_trust_classes_and_namespaces() {
    let mut h = Harness::multi_tenant();
    assert_eq!(
        h.ask(
            OP,
            "trust/set",
            "trusted-team",
            json!({"class": "trusted", "principals": [ANA]})
        ),
        "ok"
    );
    assert_eq!(
        h.ask(
            OP,
            "trust/set",
            "untrusted-team",
            json!({"class": "untrusted", "principals": [BEN]})
        ),
        "ok"
    );

    // Untrusted Ben: omitted or wrong `spec.on` is refused without mutating owners.
    let before = h.owners.clone();
    let missing = workload_request("w-ben", WorkloadState::Running, &[], None);
    let d = h.step(BEN, &missing.encode());
    assert_eq!(word(&d[0]), "trust_class");
    assert_eq!(h.owners, before);

    let wrong = workload_request(
        "w-ben",
        WorkloadState::Running,
        &[("trust", "trusted")],
        None,
    );
    let d = h.step(BEN, &wrong.encode());
    assert_eq!(word(&d[0]), "trust_class");
    assert_eq!(h.owners, before);

    // Matching `spec.on` (with extra non-exclusive label) is accepted.
    let good = workload_request(
        "w-ben",
        WorkloadState::Running,
        &[("trust", "untrusted"), ("ssd", "true")],
        None,
    );
    let d = h.step(BEN, &good.encode());
    assert_eq!(word(&d[0]), "ok");
    let accepted = d[0].accepted().expect("accepted workload spec");
    assert_eq!(
        accepted.on.get("trust").map(String::as_str),
        Some("untrusted")
    );

    // Unclassified Dave cannot claim any exclusive label on a Wasm workload.
    let steal = workload_request(
        "w-dave",
        WorkloadState::Running,
        &[("trust", "untrusted")],
        None,
    );
    assert_eq!(word(&h.step(DAVE, &steal.encode())[0]), "trust_class");

    // Stopping a running workload stays allowed even after the operator changes Ben's class.
    assert_eq!(
        h.ask(
            OP,
            "trust/set",
            "untrusted-team",
            json!({"class": "quarantine", "principals": [BEN]})
        ),
        "ok"
    );
    let stop = workload_request("w-ben", WorkloadState::Stopped, &[], None);
    assert_eq!(word(&h.step(BEN, &stop.encode())[0]), "ok");

    // Namespace-scoped rule (`ns.ns`) applies to workloads in admission's home namespace `ns`
    // for unclassified principals, while `everyone` applies when no principal/namespace rule hits.
    assert_eq!(
        h.ask(OP, "trust/set", "ns.ns", json!({"class": "ns-isolated"})),
        "ok"
    );
    let dave_plain = workload_request("w-ns", WorkloadState::Running, &[], None);
    assert_eq!(word(&h.step(DAVE, &dave_plain.encode())[0]), "trust_class");
    let dave_ns = workload_request(
        "w-ns",
        WorkloadState::Running,
        &[("trust", "ns-isolated")],
        None,
    );
    assert_eq!(word(&h.step(DAVE, &dave_ns.encode())[0]), "ok");
}

/// Compiles the Wasm admission component once for replay tests in this file.
fn built() -> &'static (Runtime, Compiled) {
    static BUILT: OnceLock<(Runtime, Compiled)> = OnceLock::new();
    BUILT.get_or_init(|| {
        let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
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
        let runtime = Runtime::new().unwrap();
        let compiled = runtime.compile(&component).unwrap();
        (runtime, compiled)
    })
}

fn load_wasm(trust_setting: &str) -> Result<Workload, String> {
    let (runtime, compiled) = built();
    let mut map = BTreeMap::from([
        ("copiers".to_owned(), COPIER.to_owned()),
        ("namespace".to_owned(), "ns".to_owned()),
    ]);
    if !trust_setting.is_empty() {
        map.insert("trust".to_owned(), trust_setting.to_owned());
    }
    let settings = GuestSettings::try_from(map).unwrap();
    let limits = Limits {
        fuel_per_call: FUEL_PER_CALL,
        ..Limits::default()
    };
    runtime
        .instantiate(compiled, limits, &settings.into())
        .map_err(|e| e.to_string())
}

fn run_wasm(module: &mut Workload, offset: u64, who: &str, payload: &[u8]) -> Vec<Decision> {
    let stepped = module.step(Input {
        stream: "sys.intake",
        incarnation: 0,
        offset,
        timestamp_micros: (NOW + offset) * 1_000_000,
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
    outputs
        .into_iter()
        .map(|emit| match emit {
            Emit::Record(record) => Decision::decode(&record.payload).unwrap(),
            other => panic!("not a record: {other:?}"),
        })
        .collect()
}

#[test]
fn static_trust_policy_setting_and_dynamic_override_in_wasm_replay() {
    // Invalid `trust` setting fails fast during Wasm component configure.
    assert!(load_wasm(r#"{"p:ana": "ssd"}"#).is_err());
    assert!(load_wasm(r#"{"p:ana": ["trust=a", "trust=b"]}"#).is_err());

    let trust_json = r#"{"p:ana": "trust=trusted", "p:ben": "trust=untrusted"}"#;
    let static_policy = TrustPolicy::parse_setting(trust_json).unwrap();
    let mut module = load_wasm(trust_json).unwrap();
    let mut native = Harness::multi_tenant().with_policy(static_policy.clone());

    // Replay the exact same rules copy into the Wasm module first.
    let tenant_grants: Vec<String> = TYPES
        .iter()
        .flat_map(|t| std::iter::once(&t.grant).chain(t.also))
        .filter(|g| **g != "trust.set" && **g != "app.step" && **g != "machine.labels")
        .map(|g| format!("{g}=.*"))
        .collect();
    let mut grants: Vec<Grant> = Vec::new();
    for (who, gs) in [
        (
            OP,
            vec!["trust.set=.*".to_owned(), "machine.labels=.*".to_owned()],
        ),
        (ANA, tenant_grants.clone()),
        (BEN, tenant_grants),
    ] {
        for g in gs {
            grants.push(Grant {
                subject: who.to_owned(),
                object: format!("stream:t/ns.sys/ask.{g}"),
                action: "stream.publish".to_owned(),
            });
        }
    }
    let rules_payload = Rules::of("t", "ns", &grants, &[]).encode();
    // Reset native so both start from offset 0 identically.
    native.owners = Owners::default();
    native.offset = 0;

    let records: Vec<(&str, Vec<u8>)> = vec![
        (COPIER, rules_payload),
        // Static setting enforced on VMs and direct Wasm workloads:
        (
            ANA,
            TypedRequest::new("ninelives:vm/create@1", "a-bad", vm_on(&[])).encode(),
        ),
        (
            ANA,
            TypedRequest::new("ninelives:vm/create@1", "a-ok", vm_on(&["trust=trusted"])).encode(),
        ),
        (
            BEN,
            workload_request(
                "wb-bad",
                WorkloadState::Running,
                &[("trust", "trusted")],
                None,
            )
            .encode(),
        ),
        (
            BEN,
            workload_request(
                "wb-ok",
                WorkloadState::Running,
                &[("trust", "untrusted")],
                None,
            )
            .encode(),
        ),
        // Dynamic trust/set overrides Ana from trusted -> quarantine:
        (
            OP,
            TypedRequest::new(
                "ninelives:trust/set@1",
                "ana-override",
                json!({"class": "quarantine", "principals": [ANA]}),
            )
            .encode(),
        ),
        (
            ANA,
            TypedRequest::new("ninelives:vm/create@1", "a-old", vm_on(&["trust=trusted"])).encode(),
        ),
        (
            ANA,
            TypedRequest::new(
                "ninelives:vm/create@1",
                "a-new",
                vm_on(&["trust=quarantine"]),
            )
            .encode(),
        ),
        // Deleting the dynamic override falls back to Ana's static setting (trust=trusted):
        (
            OP,
            TypedRequest::new("ninelives:trust/delete@1", "ana-override", json!({})).encode(),
        ),
        (
            ANA,
            TypedRequest::new("ninelives:vm/create@1", "a-back", vm_on(&["trust=trusted"]))
                .encode(),
        ),
    ];

    let mut snapshots = Vec::new();
    let mut expected_decisions = Vec::new();
    for (idx, (who, payload)) in records.iter().enumerate() {
        let offset = u64::try_from(idx + 1).unwrap();
        snapshots.push(module.snapshot().unwrap());
        let wasm_out = run_wasm(&mut module, offset, who, payload);
        let native_out = native.step(who, payload);
        assert_eq!(wasm_out, native_out, "mismatch at offset {offset}");
        expected_decisions.push(wasm_out);
    }

    // Verify expected outcomes across the timeline.
    assert_eq!(word(&expected_decisions[1][0]), "trust_class");
    assert_eq!(word(&expected_decisions[2][0]), "ok");
    assert_eq!(word(&expected_decisions[3][0]), "trust_class");
    assert_eq!(word(&expected_decisions[4][0]), "ok");
    assert_eq!(word(&expected_decisions[5][0]), "ok");
    assert_eq!(word(&expected_decisions[6][0]), "trust_class");
    assert_eq!(word(&expected_decisions[7][0]), "ok");
    assert_eq!(word(&expected_decisions[8][0]), "ok");
    assert_eq!(word(&expected_decisions[9][0]), "ok");

    // Snapshot matches native `Owners::encode()` and replays identically from every checkpoint.
    assert_eq!(module.snapshot().unwrap(), [native.owners.encode()]);
    for (from, snap) in snapshots.iter().enumerate() {
        let mut restored = load_wasm(trust_json).unwrap();
        let chunks: Vec<&[u8]> = snap.iter().map(Vec::as_slice).collect();
        restored.restore(&chunks).unwrap();
        for (idx, (who, payload)) in records.iter().enumerate().skip(from) {
            let offset = u64::try_from(idx + 1).unwrap();
            assert_eq!(
                run_wasm(&mut restored, offset, who, payload),
                expected_decisions[idx],
                "restore from {from} diverged at {idx}"
            );
        }
    }
}

/// End-to-end two-trust-class test spanning admission, `vm-placement`, and
/// `felixd_core` Wasm node placement (`Claims::Labelled`):
/// - Each tenant's VMs and Wasm workloads land ONLY on its own labelled workers.
/// - Cross-tenant placement is refused by admission and by worker taints.
/// - Moving `trust=untrusted` from `worker-b` to `worker-c` moves new VMs and
///   Wasm workload eligibility to `worker-c`.
#[test]
fn two_trust_classes_end_to_end_placement_and_label_movement() {
    let mut adm = Harness::multi_tenant();
    assert_eq!(
        adm.ask(
            OP,
            "trust/set",
            "class-trusted",
            json!({"class": "trusted", "principals": [ANA]})
        ),
        "ok"
    );
    assert_eq!(
        adm.ask(
            OP,
            "trust/set",
            "class-untrusted",
            json!({"class": "untrusted", "principals": [BEN]})
        ),
        "ok"
    );

    // Helper: forward an accepted typed decision from `nl-admission` into `vm-placement`.
    let forward = |place: &mut Placement, decision: &Decision| -> Vec<PlaceOutput> {
        let Outcome::Granted { kind, key, body } = &decision.outcome else {
            panic!("expected Granted, got {decision:?}");
        };
        let act = placement::action(kind, body).expect("vm-placement action");
        place.step(PlaceInput::Decision {
            cause: Cause {
                stream: "wl.admission.out".to_owned(),
                offset: decision.request,
                request: decision.request,
            },
            by: decision.requester.clone().unwrap(),
            of: Of::kind(kind),
            name: key.clone(),
            action: act,
        })
    };
    let placed_host = |out: &[PlaceOutput]| -> String {
        out.iter()
            .find_map(|o| match o {
                PlaceOutput::Answer(a) => match &a.outcome {
                    PlaceOutcome::Placed { host } => Some(host.clone()),
                    other => panic!("expected Placed, got {other:?}"),
                },
                _ => None,
            })
            .expect("placement answer")
    };

    // Three workers: worker-a (trust=trusted), worker-b (trust=untrusted), worker-c (shared).
    let mut place = Placement::new();
    let mk_machine = |mem: u64, labels: &[&str]| Machine {
        vcpus: 16,
        memory_mib: mem,
        pool_bytes: 500 << 30,
        labels: labels.iter().map(|s| (*s).to_owned()).collect(),
        plugins: PLUGINS.iter().map(|p| (*p).to_owned()).collect(),
        heard: BTreeMap::new(),
        arm: false,
        stops_ms: 0,
        migrate_addr: None,
    };
    for (host, mem, labels) in [
        ("worker-a", 32_768, &["trust=trusted"][..]),
        ("worker-b", 65_536, &["trust=untrusted"][..]),
        ("worker-c", 16_384, &[][..]),
    ] {
        place.step(PlaceInput::Machine {
            host: host.to_owned(),
            facts: Some(mk_machine(mem, labels)),
        });
    }
    place.step(PlaceInput::Network {
        name: "office".to_owned(),
        vlan: Some(100),
        copy: None,
        addr: None,
    });

    // 1. VMs: Ana -> worker-a, Ben -> worker-b, unclassified Dave -> worker-c (never worker-a/b).
    let ana_vm = adm.all(ANA, "vm/create", "ana-vm", vm_on(&["trust=trusted"]));
    assert_eq!(word(&ana_vm[0]), "ok");
    assert_eq!(placed_host(&forward(&mut place, &ana_vm[0])), "worker-a");

    let ben_vm = adm.all(BEN, "vm/create", "ben-vm", vm_on(&["trust=untrusted"]));
    assert_eq!(word(&ben_vm[0]), "ok");
    assert_eq!(placed_host(&forward(&mut place, &ben_vm[0])), "worker-b");

    let dave_vm = adm.all(DAVE, "vm/create", "dave-vm", vm_on(&[]));
    assert_eq!(word(&dave_vm[0]), "ok");
    let dave_out = forward(&mut place, &dave_vm[0]);
    assert_eq!(placed_host(&dave_out), "worker-c");
    let dave_answer = dave_out
        .iter()
        .find_map(|o| match o {
            PlaceOutput::Answer(a) => Some(a),
            _ => None,
        })
        .unwrap();
    assert!(dave_answer.passed.contains(&(
        "worker-a".to_owned(),
        PlaceReason::Dedicated("trust=trusted".to_owned())
    )));
    assert!(dave_answer.passed.contains(&(
        "worker-b".to_owned(),
        PlaceReason::Dedicated("trust=untrusted".to_owned())
    )));

    // 2. Wasm workloads: admission accepts each only with its own trust label,
    //    and `felixd_core` (`Claims::Labelled` + `spec.placed_on`) runs each ONLY on its own node.
    let ana_wl_dec = adm.step(
        ANA,
        &workload_request(
            "ana-wl",
            WorkloadState::Running,
            &[("trust", "trusted")],
            None,
        )
        .encode(),
    );
    let ana_spec = ana_wl_dec[0].accepted().expect("ana workload accepted");

    let ben_wl_dec = adm.step(
        BEN,
        &workload_request(
            "ben-wl",
            WorkloadState::Running,
            &[("trust", "untrusted")],
            None,
        )
        .encode(),
    );
    let ben_spec = ben_wl_dec[0].accepted().expect("ben workload accepted");

    let dave_wl_dec = adm.step(
        DAVE,
        &workload_request("dave-wl", WorkloadState::Running, &[], None).encode(),
    );
    let dave_spec = dave_wl_dec[0].accepted().expect("dave workload accepted");

    let node_accepts = |claims: Claims, node_labels: &Labels, id: &str, spec: &WorkloadSpec| {
        spec.placed_on(node_labels) && claims.takes(id, Some(&spec.on), node_labels)
    };
    let mut labels_a =
        felix_labels::of_node(&Labels::from([("trust".to_owned(), "trusted".to_owned())]));
    let mut labels_b = felix_labels::of_node(&Labels::from([(
        "trust".to_owned(),
        "untrusted".to_owned(),
    )]));
    let mut labels_c = felix_labels::of_node(&Labels::new());

    assert!(node_accepts(
        Claims::Labelled,
        &labels_a,
        "ana-wl",
        ana_spec
    ));
    assert!(!node_accepts(
        Claims::Labelled,
        &labels_b,
        "ana-wl",
        ana_spec
    ));
    assert!(!node_accepts(Claims::All, &labels_c, "ana-wl", ana_spec));

    assert!(!node_accepts(
        Claims::Labelled,
        &labels_a,
        "ben-wl",
        ben_spec
    ));
    assert!(node_accepts(
        Claims::Labelled,
        &labels_b,
        "ben-wl",
        ben_spec
    ));
    assert!(!node_accepts(Claims::All, &labels_c, "ben-wl", ben_spec));

    // Unclassified Dave's workload runs ONLY on shared worker-c, never on labelled worker-a/b.
    assert!(!node_accepts(
        Claims::Labelled,
        &labels_a,
        "dave-wl",
        dave_spec
    ));
    assert!(!node_accepts(
        Claims::Labelled,
        &labels_b,
        "dave-wl",
        dave_spec
    ));
    assert!(node_accepts(Claims::All, &labels_c, "dave-wl", dave_spec));

    // 3. Operator moves `trust=untrusted` from `worker-b` to `worker-c` via `machine/labels@1`.
    let move_off = adm.all(
        OP,
        "machine/labels",
        "worker-b",
        json!({"labels": {"trust=untrusted": false}}),
    );
    assert_eq!(word(&move_off[0]), "ok");
    forward(&mut place, &move_off[0]);

    let move_on = adm.all(
        OP,
        "machine/labels",
        "worker-c",
        json!({"labels": {"trust=untrusted": true}}),
    );
    assert_eq!(word(&move_on[0]), "ok");
    forward(&mut place, &move_on[0]);

    // New untrusted VM now lands ONLY on `worker-c`, and unclassified VM moves to `worker-b`!
    let ben_vm2 = adm.all(BEN, "vm/create", "ben-vm-2", vm_on(&["trust=untrusted"]));
    assert_eq!(word(&ben_vm2[0]), "ok");
    assert_eq!(placed_host(&forward(&mut place, &ben_vm2[0])), "worker-c");

    let dave_vm2 = adm.all(DAVE, "vm/create", "dave-vm-2", vm_on(&[]));
    assert_eq!(word(&dave_vm2[0]), "ok");
    assert_eq!(placed_host(&forward(&mut place, &dave_vm2[0])), "worker-b");

    // Moving the node label on felixd moves Ben's Wasm workload eligibility to `worker-c`.
    labels_b.remove("trust");
    labels_c.insert("trust".to_owned(), "untrusted".to_owned());
    let _ = &mut labels_a; // worker-a unchanged
    assert!(!node_accepts(Claims::All, &labels_b, "ben-wl", ben_spec));
    assert!(node_accepts(
        Claims::Labelled,
        &labels_c,
        "ben-wl",
        ben_spec
    ));
    assert!(node_accepts(Claims::All, &labels_b, "dave-wl", dave_spec));
    assert!(!node_accepts(
        Claims::Labelled,
        &labels_c,
        "dave-wl",
        dave_spec
    ));
}
