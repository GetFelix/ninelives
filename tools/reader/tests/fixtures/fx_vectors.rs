//! Prints the records the reader is tested against, as written by this
//! felixd-core. Run from a checkout of felixd at v0.2.0-preview.7:
//! `cargo run --locked -p felixd-core --example fx_vectors`.

use std::collections::{BTreeMap, BTreeSet};

use felixd_core::admission::{Decision, Outcome as Decided, Reason, TypedRequest};
use felixd_core::alarm::{self, Alarm};
use felixd_core::class::{ErrorClass, OperatorReason};
use felixd_core::guest_names::GuestNames;
use felixd_core::guest_settings::GuestSettings;
use felixd_core::keyed::Secret;
use felixd_core::merge::{self, Entry};
use felixd_core::module;
use felixd_core::output::{self, Addressed, EffectId, OutputHeader, Rejected, Requested};
use felixd_core::response::{self, Outcome, Response};
use felixd_core::snapshot::{self, ChunkRef, Manifest, SnapshotHeader, Taken};
use felixd_core::spec::{Effects, Limits, SpecRecord, Upgrade, WorkloadSpec, WorkloadState};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn spec(inputs: &[&str], output: &str, upgrades: Vec<Upgrade>) -> WorkloadSpec {
    WorkloadSpec {
        module: "a".repeat(64),
        inputs: inputs.iter().map(|s| s.to_string()).collect(),
        output: output.to_owned(),
        snapshot_every: 1000,
        snapshot_every_ms: None,
        snapshot_every_fuel: None,
        keep_snapshots: None,
        archive_every: None,
        keep_archive: None,
        restart_intensity: None,
        upgrades,
        settings: GuestSettings::default(),
        names: GuestNames::default(),
        state: WorkloadState::Running,
        group: None,
        limits: Limits::default(),
        effects: Effects::default(),
        skips: BTreeSet::new(),
        reads: 0,
        abi: None,
        on: BTreeMap::new(),
        labels: BTreeMap::new(),
        render: false,
        view: None,
        owner: None,
        failure: None,
        record: Some(7),
        change: None,
        reads_output: BTreeMap::new(),
        answers: None,
        start_from: None,
    }
}

fn names(json: &str) -> GuestNames {
    serde_json::from_str(json).unwrap()
}

fn settings(each: &[(&str, &str)]) -> GuestSettings {
    let each = each.iter().map(|(n, v)| (n.to_string(), v.to_string()));
    each.collect::<BTreeMap<_, _>>().try_into().unwrap()
}

fn main() {
    let h = |input_offset, index| OutputHeader { input_offset, index };
    let mut v: Vec<(&str, Vec<u8>)> = vec![
        ("output-unnamed", output::encode(h(41, 0), 3, b"21.5")),
        (
            "output-named-keyed",
            output::encode_addressed(
                h(9, 2),
                5,
                Addressed { name: "alerts", key: Some(b"k1"), payload: b"\x1b[31mhot\x07" },
            )
            .unwrap(),
        ),
        ("rejection", output::encode_rejection(12, 4, Rejected { code: 7, detail: b"too big" })),
        ("claim", output::encode_claim(2, "node-a")),
        ("claim-under", output::encode_claim_under(3, 17, 11, "node-b")),
        ("failure", output::encode_failure(3, 17, ErrorClass::Poison, "trap")),
        (
            "needs-operator",
            output::encode_needs_operator(3, 17, OperatorReason::ModuleMissing, "gone"),
        ),
        ("degraded", output::encode_degraded(3, 17, ErrorClass::Transient, "node-b", "stuck")),
        (
            "effect-request",
            output::encode_request(
                h(30, 1),
                6,
                Requested { kind: "felixd:http/fetch@0.1.0", credential: Some("weather-api"), body: b"GET /now", held: false, target: None, key: None },
            )
            .unwrap(),
        ),
        (
            "effect-request-held",
            output::encode_request(
                h(31, 0),
                6,
                Requested { kind: "felixd:time/now@0.1.0", credential: None, body: b"", held: true, target: None, key: None },
            )
            .unwrap(),
        ),
        (
            "effect-request-addressed",
            output::encode_request(
                h(32, 0),
                6,
                Requested {
                    kind: "acme:vm/start@0.1.0",
                    credential: None,
                    body: b"go",
                    held: false,
                    target: Some("vm/7f3c"),
                    key: Some("vm/7f3c/start/4"),
                },
            )
            .unwrap(),
        ),
        (
            "effect-request-addressed-held",
            output::encode_request(
                h(33, 0),
                6,
                Requested {
                    kind: "acme:vm/start@0.1.0",
                    credential: None,
                    body: b"",
                    held: true,
                    target: Some("vm/7f3c"),
                    key: None,
                },
            )
            .unwrap(),
        ),
        (
            "effect-request-alarm",
            output::encode_request(
                h(34, 0),
                6,
                Requested { kind: alarm::KIND, credential: None, body: &1_700_000_060_000_000u64.to_be_bytes(), held: false, target: None, key: None },
            )
            .unwrap(),
        ),
        ("host-trap", output::encode_host_trap(6, 17, 30, "node-c", "stack overflow")),
    ];
    let mut next = vec![0u64, 0];
    v.push(("merge-claim", merge::encode_claim(6, &[4, 9], "node-c")));
    v.push((
        "merge-entry",
        merge::encode_entry(6, Entry { input: 1, offset: 9, timestamp_micros: 1_700_000_000_000_000 }, &mut next),
    ));
    let request = EffectId { header: h(30, 1), epoch: 6 };
    v.push((
        "response-ok",
        response::encode(7, &Response { request, outcome: Outcome::Ok(b"{\"temp\":21.5}".to_vec()) }),
    ));
    v.push((
        "response-error",
        response::encode(7, &Response { request, outcome: Outcome::Error { code: 503, detail: "busy".to_owned() } }),
    ));
    v.push(("response-held", response::encode(7, &Response { request, outcome: Outcome::Held })));
    v.push((
        "response-fired",
        response::encode(
            7,
            &Response {
                request: EffectId { header: h(34, 0), epoch: 6 },
                outcome: Outcome::Fired { at: 1_700_000_060_000_250 },
            },
        ),
    ));
    v.push(("response-claim", response::encode_claim(7, "node-c")));
    v.push(("response-start", response::encode_started(7, &request)));
    v.push((
        "response-start-service",
        response::encode_started_at_service(7, &request, "acme:vm/start@0.1.0", 1_700_000_000_000_000, Some("vm/7f3c/start/4")),
    ));
    let one = SpecRecord::new("stats", spec(&["sensors.temp"], "wl.stats.out", vec![]));
    let mut several = SpecRecord::new(
        "alerts",
        spec(
            &["wl.stats.out", "sensors.humidity"],
            "wl.alerts.out",
            vec![Upgrade { at: 100, module: "b".repeat(64), abi: None, provisional: false, from_start: false, settings: None, names: None }],
        ),
    );
    several.admitted = Some(55);
    let mut bound = spec(
        &["sensors.temp"],
        "wl.weather.out",
        vec![Upgrade { at: 200, module: "c".repeat(64), abi: None, provisional: true, from_start: false, settings: None, names: None }],
    );
    bound.effects = Effects {
        kinds: BTreeSet::from(["felixd:http/fetch@0.1.0".to_owned()]),
        credentials: BTreeSet::from(["weather-api".to_owned()]),
        max_outstanding: Some(4),
    };
    bound.skips = BTreeSet::from([12, 13]);
    bound.on = BTreeMap::from([("zone".to_owned(), "a".to_owned())]);
    bound.render = true;
    bound.say_reads();
    let effects = SpecRecord::new("weather", bound);
    let mut owned = spec(
        &["sensors.temp"],
        "wl.owned.out",
        vec![Upgrade { at: 100, module: "d".repeat(64), abi: None, provisional: false, from_start: true, settings: None, names: None }],
    );
    owned.owner = Some("alice".to_owned());
    owned.say_reads();
    let mut owned = SpecRecord::new("owned", owned);
    owned.admitted = Some(57);
    let mut viewed = spec(&["sensors.temp"], "wl.viewed.out", vec![]);
    viewed.view = Some("latest".to_owned());
    viewed.say_reads();
    v.push(("spec-record-view", SpecRecord::new("viewed", viewed).encode()));
    let mut set = spec(
        &["wl.boiler.in"],
        "wl.boiler.out",
        vec![Upgrade {
            at: 10,
            module: "a".repeat(64),
            abi: None,
            provisional: false,
            from_start: false,
            settings: Some(settings(&[("above", "90")])),
            names: None,
        }],
    );
    set.settings = settings(&[("above", "80"), ("for", "3m")]);
    set.say_reads();
    v.push(("spec-record-settings", SpecRecord::new("boiler", set).encode()));
    let mut named = spec(
        &["shop.products", "shop.sales"],
        "wl.priced.out",
        vec![Upgrade {
            at: 20,
            module: "a".repeat(64),
            abi: None,
            provisional: false,
            from_start: false,
            settings: None,
            names: Some(names(r#"{"in":{"read":"shop.sales"},"reference":{"read":"shop.products"},
                "rates":{"ask":{"kind":"felixd:http/fetch@0.1.0","target":"https://rates.example/v2/","credential":"rates"}}}"#)),
        }],
    );
    named.names = names(r#"{"in":{"read":"shop.sales","from":"/stream/shop.sales"},"reference":{"read":"shop.products"},
        "rates":{"ask":{"kind":"felixd:http/fetch@0.1.0","target":"https://rates.example/v1/"}}}"#);
    named.say_reads();
    assert_eq!(named.bindings_problem(), None);
    v.push(("spec-record-names", SpecRecord::new("priced", named).encode()));
    let mut archived = spec(&["sensors.temp"], "wl.archived.out", vec![]);
    archived.archive_every = Some(10);
    archived.keep_archive = Some(100);
    archived.say_reads();
    v.push(("spec-record-archive", SpecRecord::new("archived", archived).encode()));
    v.push(("snapshot-stamp", snapshot::encode_stamp(7, 41, 1_700_000_000_000_000)));
    let mut timed = spec(&["sensors.temp"], "wl.timed.out", vec![]);
    timed.effects.kinds = BTreeSet::from([alarm::KIND.to_owned()]);
    timed.say_reads();
    v.push(("spec-record-alarm", SpecRecord::new("timed", timed).encode()));
    let set = Alarm { request: h(34, 0), due: 1_700_000_060_000_000 };
    for (name, keyed, alarm) in [
        ("snapshot-manifest-keyed", true, None),
        ("snapshot-manifest-alarm", false, Some(set)),
        ("snapshot-manifest-keyed-alarm", true, Some(set)),
    ] {
        let header = SnapshotHeader { input_offset: 41, output_tail: 90, outstanding: 2, alarm };
        let chunks = [b"one", b"two"].map(|bytes| snapshot::sha256(bytes));
        let manifest = Manifest {
            taken: Taken { header, epoch: 7 },
            chunks: (0..).zip(chunks).map(|(n, sha256)| ChunkRef { sha256, offset: if keyed { 0 } else { 70 + n } }).collect(),
            abi: None,
            addresses: if keyed { vec![[1; 32], [2; 32]] } else { Vec::new() },
        };
        v.push((name, snapshot::encode_manifest(&manifest)));
    }
    let kind = "ninelives:vm/create@1";
    let body = serde_json::json!({ "memory": 1024 });
    let asked = TypedRequest::new(kind, "web-1", body.clone()).unless_changed_since(12);
    v.push(("intake-typed", asked.encode()));
    let decision = |outcome| Decision {
        format: 1,
        request: 31,
        id: "vm/web-1".to_owned(),
        namespace: None,
        requester: Some("user:sam".to_owned()),
        reads: Some(16),
        owned_inputs: Vec::new(),
        outcome,
    };
    let granted = Decided::Granted { kind: kind.to_owned(), key: "web-1".to_owned(), body };
    v.push(("decision-granted", decision(granted).encode()));
    let refused = Decided::Rejected {
        reason: Reason::Refused,
        detail: "there is a VM web-1".to_owned(),
        word: Some("exists".to_owned()),
    };
    v.push(("decision-refused", decision(refused).encode()));
    let stopped = Decided::Stopped {
        principal: "user:sam".to_owned(),
        seq: 7,
        detail: "user:sam may no longer read sensors.temp".to_owned(),
    };
    v.push(("decision-stopped", decision(stopped).encode()));
    let large: Vec<u8> = b"\0asm".iter().copied().chain((0..module::MAX_WHOLE_BYTES).map(|i| i as u8)).collect();
    let keyed = module::split_keyed(&large, &Secret::new([7; 32])).head.into_owned();
    v.push(("module-head-keyed", keyed));
    v.push(("spec-record-one-input", one.encode()));
    v.push(("spec-record-owned", owned.encode()));
    v.push(("spec-record-several-inputs", several.encode()));
    v.push(("spec-record-effects", effects.encode()));
    v.push(("workloads-value", spec(&["sensors.temp"], "wl.stats.out", vec![]).encode()));
    println!("# Records written by felixd-core v0.2.0-preview.7, for the reader's tests.");
    println!("# Regenerate with tools/reader/tests/fixtures/fx_vectors.rs (see the README there).");
    for (name, bytes) in v {
        println!("{name} {}", hex(&bytes));
    }
}
