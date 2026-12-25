//! Prints the records fx's decoders are tested against, as written by this
//! felixd-core. Run from a checkout of felixd at v0.1.0, copied in as
//! crates/core/examples/fx_vectors.rs:
//! `cargo run --locked -p felixd-core --example fx_vectors`.

use felixd_core::class::{ErrorClass, OperatorReason};
use felixd_core::merge::{self, Entry};
use felixd_core::output::{self, Addressed, OutputHeader, Rejected};
use felixd_core::spec::{Limits, SpecRecord, Upgrade, WorkloadSpec, WorkloadState};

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
        keep_snapshots: None,
        restart_intensity: None,
        upgrades,
        state: WorkloadState::Running,
        limits: Limits::default(),
        failure: None,
        record: Some(7),
    }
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
    ];
    let mut next = vec![0u64, 0];
    v.push(("merge-claim", merge::encode_claim(6, &[4, 9], "node-c")));
    v.push((
        "merge-entry",
        merge::encode_entry(6, Entry { input: 1, offset: 9, timestamp_micros: 1_700_000_000_000_000 }, &mut next),
    ));
    let one = SpecRecord::new("stats", spec(&["sensors.temp"], "wl.stats.out", vec![]));
    let mut several = SpecRecord::new(
        "alerts",
        spec(
            &["wl.stats.out", "sensors.humidity"],
            "wl.alerts.out",
            vec![Upgrade { at: 100, module: "b".repeat(64) }],
        ),
    );
    several.admitted = Some(55);
    v.push(("spec-record-one-input", one.encode()));
    v.push(("spec-record-several-inputs", several.encode()));
    v.push(("workloads-value", spec(&["sensors.temp"], "wl.stats.out", vec![]).encode()));
    println!("# Records written by felixd-core v0.1.0, for fx's decoder tests.");
    println!("# Regenerate with tools/fx/tests/fixtures/fx_vectors-0.1.0.rs (see the README there).");
    for (name, bytes) in v {
        println!("{name} {}", hex(&bytes));
    }
}
