#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use serde_json::{Value, json};

use super::*;

const ISSUER: &str = "nl-test";
const INC: &str = "0123456789abcdef0123456789abcdef";
const T0: u64 = 1_800_000_000_000;

struct Log {
    w: Workload,
    settings: Settings,
    offset: u64,
}

impl Log {
    fn new() -> Self {
        Log {
            w: Workload::default(),
            settings: Settings::read([("issuer", ISSUER)]).unwrap(),
            offset: 0,
        }
    }

    fn read(
        &mut self,
        at_ms: u64,
        stream: &str,
        key: &str,
        payload: &[u8],
        publisher: Option<&str>,
    ) -> Result<Vec<Written>, NotTaken> {
        self.offset += 1;
        self.w.step(
            &self.settings,
            Read {
                stream,
                offset: self.offset,
                key: key.as_bytes(),
                payload,
                publisher,
                at_ms,
            },
        )
    }

    fn machine(&mut self, at_ms: u64, name: &str) -> Vec<Written> {
        let resource = format!("{HOST}{name}");
        let e = json!({"format": 1, "value": {"resource": resource, "observed": {
            "status": {"incarnation": INC, "vcpus": 16, "memory_mib": 16384},
            "epoch": 1, "host": name}}});
        self.read(
            at_ms,
            OBSERVED,
            &resource,
            e.to_string().as_bytes(),
            Some(&driver(name)),
        )
        .unwrap()
    }

    fn put(&mut self, at_ms: u64, stream: &str, key: &str, value: Value) -> Vec<Written> {
        self.read(at_ms, stream, key, value.to_string().as_bytes(), None)
            .unwrap()
    }
}

fn driver(machine: &str) -> String {
    principal(ISSUER, machine, INC).unwrap()
}

fn find<'a>(out: &'a [Written], key: &str) -> Option<&'a Written> {
    out.iter().find(|w| w.key == key)
}

fn json_of(w: &Written) -> Value {
    serde_json::from_slice(w.value.as_ref().unwrap()).unwrap()
}

/// a, b and c; `web` on a with the disk `v1`, whose copies are on a and b
/// if `two`.
fn cluster(two: bool) -> Log {
    let mut log = Log::new();
    for m in ["a", "b", "c"] {
        log.machine(T0, m);
    }
    if two {
        log.put(
            T0,
            COPIES,
            "volume/v1",
            json!({"format": 1, "hosts": ["a", "b"], "record": {}}),
        );
    }
    log.put(
        T0,
        PLACEMENT,
        "ha/web",
        json!({"format": 1, "machine": "a", "start": 1, "vcpus": 2, "memory_mib": 2048,
            "disks": ["v1"]}),
    );
    log
}

/// b and c report every two minutes until `until` minutes; a says nothing.
fn without_a(log: &mut Log, until: u64) -> Vec<Written> {
    let mut all = Vec::new();
    for minutes in (2..=until).step_by(2) {
        for m in ["b", "c"] {
            all.extend(log.machine(T0 + minutes * 60_000, m));
        }
    }
    all
}

#[test]
fn a_vm_on_two_copies_moves_to_the_other_copys_machine() {
    let mut log = cluster(true);
    let out = without_a(&mut log, 10);
    let port = json_of(find(&out, "port/web").unwrap());
    assert_eq!(
        (port["from"].as_str(), port["to"].as_str()),
        (Some("a"), Some("b"))
    );
    assert_eq!(
        json_of(find(&out, "report/web").unwrap())["state"],
        "moving"
    );
    // The port is on b: the new start follows, for the VM and its disk.
    let out = log.put(
        T0 + 11 * 60_000,
        NETWORK,
        "port/web",
        json!({"format": 1, "machine": "b"}),
    );
    for key in ["moved/web", "start/v1"] {
        let start = json_of(find(&out, key).unwrap());
        assert_eq!(start["number"], 2);
        assert_eq!(start["machine"], "b");
    }
    let report = json_of(find(&out, "report/web").unwrap());
    assert_eq!(report["state"], "moved");
    assert_eq!(report["format"], 1);
}

#[test]
fn a_vm_whose_disk_nothing_fences_stays_and_is_reported_lost() {
    let mut log = cluster(false);
    let out = without_a(&mut log, 10);
    assert!(find(&out, "port/web").is_none());
    let report = json_of(find(&out, "report/web").unwrap());
    assert_eq!(report["state"], "lost");
    assert_eq!(report["disk"], "v1");
}

#[test]
fn a_log_quiet_for_everyone_moves_nothing() {
    let mut log = cluster(true);
    let out = log.machine(T0 + 3_600_000, "b");
    assert!(out.is_empty(), "{out:?}");
}

#[test]
fn only_a_machines_own_driver_speaks_for_it() {
    let mut log = cluster(true);
    let resource = format!("{HOST}a");
    let e = json!({"format": 1, "value": {"resource": resource, "observed": {
        "status": {"incarnation": INC}, "epoch": 1, "host": "a"}}});
    let r = log.read(
        T0,
        OBSERVED,
        &resource,
        e.to_string().as_bytes(),
        Some(&driver("b")),
    );
    assert!(matches!(r, Err(NotTaken::Unreadable(_))));
    // An event of a's other resources by b's driver.
    let e = json!({"format": 1, "value": {"resource": "vm-qemu.vm.web", "observed": {
        "status": {}, "epoch": 1, "host": "a"}}});
    let r = log.read(
        T0,
        OBSERVED,
        "vm-qemu.vm.web",
        e.to_string().as_bytes(),
        Some(&driver("b")),
    );
    assert!(matches!(r, Err(NotTaken::Unreadable(_))));
}

#[test]
fn a_deleted_vm_never_moves() {
    let mut log = cluster(true);
    log.read(T0, PLACEMENT, "ha/web", b"", None).unwrap();
    let out = without_a(&mut log, 10);
    assert!(out.is_empty(), "{out:?}");
}

#[test]
fn the_state_survives_a_snapshot() {
    let mut log = cluster(true);
    let kept = serde_json::to_vec(&log.w).unwrap();
    log.w = serde_json::from_slice(&kept).unwrap();
    let out = without_a(&mut log, 10);
    assert!(find(&out, "port/web").is_some());
}

#[test]
fn settings_need_the_issuer_and_streams_are_known() {
    assert!(Settings::read([]).is_err());
    let mut log = Log::new();
    assert_eq!(
        log.read(T0, "wl.admission.out", "x", b"", None),
        Err(NotTaken::Input("wl.admission.out".to_owned()))
    );
}

/// A VM that moved and was then deleted takes its keys with it: its port,
/// its starts, its disks' starts and its report. A deleted volume is no
/// copy for a VM to move to.
#[test]
fn a_deleted_vm_takes_its_keys_and_a_deleted_volume_its_hosts() {
    let mut log = cluster(true);
    let out = without_a(&mut log, 10);
    assert!(find(&out, "port/web").is_some());
    log.put(
        T0 + 600_000,
        NETWORK,
        "port/web",
        json!({"format": 1, "machine": "b"}),
    );
    let out = log
        .read(T0 + 600_000, PLACEMENT, "ha/web", b"", None)
        .unwrap();
    let gone: BTreeSet<&str> = out
        .iter()
        .filter(|w| w.value.is_none())
        .map(|w| w.key.as_str())
        .collect();
    assert_eq!(
        gone,
        BTreeSet::from(["port/web", "moved/web", "start/v1", "report/web"])
    );
    // Once only.
    let out = log
        .read(T0 + 600_000, PLACEMENT, "ha/web", b"", None)
        .unwrap();
    assert!(out.is_empty());

    let mut log = cluster(true);
    log.read(T0, COPIES, "volume/v1", b"", None).unwrap();
    let out = without_a(&mut log, 10);
    let report = json_of(find(&out, "report/web").unwrap());
    assert_eq!(report["state"], "lost");
}

/// One report stamped an hour ahead doesn't make the machines that go on
/// reporting lapse, so nothing moves.
#[test]
fn a_report_stamped_far_ahead_moves_nothing() {
    let mut log = cluster(true);
    log.machine(T0 + 3_600_000, "b");
    for minutes in (2..=12).step_by(2) {
        for m in ["a", "b", "c"] {
            let out = log.machine(T0 + minutes * 60_000, m);
            assert!(out.is_empty(), "{out:?}");
        }
    }
}

/// Placement's `spread` reaches the step, and a move that can't keep it
/// says so: web's disk has its other copy only on b, where `db` of the same
/// group runs.
#[test]
fn a_move_beside_its_group_says_so() {
    let mut log = cluster(true);
    let spread = |machine: &str, disks: Value| {
        json!({"format": 1, "machine": machine, "start": 1, "vcpus": 1, "memory_mib": 512,
            "disks": disks, "spread": "ann/web"})
    };
    log.put(T0, PLACEMENT, "ha/web", spread("a", json!(["v1"])));
    log.put(T0, PLACEMENT, "ha/db", spread("b", json!([])));
    let out = without_a(&mut log, 10);
    let report = json_of(find(&out, "report/web").unwrap());
    assert_eq!(
        (report["state"].as_str(), report["to"].as_str()),
        (Some("moving"), Some("b"))
    );
    assert_eq!(report["apart"], false);
    let out = log.put(
        T0 + 11 * 60_000,
        NETWORK,
        "port/web",
        json!({"format": 1, "machine": "b"}),
    );
    assert_eq!(json_of(find(&out, "report/web").unwrap())["apart"], false);
}

#[test]
fn fast_failover_priority_order_and_open_refused_reach_the_step() {
    let mut log = Log::new();
    for m in ["a", "b"] {
        let resource = format!("{HOST}{m}");
        let e = json!({"format": 1, "value": {"resource": resource, "observed": {
            "status": {"incarnation": INC, "vcpus": 2, "memory_mib": 2048},
            "epoch": 1, "host": m}}});
        log.read(
            T0,
            OBSERVED,
            &resource,
            e.to_string().as_bytes(),
            Some(&driver(m)),
        )
        .unwrap();
    }
    for v in ["v-low", "v-crit"] {
        log.put(
            T0,
            COPIES,
            &format!("volume/{v}"),
            json!({"format": 1, "hosts": ["a", "b"], "record": {}}),
        );
    }
    // low was created first, critical second; b only has room for one.
    log.put(
        T0,
        PLACEMENT,
        "ha/low",
        json!({"format": 1, "machine": "a", "start": 1, "vcpus": 2, "memory_mib": 2048,
            "disks": ["v-low"], "priority": "low"}),
    );
    log.put(
        T0,
        PLACEMENT,
        "ha/crit",
        json!({"format": 1, "machine": "a", "start": 1, "vcpus": 2, "memory_mib": 2048,
            "disks": ["v-crit"], "priority": "critical"}),
    );
    // b reports every 10s for 50s (30s lapse + 15s grace = 45s): critical moves, low waits.
    let mut out = Vec::new();
    for secs in (10..=50).step_by(10) {
        let resource = format!("{HOST}b");
        let e = json!({"format": 1, "value": {"resource": resource, "observed": {
            "status": {"incarnation": INC, "vcpus": 2, "memory_mib": 2048},
            "epoch": 1, "host": "b"}}});
        out.extend(
            log.read(
                T0 + secs * 1000,
                OBSERVED,
                &resource,
                e.to_string().as_bytes(),
                Some(&driver("b")),
            )
            .unwrap(),
        );
    }
    assert_eq!(
        json_of(find(&out, "report/crit").unwrap())["state"],
        "moving"
    );
    assert_eq!(
        json_of(find(&out, "report/low").unwrap())["state"],
        "waiting"
    );
    // Port moves to b -> start 2 on b; then volume-copies refuses the open -> report refused.
    let out = log.put(
        T0 + 55_000,
        NETWORK,
        "port/crit",
        json!({"format": 1, "machine": "b"}),
    );
    assert_eq!(json_of(find(&out, "moved/crit").unwrap())["number"], 2);
    let out = log.put(
        T0 + 56_000,
        COPIES,
        "open-refused/v-crit",
        json!({"format": 1, "machine": "b", "start": 2}),
    );
    assert_eq!(
        json_of(find(&out, "report/crit").unwrap())["state"],
        "refused"
    );
}

/// A VM whose disk lives on a shared storage box (`box-volume/<id>` on
/// `PLACEMENT`) fails over to any healthy storage-box machine, emitting
/// `moved/<vm>` without spurious `start/<disk>` records on `volume-copies`.
#[test]
fn a_storage_box_vm_fails_over_without_start_keys_for_volume_copies() {
    let mut log = cluster(false);
    log.put(
        T0,
        PLACEMENT,
        "box-volume/v1",
        json!({"format": 1, "hosts": ["a", "b", "c"]}),
    );
    let out = without_a(&mut log, 10);
    let port = json_of(find(&out, "port/web").unwrap());
    let dest = port["to"].as_str().unwrap().to_owned();
    assert!(dest == "b" || dest == "c", "{port}");

    let out = log.put(
        T0 + 11 * 60_000,
        NETWORK,
        "port/web",
        json!({"format": 1, "machine": dest}),
    );
    let moved = json_of(find(&out, "moved/web").unwrap());
    assert_eq!(moved["machine"], dest);
    assert_eq!(moved["number"], 2);
    // Must NOT emit start/v1 since v1 is a storage-box volume, not volume-copies.
    assert!(find(&out, "start/v1").is_none());

    // Removing the box-volume record makes the disk unfenced again.
    let mut log = cluster(false);
    log.put(
        T0,
        PLACEMENT,
        "box-volume/v1",
        json!({"format": 1, "hosts": ["a", "b"]}),
    );
    log.read(T0, PLACEMENT, "box-volume/v1", b"", None).unwrap();
    let out = without_a(&mut log, 10);
    assert_eq!(json_of(find(&out, "report/web").unwrap())["state"], "lost");
}
