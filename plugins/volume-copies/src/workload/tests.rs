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
const GIB: u64 = 1 << 30;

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

    fn event(
        &mut self,
        at_ms: u64,
        machine: &str,
        resource: &str,
        status: Value,
        publisher: &str,
    ) -> Result<Vec<Written>, NotTaken> {
        let e = json!({"format": 1, "value": {"resource": resource,
            "observed": {"status": status, "epoch": 1, "host": machine}}});
        self.read(
            at_ms,
            OBSERVED,
            resource,
            e.to_string().as_bytes(),
            Some(publisher),
        )
    }

    fn machine(&mut self, at_ms: u64, name: &str) -> Vec<Written> {
        let status = json!({"incarnation": INC, "room_bytes": 100 * GIB, "labels": [],
            "plugins": [PLUGIN]});
        self.event(
            at_ms,
            name,
            &format!("{HOST}{name}"),
            status,
            &service(name),
        )
        .unwrap()
    }

    fn ask(&mut self, at_ms: u64, machine: &str, volume: &str, ask: Value) -> Vec<Written> {
        self.event(
            at_ms,
            machine,
            &format!("{ASK}{volume}"),
            ask,
            &service(machine),
        )
        .unwrap()
    }

    fn placement(&mut self, at_ms: u64, key: &str, value: Option<Value>) -> Vec<Written> {
        let payload = value.map(|v| v.to_string()).unwrap_or_default();
        self.read(
            at_ms,
            PLACEMENT,
            key,
            payload.as_bytes(),
            Some("vm-placement"),
        )
        .unwrap()
    }
}

fn service(machine: &str) -> String {
    principal(ISSUER, machine, INC).unwrap()
}

fn find<'a>(out: &'a [Written], to: To, key: &str) -> Option<&'a Written> {
    out.iter().find(|w| w.to == to && w.key == key)
}

fn json_of(w: &Written) -> Value {
    serde_json::from_slice(w.value.as_ref().unwrap()).unwrap()
}

/// Machines a and b, and the volume `db` on both, each with its file made.
fn made() -> Log {
    let mut log = Log::new();
    log.machine(T0, "a");
    log.machine(T0, "b");
    let out = log.placement(
        T0,
        "copies/db",
        Some(json!({"format": 1, "length": 10 * GIB})),
    );
    let entry = json_of(find(&out, To::Desired, "storage-replicated.volume.db").unwrap());
    assert_eq!(entry["record"]["length"], 10 * GIB);
    for m in ["a", "b"] {
        let list = json_of(find(&out, To::Desired, &format!("{HOST}{m}")).unwrap());
        assert_eq!(list["volumes"], json!(["db"]));
        log.ask(
            T0,
            m,
            "db",
            json!({"ask": "made", "copy": format!("copy-{m}")}),
        );
    }
    log
}

#[test]
fn a_volume_is_placed_on_two_machines_and_opened_by_the_newest_start() {
    let mut log = made();
    let out = log.placement(
        T0,
        "start/db",
        Some(json!({"format": 1, "number": 1, "machine": "a"})),
    );
    let record = json_of(find(&out, To::Out, "volume/db").unwrap());
    assert_eq!(record["record"]["newest"]["machine"], "a");
    assert_eq!(record["hosts"], json!(["a", "b"]));
    // b can't open it for a's start.
    let out = log.ask(
        T0,
        "b",
        "db",
        json!({"ask": "open", "start": 1, "copy": "copy-b"}),
    );
    let answer = json_of(find(&out, To::Answers, &log.offset.to_string()).unwrap());
    assert_eq!(answer["outcome"], "refused");
    assert_eq!(answer["from"], "b");
    let out = log.ask(
        T0,
        "a",
        "db",
        json!({"ask": "open", "start": 1, "copy": "copy-a"}),
    );
    let answer = json_of(find(&out, To::Answers, &log.offset.to_string()).unwrap());
    assert_eq!(answer["outcome"], "accepted");
    let record = json_of(find(&out, To::Out, "volume/db").unwrap());
    assert_eq!(record["record"]["holder"], "a");
    assert_eq!(record["record"]["epoch"], 1);
    // An older start than the newest is passed over and said so.
    let out = log.placement(
        T0,
        "start/db",
        Some(json!({"format": 1, "number": 1, "machine": "b"})),
    );
    assert!(find(&out, To::Out, "stale-start/db").is_some());
}

#[test]
fn only_a_machines_own_service_asks_for_it() {
    let mut log = made();
    let e = log.event(
        T0,
        "a",
        &format!("{ASK}db"),
        json!({"ask": "close", "epoch": 0, "generation": 0}),
        &service("b"),
    );
    assert!(matches!(e, Err(NotTaken::Unreadable(_))));
    let status = json!({"incarnation": INC, "room_bytes": GIB});
    let e = log.event(T0, "a", &format!("{HOST}b"), status.clone(), &service("a"));
    assert!(matches!(e, Err(NotTaken::Unreadable(_))));
    let e = log.event(T0, "c", &format!("{HOST}c"), status, &service("a"));
    assert!(matches!(e, Err(NotTaken::Unreadable(_))));
    let e = log.event(
        T0,
        "a",
        &format!("{ASK}db"),
        json!({"ask": "steal"}),
        &service("a"),
    );
    assert!(matches!(e, Err(NotTaken::Unreadable(_))));
}

#[test]
fn a_machine_unheard_from_loses_its_lease_and_its_copy_is_made_again_elsewhere() {
    let mut log = made();
    log.machine(T0, "c");
    let mut at = T0;
    let mut rebuilt = None;
    // a and c go on reporting every ten seconds; b says nothing more.
    while at < T0 + 30 * 60_000 {
        at += 10_000;
        let mut out = log.machine(at, "a");
        out.extend(log.machine(at, "c"));
        if let Some(r) = find(&out, To::Out, "rebuild/db") {
            rebuilt = Some((at, json_of(r), out.clone()));
            break;
        }
    }
    let (at, rebuild, out) = rebuilt.unwrap();
    assert_eq!(rebuild["gone"], "b");
    assert_eq!(rebuild["new"], "c");
    // Lost at the last report plus 30 seconds, made again 15 minutes after that.
    assert!(at >= T0 + (LAPSE_S as u64 + 15 * 60) * 1000, "{at}");
    let list = json_of(find(&out, To::Desired, &format!("{HOST}c")).unwrap());
    assert_eq!(list["volumes"], json!(["db"]));
    assert!(!log.w.controller().leases.contains("b"));
}

#[test]
fn a_log_quiet_for_everyone_moves_nothing() {
    let mut log = made();
    log.machine(T0, "c");
    // An hour with no machine heard from, then a decision.
    let d = json!({"format": 1, "request": 1, "outcome": "granted",
        "type": "ninelives:vm/start@1", "key": "web", "body": {}});
    let out = log
        .read(
            T0 + 3_600_000,
            DECISIONS,
            "1",
            d.to_string().as_bytes(),
            None,
        )
        .unwrap();
    assert!(out.is_empty());
    let out = log.machine(T0 + 3_600_000, "a");
    assert!(find(&out, To::Out, "rebuild/db").is_none());
    for m in ["a", "b", "c"] {
        assert!(log.w.controller().leases.contains(m), "{m}");
    }
}

#[test]
fn use_copy_waits_for_the_holder_to_lose_its_lease() {
    let mut log = made();
    log.placement(
        T0,
        "start/db",
        Some(json!({"format": 1, "number": 1, "machine": "a"})),
    );
    log.ask(
        T0,
        "a",
        "db",
        json!({"ask": "open", "start": 1, "copy": "copy-a"}),
    );
    let generation = log.w.controller().volumes["db"].generation;
    log.ask(
        T0,
        "a",
        "db",
        json!({"ask": "drop", "copy": "copy-b", "epoch": 1, "generation": generation}),
    );
    let order = |log: &mut Log, at: u64| {
        let d = json!({"format": 1, "request": 9, "outcome": "granted", "type": USE_COPY,
            "key": "db", "body": {"machine": "b", "confirmed_off": true}});
        let out = log
            .read(at, DECISIONS, "db", d.to_string().as_bytes(), None)
            .unwrap();
        json_of(find(&out, To::Answers, &log.offset.to_string()).unwrap())
    };
    let answer = order(&mut log, T0);
    assert_eq!(answer["outcome"], "refused");
    assert_eq!(answer["word"], "holder-alive");
    // b goes on reporting; a, the holder, is heard from no more.
    for minutes in [2, 4, 6, 8] {
        log.machine(T0 + minutes * 60_000, "b");
    }
    let answer = order(&mut log, T0 + 8 * 60_000);
    assert_eq!(answer["outcome"], "accepted");
    let record = &log.w.controller().volumes["db"];
    assert_eq!(record.holder, None);
    assert_eq!(record.epoch, 2);
}

#[test]
fn a_deleted_volume_leaves_every_list() {
    let mut log = made();
    let out = log.placement(T0, "copies/db", None);
    assert_eq!(
        find(&out, To::Desired, "storage-replicated.volume.db")
            .unwrap()
            .value,
        None
    );
    assert_eq!(find(&out, To::Out, "volume/db").unwrap().value, None);
    for m in ["a", "b"] {
        assert_eq!(
            find(&out, To::Desired, &format!("{HOST}{m}"))
                .unwrap()
                .value,
            None
        );
    }
}

#[test]
fn a_volume_that_fits_nowhere_says_why() {
    let mut log = Log::new();
    log.machine(T0, "a");
    let out = log.placement(T0, "copies/db", Some(json!({"format": 1, "length": GIB})));
    assert!(find(&out, To::Out, "unplaced/db").is_some());
}

#[test]
fn the_state_survives_a_snapshot() {
    let mut log = made();
    let kept = serde_json::to_vec(&log.w).unwrap();
    log.w = serde_json::from_slice(&kept).unwrap();
    log.placement(
        T0,
        "start/db",
        Some(json!({"format": 1, "number": 1, "machine": "a"})),
    );
    let out = log.ask(
        T0,
        "a",
        "db",
        json!({"ask": "open", "start": 1, "copy": "copy-a"}),
    );
    let answer = json_of(find(&out, To::Answers, &log.offset.to_string()).unwrap());
    assert_eq!(answer["outcome"], "accepted");
}

#[test]
fn settings_need_the_issuer_and_streams_are_known() {
    assert!(Settings::read([]).is_err());
    assert!(Settings::read([("issuer", "x"), ("a", "b")]).is_err());
    let mut log = Log::new();
    assert_eq!(
        log.read(T0, "wl.ipam.out", "x", b"", None),
        Err(NotTaken::Input("wl.ipam.out".to_owned()))
    );
}

/// A broker whose clock is an hour ahead for one report moves the plugin's
/// time on by one report's worth: nobody lapses, then or when the time is
/// right again.
#[test]
fn a_report_stamped_far_ahead_makes_nobody_lapse() {
    let mut log = made();
    log.machine(T0, "c");
    log.machine(T0 + 3_600_000, "a");
    let mut at = T0;
    while at < T0 + 10 * 60_000 {
        at += 120_000;
        for m in ["a", "b", "c"] {
            let out = log.machine(at, m);
            assert!(find(&out, To::Out, "rebuild/db").is_none());
        }
        for m in ["a", "b", "c"] {
            assert!(log.w.controller().leases.contains(m), "{m} at {at}");
        }
    }
    assert!(log.w.clock.now <= i64::try_from(at / 1000).unwrap() + MOST_S);
}

/// `unplaced/` goes once the volume is placed, `rebuild/` once the copy made
/// again counts, and `stale-start/` with the volume.
#[test]
fn what_no_longer_holds_is_taken_out() {
    let mut log = Log::new();
    log.machine(T0, "a");
    let out = log.placement(T0, "copies/db", Some(json!({"format": 1, "length": GIB})));
    assert!(find(&out, To::Out, "unplaced/db").is_some());
    let out = log.machine(T0, "b");
    assert_eq!(find(&out, To::Out, "unplaced/db").unwrap().value, None);
    assert!(find(&out, To::Desired, "storage-replicated.volume.db").is_some());
    // Once only: a's report again doesn't take it out a second time.
    let out = log.machine(T0 + 1000, "a");
    assert!(find(&out, To::Out, "unplaced/db").is_none());

    let mut log = made();
    log.machine(T0, "c");
    let mut at = T0;
    loop {
        at += 120_000;
        let mut out = log.machine(at, "a");
        out.extend(log.machine(at, "c"));
        if find(&out, To::Out, "rebuild/db").is_some() {
            break;
        }
    }
    // Before the first open, c's copy made takes b's place, and the why goes.
    let out = log.ask(at, "c", "db", json!({"ask": "made", "copy": "copy-c"}));
    assert_eq!(find(&out, To::Out, "rebuild/db").unwrap().value, None);
    log.placement(
        at,
        "start/db",
        Some(json!({"format": 1, "number": 1, "machine": "a"})),
    );
    let out = log.placement(
        at,
        "start/db",
        Some(json!({"format": 1, "number": 1, "machine": "a"})),
    );
    assert!(find(&out, To::Out, "stale-start/db").is_some());
    let out = log.placement(at, "copies/db", None);
    assert_eq!(find(&out, To::Out, "stale-start/db").unwrap().value, None);
    assert_eq!(
        find(&out, To::Desired, "storage-replicated.volume.db")
            .unwrap()
            .value,
        None
    );
}

/// Each volume's entry says where the keepers of its copies take sessions,
/// and is written again when one of them moves.
#[test]
fn a_volumes_entry_names_its_keepers_addresses() {
    let mut log = Log::new();
    let report = |log: &mut Log, at: u64, name: &str, peer: &str| {
        let status = json!({"incarnation": INC, "room_bytes": 100 * GIB, "labels": [],
            "plugins": [PLUGIN], "peer": peer});
        log.event(at, name, &format!("{HOST}{name}"), status, &service(name))
    };
    report(&mut log, T0, "a", "10.0.0.1:7439").unwrap();
    report(&mut log, T0, "b", "10.0.0.2:7439").unwrap();
    let out = log.placement(T0, "copies/db", Some(json!({"format": 1, "length": GIB})));
    let entry = json_of(find(&out, To::Desired, "storage-replicated.volume.db").unwrap());
    assert_eq!(
        entry["peers"],
        json!({"a": "10.0.0.1:7439", "b": "10.0.0.2:7439"})
    );
    // The same address again writes nothing; a new one, the entry again.
    let out = report(&mut log, T0 + 1000, "a", "10.0.0.1:7439").unwrap();
    assert!(find(&out, To::Desired, "storage-replicated.volume.db").is_none());
    let out = report(&mut log, T0 + 2000, "a", "[fd00::1]:7439").unwrap();
    let entry = json_of(find(&out, To::Desired, "storage-replicated.volume.db").unwrap());
    assert_eq!(entry["peers"]["a"], "[fd00::1]:7439");
    assert_eq!(json_of(find(&out, To::Out, "volume/db").unwrap()), entry);
    // An address that isn't one is no machine's report.
    assert!(matches!(
        report(&mut log, T0 + 3000, "a", "keeper.example"),
        Err(NotTaken::Unreadable(_))
    ));
}

/// An operator names the volume as vm-placement does; the order goes to the
/// volume of that id.
#[test]
fn use_copy_names_the_volume_by_its_name() {
    let mut log = Log::new();
    log.machine(T0, "a");
    log.machine(T0, "b");
    log.placement(
        T0,
        "copies/v1f",
        Some(json!({"format": 1, "length": GIB, "name": "data"})),
    );
    let order = |log: &mut Log, name: &str| {
        let d = json!({"format": 1, "request": 9, "outcome": "granted", "type": USE_COPY,
            "key": name, "body": {"machine": "b", "confirmed_off": true}});
        let out = log
            .read(T0, DECISIONS, name, d.to_string().as_bytes(), None)
            .unwrap();
        json_of(find(&out, To::Answers, &log.offset.to_string()).unwrap())
    };
    // Known by its name: the record answers for v1f (no copy of b counts yet).
    let named = order(&mut log, "data");
    let unknown = order(&mut log, "nothing");
    assert_eq!(unknown["word"], "unknown");
    assert_ne!(named["word"], "unknown", "{named}");
    // Deleted, the name is forgotten.
    log.placement(T0, "copies/v1f", None);
    assert_eq!(order(&mut log, "data")["word"], "unknown");
}

#[test]
fn open_refused_is_noted_on_out_and_cleared_when_resolved() {
    let mut log = made();
    log.placement(
        T0,
        "start/db",
        Some(json!({"format": 1, "number": 1, "machine": "a"})),
    );
    log.ask(
        T0,
        "a",
        "db",
        json!({"ask": "open", "start": 1, "copy": "copy-a"}),
    );
    let rec = &log.w.controller().volumes["db"];
    let (epoch, generation) = (rec.epoch, rec.generation);
    // a drops b, so b's copy is behind.
    log.ask(
        T0 + 1000,
        "a",
        "db",
        json!({"ask": "drop", "copy": "copy-b", "epoch": epoch, "generation": generation}),
    );
    // vm-ha starts on b at start 2; b tries to open and is refused (NotCurrent).
    log.read(
        T0 + 2000,
        HA,
        "start/db",
        json!({"format": 1, "number": 2, "machine": "b"})
            .to_string()
            .as_bytes(),
        None,
    )
    .unwrap();
    let out = log.ask(
        T0 + 3000,
        "b",
        "db",
        json!({"ask": "open", "start": 2, "copy": "copy-b"}),
    );
    let refused = json_of(find(&out, To::Out, "open-refused/db").unwrap());
    assert_eq!(refused["machine"], "b");
    assert_eq!(refused["start"], 2);
    // Once a lapses and operator runs use-copy for b, the open-refused note is cleared.
    let mut at = T0 + 3000;
    for _ in 0..4 {
        at += 10_000;
        log.machine(at, "b");
    }
    let d = json!({"format": 1, "request": 42, "outcome": "granted", "type": USE_COPY,
        "key": "db", "body": {"machine": "b", "confirmed_off": true}});
    let out = log
        .read(at + 1000, DECISIONS, "db", d.to_string().as_bytes(), None)
        .unwrap();
    let cleared = find(&out, To::Out, "open-refused/db").unwrap();
    assert!(cleared.value.is_none());
}
