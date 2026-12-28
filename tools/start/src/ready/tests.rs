#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use ninelives_reader::testing::{MemLog, claim, run};
use serde_json::json;

use super::*;
use crate::start::tests::{
    Admission, Cluster, NEW, OLD, alert, asked, decided_record, given, node, put, put_keyed, wasm,
};

/// A look at a cluster that can start the alert, with `change` made.
fn look(change: impl FnOnce(&Cluster)) -> Ready {
    let cluster = Cluster::new(Admission::Decides);
    change(&cluster);
    let (entry, given) = (alert(), given(Stream::New));
    run(ready(&cluster, &asked(&entry, &given), None)).unwrap()
}

#[test]
fn everything_missing_is_said_at_once() {
    let found = look(|cluster| {
        let mut log = cluster.log.borrow_mut();
        log.cache.clear();
        log.caches.clear();
        log.put("wl.boiler-alert.out", 0, vec![4, 1]);
    });
    let words: Vec<&str> = found.reasons.iter().map(Reason::word).collect();
    assert_eq!(
        words,
        ["no_admission", "no_module", "no_machine", "name_used"]
    );
    assert_eq!(found.module_bytes, None);
}

#[test]
fn a_ready_cluster_says_how_long_the_module_is() {
    let found = look(|_| {});
    let whole = Ready {
        module_bytes: Some(wasm().len()),
        copies: 3,
        ..Ready::default()
    };
    assert_eq!(found, whole);
}

/// The module that decided before admission's upgrade may no longer run, and
/// an admission that never decided has not said what it reads.
#[test]
fn a_level_nothing_says_is_left_to_admission() {
    let upgraded = look(|cluster| {
        let spec = json!({
            "module": "a".repeat(64), "input": "sys.intake", "output": "wl.admission.out",
            "state": "running", "upgrades": [{"at": 2, "module": "b".repeat(64)}],
        });
        let mut log = cluster.log.borrow_mut();
        log.cache
            .insert("admission".to_owned(), spec.to_string().into_bytes());
    });
    let silent = look(|cluster| {
        cluster.log.borrow_mut().streams.remove("wl.admission.out");
    });
    for found in [upgraded, silent] {
        assert_eq!(found.reasons, []);
        assert!(found.unchecked[0].contains("decided nothing since"));
    }
}

/// Felix says for a moment that there is no such stream, and an admission that
/// is too old would drop the settings.
#[test]
fn admissions_level_is_looked_for_twice() {
    let found = look(|cluster| {
        let decided = json!({
            "format": 1, "request": 9, "id": "x", "reads": OLD,
            "outcome": "rejected", "reason": "not_owner", "detail": "",
        });
        let mut log = cluster.log.borrow_mut();
        log.put("wl.admission.out", 2, decided_record(9, &decided));
        let mut unserved = log.unserved.borrow_mut();
        unserved.insert("wl.admission.out".to_owned(), 1);
    });
    let words: Vec<&str> = found.reasons.iter().map(Reason::word).collect();
    assert_eq!(words, ["admission_too_old"], "{:?}", found.unchecked);
}

#[test]
fn the_latest_decision_is_found_behind_other_records() {
    let decided = json!({
        "format": 1, "request": 9, "id": "x", "reads": OLD,
        "outcome": "rejected", "reason": "not_owner", "detail": "",
    });
    let found = look(|cluster| {
        let mut log = cluster.log.borrow_mut();
        log.put("wl.admission.out", 2, decided_record(9, &decided));
        for offset in 3..100 {
            log.put("wl.admission.out", offset, claim(1, None, "node-a"));
        }
    });
    let old = Reason::AdmissionReads {
        reads: OLD,
        needs: NEW,
    };
    assert_eq!(found.reasons, [old]);
}

/// Someone may be allowed to ask, and not to list the machines.
#[test]
fn machines_nobody_may_list_are_left_to_the_cluster() {
    let found = look(|cluster| {
        let refused = ReadError::Refused("cache.read is not granted".to_owned());
        cluster.log.borrow_mut().broken = Some(refused);
    });
    assert_eq!(found.reasons, []);
    let [unchecked] = found.unchecked.as_slice() else {
        panic!("{:?}", found.unchecked)
    };
    assert!(unchecked.contains("whether a machine can run it: cache.read is not granted"));
}

/// Nobody holding admission's lease is not proof, as it may move, so it is said
/// and not refused.
#[test]
fn an_admission_nobody_runs_is_said() {
    type Change = fn(&mut MemLog);
    let changes: [Change; 3] = [
        // A lease that lapsed is gone from the cache.
        |log| {
            log.caches
                .remove(&("leases".to_owned(), "admission".to_owned()));
        },
        |log| put(log, "leases", "admission", b"not a lease".to_vec()),
        |log| {
            log.caches
                .remove(&("nodes".to_owned(), "node-a".to_owned()));
        },
    ];
    for change in changes {
        let found = look(|cluster| change(&mut cluster.log.borrow_mut()));
        assert_eq!(found.reasons, []);
        assert_eq!(found.unchecked, [NOBODY]);
    }
    // Not being allowed to look says nothing of who runs it.
    let found = look(|cluster| cluster.log.borrow_mut().refused = vec!["leases".to_owned()]);
    assert_eq!(found.reasons, []);
    let [unchecked] = found.unchecked.as_slice() else {
        panic!("{:?}", found.unchecked)
    };
    assert!(unchecked.starts_with("whether a machine runs admission: "));
}

#[test]
fn a_stopped_admission_does_not_run() {
    let found = look(|cluster| {
        let stopped =
            br#"{"module":"a","input":"sys.intake","output":"wl.admission.out","state":"stopped"}"#;
        let mut log = cluster.log.borrow_mut();
        log.cache.insert("admission".to_owned(), stopped.to_vec());
        // Its lease goes with it, which needs no second line.
        log.caches
            .remove(&("leases".to_owned(), "admission".to_owned()));
    });
    assert_eq!(found.reasons, [Reason::NoAdmission]);
    assert!(found.reasons[0].to_string().contains("stopped"));
    assert!(found.unchecked.is_empty());
}

/// felixd's own `node::behind` takes such a machine for a newer one.
#[test]
fn a_machine_in_a_newer_format_is_a_newer_machine() {
    let newer = br#"{"format":2,"anything":true}"#.to_vec();
    let found = look(|cluster| {
        let mut log = cluster.log.borrow_mut();
        put(&mut log, "nodes", "node-a", newer.clone());
        put(&mut log, "nodes", "node-b", node(OLD));
    });
    assert_eq!((found.reasons, found.unchecked), (vec![], vec![]));
    // An entry that does not read at all says nothing for its machine.
    let found = look(|cluster| {
        let mut log = cluster.log.borrow_mut();
        put(&mut log, "nodes", "node-a", b"garbage".to_vec());
    });
    let words: Vec<&str> = found.reasons.iter().map(Reason::word).collect();
    assert_eq!(words, ["admission_node_too_old"]);
}

/// A workload stopped by a request keeps its entry, and one whose entry was
/// deleted keeps its records.
#[test]
fn a_stopped_workload_still_has_its_name() {
    let found = look(|cluster| {
        let stopped =
            br#"{"module":"a","input":"in","output":"wl.boiler-alert.out","state":"stopped"}"#;
        let mut log = cluster.log.borrow_mut();
        log.cache
            .insert("boiler-alert".to_owned(), stopped.to_vec());
        log.put("wl.boiler-alert.out", 0, vec![4, 1]);
    });
    let id = "boiler-alert".to_owned();
    assert_eq!(found.reasons, [Reason::Taken { id }]);
    assert!(found.reasons[0].to_string().contains("running or stopped"));
}

/// Felix says it knows no such stream for a moment while a leader moves.
#[test]
fn a_named_stream_is_looked_for_twice() {
    for (times, reasons) in [(1, 0), (2, 1)] {
        let cluster = Cluster::new(Admission::Decides);
        let mut log = cluster.log.borrow_mut();
        log.put("readings", 0, vec![1]);
        log.unserved
            .borrow_mut()
            .insert("readings".to_owned(), times);
        drop(log);
        let (entry, given) = (alert(), given(Stream::Named("readings".to_owned())));
        let found = run(ready(&cluster, &asked(&entry, &given), None)).unwrap();
        assert_eq!(found.reasons.len(), reasons, "{:?}", found.reasons);
    }
}

#[test]
fn a_mistyped_stream_is_said_and_a_new_name_is_free() {
    let cluster = Cluster::new(Admission::Decides);
    cluster.log.borrow_mut().put("readings", 0, vec![1]);
    let (entry, given) = (alert(), given(Stream::Named("readngs".to_owned())));
    let (found, took) = run(async {
        let began = tokio::time::Instant::now();
        let found = ready(&cluster, &asked(&entry, &given), None).await.unwrap();
        (found, began.elapsed())
    });
    let says: Vec<String> = found.reasons.iter().map(ToString::to_string).collect();
    assert_eq!(says, ["there is no stream readngs to read as in"]);
    assert_eq!(found.unchecked, Vec::<String>::new());
    // The name's stream is not there either. Both are asked for together, as
    // a page waits for the answer.
    assert!(took < std::time::Duration::from_millis(300), "{took:?}");
}

fn spec_reading(output: &str, input: &str) -> Vec<u8> {
    let spec = json!({
        "module": "a".repeat(64), "input": input, "output": output, "state": "running",
    });
    json!({"format": 1, "value": spec}).to_string().into_bytes()
}

/// `boiler-alert` was removed, and `calm` still reads what it wrote. Started
/// again on what `calm` leads to, it would feed itself.
#[test]
fn a_start_that_would_close_a_loop_is_told_the_way_around() {
    let look = |from: &str| {
        let cluster = Cluster::new(Admission::Decides);
        let mut log = cluster.log.borrow_mut();
        for (id, input) in [
            ("calm", "wl.boiler-alert.out"),
            ("late", "wl.calm.out"),
            ("free", "readings"),
        ] {
            let stream = format!("wl.{id}.out");
            log.cache
                .insert(id.to_owned(), spec_reading(&stream, input));
            log.put(&stream, 0, vec![1]);
        }
        drop(log);
        let (entry, given) = (alert(), given(Stream::of(from)));
        run(ready(&cluster, &asked(&entry, &given), None)).unwrap()
    };
    let found = look("/proc/late");
    let says: Vec<String> = found.reasons.iter().map(ToString::to_string).collect();
    assert_eq!(
        says,
        [
            "reading late as in would close a loop: boiler-alert feeds calm, calm feeds late, and \
          late would feed boiler-alert again"
        ]
    );
    assert_eq!(found.reasons[0].word(), "loop");
    let through = look("wl.calm.out").reasons;
    assert!(matches!(&through[..], [Reason::Loop { through, .. }] if through.len() == 2));
    assert_eq!(look("/proc/free").reasons, []);
}

/// The broker says for a moment that there is no such stream.
#[test]
fn a_name_that_ran_here_is_looked_for_twice() {
    let found = look(|cluster| {
        let mut log = cluster.log.borrow_mut();
        log.put("wl.boiler-alert.out", 0, vec![4, 1]);
        let mut unserved = log.unserved.borrow_mut();
        unserved.insert("wl.boiler-alert.out".to_owned(), 1);
    });
    let words: Vec<&str> = found.reasons.iter().map(Reason::word).collect();
    assert_eq!(words, ["name_used"]);
}

/// One machine that is new enough is enough, as long as admission is on one.
#[test]
fn an_older_machine_beside_a_newer_one_is_no_reason() {
    let found = look(|cluster| {
        put(&mut cluster.log.borrow_mut(), "nodes", "node-b", node(OLD));
    });
    assert_eq!(found.reasons, []);
}

#[test]
fn a_module_in_chunks_is_as_long_as_its_manifest_says() {
    let bytes = vec![7; module::MAX_WHOLE_BYTES + 1];
    let hash = module::hash(&bytes);
    let length = |value: &[u8]| head(&hash, value).map(|(bytes, _)| bytes);
    let plain = module::split(&bytes).head.into_owned();
    assert_eq!(length(&plain), Ok(bytes.len() as u64));
    let secret = felixd_core::keyed::Secret::new([7; 32]);
    let keyed = module::split_keyed(&bytes, &secret).head.into_owned();
    assert_eq!(length(&keyed), Ok(bytes.len() as u64));
    // A form of a newer felixd is said, and not taken for a length.
    let newer = br#"{"format":3,"bytes":9,"chunks":[]}"#;
    assert!(length(newer).unwrap_err().contains("format 3"));
}

/// A look at a cluster with a module of more than one cache value under keyed
/// addresses, with `change` made; it is given its log and the addresses.
fn look_keyed(change: impl FnOnce(&mut MemLog, &[String]), give: bool) -> Ready {
    let module = Module::new(vec![7; module::MAX_WHOLE_BYTES + 1]);
    let cluster = Cluster::new(Admission::Decides);
    let mut log = cluster.log.borrow_mut();
    for name in ["node-a", "node-b"] {
        put(&mut log, "nodes", name, node(module::KEYED_READS));
    }
    let keys = put_keyed(&mut log, &module);
    change(&mut log, &keys);
    drop(log);
    let (mut entry, given) = (alert(), given(Stream::New));
    entry.programs[0].module.clone_from(&module.hash);
    let module = give.then_some(&module);
    run(ready(&cluster, &asked(&entry, &given), module)).unwrap()
}

#[test]
fn a_module_with_keyed_chunks_is_there_without_the_secret() {
    let found = look_keyed(|log, _| log.refused = vec!["secrets".to_owned()], false);
    let whole = Ready {
        module_bytes: Some(module::MAX_WHOLE_BYTES as u64 + 1),
        keyed: true,
        copies: 3,
        ..Ready::default()
    };
    assert_eq!(found, whole);
}

/// The person may not see the chunks, which says nothing of whether they are
/// there: the machine reads them with its own grant.
#[test]
fn chunks_nobody_let_the_person_read_are_not_a_missing_module() {
    let found = look_keyed(|log, _| log.refused = vec!["chunks".to_owned()], false);
    assert_eq!(found.reasons, []);
    assert!(found.module_bytes.is_some());
    let [unchecked] = found.unchecked.as_slice() else {
        panic!("{:?}", found.unchecked)
    };
    assert!(
        unchecked.contains("may not read the chunks cache") && unchecked.contains("cache.read"),
        "{unchecked}"
    );
}

#[test]
fn a_module_whose_chunks_are_gone_is_said_or_uploaded() {
    let gone = |log: &mut MemLog, keys: &[String]| {
        let last = ("chunks".to_owned(), keys.last().unwrap().clone());
        log.caches.remove(&last).unwrap();
    };
    let found = look_keyed(gone, false);
    let [Reason::BadModule { why }] = found.reasons.as_slice() else {
        panic!("{:?}", found.reasons)
    };
    assert!(why.ends_with("is not in the chunks cache"), "{why}");
    // With the module in hand it is stored again, whole or under plain keys,
    // which needs no higher level.
    let found = look_keyed(gone, true);
    let nothing = Ready {
        copies: 3,
        ..Ready::default()
    };
    assert_eq!(found, nothing);
}

/// What a start of an app's program reads of one module: its length, whether
/// its chunks are keyed, and why it can't be used.
#[test]
fn a_stored_module_is_its_length_or_why_not() {
    let module = Module::new(vec![7; module::MAX_WHOLE_BYTES + 1]);
    let mut log = MemLog::default();
    let keys = put_keyed(&mut log, &module);
    let found = run(stored(&log, &module.hash)).unwrap();
    let length = module::MAX_WHOLE_BYTES as u64 + 1;
    let keyed = Stored {
        bytes: length,
        keyed: true,
        unchecked: None,
    };
    assert_eq!(found, Ok(keyed));
    log.refused = vec!["chunks".to_owned()];
    let found = run(stored(&log, &module.hash)).unwrap().unwrap();
    assert!(
        found
            .unchecked
            .unwrap()
            .contains("may not read the chunks cache")
    );
    log.refused.clear();
    // It looks at the last chunk, as a page does.
    let last = keys.last().unwrap().clone();
    log.caches.remove(&("chunks".to_owned(), last));
    let found = run(stored(&log, &module.hash)).unwrap();
    assert!(matches!(found, Err(Reason::BadModule { .. })), "{found:?}");
    let other = "b".repeat(64);
    let found = run(stored(&log, &other)).unwrap();
    assert_eq!(found, Err(Reason::NoModule { hash: other }));
    log.refused = vec!["modules".to_owned()];
    let found = run(stored(&log, &module.hash)).unwrap();
    assert_eq!(found, Err(Reason::ModulesUnread));
}
