use felixd_core::class::ErrorClass;
use felixd_core::merge::Entry;

use super::*;
use crate::testing::{MemLog, claim, held_closed, module, output, run};

fn spec(id: &str, inputs: &[&str]) -> Vec<u8> {
    let input = match inputs {
        [one] => format!(r#""input":"{one}""#),
        many => format!(r#""inputs":{many:?}"#),
    };
    format!(
        r#"{{"module":"{}",{input},"output":"wl.{id}.out","state":"running"}}"#,
        module('a')
    )
    .into_bytes()
}

/// `stats` runs on node-a, one input behind; nobody holds `idle`.
fn cluster() -> MemLog {
    let mut log = MemLog::default();
    log.put("sensors.temp", 7, b"21.5".to_vec());
    log.put("sensors.temp", 8, b"21.6".to_vec());
    log.cache
        .insert("stats".into(), spec("stats", &["sensors.temp"]));
    log.cache
        .insert("idle".into(), spec("idle", &["sensors.temp"]));
    log.put("wl.stats.out", 0, claim(1, None, "node-a"));
    log.put("wl.stats.out", 1, output(1, 7, b"warm"));
    held(&mut log, "stats", "node-a", 1);
    let node = br#"{"version":"0.2.0-preview.4","max_workloads":8,"held":1}"#;
    cached(&mut log, "nodes", "node-a", node.to_vec());
    log
}

fn range(at_least: u64, at_most: u64) -> Option<Behind> {
    Some(Behind { at_least, at_most })
}

fn cached(log: &mut MemLog, cache: &str, key: &str, value: Vec<u8>) {
    log.caches.insert((cache.into(), key.into()), value);
}

fn held(log: &mut MemLog, id: &str, node: &str, epoch: u64) {
    cached(log, "leases", id, Lease::held(node, epoch).encode());
}

fn row(log: &MemLog, id: &str) -> Workload {
    let found = run(look(log, &Memory::default())).unwrap();
    found.workloads.into_iter().find(|w| w.id == id).unwrap()
}

fn standing_of(log: &MemLog, id: &str) -> Standing {
    row(log, id).found.unwrap()
}

#[test]
fn a_look_shows_every_workload_and_node() {
    let log = cluster();
    let found = run(look(&log, &Memory::default())).unwrap();
    let ids: Vec<&str> = found.workloads.iter().map(|w| w.id.as_str()).collect();
    assert_eq!(ids, ["idle", "stats"]);
    let node = &found.nodes.as_ref().unwrap()["node-a"];
    assert_eq!(node.info.as_ref().unwrap().max_workloads, 8);
    assert_eq!((node.leases, node.draining), (1, false));

    let stats = row(&log, "stats");
    assert_eq!(stats.holder, Ok(Some(Lease::held("node-a", 1))));
    let at = stats.found.unwrap();
    assert_eq!(at.state, State::Running);
    assert_eq!((at.outputs, at.behind), (2, range(0, 1)));
    assert_eq!(at.last_micros, Some(1_700_000_000_000_001));
    assert_eq!(at.last_written, Some(1));
    // A claim after it is not its output.
    let mut log = log;
    log.put("wl.stats.out", 2, claim(2, None, "node-b"));
    let at = standing_of(&log, "stats");
    assert_eq!((at.outputs, at.last_written), (3, Some(1)));

    // Nothing has run it, so everything on its input is ahead of it.
    let idle = standing_of(&log, "idle");
    assert_eq!(idle.state, State::Waiting);
    assert_eq!((idle.outputs, idle.behind), (0, range(9, 9)));
}

#[test]
fn a_node_whose_entry_is_gone_is_not_there() {
    let mut log = cluster();
    log.caches.remove(&("nodes".into(), "node-a".into()));
    let found = run(look(&log, &Memory::default())).unwrap();
    assert!(found.nodes.unwrap().is_empty());
    // Its lease can outlive the entry, and is still the workload's holder.
    assert!(row(&log, "stats").holder.unwrap().is_some());
}

#[test]
fn machines_are_the_nodes_a_look_lists() {
    let mut log = cluster();
    cached(&mut log, "drains", "node-a", b"{}".to_vec());
    let look = run(look(&log, &Memory::default())).unwrap().nodes.unwrap();
    assert_eq!(run(machines(&log)).unwrap(), look);
    assert_eq!(look["node-a"].leases, 1);
}

#[test]
fn a_drained_node_says_so() {
    let mut log = cluster();
    cached(&mut log, "drains", "node-a", b"{}".to_vec());
    let nodes = run(look(&log, &Memory::default())).unwrap().nodes.unwrap();
    assert!(nodes["node-a"].draining);
}

#[test]
fn a_failure_counts_only_for_the_spec_it_names() {
    let mut log = cluster();
    let failed = output::encode_failure(1, 5, ErrorClass::Poison, "bad step");
    log.put("wl.stats.out", 2, failed);
    let at = ("workloads".to_owned(), "stats".to_owned());
    log.versions.insert(at.clone(), 5);
    assert!(matches!(
        standing_of(&log, "stats").state,
        State::Failed(f) if f.detail == "bad step"
    ));
    log.versions.insert(at, 6);
    assert_eq!(standing_of(&log, "stats").state, State::Running);
}

#[test]
fn several_inputs_are_counted_from_the_merge_log() {
    let mut log = cluster();
    log.put("sensors.humidity", 4, b"40".to_vec());
    let both = spec("both", &["sensors.temp", "sensors.humidity"]);
    log.cache.insert("both".into(), both);
    let mut next = [0, 4];
    let entry = Entry {
        input: 0,
        offset: 7,
        timestamp_micros: 0,
    };
    let merged = merge::encode_entry(1, entry, &mut next);
    log.put("wl.both.merge", 3, merged);
    // Taken: temp up to 8 of 9, humidity up to 4 of 5. Nothing ran it yet, so
    // its four merged entries are all to do.
    assert_eq!(standing_of(&log, "both").behind, range(6, 6));
    log.put("wl.both.out", 0, output(1, 2, b"x"));
    assert_eq!(standing_of(&log, "both").behind, range(2, 3));
}

#[test]
fn what_the_bound_hides_is_not_guessed() {
    let mut log = cluster();
    for i in 2..40 {
        log.put("wl.stats.out", i, claim(i, None, "node-a"));
    }
    let at = standing_of(&log, "stats");
    assert_eq!((at.state, at.behind), (State::Running, None));
}

#[test]
fn one_unreadable_workload_does_not_hide_the_others() {
    let mut log = cluster();
    log.cache.insert("odd".into(), b"{not json".to_vec());
    held(&mut log, "odd", "node-a", 3);
    assert!(matches!(row(&log, "odd").found, Err(Unread::Records(_))));
    assert_eq!(standing_of(&log, "stats").state, State::Running);

    cached(&mut log, "leases", "stats", b"?".to_vec());
    let stats = row(&log, "stats");
    assert!(stats.holder.is_err());
    assert!(matches!(stats.found, Err(Unread::Records(why)) if why.contains("lease")));
}

/// A snapshot of the state after input `input`.
fn snap(input: u64) -> Vec<u8> {
    let header = SnapshotHeader {
        input_offset: input,
        ..Default::default()
    };
    snapshot::encode(header, 1, b"state")
}

#[test]
fn records_are_read_once_until_their_stream_moves() {
    let mut log = cluster();
    log.put("wl.stats.snap", 0, snap(7));
    let memory = Memory::default();
    let behind = |log: &MemLog| {
        let found = run(look(log, &memory)).unwrap();
        let stats = found.workloads.into_iter().find(|w| w.id == "stats");
        stats.unwrap().found.unwrap().behind
    };
    let cost = |log: &MemLog| {
        let before = log.reads.get();
        assert!(behind(log).is_some());
        log.reads.get() - before
    };
    assert_eq!((cost(&log), cost(&log)), (2, 0));
    log.put("wl.stats.out", 2, claim(2, None, "node-b"));
    // The new last record, and what it is not: an output, further back.
    assert_eq!((cost(&log), cost(&log)), (3, 0));
    // A stamp is no snapshot, and the one before it still counts.
    log.put("wl.stats.snap", 1, snapshot::encode_stamp(1, 7, 1));
    assert_eq!(behind(&log), range(0, 1));
    // It took input 8 and wrote nothing, which only the snapshot shows.
    log.put("wl.stats.snap", 2, snap(8));
    assert_eq!(behind(&log), range(0, 0));
}

/// The size mission control is made for, over a link with a 20 ms round trip.
#[test]
fn five_thousand_workloads_are_read_in_seconds() {
    let mut log = MemLog {
        answer: Duration::from_millis(20),
        ..MemLog::default()
    };
    log.put("sensors.temp", 0, b"21.5".to_vec());
    for n in 0..5_000 {
        let id = format!("w{n}");
        log.cache.insert(id.clone(), spec(&id, &["sensors.temp"]));
        log.put(&format!("wl.{id}.out"), 0, output(1, 0, b"warm"));
        log.put(&format!("wl.{id}.snap"), 0, snap(0));
        held(&mut log, &id, &format!("node-{}", n % 500), 1);
    }
    for n in 0..500 {
        let node = br#"{"version":"0.2.0-preview.5","max_workloads":64,"held":10}"#;
        cached(&mut log, "nodes", &format!("node-{n}"), node.to_vec());
    }
    let memory = Memory::default();
    let takes = || {
        run(async {
            let began = tokio::time::Instant::now();
            let found = look(&log, &memory).await.unwrap();
            assert_eq!(found.workloads.len(), 5_000);
            assert!(found.workloads.iter().all(|w| w.found.is_ok()));
            assert!(found.nodes.unwrap().values().all(|n| n.leases == 10));
            began.elapsed()
        })
    };
    assert!(takes() < Duration::from_secs(10));
    assert!(takes() < Duration::from_secs(6));
}

#[test]
fn a_quiet_workload_may_be_at_the_end_of_its_input() {
    let mut log = cluster();
    log.put("sensors.temp", 1_207, b"21.7".to_vec());
    // It took input 7. Snapshots are 1,000 inputs apart, but one that runs out
    // of fuel is not written, so their absence proves nothing.
    assert_eq!(standing_of(&log, "stats").behind, range(0, 1_200));
}

#[test]
fn a_workload_whose_stream_is_not_served_does_not_hold_up_the_rest() {
    let mut log = cluster();
    // Its tail counts a record that never commits.
    log.put("wl.idle.out", 0, output(1, 7, b"x"));
    log.commits.insert("wl.idle.out".into(), 0);
    let took = run(async {
        let began = tokio::time::Instant::now();
        look(&log, &Memory::default()).await.unwrap();
        began.elapsed()
    });
    assert_eq!(took, ROW_WITHIN);
    assert!(matches!(row(&log, "idle").found, Err(Unread::Read(_))));
    assert_eq!(standing_of(&log, "stats").state, State::Running);
}

/// It has a spec, a lease or none, and no stream yet.
#[test]
fn one_with_too_many_copies_is_told_from_one_not_served_for_now() {
    let found = row(&held_closed("load", 3, 1), "load").found;
    let Err(Unread::Short(held)) = found else {
        panic!("{found:?}");
    };
    assert_eq!((held.short.copies, held.short.up), (3, 1));
    assert_eq!(held.spec.output, "wl.load.out");
    let found = row(&held_closed("load", 3, 3), "load").found;
    assert!(
        matches!(found, Err(Unread::Read(ReadError::NotReady(_)))),
        "{found:?}"
    );
}

#[test]
fn a_workload_just_started_is_starting_and_not_unread() {
    let mut log = cluster();
    let idle = standing_of(&log, "idle");
    assert_eq!((idle.state, idle.outputs), (State::Waiting, 0));
    assert_eq!(idle.behind, range(9, 9));
    // A machine has it. That it has no output stream may be a broker that just
    // came up, so what it has left to do is not known.
    held(&mut log, "idle", "node-a", 0);
    let idle = standing_of(&log, "idle");
    assert_eq!((idle.state, idle.behind), (State::Claiming, None));
    log.streams.insert("wl.idle.out".into(), Vec::new());
    assert_eq!(standing_of(&log, "idle").behind, range(9, 9));
    // Its input is new too.
    log.cache.insert("new".into(), spec("new", &["wl.new.in"]));
    let new = standing_of(&log, "new");
    assert_eq!((new.state, new.behind), (State::Waiting, range(0, 0)));
}

/// A broker that just came up can say there is no such stream.
#[test]
fn a_stream_with_records_is_not_taken_for_a_new_one() {
    let log = cluster();
    let memory = Memory::default();
    let found = |id: &str| {
        let found = run(look(&log, &memory)).unwrap();
        found.workloads.into_iter().find(|w| w.id == id).unwrap()
    };
    assert!(found("stats").found.is_ok());
    let mut unserved = log.unserved.borrow_mut();
    unserved.insert("wl.stats.out".to_owned(), 1);
    drop(unserved);
    let unread = Err(Unread::Read(ReadError::Unassigned));
    assert_eq!(found("stats").found, unread);
    assert!(found("stats").found.is_ok());
}

/// It has read from a stream that Felix says is not there, as of one that was
/// deleted. How far behind it is is not known, and the rest of its row is.
#[test]
fn an_input_that_is_gone_hides_only_how_far_behind_it_is() {
    let mut log = cluster();
    let both = spec("both", &["sensors.temp", "sensors.humidity"]);
    log.cache.insert("both".into(), both);
    log.put("sensors.humidity", 4, b"40".to_vec());
    let mut next = [0, 4];
    let entry = Entry {
        input: 0,
        offset: 7,
        timestamp_micros: 0,
    };
    let merged = merge::encode_entry(1, entry, &mut next);
    log.put("wl.both.merge", 3, merged);
    log.put("wl.both.out", 0, output(1, 3, b"x"));
    assert!(row(&log, "both").found.is_ok());
    for (id, stream) in [
        ("stats", "sensors.temp"),
        ("both", "sensors.temp"),
        ("both", "sensors.humidity"),
        ("both", "wl.both.merge"),
    ] {
        let whole = standing_of(&log, id);
        assert!(whole.behind.is_some());
        // In a process that saw the stream, and in a new one.
        let memory = Memory::default();
        run(look(&log, &memory)).unwrap();
        let hidden = log.streams.remove(stream).unwrap();
        for memory in [memory, Memory::default()] {
            let found = run(look(&log, &memory)).unwrap();
            let row = found.workloads.into_iter().find(|w| w.id == id).unwrap();
            let but_behind = Standing {
                behind: None,
                ..whole.clone()
            };
            assert_eq!(row.found, Ok(but_behind), "{id} without {stream}");
        }
        log.streams.insert(stream.to_owned(), hidden);
    }
    // It still says who is needed.
    let failed = output::encode_failure(1, 5, ErrorClass::Poison, "bad step");
    log.put("wl.stats.out", 2, failed);
    log.versions
        .insert(("workloads".to_owned(), "stats".to_owned()), 5);
    // A snapshot alone shows it too.
    log.streams.remove("sensors.temp");
    log.put("wl.idle.out", 0, claim(1, None, "node-a"));
    assert_eq!(standing_of(&log, "idle").behind, range(0, 0));
    log.put("wl.idle.snap", 0, snap(8));
    assert_eq!(standing_of(&log, "idle").behind, None);
    let stats = standing_of(&log, "stats");
    assert!(matches!(stats.state, State::Failed(_)), "{:?}", stats.state);
    assert_eq!(stats.behind, None);
}

/// Whatever a broker says of the caches, a look does not show an empty
/// cluster for it.
#[test]
fn caches_no_broker_was_given_are_no_empty_cluster() {
    let log = MemLog {
        broken: Some(ReadError::Unassigned),
        ..cluster()
    };
    let found = run(look(&log, &Memory::default()));
    assert_eq!(found, Err(ReadError::Unassigned));
}

#[test]
fn the_name_service_is_the_systems_own() {
    let mut log = cluster();
    let names = spec("names", &["sys.names.in"]);
    log.cache.insert("names".into(), names);
    assert!(row(&log, "names").system);
    assert!(!row(&log, "stats").system);
}

#[test]
fn one_workload_is_read_without_the_others() {
    let mut log = cluster();
    log.cache.insert("broken".into(), b"{".to_vec());
    let of = |log: &MemLog, id: &str| run(one(log, &Memory::default(), id));
    let stats = of(&log, "stats").unwrap().unwrap();
    assert_eq!(stats.id, "stats");
    let (alone, beside) = (stats.found.unwrap(), standing_of(&log, "stats"));
    assert_eq!((alone.state, alone.behind), (beside.state, beside.behind));
    assert!(of(&log, "broken").unwrap().unwrap().found.is_err());
    assert!(of(&log, "nobody").unwrap().is_none());
    log.refused = vec!["workloads".to_owned()];
    assert!(of(&log, "stats").is_err());
}

/// `stats` with data expected on its input as `pace` says.
fn expecting(pace: &str) -> MemLog {
    let mut log = cluster();
    let spec = String::from_utf8(spec("stats", &["sensors.temp"])).unwrap();
    let more =
        format!(r#","record":3,"labels":{{"team":"heat","expect.1":"{pace}","expect.2":"1s"}}}}"#);
    let spec = spec.strip_suffix('}').unwrap().to_owned() + &more;
    log.cache.insert("stats".into(), spec.into_bytes());
    log
}

#[allow(clippy::arithmetic_side_effects)]
fn at(offset: u64) -> Last {
    Last::At {
        offset,
        micros: 1_700_000_000_000_000 + offset,
    }
}

#[test]
fn the_last_data_on_an_input_is_read_where_it_is_expected() {
    let found = standing_of(&expecting("30s"), "stats").expected;
    let [input] = found.as_slice() else {
        panic!("{found:?}");
    };
    assert_eq!((input.input, input.stream.as_str()), (1, "sensors.temp"));
    assert_eq!(input.pace.as_ref().unwrap().to_string(), "30s");
    assert_eq!((&input.last, input.seen_ago), (&at(8), None));
    assert!(standing_of(&cluster(), "stats").expected.is_empty());
    // A label written past this crate is said, and not passed over.
    let bad = standing_of(&expecting("soon"), "stats").expected;
    assert!(bad[0].pace.is_err());
    // Nobody waits for the data of a workload that somebody stopped.
    let mut log = expecting("30s");
    let spec = String::from_utf8(log.cache["stats"].clone()).unwrap();
    let stopped = spec.replace("running", "stopped").into_bytes();
    log.cache.insert("stats".into(), stopped);
    assert!(standing_of(&log, "stats").expected.is_empty());
}

#[test]
fn a_look_says_how_long_ago_it_saw_new_data() {
    let mut log = expecting("30s");
    run(async {
        let memory = Memory::default();
        let seen = async |log: &MemLog| {
            let found = one(log, &memory, "stats").await.unwrap().unwrap();
            let input = found.found.unwrap().expected.remove(0);
            (input.last, input.seen_ago)
        };
        assert_eq!(seen(&log).await, (at(8), None));
        log.put("sensors.temp", 9, b"21.7".to_vec());
        assert_eq!(seen(&log).await, (at(9), Some(0)));
        tokio::time::sleep(Duration::from_secs(4)).await;
        assert_eq!(seen(&log).await, (at(9), Some(4_000)));
    });
}

#[test]
fn a_claim_on_the_stream_a_workload_reads_is_no_data() {
    let mut log = expecting("30s");
    let spec = String::from_utf8(log.cache["stats"].clone()).unwrap();
    let chained = spec.replace("sensors.temp", "wl.first.out").into_bytes();
    log.cache.insert("stats".into(), chained);
    log.put("sys.specs", 3, b"{}".to_vec());
    let last = |log: &MemLog| standing_of(log, "stats").expected[0].last.clone();
    // As old as the spec that asked for it, while there is nothing.
    let never = Last::Never {
        since: Some(1_700_000_000_000_003),
    };
    assert_eq!(last(&log), never);
    log.put("wl.first.out", 0, claim(1, None, "node-a"));
    assert_eq!(last(&log), never);
    log.put("wl.first.out", 1, output(1, 0, b"x"));
    for n in 2..18 {
        assert_eq!(last(&log), at(1));
        log.put("wl.first.out", n, claim(n, None, "node-b"));
    }
    assert_eq!(last(&log), Last::Hidden);
}

#[test]
fn an_input_that_cannot_be_read_does_not_hide_the_row() {
    let mut log = expecting("30s");
    log.floors.insert("sensors.temp".into(), 9);
    let found = standing_of(&log, "stats");
    assert_eq!(found.expected[0].last, Last::LetGo);
    log.floors.clear();
    // Counted, and not served yet.
    log.commits.insert("sensors.temp".into(), 8);
    let found = standing_of(&log, "stats");
    assert!(matches!(found.expected[0].last, Last::Unread(_)));
    assert_eq!(found.state, State::Running);
}

#[test]
fn lease_heartbeat_step_tightens_input_lag() {
    let mut log = expecting("30s");
    // Input stream has 500 records (tail = 500), while the workload only emitted
    // an output at step 0 and has since processed heartbeats silently.
    log.put("sensors.temp", 499, b"hb".to_vec());
    log.put("wl.stats.out", 0, claim(1, None, "node-a"));
    log.put("wl.stats.out", 1, output(1, 0, b"init"));
    let without_step = standing_of(&log, "stats");
    assert_eq!(
        without_step.behind,
        Some(Behind {
            at_least: 0,
            at_most: 499
        })
    );
    // Lease renewal heartbeat reports next step 500 -> caught up (0..=0).
    cached(
        &mut log,
        "leases",
        "stats",
        br#"{"format":1,"value":{"owner":"node-a","epoch":1,"step":500}}"#.to_vec(),
    );
    let with_step = standing_of(&log, "stats");
    assert_eq!(
        with_step.behind,
        Some(Behind {
            at_least: 0,
            at_most: 0
        })
    );
}
