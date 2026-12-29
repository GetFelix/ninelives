#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use ninelives_reader::testing::run;

use super::*;
use crate::start::tests::{Admission, Cluster, ME, other};

const WAIT: Duration = Duration::from_secs(5);

/// A cluster that runs `asked` as `who`'s, and settles what comes after as
/// `admission` says.
pub(crate) fn running(asked: &Value, who: &str, admission: Admission) -> Cluster {
    let cluster = Cluster::new(admission);
    cluster.land(&serde_json::to_vec(asked).unwrap(), who, Admission::Decides);
    point(&cluster, |_| {});
    cluster
}

/// Points `workloads` at the last spec record, as the projector does, once
/// `change` was made to that record.
pub(crate) fn point(cluster: &Cluster, change: impl FnOnce(&mut Value)) {
    let mut log = cluster.log.borrow_mut();
    let last = log.streams.get_mut(names::SPECS).unwrap().last_mut();
    let last = last.unwrap();
    let mut record: Value = serde_json::from_slice(&last.payload).unwrap();
    change(&mut record);
    last.payload = record.to_string().into_bytes();
    let mut spec = record["spec"].take();
    spec["record"] = json!(last.offset);
    let id = record["id"].as_str().unwrap().to_owned();
    log.cache.insert(id, spec.to_string().into_bytes());
}

pub(crate) fn stats() -> Value {
    serde_json::from_slice(&other("stats")).unwrap()
}

/// The same with a setting, which an older felixd drops.
pub(crate) fn set() -> Value {
    let mut asked = stats();
    asked["spec"]["settings"] = json!({"above": "80"});
    asked["spec"]["reads"] = json!(12);
    asked
}

pub(crate) fn asked(cluster: &Cluster) -> Value {
    serde_json::from_slice(cluster.intake.borrow().last().unwrap()).unwrap()
}

#[test]
fn it_asks_for_what_was_accepted_with_the_state_stopped() {
    for before in [stats(), set()] {
        let cluster = running(&before, ME, Admission::Decides);
        let shown = run(request(&cluster, "stats")).unwrap().unwrap();
        assert!(cluster.nothing_written());
        let answer = run(stop(&cluster, &cluster, "stats", WAIT)).unwrap();
        let Answer::Asked { settled, .. } = answer else {
            panic!("{answer:?}");
        };
        assert!(matches!(settled, Settled::Accepted { .. }), "{settled:?}");
        let sent = asked(&cluster);
        assert_eq!(sent, shown);
        assert_eq!(sent["spec"]["state"], "stopped");
        assert_eq!(sent["spec"].get("owner"), None);
        for field in ["module", "output", "settings"] {
            assert_eq!(sent["spec"].get(field), before["spec"].get(field));
        }
        for field in ["id", "module_bytes", "replication_factor"] {
            assert_eq!(sent[field], before[field]);
        }

        // Recorded, it is stopped, and is not asked for again.
        point(&cluster, |_| {});
        let requests = cluster.intake.borrow().len();
        let answer = run(stop(&cluster, &cluster, "stats", WAIT)).unwrap();
        assert_eq!(answer, Answer::Already);
        assert_eq!(cluster.intake.borrow().len(), requests);
    }
}

#[test]
fn somebody_elses_is_admissions_to_refuse() {
    let cluster = running(&stats(), "bob", Admission::Decides);
    let answer = run(stop(&cluster, &cluster, "stats", WAIT)).unwrap();
    let Answer::Asked {
        settled: Settled::Rejected { reason, .. },
        ..
    } = answer
    else {
        panic!("{answer:?}");
    };
    assert_eq!(reason, "not_owner");
}

#[test]
fn nothing_is_asked_that_admission_would_not_decide_as_meant() {
    let refused = |cluster: &Cluster, id: &str, said: &str| {
        let Err(Stopped::Unasked(why)) = run(stop(cluster, cluster, id, WAIT)) else {
            panic!("{id} was asked for");
        };
        assert!(format!("{why:#}").contains(said), "{why:#}");
        assert!(cluster.nothing_written());
    };
    let cluster = running(&stats(), ME, Admission::Decides);
    refused(&cluster, "nobody", "there is no workload nobody");
    refused(&cluster, names::ADMISSION, "only an operator stops");
    // As after an operator's upgrade, which names no decision.
    point(&cluster, |record| {
        record.as_object_mut().unwrap().remove("admitted");
    });
    refused(&cluster, "stats", "past admission");

    let cluster = running(&stats(), ME, Admission::Decides);
    cluster.log.borrow_mut().cache.remove(names::ADMISSION);
    refused(&cluster, "stats", "admission does not run");
}

#[test]
fn a_spec_that_lost_something_is_said() {
    let cluster = running(&set(), ME, Admission::OldModule);
    let stopped = run(stop(&cluster, &cluster, "stats", WAIT));
    let Err(Stopped::Unsettled { why, .. }) = stopped else {
        panic!("{stopped:?}");
    };
    let why = format!("{why:#}");
    assert!(
        why.contains("settings") && why.contains("stats stops"),
        "{why}"
    );
}

#[test]
fn a_lost_answer_is_not_asked_for_twice() {
    let cluster = running(&stats(), ME, Admission::Decides);
    let before = cluster.intake.borrow().len();
    cluster.lose.set(true);
    let stopped = run(stop(&cluster, &cluster, "stats", WAIT));
    assert!(
        matches!(stopped, Err(Stopped::MayHaveAsked { .. })),
        "{stopped:?}"
    );
    assert_eq!(cluster.intake.borrow().len(), before + 1);
}

#[test]
fn a_stopped_workload_is_started_again_with_its_labels_and_settings() {
    let mut before = set();
    before["spec"]["labels"] = json!({
        "library.publisher": "getfelix",
        "library.entry": "threshold-alert",
    });
    let cluster = running(&before, ME, Admission::Decides);
    // Already running: nothing is asked.
    let requests = cluster.intake.borrow().len();
    assert_eq!(
        run(start(&cluster, &cluster, "stats", WAIT)).unwrap(),
        Answer::Already
    );
    assert_eq!(cluster.intake.borrow().len(), requests);

    // Stop it, record that it stopped, then start it again.
    run(stop(&cluster, &cluster, "stats", WAIT)).unwrap();
    point(&cluster, |_| {});
    let shown = run(start_request(&cluster, "stats")).unwrap().unwrap();
    let answer = run(start(&cluster, &cluster, "stats", WAIT)).unwrap();
    let Answer::Asked { settled, .. } = answer else {
        panic!("{answer:?}");
    };
    assert!(matches!(settled, Settled::Accepted { .. }), "{settled:?}");
    let sent = asked(&cluster);
    assert_eq!(sent, shown);
    assert_eq!(sent["spec"]["state"], "running");
    assert_eq!(sent["spec"].get("owner"), None);
    for field in ["module", "output", "settings", "labels"] {
        assert_eq!(sent["spec"].get(field), before["spec"].get(field));
    }
    for field in ["id", "module_bytes", "replication_factor"] {
        assert_eq!(sent[field], before[field]);
    }

    // Recorded, it is running again and not asked for a second time.
    point(&cluster, |_| {});
    let requests = cluster.intake.borrow().len();
    assert_eq!(
        run(start(&cluster, &cluster, "stats", WAIT)).unwrap(),
        Answer::Already
    );
    assert_eq!(cluster.intake.borrow().len(), requests);
}

#[test]
fn starting_system_or_another_owners_workload_is_refused() {
    let mut stopped = stats();
    stopped["spec"]["state"] = json!("stopped");
    let cluster = running(&stopped, "bob", Admission::Decides);
    let Err(Stopped::Unasked(why)) = run(start(&cluster, &cluster, names::ADMISSION, WAIT)) else {
        panic!("system workload was asked for");
    };
    assert!(
        format!("{why:#}").contains("only an operator starts"),
        "{why:#}"
    );
    let answer = run(start(&cluster, &cluster, "stats", WAIT)).unwrap();
    assert!(
        matches!(
            answer,
            Answer::Asked {
                settled: Settled::Rejected { ref reason, .. },
                ..
            } if reason == "not_owner"
        ),
        "{answer:?}"
    );
}
