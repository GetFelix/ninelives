#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use ninelives_reader::testing::run;

use super::*;
use crate::ask::Settled;
use crate::start::tests::{Admission, ME};
use crate::stop::tests::{asked, point, running, set, stats};

const WAIT: Duration = Duration::from_secs(5);

fn pace(text: &str) -> Option<Pace> {
    Some(Pace::read(text).unwrap())
}

#[test]
fn it_asks_for_what_was_accepted_with_another_label() {
    let mut before = set();
    before["spec"]["labels"] = json!({"library.entry": "threshold-alert"});
    let cluster = running(&before, ME, Admission::Decides);
    let shown = run(request(&cluster, "stats", 1, pace("30s"))).unwrap();
    assert!(cluster.nothing_written());
    let answer = run(expect(&cluster, &cluster, "stats", 1, pace("30s"), WAIT)).unwrap();
    let Answer::Asked { settled, .. } = answer else {
        panic!("{answer:?}");
    };
    assert!(matches!(settled, Settled::Accepted { .. }), "{settled:?}");
    let sent = asked(&cluster);
    assert_eq!(Some(&sent), shown.as_ref());
    let labels = json!({"library.entry": "threshold-alert", "expect.1": "30s"});
    assert_eq!(sent["spec"]["labels"], labels);
    for field in ["module", "output", "settings", "state"] {
        assert_eq!(sent["spec"].get(field), before["spec"].get(field));
    }

    // Recorded, it is not asked for again, and it can be taken back.
    point(&cluster, |_| {});
    let again = run(expect(&cluster, &cluster, "stats", 1, pace("30s"), WAIT)).unwrap();
    assert_eq!(again, Answer::Already);
    run(expect(&cluster, &cluster, "stats", 1, None, WAIT)).unwrap();
    let labels = json!({"library.entry": "threshold-alert"});
    assert_eq!(asked(&cluster)["spec"]["labels"], labels);
}

#[test]
fn nothing_is_asked_about_an_input_or_a_workload_there_is_not() {
    let cluster = running(&stats(), ME, Admission::Decides);
    for (id, input, said) in [
        ("stats", 0, "no input 0"),
        ("stats", 2, "it has 1 input, and no input 2"),
        ("nobody", 1, "there is no workload nobody"),
        (names::ADMISSION, 1, "only an operator changes"),
    ] {
        let answer = run(expect(&cluster, &cluster, id, input, pace("1m"), WAIT));
        let Err(Stopped::Unasked(why)) = answer else {
            panic!("{id} was asked for");
        };
        assert!(format!("{why:#}").contains(said), "{why:#}");
    }
    let none = run(expect(&cluster, &cluster, "stats", 1, None, WAIT)).unwrap();
    assert_eq!(none, Answer::Already);
    assert!(cluster.nothing_written());
}

#[test]
fn somebody_elses_is_admissions_to_refuse() {
    let cluster = running(&stats(), "bob", Admission::Decides);
    let answer = run(expect(&cluster, &cluster, "stats", 1, pace("1m"), WAIT)).unwrap();
    let Answer::Asked { settled, .. } = answer else {
        panic!("{answer:?}");
    };
    assert!(
        matches!(&settled, Settled::Rejected { reason, .. } if reason == "not_owner"),
        "{settled:?}"
    );
}
