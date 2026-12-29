//! `fx stop`: asks admission to stop a workload. The request and the wait for
//! its answer are `ninelives-start`'s, which mission control uses too.

use std::fmt::Write as _;

use serde_json::{Value, json};

use crate::render::{escape, escaped, settled_json, settled_text};

pub(crate) use ninelives_start::Stopped;
pub(crate) use ninelives_start::stop::{Answer, remove, start, stop};

pub(crate) fn text(id: &str, answer: &Answer) -> String {
    render_text(
        id,
        answer,
        "stopped already, so nothing was asked\n",
        "stop",
    )
}

pub(crate) fn start_text(id: &str, answer: &Answer) -> String {
    render_text(
        id,
        answer,
        "running already, so nothing was asked\n",
        "start",
    )
}

/// [`text`] for `fx rm`.
pub(crate) fn remove_text(id: &str, answer: &Answer) -> String {
    render_text(
        id,
        answer,
        "removed already, so nothing was asked\n",
        "remove",
    )
}

fn render_text(id: &str, answer: &Answer, already: &str, action: &str) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "workload {}", escape(id.as_bytes()));
    match answer {
        Answer::Already => out.push_str(already),
        Answer::Asked { request, settled } => {
            let _ = writeln!(out, "{action} asked for at sys.intake:{request}");
            settled_text(&mut out, settled);
        }
    }
    out
}

/// [`text`] as one JSON object.
pub(crate) fn json(id: &str, answer: &Answer) -> String {
    render_json(id, answer, "already_stopped")
}

/// [`start_text`] as one JSON object.
pub(crate) fn start_json(id: &str, answer: &Answer) -> String {
    render_json(id, answer, "already_running")
}

/// [`remove_text`] as one JSON object.
pub(crate) fn remove_json(id: &str, answer: &Answer) -> String {
    render_json(id, answer, "already_removed")
}

fn render_json(id: &str, answer: &Answer, already: &str) -> String {
    let mut value = json!({ "workload": id, "complete": true });
    let more = match answer {
        Answer::Already => json!({ "outcome": already }),
        Answer::Asked { request, settled } => {
            let mut settled = settled_json(settled);
            if let Value::Object(map) = &mut settled {
                map.insert("request".to_owned(), json!(request));
            }
            settled
        }
    };
    if let (Value::Object(map), Value::Object(more)) = (&mut value, more) {
        map.extend(more);
    }
    escaped(value).to_string()
}

#[cfg(test)]
mod tests {
    use ninelives_start::Settled;

    use super::*;

    #[test]
    fn each_answer_is_said_in_both_forms() {
        let asked = |settled| Answer::Asked {
            request: 7,
            settled,
        };
        let accepted = asked(Settled::Accepted {
            decision: 3,
            record: 5,
        });
        assert_eq!(
            text("stats", &accepted),
            "workload stats\nstop asked for at sys.intake:7\n\
             accepted by wl.admission.out:3, recorded at sys.specs:5\n"
        );
        assert_eq!(
            start_text("stats", &accepted),
            "workload stats\nstart asked for at sys.intake:7\n\
             accepted by wl.admission.out:3, recorded at sys.specs:5\n"
        );
        assert_eq!(
            remove_text("stats", &accepted),
            "workload stats\nremove asked for at sys.intake:7\n\
             accepted by wl.admission.out:3, recorded at sys.specs:5\n"
        );
        let parsed = |answer| serde_json::from_str::<Value>(&json("stats", answer)).unwrap();
        let parsed_start =
            |answer| serde_json::from_str::<Value>(&start_json("stats", answer)).unwrap();
        let parsed_rm =
            |answer| serde_json::from_str::<Value>(&remove_json("stats", answer)).unwrap();
        assert_eq!(
            parsed(&accepted),
            json!({
                "workload": "stats", "request": 7, "outcome": "accepted",
                "decision": 3, "record": 5, "complete": true,
            })
        );
        assert_eq!(parsed_start(&accepted), parsed(&accepted));
        assert_eq!(parsed_rm(&accepted), parsed(&accepted));
        let rejected = asked(Settled::Rejected {
            decision: 3,
            reason: "not_owner".to_owned(),
            detail: "it is bob\u{1b}'s".to_owned(),
        });
        let said = text("stats", &rejected);
        assert!(said.contains("not_owner: it is bob\\x1b's"), "{said}");
        assert_eq!(parsed(&rejected)["outcome"], "rejected");
        assert!(text("stats", &Answer::Already).contains("nothing was asked"));
        assert_eq!(parsed(&Answer::Already)["outcome"], "already_stopped");
        assert!(start_text("stats", &Answer::Already).contains("running already"));
        assert_eq!(parsed_start(&Answer::Already)["outcome"], "already_running");
        assert!(remove_text("stats", &Answer::Already).contains("removed already"));
        assert_eq!(parsed_rm(&Answer::Already)["outcome"], "already_removed");
    }
}
