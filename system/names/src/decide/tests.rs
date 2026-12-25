#![allow(clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;

use serde_json::json;

use super::*;
use crate::tree::Rendering;

const OPERATOR: &str = "p:operator";
const POLICY: Policy = Policy {
    operators: &[OPERATOR],
};

/// The requests of a test and what the program made of them.
#[derive(Default)]
struct Run {
    tree: Tree,
    next: u64,
    outputs: Vec<Vec<Emitted>>,
}

impl Run {
    fn send(&mut self, publisher: Option<&str>, request: &serde_json::Value) -> Vec<Emitted> {
        self.raw(publisher, &serde_json::to_vec(request).unwrap())
    }

    fn raw(&mut self, publisher: Option<&str>, payload: &[u8]) -> Vec<Emitted> {
        let out = decide(&POLICY, &mut self.tree, self.next, publisher, payload);
        self.next += 1;
        self.outputs.push(out.clone());
        out
    }
}

fn bind(view: &str, path: &str, stream: &str) -> serde_json::Value {
    json!({"format": 1, "op": "bind", "view": view, "path": path, "target": {"stream": stream}})
}

fn unbind(view: &str, path: &str) -> serde_json::Value {
    json!({"format": 1, "op": "unbind", "view": view, "path": path})
}

fn decision(out: &[Emitted]) -> Decision {
    let first = out.first().unwrap();
    assert_eq!(first.name, DECISION);
    serde_json::from_slice(&first.payload).unwrap()
}

fn reason(out: &[Emitted]) -> Option<Reason> {
    match decision(out).outcome {
        Outcome::Accepted => None,
        Outcome::Rejected { reason, .. } => Some(reason),
    }
}

fn accepted(out: &[Emitted]) -> bool {
    reason(out).is_none()
}

#[test]
fn an_accepted_bind_writes_its_decision_and_entry() {
    let mut run = Run {
        next: 41,
        ..Run::default()
    };
    let out = run.send(Some(OPERATOR), &bind("root", "/svc/orders", "orders"));
    assert_eq!(out.len(), 2);
    let [decision, entry] = out.as_slice() else {
        panic!("two outputs")
    };
    assert_eq!(decision.name, "decision");
    assert_eq!(decision.key, b"41");
    assert_eq!(
        String::from_utf8(decision.payload.clone()).unwrap(),
        r#"{"format":1,"request":41,"requester":"p:operator","outcome":"accepted"}"#
    );
    assert_eq!(entry.name, "entry");
    assert_eq!(entry.key, b"root:/svc/orders");
    assert_eq!(
        String::from_utf8(entry.payload.clone()).unwrap(),
        r#"{"target":{"stream":"orders"},"bound_by":"p:operator","request":41}"#
    );
}

#[test]
fn a_rejected_request_writes_its_decision_alone() {
    let mut run = Run {
        next: 42,
        ..Run::default()
    };
    let out = run.send(Some("bob"), &bind("root", "/svc/orders", "orders"));
    assert_eq!(out.len(), 1);
    assert_eq!(
        String::from_utf8(out[0].payload.clone()).unwrap(),
        r#"{"format":1,"request":42,"requester":"bob","outcome":"rejected","reason":"not_operator","detail":"the root view takes binds from operators only"}"#
    );
    assert!(run.tree.is_empty());
}

#[test]
fn an_unbind_writes_an_empty_entry() {
    let mut run = Run::default();
    assert!(accepted(
        &run.send(Some("alice"), &bind("own", "/svc/orders", "mine"))
    ));
    let out = run.send(Some("alice"), &unbind("own", "/svc/orders"));
    assert!(accepted(&out));
    assert_eq!(out[1].name, ENTRY);
    assert_eq!(out[1].key, b"u:alice:/svc/orders");
    assert!(out[1].payload.is_empty());
    assert!(run.tree.is_empty());
}

#[test]
fn an_unbind_of_an_unbound_path_is_not_bound() {
    let mut run = Run::default();
    assert_eq!(
        reason(&run.send(Some(OPERATOR), &unbind("root", "/svc/orders"))),
        Some(Reason::NotBound)
    );
    // Bound in one view is not bound in another.
    assert!(accepted(
        &run.send(Some(OPERATOR), &bind("root", "/svc/orders", "o"))
    ));
    assert_eq!(
        reason(&run.send(Some(OPERATOR), &unbind("own", "/svc/orders"))),
        Some(Reason::NotBound)
    );
    assert!(accepted(
        &run.send(Some(OPERATOR), &unbind("root", "/svc/orders"))
    ));
    assert_eq!(
        reason(&run.send(Some(OPERATOR), &unbind("root", "/svc/orders"))),
        Some(Reason::NotBound)
    );
}

#[test]
fn a_bind_replaces_the_name_in_its_view() {
    let mut run = Run::default();
    assert!(accepted(
        &run.send(Some(OPERATOR), &bind("root", "/svc/orders", "v1"))
    ));
    let out = run.send(Some(OPERATOR), &bind("root", "/svc/orders", "v2"));
    assert!(accepted(&out));
    assert_eq!(run.tree.len(), 1);
    let entry = run.tree.get("root:/svc/orders").unwrap();
    assert_eq!(
        entry.target,
        Target::Stream {
            stream: "v2".to_owned()
        }
    );
    assert_eq!(entry.request, 1);
}

#[test]
fn a_principal_shadows_the_root_in_its_own_view() {
    let mut run = Run::default();
    assert!(accepted(
        &run.send(Some(OPERATOR), &bind("root", "/svc/billing", "billing"))
    ));
    assert!(accepted(
        &run.send(Some("p:alice"), &bind("own", "/svc/billing", "mine"))
    ));
    assert_eq!(run.tree.len(), 2);
    assert!(run.tree.get("root:/svc/billing").is_some());
    assert_eq!(
        run.tree.get("u:p_3aalice:/svc/billing").unwrap().bound_by,
        "p:alice"
    );
}

#[test]
fn every_reason() {
    let mut run = Run::default();
    let mut check = |publisher: Option<&str>, payload: &[u8], want: Reason| {
        let out = run.raw(publisher, payload);
        assert_eq!(out.len(), 1, "{}", String::from_utf8_lossy(payload));
        assert_eq!(
            reason(&out),
            Some(want),
            "{}",
            String::from_utf8_lossy(payload)
        );
    };
    let json = |v: serde_json::Value| serde_json::to_vec(&v).unwrap();
    let alice = Some("p:alice");

    // unreadable
    check(alice, b"not json", Reason::Unreadable);
    check(alice, b"", Reason::Unreadable);
    check(
        alice,
        &json(
            json!({"format": 2, "op": "bind", "view": "own", "path": "/a/b", "target": {"stream": "x"}}),
        ),
        Reason::Unreadable,
    );
    check(
        alice,
        &json(json!({"op": "bind", "view": "own", "path": "/a/b", "target": {"stream": "x"}})),
        Reason::Unreadable,
    );
    check(
        alice,
        &json(json!({"format": 1, "op": "mount", "view": "own", "path": "/a/b"})),
        Reason::Unreadable,
    );
    check(
        alice,
        &json(
            json!({"format": 1, "op": "bind", "view": "theirs", "path": "/a/b", "target": {"stream": "x"}}),
        ),
        Reason::Unreadable,
    );
    check(
        alice,
        &json(
            json!({"format": 1, "op": "bind", "view": "own", "path": "/a/b", "target": {"stream": "x"}, "requester": "p:operator"}),
        ),
        Reason::Unreadable,
    );
    let mut padded = json(bind("own", "/a/b", "x"));
    padded.resize(MAX_REQUEST + 1, b' ');
    check(alice, &padded, Reason::Unreadable);

    // no_requester
    check(None, &json(bind("own", "/a/b", "x")), Reason::NoRequester);
    check(
        Some(""),
        &json(bind("own", "/a/b", "x")),
        Reason::NoRequester,
    );

    // bad_path
    for path in [
        "svc",
        "/",
        "/svc/",
        "/Svc/a",
        "/svc//a",
        "/svc/../a",
        "/u",
        "/u/p_3aalice",
    ] {
        check(alice, &json(bind("own", path, "x")), Reason::BadPath);
    }
    check(
        alice,
        &json(bind("own", "/u/p_3Aalice/x", "x")),
        Reason::BadPath,
    );
    check(alice, &json(bind("own", "/u/p_3/x", "x")), Reason::BadPath);
    let long = "p".repeat(65);
    check(
        Some(&long),
        &json(bind("own", "/svc/a", "x")),
        Reason::BadPath,
    );

    // built_in, in either view and from an operator too (N1)
    for top in [
        "proc", "stream", "sys", "vm", "vol", "net", "node", "app", "lib",
    ] {
        check(
            alice,
            &json(bind("own", &format!("/{top}/x"), "x")),
            Reason::BuiltIn,
        );
        check(
            Some(OPERATOR),
            &json(bind("root", &format!("/{top}/x"), "x")),
            Reason::BuiltIn,
        );
        check(
            Some(OPERATOR),
            &json(unbind("root", &format!("/{top}/x"))),
            Reason::BuiltIn,
        );
    }

    // not_yours: another's /u/, or /u/ in the root view (N3)
    check(
        Some("p:bob"),
        &json(bind("own", "/u/p_3aalice/today", "x")),
        Reason::NotYours,
    );
    check(
        Some(OPERATOR),
        &json(bind("root", "/u/p_3aalice/today", "x")),
        Reason::NotYours,
    );
    check(
        alice,
        &json(bind("root", "/u/p_3aalice/today", "x")),
        Reason::NotYours,
    );
    // `alice` is not `p:alice`.
    check(
        Some("alice"),
        &json(bind("own", "/u/p_3aalice/today", "x")),
        Reason::NotYours,
    );

    // not_operator (N2)
    check(
        alice,
        &json(bind("root", "/svc/a", "x")),
        Reason::NotOperator,
    );
    check(alice, &json(unbind("root", "/svc/a")), Reason::NotOperator);

    // bad_target
    check(
        alice,
        &json(json!({"format": 1, "op": "bind", "view": "own", "path": "/svc/a"})),
        Reason::BadTarget,
    );
    check(
        alice,
        &json(
            json!({"format": 1, "op": "bind", "view": "own", "path": "/svc/a", "target": {"stream": "sys.specs"}}),
        ),
        Reason::BadTarget,
    );
    check(
        alice,
        &json(
            json!({"format": 1, "op": "bind", "view": "own", "path": "/svc/a", "target": {"workload": "No"}}),
        ),
        Reason::BadTarget,
    );
    check(
        alice,
        &json(
            json!({"format": 1, "op": "bind", "view": "own", "path": "/svc/a", "target": "orders"}),
        ),
        Reason::BadTarget,
    );
    check(
        alice,
        &json(
            json!({"format": 1, "op": "unbind", "view": "own", "path": "/svc/a", "target": {"stream": "x"}}),
        ),
        Reason::BadTarget,
    );

    // not_bound
    check(alice, &json(unbind("own", "/svc/a")), Reason::NotBound);

    // over_limit: an entry over 1 KiB with its key
    // A control character is six bytes in JSON, so 200 of them are 1,200.
    let big = json!({"format": 1, "op": "bind", "view": "own", "path": "/svc/a",
        "target": {"cache": "c", "key": "\u{1}".repeat(200)}});
    check(alice, &json(big), Reason::OverLimit);

    assert!(run.tree.is_empty());
}

#[test]
fn a_principal_binds_under_its_own_u() {
    let mut run = Run::default();
    let out = run.send(Some("p:alice"), &bind("own", "/u/p_3aalice/today", "t"));
    assert!(accepted(&out));
    assert_eq!(out[1].key, b"u:p_3aalice:/u/p_3aalice/today");
    // A principal whose segment is plain writes its subtree too.
    assert!(accepted(
        &run.send(Some("alice"), &bind("own", "/u/alice/x", "x"))
    ));
}

#[test]
fn one_view_holds_at_most_1024_names() {
    let mut run = Run::default();
    for i in 0..MAX_VIEW {
        let out = run.send(Some("p:alice"), &bind("own", &format!("/svc/n{i}"), "x"));
        assert!(accepted(&out), "{i}");
    }
    assert_eq!(
        reason(&run.send(Some("p:alice"), &bind("own", "/svc/more", "x"))),
        Some(Reason::OverLimit)
    );
    // Replacing a name adds none, so a full view still rebinds.
    assert!(accepted(
        &run.send(Some("p:alice"), &bind("own", "/svc/n0", "y"))
    ));
    // Another view is not full.
    assert!(accepted(
        &run.send(Some("p:bob"), &bind("own", "/svc/more", "x"))
    ));
    // And an unbind makes room.
    assert!(accepted(
        &run.send(Some("p:alice"), &unbind("own", "/svc/n1"))
    ));
    assert!(accepted(
        &run.send(Some("p:alice"), &bind("own", "/svc/more", "x"))
    ));
}

#[test]
fn the_tree_holds_at_most_3072_names_and_renders_under_4_mib() {
    let mut run = Run::default();
    // Each principal's segment is 64 bytes and each entry as near 1 KiB as
    // a cache target makes it, so the rendering is as large as it gets.
    let principals: Vec<String> = (0..3).map(|p| format!("{p}{}", "w".repeat(63))).collect();
    for principal in &principals {
        for i in 0..MAX_VIEW {
            let path = format!("/svc/{i:0>4}");
            let mut request = json!({"format": 1, "op": "bind", "view": "own", "path": path,
                "target": {"cache": "c", "key": ""}});
            // Fill the key so the entry is exactly 1 KiB.
            let probe = Entry {
                target: Target::Cache {
                    cache: "c".to_owned(),
                    key: String::new(),
                },
                bound_by: principal.clone(),
                request: run.next,
            };
            let base = probe.encode().unwrap().len() + format!("u:{principal}:{path}").len();
            // A control character is six bytes in JSON.
            let fill = (MAX_ENTRY - base) / 6;
            request["target"]["key"] = json!("\u{1}".repeat(fill));
            let out = run.send(Some(principal), &request);
            assert!(accepted(&out), "{principal} {i}");
        }
    }
    assert_eq!(run.tree.len(), MAX_NAMES);
    assert_eq!(
        reason(&run.send(Some(OPERATOR), &bind("root", "/svc/one-more", "x"))),
        Some(Reason::OverLimit)
    );
    let rendering = run.tree.encode().unwrap();
    assert!(
        rendering.len() < 4 << 20,
        "a full tree renders in {} bytes",
        rendering.len()
    );
}

#[test]
fn every_request_gets_exactly_one_decision_keyed_by_its_offset() {
    let mut run = Run::default();
    let payloads: Vec<Vec<u8>> = vec![
        b"".to_vec(),
        vec![0xff; 10],
        vec![b'{'; MAX_REQUEST * 2],
        serde_json::to_vec(&bind("root", "/svc/a", "a")).unwrap(),
        serde_json::to_vec(&unbind("root", "/svc/a")).unwrap(),
    ];
    for (i, payload) in payloads.iter().enumerate() {
        for publisher in [None, Some(OPERATOR)] {
            let offset = run.next;
            let out = run.raw(publisher, payload);
            let decisions: Vec<_> = out.iter().filter(|e| e.name == DECISION).collect();
            assert_eq!(decisions.len(), 1, "{i}");
            assert_eq!(decisions[0].key, offset.to_string().into_bytes());
            assert_eq!(decision(&out).request, offset);
            assert_eq!(
                out.iter().filter(|e| e.name == ENTRY).count(),
                usize::from(accepted(&out))
            );
        }
    }
}

/// Requests from several principals that bind, rebind, unbind and fail.
fn history() -> Vec<(Option<&'static str>, Vec<u8>)> {
    let principals = [Some(OPERATOR), Some("p:alice"), Some("bob"), None];
    let mut out = Vec::new();
    for i in 0..400u32 {
        let publisher = principals[(i % 4) as usize];
        let n = i % 23;
        let request = match i % 7 {
            0 | 3 => bind("root", &format!("/svc/s{n}"), &format!("r{i}")),
            1 | 4 => bind("own", &format!("/svc/s{n}"), &format!("o{i}")),
            2 => unbind("root", &format!("/svc/s{n}")),
            5 => unbind("own", &format!("/svc/s{n}")),
            _ => bind("own", "/u/p_3aalice/today", &format!("t{i}")),
        };
        out.push((publisher, serde_json::to_vec(&request).unwrap()));
    }
    out
}

#[test]
fn the_same_requests_give_the_same_decisions_and_tree() {
    let run = |requests: &[(Option<&str>, Vec<u8>)]| {
        let mut run = Run::default();
        for (publisher, payload) in requests {
            run.raw(*publisher, payload);
        }
        (run.outputs, run.tree)
    };
    let requests = history();
    let first = run(&requests);
    assert_eq!(first, run(&requests));
    let accepted = first.0.iter().filter(|o| o.len() == 2).count();
    assert!(accepted > 50 && accepted < 350, "{accepted} accepted");
}

#[test]
fn the_entries_folded_by_key_are_the_rendering() {
    let mut run = Run::default();
    let requests = history();
    let mut folded: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    for (at, (publisher, payload)) in requests.iter().enumerate() {
        for e in run.raw(*publisher, payload) {
            if e.name != ENTRY {
                continue;
            }
            let key = String::from_utf8(e.key).unwrap();
            if e.payload.is_empty() {
                folded.remove(&key);
            } else {
                folded.insert(key, serde_json::from_slice(&e.payload).unwrap());
            }
        }
        // N6 after every request.
        let rendering: serde_json::Value =
            serde_json::from_slice(&run.tree.encode().unwrap()).unwrap();
        assert_eq!(
            rendering["entries"],
            serde_json::to_value(&folded).unwrap(),
            "{at}"
        );
    }
    let rendering: Rendering = serde_json::from_slice(&run.tree.encode().unwrap()).unwrap();
    assert!(!rendering.entries.is_empty());
}

#[test]
fn no_built_in_path_is_ever_in_the_tree() {
    let mut run = Run::default();
    for (publisher, payload) in history() {
        run.raw(publisher, &payload);
    }
    let rendering: Rendering = serde_json::from_slice(&run.tree.encode().unwrap()).unwrap();
    for key in rendering.entries.keys() {
        let path = key.rsplit_once(':').unwrap().1;
        let top = path.split('/').nth(1).unwrap();
        assert!(!BUILT_IN.contains(&top), "{key}");
    }
}

#[test]
fn a_request_wrong_in_several_ways_gets_the_first_reason() {
    let mut run = Run::default();
    let mut first = |publisher: Option<&str>, payload: Vec<u8>, want: Reason| {
        assert_eq!(reason(&run.raw(publisher, &payload)), Some(want));
    };
    let json = |v: serde_json::Value| serde_json::to_vec(&v).unwrap();
    let long = "p".repeat(65);
    first(None, b"[]".to_vec(), Reason::Unreadable);
    first(
        None,
        json(bind("root", "/proc/x", "sys.x")),
        Reason::NoRequester,
    );
    first(
        Some(&long),
        json(bind("own", "/proc/x", "sys.x")),
        Reason::BadPath,
    );
    first(
        Some("bob"),
        json(bind("own", "/u/_61/x", "x")),
        Reason::BadPath,
    );
    first(
        Some("bob"),
        json(bind("root", "/proc/x", "sys.x")),
        Reason::BuiltIn,
    );
    first(
        Some("bob"),
        json(bind("root", "/u/p_3aalice/x", "sys.x")),
        Reason::NotYours,
    );
    first(
        Some("bob"),
        json(bind("root", "/svc/x", "sys.x")),
        Reason::NotOperator,
    );
    first(
        Some("bob"),
        json(
            json!({"format": 1, "op": "unbind", "view": "own", "path": "/svc/x", "target": {"stream": "x"}}),
        ),
        Reason::BadTarget,
    );
}
