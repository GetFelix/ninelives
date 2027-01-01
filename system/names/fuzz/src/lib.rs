//! What must hold of `nl-names`'s principal encoding and request parsing for
//! any bytes, besides terminating without panicking (docs/components/names.md,
//! "Test plan"). Each fuzz target gives its bytes to one of these.

#![deny(unsafe_code)]

use nl_names::{
    BUILT_IN, DECISION, Decision, ENTRY, MAX_ENTRY, MAX_REQUEST, Outcome, Policy, ROOT_VIEW,
    Reason, Tree, check_dir, check_name, decide, entry_key, own_view, principal_of, segment_of,
    split_key,
};

/// Principal segment encoding/decoding, key splitting and path checks (N3,
/// key rule).
pub fn principal(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        check_principal_text(text);
    }
    let lossy = String::from_utf8_lossy(data);
    check_principal_text(&lossy);
}

fn check_principal_text(text: &str) {
    // 1. Forward encoding -> reverse decoding must be strictly round-trip (N3).
    match segment_of(text) {
        Some(seg) => {
            assert!((1..=64).contains(&seg.len()), "segment length: {seg:?}");
            assert_ne!(seg, ".");
            assert_ne!(seg, "..");
            assert!(!seg.contains(':'), "segment contains ':' : {seg:?}");
            assert_eq!(principal_of(&seg).as_deref(), Some(text));
            let view = own_view(text).expect("segment_of returned Some");
            assert_eq!(view, format!("u:{seg}"));
            let key = entry_key(&view, "/svc/orders");
            assert_eq!(split_key(&key), Some((view.as_str(), "/svc/orders")));
        }
        None => {
            assert!(own_view(text).is_none());
        }
    }

    // 2. Arbitrary segment decoding must only accept canonical encodings (N3:
    //    no two segments may name the same principal).
    if let Some(decoded) = principal_of(text) {
        assert_eq!(segment_of(&decoded).as_deref(), Some(text));
    }

    // 3. Key splitting must round-trip and guarantee valid view + valid name.
    if let Some((view, path)) = split_key(text) {
        assert_eq!(entry_key(view, path), text);
        assert!(
            check_name(path).is_ok(),
            "invalid path from split_key: {path:?}"
        );
        if view != ROOT_VIEW {
            let seg = view
                .strip_prefix("u:")
                .expect("non-root view must start with u:");
            assert!(principal_of(seg).is_some(), "invalid view segment: {seg:?}");
        }
    }

    // 4. Path & directory checks must never panic and must agree.
    if check_name(text).is_ok() {
        assert!(check_dir(&format!("{text}/")).is_ok());
    }
    let _ = check_dir(text);
}

/// Request parsing, policy checks, decision shape and tree folding (N1 to N8).
pub fn request(data: &[u8]) {
    let policy = Policy {
        operators: &["p:operator"],
    };

    // Exercise with both an empty tree and a pre-seeded tree (to hit rebind,
    // unbind, not_bound and shadowing paths).
    let mut seeded = Tree::default();
    let _ = decide(
        &policy,
        &mut seeded,
        0,
        Some("p:operator"),
        br#"{"format":1,"op":"bind","view":"root","path":"/svc/orders","target":{"stream":"orders"}}"#,
    );
    let _ = decide(
        &policy,
        &mut seeded,
        1,
        Some("p:alice"),
        br#"{"format":1,"op":"bind","view":"own","path":"/svc/orders","target":{"stream":"my-orders"}}"#,
    );

    // Split optional publisher prefix if the input contains a NUL byte, so the
    // fuzzer can also drive arbitrary publisher strings alongside payloads.
    let (extra_pub, split_payload) = match data.iter().position(|&b| b == 0) {
        Some(at) => (std::str::from_utf8(&data[..at]).ok(), &data[at + 1..]),
        None => (None, data),
    };

    for base in [Tree::default(), seeded] {
        for (offset, publisher, payload) in [
            (10, None, data),
            (11, Some(""), data),
            (12, Some("p:operator"), data),
            (13, Some("p:alice"), data),
            (14, extra_pub, split_payload),
        ] {
            let mut tree = base.clone();
            let mut shadow = base.clone();
            let emitted = decide(&policy, &mut tree, offset, publisher, payload);

            // N5: every request gets one decision first, and at most one entry.
            assert!(
                matches!(emitted.len(), 1 | 2),
                "unexpected output count: {}",
                emitted.len()
            );
            assert_eq!(emitted[0].name, DECISION);
            assert_eq!(emitted[0].key, offset.to_string().into_bytes());

            let decision: Decision =
                serde_json::from_slice(&emitted[0].payload).expect("decision must decode as JSON");
            assert_eq!(decision.format, 1);
            assert_eq!(decision.request, offset);
            assert_eq!(
                decision.requester.as_deref(),
                publisher.filter(|p| !p.is_empty())
            );

            // N8: oversized requests are always rejected as unreadable.
            if payload.len() > MAX_REQUEST {
                assert!(matches!(
                    decision.outcome,
                    Outcome::Rejected {
                        reason: Reason::Unreadable,
                        ..
                    }
                ));
            }

            match decision.outcome {
                Outcome::Accepted => {
                    assert_eq!(emitted.len(), 2, "accepted request must emit an entry");
                    let entry_out = &emitted[1];
                    assert_eq!(entry_out.name, ENTRY);
                    let key =
                        std::str::from_utf8(&entry_out.key).expect("entry key must be valid UTF-8");
                    let (view, path) = split_key(key).expect("entry key must split cleanly");

                    // N1: no built-in top-level segment is ever bound.
                    let top = path.trim_start_matches('/').split('/').next().unwrap_or("");
                    assert!(!BUILT_IN.contains(&top), "built-in path accepted: {path:?}");

                    let who = publisher
                        .filter(|p| !p.is_empty())
                        .expect("accepted request must have a non-empty publisher");

                    // N2: root view changes only for operators.
                    if view == ROOT_VIEW {
                        assert!(policy.is_operator(who), "non-operator changed root view");
                    }

                    // N3: /u/<p>/... changes only in p's own view by p.
                    if let Some(rest) = path.strip_prefix("/u/") {
                        let owner = rest.split('/').next().unwrap_or("");
                        assert_eq!(segment_of(who).as_deref(), Some(owner));
                        assert_eq!(own_view(who).as_deref(), Some(view));
                    }

                    // N8: entry key + payload bounded by MAX_ENTRY.
                    if !entry_out.payload.is_empty() {
                        assert!(
                            entry_out.key.len() + entry_out.payload.len() <= MAX_ENTRY,
                            "entry exceeded MAX_ENTRY"
                        );
                    }

                    // N6: folding the entry output gives the exact updated tree.
                    shadow
                        .apply(key, &entry_out.payload)
                        .expect("emitted entry must fold into tree");
                    assert_eq!(shadow, tree);
                }
                Outcome::Rejected { .. } => {
                    assert_eq!(emitted.len(), 1, "rejected request must emit decision only");
                    assert_eq!(tree, base, "rejected request must not mutate tree");
                }
            }
        }
    }

    // Snapshot / rendering decoding must never panic and must round-trip.
    if let Ok(decoded) = Tree::decode(data) {
        let reencoded = decoded.encode().expect("decoded tree must re-encode");
        assert_eq!(
            Tree::decode(&reencoded).expect("re-encoded tree must decode"),
            decoded
        );
    }
}

#[cfg(test)]
mod tests;
