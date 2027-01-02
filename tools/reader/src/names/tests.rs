//! Reading the tree against an in-memory log holding what felixd and the
//! `names` program write: snapshot records, their renderings, and keyed
//! outputs (names.md, "Test plan": resolution order, shadowing, the fold).

#![allow(clippy::arithmetic_side_effects)]

use felixd_core::snapshot::SnapshotHeader;

use crate::testing::names::{
    OUT, SNAP, entry, entry_out, put_change, put_snapshot, running, tree_of,
};
use crate::testing::{MemLog, run};

use super::*;

const ALICE: &str = "u:p_3aalice";

fn read_ok(log: &MemLog) -> Read {
    match run(read(log)).unwrap() {
        Names::Read(read) => read,
        Names::NotRunning => panic!("names runs"),
    }
}

fn again_ok(log: &MemLog, before: Read) -> Read {
    match run(again(log, before)).unwrap() {
        Names::Read(read) => read,
        Names::NotRunning => panic!("names runs"),
    }
}

fn streams(tree: &Tree) -> Vec<(String, String)> {
    tree.entries()
        .map(|(key, e)| match &e.target {
            Target::Stream { stream } => (key.to_owned(), stream.clone()),
            other => panic!("{other:?}"),
        })
        .collect()
}

fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(k, s)| ((*k).to_owned(), (*s).to_owned()))
        .collect()
}

#[test]
fn no_names_workload_means_the_name_service_is_not_running() {
    let log = MemLog::default();
    assert_eq!(run(read(&log)).unwrap(), Names::NotRunning);
}

#[test]
fn with_no_snapshot_every_entry_output_is_folded_from_the_start() {
    let mut log = running();
    let mut at = 0;
    at = put_change(&mut log, at, 0, "root:/svc/a", Some("a"));
    at = put_change(&mut log, at, 1, "root:/svc/b", Some("b"));
    at = put_change(&mut log, at, 2, "root:/svc/a", None);
    put_change(&mut log, at, 3, "u:p_3aalice:/svc/b", Some("mine"));
    let read = read_ok(&log);
    assert_eq!(
        streams(&read.tree),
        pairs(&[("root:/svc/b", "b"), ("u:p_3aalice:/svc/b", "mine")])
    );
    assert_eq!(read.snapshot, None);
    assert_eq!(read.unrendered, Some(Unrendered::NoSnapshot));
    assert_eq!((read.folded, read.through), (4, 8));
}

#[test]
fn the_rendering_and_the_outputs_after_it_make_the_tree() {
    // Requests 0 to 2 are in the snapshot; 3 to 5 come after, one of them an
    // unbind of a name the snapshot holds.
    let mut log = running();
    let mut at = 0;
    at = put_change(&mut log, at, 0, "root:/svc/a", Some("a"));
    at = put_change(&mut log, at, 1, "root:/svc/b", Some("b"));
    at = put_change(&mut log, at, 2, "root:/svc/c", Some("c"));
    let snapshot = tree_of(&[
        ("root:/svc/a", "a"),
        ("root:/svc/b", "b"),
        ("root:/svc/c", "c"),
    ]);
    put_snapshot(&mut log, 0, 2, at, &snapshot, true);
    at = put_change(&mut log, at, 3, "root:/svc/b", None);
    at = put_change(&mut log, at, 4, "root:/svc/d", Some("d"));
    put_change(&mut log, at, 5, "root:/svc/a", Some("a2"));
    let read = read_ok(&log);
    assert_eq!(
        streams(&read.tree),
        pairs(&[
            ("root:/svc/a", "a2"),
            ("root:/svc/c", "c"),
            ("root:/svc/d", "d"),
        ])
    );
    assert_eq!(read.snapshot, Some((0, 2)));
    assert_eq!((read.folded, read.through), (3, 12));
}

#[test]
fn the_rendering_is_trusted_over_the_outputs_it_holds() {
    // The outputs before the snapshot's output tail are not read again: a
    // rendering that differs from them wins, as it is the program's state.
    let mut log = running();
    let at = put_change(&mut log, 0, 0, "root:/svc/a", Some("a"));
    put_snapshot(&mut log, 0, 0, at, &tree_of(&[("root:/svc/a", "z")]), true);
    let read = read_ok(&log);
    assert_eq!(streams(&read.tree), pairs(&[("root:/svc/a", "z")]));
    assert_eq!(read.folded, 0);
}

#[test]
fn an_output_of_a_request_the_snapshot_holds_is_passed_over() {
    // An owner may write a step's outputs again past the tail a snapshot
    // recorded; those of requests the rendering holds change nothing.
    let mut log = running();
    put_snapshot(&mut log, 0, 4, 0, &tree_of(&[("root:/svc/a", "a")]), true);
    log.put(OUT, 0, entry_out(4, "root:/svc/a", b""));
    log.put(
        OUT,
        1,
        entry_out(
            5,
            "root:/svc/e",
            &entry("e", "p:operator", 5).encode().unwrap(),
        ),
    );
    let read = read_ok(&log);
    assert_eq!(
        streams(&read.tree),
        pairs(&[("root:/svc/a", "a"), ("root:/svc/e", "e")])
    );
    assert_eq!(read.folded, 1);
}

#[test]
fn a_snapshot_with_no_rendering_means_folding_from_the_start() {
    let mut log = running();
    let mut at = 0;
    at = put_change(&mut log, at, 0, "root:/svc/a", Some("a"));
    // An older snapshot has a rendering, the latest does not: the latest
    // decides, as names.md says, and the outputs are folded from 0.
    put_snapshot(
        &mut log,
        0,
        0,
        at,
        &tree_of(&[("root:/svc/a", "old")]),
        true,
    );
    at = put_change(&mut log, at, 1, "root:/svc/b", Some("b"));
    put_snapshot(&mut log, 2, 1, at, &Tree::default(), false);
    let read = read_ok(&log);
    assert_eq!(
        streams(&read.tree),
        pairs(&[("root:/svc/a", "a"), ("root:/svc/b", "b")])
    );
    assert_eq!(read.snapshot, None);
    assert_eq!(read.unrendered, Some(Unrendered::NoRendering(2)));
    assert_eq!(read.folded, 2);
}

#[test]
fn reading_again_folds_only_what_came_since() {
    let mut log = running();
    let mut at = put_change(&mut log, 0, 0, "root:/svc/a", Some("a"));
    put_snapshot(&mut log, 0, 0, at, &tree_of(&[("root:/svc/a", "a")]), true);
    at = put_change(&mut log, at, 1, "root:/svc/b", Some("b"));
    let one = read_ok(&log);
    // Nothing new: the same answer, and the snapshot is not read again.
    log.floors.insert(SNAP.to_owned(), 2);
    let before = log.reads.get();
    assert_eq!(again_ok(&log, one.clone()), one);
    assert_eq!(log.reads.get(), before);
    // A bind and an unbind later, the same tree as a first read gives.
    at = put_change(&mut log, at, 2, "root:/svc/a", None);
    put_change(&mut log, at, 3, "root:/svc/c", Some("c"));
    let two = again_ok(&log, one);
    assert_eq!(
        streams(&two.tree),
        pairs(&[("root:/svc/b", "b"), ("root:/svc/c", "c")])
    );
    assert_eq!((two.folded, two.through), (3, 8));
    log.floors.clear();
    assert_eq!(two, read_ok(&log));
}

#[test]
fn reading_again_starts_anew_when_it_has_to() {
    let mut log = running();
    let mut at = put_change(&mut log, 0, 0, "root:/svc/a", Some("a"));
    let one = read_ok(&log);
    // What came since is trimmed, and a newer snapshot holds it.
    at = put_change(&mut log, at, 1, "root:/svc/b", Some("b"));
    at = put_change(&mut log, at, 2, "root:/svc/c", Some("c"));
    let tree = tree_of(&[
        ("root:/svc/a", "a"),
        ("root:/svc/b", "b"),
        ("root:/svc/c", "c"),
    ]);
    put_snapshot(&mut log, 0, 2, at, &tree, true);
    log.floors.insert(OUT.to_owned(), 4);
    let two = again_ok(&log, one.clone());
    assert_eq!(two.tree, tree);
    assert_eq!(two.snapshot, Some((0, 2)));
    // The stream ends before where it was read to: it is another stream.
    let mut other = running();
    put_change(&mut other, 0, 0, "root:/svc/z", Some("z"));
    assert_eq!(
        streams(&again_ok(&other, two).tree),
        pairs(&[("root:/svc/z", "z")])
    );
    // The name service was taken away.
    log.cache.clear();
    assert_eq!(run(again(&log, one)).unwrap(), Names::NotRunning);
}

#[test]
fn a_refusal_is_told_from_a_record_that_does_not_decode() {
    let mut log = running();
    log.streams.remove(OUT);
    assert_eq!(
        run(read(&log)).unwrap_err(),
        Unread::Read {
            what: OUT.to_owned(),
            error: ReadError::Unassigned,
        }
    );
    log.put(OUT, 0, b"not a record".to_vec());
    assert!(matches!(run(read(&log)), Err(Unread::Records(_))));
}

#[test]
fn a_stamp_after_the_rendering_is_passed_over() {
    let mut log = running();
    let at = put_change(&mut log, 0, 0, "root:/svc/a", Some("a"));
    put_snapshot(&mut log, 0, 0, at, &tree_of(&[("root:/svc/a", "a")]), true);
    log.put(SNAP, 2, snapshot::encode_stamp(1, 0, 1));
    let read = read_ok(&log);
    assert_eq!(streams(&read.tree), pairs(&[("root:/svc/a", "a")]));
    assert_eq!((read.unrendered, read.folded), (None, 0));
}

#[test]
fn a_rendering_of_another_input_or_writer_is_not_the_snapshots() {
    let mut log = running();
    let at = put_change(&mut log, 0, 0, "root:/svc/a", Some("a"));
    let header = SnapshotHeader {
        input_offset: 0,
        output_tail: at,
        outstanding: 0,
        alarm: None,
    };
    let bytes = tree_of(&[("root:/svc/a", "wrong")]).encode().unwrap();
    log.put(SNAP, 0, snapshot::encode(header, 1, &bytes));
    let text = String::from_utf8(bytes).unwrap();
    log.put(SNAP, 1, snapshot::encode_rendering(2, 0, &text));
    let read = read_ok(&log);
    assert_eq!(read.unrendered, Some(Unrendered::NoRendering(0)));
    assert_eq!(streams(&read.tree), pairs(&[("root:/svc/a", "a")]));
}

#[test]
fn the_latest_snapshot_is_found_reading_back_over_many_records() {
    let mut log = running();
    let mut at = 0;
    for n in 0..40 {
        at = put_change(&mut log, at, n, &format!("root:/svc/n{n}"), Some("s"));
    }
    // A snapshot of every request, each with its rendering: 80 records, so
    // the search reads back over several pages.
    let mut tree = Tree::default();
    let mut tail = 0;
    for n in 0..40u64 {
        let payload = entry("s", "p:operator", n).encode().unwrap();
        tree.apply(&format!("root:/svc/n{n}"), &payload).unwrap();
        tail += 2;
        put_snapshot(&mut log, n * 2, n, tail, &tree, true);
    }
    let read = read_ok(&log);
    assert_eq!(read.snapshot, Some((78, 39)));
    assert_eq!(read.folded, 0);
    assert_eq!(read.tree.len(), 40);
}

#[test]
fn trimmed_snapshots_are_passed_over_and_trimmed_outputs_with_no_rendering_refused() {
    let mut log = running();
    let at = put_change(&mut log, 0, 0, "root:/svc/a", Some("a"));
    put_snapshot(&mut log, 0, 0, at, &tree_of(&[("root:/svc/a", "a")]), true);
    // Everything below 2 on the snapshot stream is gone: no snapshot is
    // left, so the outputs are folded from the start.
    log.floors.insert(SNAP.to_owned(), 2);
    let read = read_ok(&log);
    assert_eq!(read.unrendered, Some(Unrendered::NoSnapshot));
    assert_eq!(read.tree.len(), 1);
    // And with the outputs trimmed too, the tree cannot be read.
    log.floors.insert(OUT.to_owned(), 1);
    let error = format!("{:#}", run(super::read(&log)).unwrap_err());
    assert!(
        error.contains("no longer holds records below offset 1"),
        "{error}"
    );
}

#[test]
fn an_entry_with_a_key_that_is_no_key_of_the_tree_is_refused() {
    let mut log = running();
    log.put(OUT, 0, entry_out(0, "svc/a", b""));
    let error = format!("{:#}", run(read(&log)).unwrap_err());
    assert!(error.contains("wl.names.out:0"), "{error}");
}

#[test]
fn claims_and_other_records_on_the_output_stream_are_not_entries() {
    let mut log = running();
    log.put(OUT, 0, crate::testing::claim(1, None, "node-1"));
    put_change(&mut log, 1, 0, "root:/svc/a", Some("a"));
    let read = read_ok(&log);
    assert_eq!(read.tree.len(), 1);
    assert_eq!(read.folded, 1);
}

#[test]
fn the_own_view_is_read_first_and_shadows_the_root() {
    let tree = tree_of(&[
        ("root:/svc/a", "root-a"),
        ("root:/svc/b", "root-b"),
        ("u:p_3aalice:/svc/a", "alice-a"),
        ("u:p_3abob:/svc/b", "bob-b"),
    ]);
    let a = resolve(&tree, Some(ALICE), "/svc/a").unwrap();
    assert_eq!((a.seen, a.shadows_root), (Seen::Own, true));
    assert_eq!(a.entry.target, entry("alice-a", "", 0).target);
    // bob's view is not alice's.
    let b = resolve(&tree, Some(ALICE), "/svc/b").unwrap();
    assert_eq!((b.seen, b.shadows_root), (Seen::Root, false));
    assert_eq!(b.entry.target, entry("root-b", "", 0).target);
    // With no view of its own, the root view alone.
    let a = resolve(&tree, None, "/svc/a").unwrap();
    assert_eq!(a.seen, Seen::Root);
    assert_eq!(resolve(&tree, Some(ALICE), "/svc/c"), None);
    assert_eq!(resolve(&tree, Some(ALICE), "/svc"), None);
}

#[test]
fn what_a_principal_sees_is_what_its_paths_resolve_to() {
    let tree = tree_of(&[
        ("root:/svc/a", "root-a"),
        ("root:/svc/b", "root-b"),
        ("root:/vm/x", "never"),
        ("u:p_3aalice:/svc/a", "alice-a"),
        ("u:p_3aalice:/u/p_3aalice/today", "today"),
        ("u:p_3abob:/svc/c", "bob-c"),
    ]);
    let paths = |own| seen(&tree, own).into_keys().collect::<Vec<_>>();
    assert_eq!(
        paths(Some(ALICE)),
        ["/svc/a", "/svc/b", "/u/p_3aalice/today"]
    );
    assert_eq!(paths(None), ["/svc/a", "/svc/b"]);
    for (path, bound) in seen(&tree, Some(ALICE)) {
        assert_eq!(resolve(&tree, Some(ALICE), &path), Some(bound));
    }
}

fn names(items: &[Item]) -> Vec<String> {
    items
        .iter()
        .map(|item| match item {
            Item::Name { name, bound } => format!("{name}={}", bound.seen.word()),
            Item::Dir { name } => format!("{name}/"),
            Item::BuiltIn { name } => format!("{name}/ built-in"),
            Item::Computed { name } => format!("{name}/ computed"),
        })
        .collect()
}

#[test]
fn the_root_directory_has_the_built_ins_and_the_tops_of_both_views() {
    let tree = tree_of(&[
        ("root:/svc/a", "a"),
        ("root:/tmp", "t"),
        ("u:p_3aalice:/u/p_3aalice/today", "today"),
        ("u:p_3abob:/zzz/b", "b"),
    ]);
    assert_eq!(
        names(&list(&tree, Some(ALICE), "/")),
        [
            "app/ computed",
            "lib/ computed",
            "net/ computed",
            "node/ computed",
            "proc/ built-in",
            "stream/ built-in",
            "svc/",
            "sys/ built-in",
            "tmp=root",
            "u/",
            "vm/ computed",
            "vol/ computed",
            "web/ computed",
        ]
    );
    // No tree at all: the built-ins alone.
    assert_eq!(list(&Tree::default(), None, "/").len(), 10);
}

#[test]
fn a_nested_directory_lists_names_and_directories_one_level_down() {
    let tree = tree_of(&[
        ("root:/svc/a", "a"),
        ("root:/svc/b", "b"),
        ("root:/svc/b/x", "bx"),
        ("root:/svc/deep/er/y", "y"),
        ("u:p_3aalice:/svc/b", "mine"),
        ("u:p_3aalice:/svc/c", "c"),
        ("u:p_3abob:/svc/d", "d"),
        ("root:/svcs/e", "e"),
    ]);
    let items = list(&tree, Some(ALICE), "/svc/");
    assert_eq!(names(&items), ["a=root", "b=own", "b/", "c=own", "deep/"]);
    let Some(Item::Name { bound, .. }) = items.get(1) else {
        panic!("{items:?}");
    };
    assert!(bound.shadows_root);
    assert_eq!(names(&list(&tree, Some(ALICE), "/svc/deep/")), ["er/"]);
    assert_eq!(
        names(&list(&tree, None, "/svc/")),
        ["a=root", "b=root", "b/", "deep/"]
    );
    assert!(list(&tree, Some(ALICE), "/nothing/").is_empty());
}

#[test]
fn a_name_under_a_built_in_is_never_listed_at_the_root() {
    // The program refuses such a bind (N1); fx does not list one either.
    let tree = tree_of(&[("root:/proc/x", "x"), ("root:/vm/y", "y")]);
    assert_eq!(list(&tree, None, "/").len(), 10);
}

#[test]
fn the_principal_is_the_tokens_sub() {
    use base64::Engine;
    let encode = |json: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json);
    let token = |claims: &str| format!("{}.{}.sig", encode(r#"{"alg":"EdDSA"}"#), encode(claims));
    assert_eq!(
        principal(&token(r#"{"sub":"p:alice","exp":1}"#)).as_deref(),
        Some("p:alice")
    );
    assert_eq!(
        principal(&format!("{}\n", token(r#"{"sub":"abc"}"#))).as_deref(),
        Some("abc")
    );
    for bad in [
        token(r#"{"exp":1}"#),
        token(r#"{"sub":""}"#),
        token(r#"{"sub":7}"#),
        "opaque".to_owned(),
        "a.b".to_owned(),
        "a.!!.c".to_owned(),
        format!("{}.x", token(r#"{"sub":"p"}"#)),
    ] {
        assert_eq!(principal(&bad), None, "{bad}");
    }
}
