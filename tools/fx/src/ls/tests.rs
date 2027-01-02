//! `fx ls` against an in-memory log: built-ins with no read, directories and
//! names in the principal's view and the root view, no name service, and the
//! output for people and for programs.

use ninelives_reader::testing::{MemLog, run};

use super::*;
use ninelives_reader::testing::names::{put_change, put_snapshot, running, tree_of};

fn alice() -> Viewer {
    Viewer::of(Some("p:alice".to_owned()))
}

/// A log holding a snapshot of requests 0 to 1 and three changes after it,
/// the last an unbind of a name the snapshot holds.
fn served() -> MemLog {
    let mut log = running();
    let mut at = 0;
    at = put_change(&mut log, at, 0, "root:/svc/orders", Some("orders"));
    at = put_change(&mut log, at, 1, "root:/svc/old", Some("old"));
    let snapshot = tree_of(&[("root:/svc/orders", "orders"), ("root:/svc/old", "old")]);
    put_snapshot(&mut log, 0, 1, at, &snapshot, true);
    at = put_change(&mut log, at, 2, "u:p_3aalice:/svc/orders", Some("mine"));
    at = put_change(&mut log, at, 3, "root:/svc/billing/eur", Some("eur"));
    put_change(&mut log, at, 4, "root:/svc/old", None);
    log
}

fn ls_of(log: &MemLog, viewer: Viewer, path: &str) -> Result<Listing, String> {
    let ask = parse(path).unwrap();
    run(ls(log, viewer, &ask))
}

#[test]
fn paths_are_parsed_by_their_top_segment() {
    assert_eq!(parse("/"), Ok(Ask::Dir("/".to_owned())));
    assert_eq!(parse("/svc/"), Ok(Ask::Dir("/svc/".to_owned())));
    assert_eq!(
        parse("/svc/orders"),
        Ok(Ask::Path("/svc/orders".to_owned()))
    );
    assert_eq!(parse("/proc"), Ok(Ask::BuiltInDir("proc".to_owned())));
    assert_eq!(parse("/sys/"), Ok(Ask::BuiltInDir("sys".to_owned())));
    assert_eq!(parse("/vm/web-1"), Ok(Ask::Computed("vm".to_owned())));
    assert_eq!(parse("/lib"), Ok(Ask::Computed("lib".to_owned())));
    // fx's own paths keep fx's rules, such as upper case in a stream name.
    let Ok(Ask::Stream(_, stream)) = parse("/stream/Orders.v2") else {
        panic!("a stream path");
    };
    assert_eq!(stream.name, "Orders.v2");
    let Ok(Ask::Stream(_, stream)) = parse("/proc/stats") else {
        panic!("a workload path");
    };
    assert_eq!(stream.name, "wl.stats.out");
    for bad in [
        "",
        "svc",
        "/Svc/a",
        "/svc//a",
        "/proc/Stats",
        "/stream/sys.x",
        "/a/../b",
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn fx_paths_and_computed_paths_need_no_read_and_no_name_service() {
    let log = MemLog::default();
    let listing = ls_of(&log, alice(), "/sys/specs").unwrap();
    assert_eq!(listing.names, None);
    assert_eq!(
        text(&listing),
        "/sys/specs  system stream sys.specs  (fx's own path)\n"
    );
    assert_eq!(log.reads.get(), 0);
    let error = ls_of(&log, alice(), "/vol/v1").unwrap_err();
    assert!(error.contains("not built yet"), "{error}");
    let error = ls_of(&log, alice(), "/proc/").unwrap_err();
    assert!(error.contains("/proc/<id>"), "{error}");
}

#[test]
fn with_no_name_service_the_root_lists_the_built_ins_and_other_paths_say_so() {
    let log = MemLog::default();
    let listing = ls_of(&log, alice(), "/").unwrap();
    assert_eq!(listing.names, Some(Names::NotRunning));
    let shown = text(&listing);
    assert!(shown.contains("\nproc/  fx's own path\n"), "{shown}");
    assert!(shown.contains("\nvm/  computed (#505)\n"), "{shown}");
    assert!(shown.contains("\nnode/  computed (#505)\n"), "{shown}");
    assert!(shown.contains("\nvol/  computed (#505)\n"), "{shown}");
    assert!(shown.contains("\nlib/  computed (#505)\n"), "{shown}");
    assert!(shown.contains("\napp/  computed (#505)\n"), "{shown}");
    assert!(shown.contains("\nnet/  computed (#505)\n"), "{shown}");
    assert!(shown.ends_with("the name service isn't running, so only the built-ins are listed\n"));
    for path in ["/svc/", "/svc/orders"] {
        let error = ls_of(&log, alice(), path).unwrap_err();
        assert!(error.contains("name service isn't running"), "{error}");
    }
}

#[test]
fn a_directory_shows_both_views_with_the_principals_shadowing() {
    let log = served();
    let listing = ls_of(&log, alice(), "/svc/").unwrap();
    assert_eq!(
        text(&listing),
        "/svc/  as p:alice: your view (u:p_3aalice), then the root view\n\
         billing/\n\
         orders  stream mine  (own view, bound by p:operator at sys.names.in@2, over the root view's)\n\
         names: from the rendering of the snapshot at wl.names.snap@0 (requests to 1) and 3 entry \
         outputs after it, to wl.names.out@10\n"
    );
    // Another principal sees the root view's name.
    let bob = Viewer::of(Some("p:bob".to_owned()));
    let shown = text(&ls_of(&log, bob, "/svc/").unwrap());
    assert!(
        shown.contains(
            "\norders  stream orders  (root view, bound by p:operator at sys.names.in@0)\n"
        ),
        "{shown}"
    );
}

#[test]
fn a_path_with_no_slash_is_a_directory_when_names_are_under_it() {
    let log = served();
    let listing = ls_of(&log, alice(), "/svc").unwrap();
    assert_eq!(listing.path, "/svc/");
    assert!(matches!(listing.shown, Shown::Dir(_)));
    let listing = ls_of(&log, alice(), "/svc/billing").unwrap();
    let Shown::Dir(items) = &listing.shown else {
        panic!("{listing:?}");
    };
    assert_eq!(items.len(), 1);
}

#[test]
fn a_name_resolves_in_the_own_view_then_the_root() {
    let log = served();
    let listing = ls_of(&log, alice(), "/svc/orders").unwrap();
    let Shown::Name(bound) = &listing.shown else {
        panic!("{listing:?}");
    };
    assert_eq!(bound.seen, tree::Seen::Own);
    let listing = ls_of(&log, Viewer::of(None), "/svc/orders").unwrap();
    let Shown::Name(bound) = &listing.shown else {
        panic!("{listing:?}");
    };
    assert_eq!(bound.seen, tree::Seen::Root);
    let shown = text(&listing);
    assert!(
        shown.starts_with("/svc/orders  stream orders  (root view, bound by p:operator"),
        "{shown}"
    );
}

#[test]
fn an_unbound_name_or_an_empty_directory_is_not_found() {
    let log = served();
    let error = ls_of(&log, alice(), "/svc/old").unwrap_err();
    assert_eq!(error, "/svc/old is not bound in your view or the root view");
    let error = ls_of(&log, Viewer::of(None), "/svc/old").unwrap_err();
    assert_eq!(error, "/svc/old is not bound in the root view");
    let error = ls_of(&log, alice(), "/tmp/").unwrap_err();
    assert_eq!(error, "no name is bound under /tmp/");
}

#[test]
fn a_principal_with_no_view_of_its_own_reads_the_root_view() {
    let long = Viewer::of(Some("x".repeat(65)));
    assert_eq!(long.view, None);
    let shown = text(&ls_of(&served(), long, "/svc/").unwrap());
    assert!(shown.contains("the root view only, since"), "{shown}");
    assert!(
        shown.contains("orders  stream orders  (root view"),
        "{shown}"
    );
}

#[test]
fn json_lists_each_entry_with_its_view_target_and_path() {
    let log = served();
    let listing = ls_of(&log, alice(), "/svc/").unwrap();
    let value: Value = serde_json::from_str(&json(&listing)).unwrap();
    assert_eq!(
        value,
        json!({
            "path": "/svc/",
            "directory": true,
            "principal": "p:alice",
            "view": "u:p_3aalice",
            "names": {
                "running": true,
                "snapshot": {"offset": 0, "input": 1},
                "unrendered": null,
                "folded": 3,
                "through": 10,
            },
            "entries": [
                {"name": "billing", "path": "/svc/billing/", "kind": "directory"},
                {
                    "name": "orders",
                    "path": "/svc/orders",
                    "kind": "name",
                    "view": "own",
                    "target": {"stream": "mine"},
                    "bound_by": "p:operator",
                    "request": 2,
                    "shadows_root": true,
                },
            ],
            "complete": true,
        })
    );
    let listing = ls_of(&log, alice(), "/proc/stats").unwrap();
    let value: Value = serde_json::from_str(&json(&listing)).unwrap();
    assert_eq!(
        value["entries"],
        json!([{"path": "/proc/stats", "kind": "built-in", "stream": "wl.stats.out", "space": "workload"}])
    );
    assert_eq!(value["names"], Value::Null);
}

#[test]
fn json_at_the_root_with_no_name_service_says_it_is_not_running() {
    let listing = ls_of(&MemLog::default(), alice(), "/").unwrap();
    let value: Value = serde_json::from_str(&json(&listing)).unwrap();
    assert_eq!(value["names"], json!({"running": false}));
    let entries = value["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 10);
    assert_eq!(
        entries[0],
        json!({"name": "app", "path": "/app/", "kind": "computed", "built": true})
    );
    let net = entries.iter().find(|e| e["name"] == "net").unwrap();
    assert_eq!(net["built"], true);
    let vm = entries.iter().find(|e| e["name"] == "vm").unwrap();
    assert_eq!(vm["built"], true);
    let web = entries.iter().find(|e| e["name"] == "web").unwrap();
    assert_eq!(web["built"], true);
}

#[test]
fn bytes_from_the_log_are_escaped_in_text_and_json() {
    let mut log = running();
    let entry = nl_names::Entry {
        target: Target::Cache {
            cache: "prices".to_owned(),
            key: "\u{1b}[31m".to_owned(),
        },
        bound_by: "p:\u{7}evil".to_owned(),
        request: 0,
    };
    log.put(
        "wl.names.out",
        0,
        ninelives_reader::testing::names::entry_out(0, "root:/svc/x", &entry.encode().unwrap()),
    );
    let listing = ls_of(&log, alice(), "/svc/x").unwrap();
    let shown = text(&listing);
    assert!(
        shown.starts_with(
            "/svc/x  cache prices key \\x1b[31m  (root view, bound by p:\\x07evil at sys.names.in@0)\n"
        ),
        "{shown}"
    );
    let shown = json(&listing);
    assert!(shown.bytes().all(|b| (0x20..=0x7e).contains(&b)), "{shown}");
    assert!(shown.contains(r#""key":"\\x1b[31m""#), "{shown}");
}
