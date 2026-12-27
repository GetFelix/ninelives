use std::collections::BTreeMap;

use ninelives_reader::names::{Item, list};
use ninelives_reader::testing::names::{put_change, running, tree_of};
use ninelives_reader::testing::run;

use super::super::{Known, parts, show};
use super::*;

const ME: &str = "u:p_3ame";

const TREE: [(&str, &str); 9] = [
    ("root:/svc/a", "a"),
    ("root:/svc/b", "b"),
    ("root:/svc/b/x", "bx"),
    ("root:/svc/deep/er/y", "y"),
    ("root:/top", "t"),
    ("root:/vm/never", "n"),
    ("u:p_3ame:/svc/b", "mine"),
    ("u:p_3ame:/u/p_3ame/today", "today"),
    ("u:p_3aother:/svc/z", "theirs"),
];

/// A directory as the reader lists it, which is what `fx ls` prints.
fn as_fx(own: Option<&str>, dir: &str) -> Vec<String> {
    list(&tree_of(&TREE), own, dir)
        .into_iter()
        .map(|item| match item {
            Item::Name { name, bound } => {
                format!(
                    "{name} {:?} {}",
                    target(&bound.entry.target),
                    bound.seen.word()
                )
            }
            Item::Dir { name } | Item::BuiltIn { name } | Item::Computed { name } => {
                format!("{name}/")
            }
        })
        .collect()
}

#[test]
fn every_directory_is_as_fx_ls_lists_it() {
    let mut log = running();
    let mut at = 0;
    for (n, (key, stream)) in (0u64..).zip(TREE) {
        at = put_change(&mut log, at, n, key, Some(stream));
    }
    let found = run(names::read(&log)).unwrap();
    for own in [Some(ME), None] {
        let bound = bound(own, &found);
        let known = Known {
            machines: None,
            lost: &[],
            vms: None,
            workloads: None,
            bound: Some(&bound),
        };
        for dir in ["/", "/svc/", "/svc/b/", "/svc/deep/", "/svc/deep/er/"] {
            let shown = show(&parts(dir).unwrap(), &known).unwrap();
            let mine: Vec<String> = shown
                .lines
                .iter()
                .map(|l| match &l.bound {
                    Some(n) => {
                        let view = if n.own { "own" } else { "root" };
                        format!("{} {:?} {view}", l.name, n.target)
                    }
                    None => l.name.clone(),
                })
                .collect();
            assert_eq!(mine, as_fx(own, dir), "{dir} as {own:?}");
        }
    }
}

#[test]
fn no_name_service_is_not_an_empty_one() {
    assert!(!bound(None, &Names::NotRunning).runs);
    let empty = run(names::read(&running())).unwrap();
    assert!(bound(None, &empty).runs);
}

#[test]
fn a_name_from_the_log_is_made_safe_to_show() {
    let hostile = names::Target::Cache {
        cache: "a\u{202e}b".to_string(),
        key: "\u{1b}[2J".to_string(),
    };
    assert_eq!(
        target(&hostile).to_string(),
        "cache a\u{fffd}b key \u{fffd}[2J"
    );
}

#[test]
fn a_vm_says_what_is_wanted_until_its_driver_has_seen_it() {
    let seen = |state: &str| {
        format!(
            r#"{{"format":1,"value":{{"status":{{"state":"{state}"}},"acted_on":4,"epoch":1,"host":"h1"}}}}"#
        )
    };
    let says_of = |desired: &str, observed: Option<String>, silent| {
        let of = Resource {
            desired: desired.as_bytes().to_vec(),
            at: 5,
            observed: observed.map(String::into_bytes),
            silent,
        };
        let resources = BTreeMap::from([("db".to_string(), of)]);
        let all = vms(&Listed {
            resources,
            unnamed: 0,
            ..Listed::default()
        });
        let host = all[0].host.as_deref();
        assert_eq!(
            host.is_some(),
            all[0].says.ends_with(" on h1"),
            "{:?}",
            all[0]
        );
        assert!(host.is_none_or(|h| h == "h1"), "{host:?}");
        (all[0].says.clone(), all[0].dot)
    };
    let says = |desired: &str, observed| says_of(desired, observed, false);
    let said = |s: &str, dot| (s.to_string(), dot);
    let (on, off) = (r#"{"power":"on"}"#, r#"{"power":"off"}"#);
    assert_eq!(says(on, None), said("wanted on, not seen yet", "warn"));
    assert_eq!(says(on, Some(seen("running"))), said("running on h1", "ok"));
    assert_eq!(
        says(on, Some(seen("stopped"))),
        said("stopped on h1", "warn")
    );
    assert_eq!(
        says(off, Some(seen("stopped"))),
        said("stopped on h1", "dim")
    );
    assert_eq!(
        says_of(on, Some(seen("running")), true),
        said("h1 is lost or off, running when last seen", "bad")
    );
    let (why, dot) = says(on, Some("{}".to_string()));
    assert!(
        why.starts_with("not readable: not format 1") && dot == "bad",
        "{why}"
    );
}

#[test]
fn a_vm_whose_name_cannot_be_in_a_path_is_counted() {
    let all = vms(&Listed {
        resources: BTreeMap::new(),
        unnamed: 2,
    });
    let known = Known {
        machines: None,
        lost: &[],
        vms: Some(&all),
        workloads: None,
        bound: None,
    };
    let page = show(&parts("/vm").unwrap(), &known).unwrap();
    assert!(page.lines.is_empty());
    assert!(page.note.unwrap().starts_with("2 more have a name"));
}
