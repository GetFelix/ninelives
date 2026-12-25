use super::*;

fn thing(id: &str, says: &str) -> Thing {
    Thing {
        id: id.to_string(),
        says: says.to_string(),
        dot: "ok",
    }
}

/// What `path` shows of the sample's names, two machines, a VM and a workload.
fn at(path: &str) -> Result<Shown, Nothing> {
    let bound = sample();
    let known = Known {
        machines: Some(&[thing("worker-1", "34%"), thing("Rack 9", "2%")]),
        lost: &[],
        vms: Some(&[thing("build-runner", "running on worker-1")]),
        workloads: Some(&[thing("temp-alerts", "running")]),
        bound: Some(&bound),
    };
    show(&parts(path).unwrap(), &known)
}

fn names(shown: &Shown) -> Vec<&str> {
    shown.lines.iter().map(|l| l.name.as_str()).collect()
}

const NONE: Known = Known {
    machines: None,
    lost: &[],
    vms: None,
    workloads: None,
    bound: None,
};

#[test]
fn a_path_has_parts_and_nothing_else_is_one() {
    assert_eq!(parts("/"), Some(vec![]));
    assert_eq!(parts("/svc/"), parts("/svc"));
    assert_eq!(parts("/svc/a.b_c-1").map(|p| p.len()), Some(2));
    for bad in ["", "svc", "//", "/svc//a", "/Svc", "/a/..", "/a b", "/a?b"] {
        assert_eq!(parts(bad), None, "{bad}");
    }
    // An address can hold what a path cannot.
    assert!(matches!(
        show(&["<b>".to_string()], &NONE),
        Err(Nothing::Absent(_))
    ));
}

#[test]
fn the_root_has_what_is_bound_and_every_kept_directory() {
    let root = at("/").unwrap();
    assert_eq!(
        names(&root),
        [
            "app/", "lib/", "net/", "node/", "plant/", "proc/", "stream/", "svc/", "sys/", "vm/",
            "vol/"
        ]
    );
    assert_eq!(root.note, None);
    // Only what has something at it leads there.
    let leads = |name: &str| root.lines.iter().any(|l| l.name == name && l.to.is_some());
    assert!(leads("node/") && leads("svc/") && !leads("app/"));
}

#[test]
fn a_directory_of_names_says_what_each_is_bound_to() {
    let dir = at("/plant/temperature").unwrap();
    assert_eq!(dir.path, "/plant/temperature/");
    assert_eq!(dir.fx.as_deref(), Some("fx ls /plant/temperature/"));
    let said: Vec<&str> = dir.lines.iter().map(|l| l.says.as_str()).collect();
    assert_eq!(
        said,
        [
            "stream alerts.trial",
            "cache latest key boiler-2",
            "stream sensors.temp"
        ]
    );
    let trial = dir.lines[0].bound.as_ref().unwrap();
    assert!(trial.own && trial.hides_root);
    assert_eq!(names(&at("/plant").unwrap()), ["line-4/", "temperature/"]);
}

#[test]
fn a_name_shows_what_it_is_bound_to_and_can_be_a_directory_too() {
    let name = at("/svc/orders").unwrap();
    assert_eq!(name.path, "/svc/orders");
    assert_eq!(name.fx.as_deref(), Some("fx cat /svc/orders"));
    assert_eq!(
        name.bound.unwrap().target.to_string(),
        "workload orders-fold"
    );

    let mut bound = sample();
    let mut both = bound.names[0].clone();
    both.path = "/svc".to_string();
    bound.names.push(both);
    let known = Known {
        bound: Some(&bound),
        ..NONE
    };
    let svc = show(&parts("/svc").unwrap(), &known).unwrap();
    assert!(svc.bound.is_some());
    assert_eq!(names(&svc), ["billing", "orders"]);
}

#[test]
fn felixds_things_are_listed_and_have_their_own_directories() {
    let machines = at("/node").unwrap();
    assert_eq!(names(&machines), ["worker-1/"]);
    // What cannot be in a path is counted, not dropped without a word.
    assert!(machines.note.unwrap().starts_with("1 more"));
    assert_eq!(names(&at("/node/worker-1").unwrap()), ["state", "log"]);
    let state = at("/node/worker-1/state").unwrap();
    assert_eq!(
        (state.path.as_str(), state.lines.len()),
        ("/node/worker-1/state", 1)
    );
    let vm = at("/vm/build-runner").unwrap();
    assert_eq!(names(&vm), ["state", "spec", "log"]);
    assert!(vm.lines[0].says.contains("vm-qemu.vm.build-runner"));
    let workload = at("/proc/temp-alerts").unwrap();
    assert_eq!(
        workload.lines[0].to,
        Some(To::Workload("temp-alerts".to_string()))
    );
}

#[test]
fn what_is_not_there_is_not_shown_as_empty() {
    for path in [
        "/svc/none",
        "/node/worker-9",
        "/node/worker-1/spec",
        "/node/worker-1/log/x",
        "/proc/none",
        "/app",
        "/app/x",
    ] {
        assert!(matches!(at(path), Err(Nothing::Absent(_))), "{path}");
    }
    for (path, what) in [
        ("/svc", "names"),
        ("/node", "machines"),
        ("/vm/x", "virtual machines"),
        ("/proc", "workloads"),
    ] {
        let found = show(&parts(path).unwrap(), &NONE);
        assert_eq!(found, Err(Nothing::Unread(what)), "{path}");
    }
}

#[test]
fn without_a_name_service_the_root_says_so_and_still_has_the_rest() {
    let bound = Bound::default();
    let known = Known {
        bound: Some(&bound),
        ..NONE
    };
    let root = show(&[], &known).unwrap();
    assert_eq!(root.note.as_deref(), Some(NOT_RUNNING));
    assert_eq!(root.lines.len(), TOPS.len());
    let svc = show(&parts("/svc").unwrap(), &known);
    assert_eq!(svc, Err(Nothing::Absent(NOT_RUNNING.to_string())));
}

fn drawn(known: &Known, turned: &[(&str, bool)]) -> Vec<String> {
    let turned = turned.iter().map(|(p, o)| (p.to_string(), *o)).collect();
    rows(known, &turned)
        .into_iter()
        .map(|r| format!("{}{} {}", " ".repeat(r.depth), r.name, r.word))
        .collect()
}

#[test]
fn the_tree_opens_what_is_small_and_what_a_person_opened() {
    let bound = sample();
    let workloads: Vec<Thing> = (0..13).map(|n| thing(&format!("w{n}"), "")).collect();
    let known = Known {
        machines: Some(&[thing("worker-1", "34%")]),
        lost: &[],
        vms: None,
        workloads: Some(&workloads),
        bound: Some(&bound),
    };
    assert_eq!(
        drawn(&known, &[]),
        [
            "node/ 1",
            " worker-1 34%",
            "plant/ 2",
            " line-4/ 2",
            " temperature/ 3",
            "proc/ 13",
            "svc/ 2",
            " billing workload",
            " orders workload",
        ]
    );
    let turned = drawn(
        &known,
        &[("/plant/line-4", true), ("/node", false), ("/svc", false)],
    );
    assert_eq!(
        turned,
        [
            "node/ 1",
            "plant/ 2",
            " line-4/ 2",
            "  frames stream",
            "  vision workload",
            " temperature/ 3",
            "proc/ 13",
            "svc/ 2",
        ]
    );
}

#[test]
fn a_machine_that_stopped_reporting_has_no_path_and_is_not_forgotten() {
    let lost = ["worker-2".to_string()];
    let known = Known {
        machines: Some(&[thing("worker-1", "34%")]),
        lost: &lost,
        ..NONE
    };
    assert_eq!(drawn(&known, &[]), ["node/ 1, 1 lost", " worker-1 34%"]);
    let page = show(&parts("/node").unwrap(), &known).unwrap();
    assert!(page.note.unwrap().starts_with("1 machine stopped"));
    let gone = |path: &str| match show(&parts(path).unwrap(), &known) {
        Err(Nothing::Absent(why)) => why,
        other => panic!("{other:?}"),
    };
    assert!(gone("/node/worker-2/log").starts_with("worker-2 stopped reporting."));
    assert!(gone("/node/worker-3").starts_with("None of the machines"));
}

#[test]
fn a_long_directory_says_how_much_the_tree_leaves_out() {
    let workloads: Vec<Thing> = (0..60).map(|n| thing(&format!("w{n}"), "")).collect();
    let known = Known {
        workloads: Some(&workloads),
        ..NONE
    };
    let all = drawn(&known, &[("/proc", true)]);
    assert_eq!(all.len(), 52);
    assert_eq!(all.last().map(String::as_str), Some(" 10 more "));
}

#[test]
fn every_row_of_the_tree_leads_to_a_page_that_shows_something() {
    let bound = sample();
    let things = [thing("one", "")];
    let known = Known {
        machines: Some(&things),
        lost: &[],
        vms: Some(&things),
        workloads: Some(&things),
        bound: Some(&bound),
    };
    let turned = [("/plant/line-4", true), ("/plant/temperature", true)];
    let turned = turned.iter().map(|(p, o)| (p.to_string(), *o)).collect();
    let rows = rows(&known, &turned);
    assert!(rows.len() > 12);
    for row in rows {
        let found = show(&parts(&row.path).unwrap(), &known);
        assert!(found.is_ok(), "{}: {found:?}", row.path);
    }
}
