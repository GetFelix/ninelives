use super::*;
use crate::library::sample;

fn program(name: &str, reads: &[&str]) -> Workload {
    let mut all = crate::data::workloads().into_iter();
    let mut w = all.find(|w| w.name == "counter").unwrap();
    w.name = name.to_string();
    let read = |text: &&str| match Stream::of(text) {
        Stream::Output { id, output } => Read::of(&format!("wl.{id}.out"), Some(&output)),
        _ => Read::of(text, None),
    };
    w.ties.reads = reads.iter().map(read).collect();
    w
}

/// Each node as `name column row`, by name.
fn laid(drawing: &Drawing) -> Vec<String> {
    let one = |n: &Node| format!("{} {} {}", n.name, n.col, n.row);
    let mut all: Vec<String> = drawing.nodes.iter().map(one).collect();
    all.sort();
    all
}

fn arrows(drawing: &Drawing) -> Vec<String> {
    let name = |at: usize| drawing.nodes[at].name.clone();
    let one = |e: &Edge| {
        let output = e.output.as_ref().map_or(String::new(), |o| format!(" {o}"));
        format!("{}{output} > {}", name(e.from), name(e.to))
    };
    drawing.edges.iter().map(one).collect()
}

#[test]
fn c1_a_chain_is_drawn_from_left_to_right() {
    // The list's order isn't the chain's.
    let all = [
        program("alerts", &["/proc/load-alert/alert"]),
        program("load-alert", &["/proc/load-summary/summary"]),
        program("load-summary", &["load.readings"]),
    ];
    let drawing = Drawing::of(&all, "");
    assert_eq!(
        laid(&drawing),
        [
            "alerts 3 0",
            "load-alert 2 0",
            "load-summary 1 0",
            "load.readings 0 0"
        ]
    );
    assert_eq!(
        arrows(&drawing),
        [
            "load-alert alert > alerts",
            "load-summary summary > load-alert",
            "load.readings > load-summary"
        ]
    );
    assert_eq!((drawing.cols, drawing.rows), (4, 1));
    assert_eq!(drawing, Drawing::of(&all, ""));
}

#[test]
fn one_source_of_two_and_two_sources_of_one_share_no_place() {
    let all = [
        program("a", &["one"]),
        program("b", &["/proc/a"]),
        program("c", &["/proc/a"]),
        program("join", &["/proc/b", "two"]),
        program("alone", &["three"]),
    ];
    let drawing = Drawing::of(&all, "");
    let places: BTreeSet<(usize, usize)> = drawing.nodes.iter().map(|n| (n.col, n.row)).collect();
    assert_eq!(places.len(), drawing.nodes.len(), "{:?}", laid(&drawing));
    let row = |name: &str| drawing.nodes.iter().find(|n| n.name == name).unwrap().row;
    assert_eq!((row("a"), row("b"), row("c")), (0, 0, 1));
    // What has nothing to do with them is under them all.
    assert!(row("alone") > row("c"));
    assert_eq!(row("alone"), row("three"));
    for edge in &drawing.edges {
        assert!(drawing.nodes[edge.from].col < drawing.nodes[edge.to].col);
    }
}

#[test]
fn a_source_that_is_gone_is_still_drawn() {
    let all = [program("alerts", &["/proc/load/alert"])];
    let drawing = Drawing::of(&all, "");
    let gone = drawing.nodes.iter().find(|n| n.name == "load").unwrap();
    assert_eq!(gone.what, What::Gone);
    assert_eq!(arrows(&drawing), ["load alert > alerts"]);
}

#[test]
fn a_loop_is_drawn_and_ends() {
    let all = [
        program("a", &["/proc/c"]),
        program("b", &["/proc/a"]),
        program("c", &["/proc/b"]),
        program("self", &["/proc/self"]),
    ];
    let drawing = Drawing::of(&all, "");
    assert_eq!(drawing.nodes.len(), 4);
    assert_eq!(drawing.edges.len(), 4);
    assert!(drawing.cols <= 3, "{:?}", laid(&drawing));
}

#[test]
fn of_many_programs_the_connected_come_first_and_a_search_finds_the_rest() {
    let mut all: Vec<Workload> = (0..500)
        .map(|n| program(&format!("lone-{n}"), &["plant"]))
        .collect();
    all.push(program("last", &["/proc/lone-499"]));
    let drawing = Drawing::of(&all, "");
    assert_eq!((drawing.drawn, drawing.of), (MOST, 501));
    assert_eq!(arrows(&drawing)[0], "plant > lone-0");
    assert!(arrows(&drawing).contains(&"lone-499 > last".to_string()));
    let found = Drawing::of(&all, " LAST ");
    assert_eq!(arrows(&found), ["plant > lone-499", "lone-499 > last"]);
    assert_eq!(Drawing::of(&all, "no such").nodes, []);
}

#[test]
fn felixds_own_programs_are_left_out() {
    let mut all = crate::data::workloads();
    all.push(program("mine", &["/proc/admission"]));
    let drawing = Drawing::of(&all, "");
    assert!(drawing.nodes.iter().all(|n| n.name != "admission"));
    assert_eq!(drawing.of, 9);
}

#[test]
fn an_entry_says_what_its_program_writes() {
    let entries = sample();
    let outputs = |name: &str, settings: &[(&str, &str)]| {
        let set = settings.iter().map(|(k, v)| ((*k).into(), (*v).into()));
        let ties = Ties {
            entry: Some(format!("getfelix/{name}")),
            settings: set.collect(),
            ..Ties::default()
        };
        ties.outputs(&entries).join(" ")
    };
    assert_eq!(outputs("threshold-alert", &[]), "alert");
    assert_eq!(outputs("rolling-summary", &[]), "summary");
    assert_eq!(outputs("mask-fields", &[("remove", "/a")]), "out");
    assert_eq!(
        outputs(
            "filter-and-route",
            &[
                ("routes", "error=errors, fatal=errors,warn=warnings"),
                ("other", "rest"),
            ]
        ),
        "errors warnings rest"
    );
    assert_eq!(outputs("no-such", &[]), "out");
    assert_eq!(Ties::default().outputs(&entries), ["out"]);
}

#[test]
fn a_source_is_said_as_the_command_takes_it() {
    let read = |stream: &str, output| Read::of(stream, output).path();
    assert_eq!(read("wl.load.out", Some("alert")), "/proc/load/alert");
    assert_eq!(read("wl.load.out", None), "/proc/load");
    assert_eq!(read("plant.temperature", None), "plant.temperature");
}

#[test]
fn readers_are_found_by_what_they_read() {
    let all = [
        program("a", &["one"]),
        program("b", &["/proc/a/alert", "two"]),
    ];
    let names = |id: &str| -> Vec<String> {
        let found = readers(&all, id).into_iter();
        found.map(|w| w.name.clone()).collect()
    };
    assert_eq!(names("a"), ["b"]);
    assert_eq!(names("b"), Vec::<String>::new());
}
