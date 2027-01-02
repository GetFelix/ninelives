use super::*;
use crate::library::sample;
use nl_library::entry::{Kind, Setting};

fn entry(name: &str) -> Entry {
    let mut all = sample().into_iter();
    all.find(|e| e.id.name == name).unwrap()
}

fn filled(entry: &Entry, pairs: &[(&str, &str)]) -> Form {
    let program = entry.programs.first().unwrap();
    let mut form = Form::of(entry, |_| false);
    for (id, value) in pairs {
        form.settings
            .insert(setting(program, id), (*value).to_string());
    }
    form
}

#[test]
fn it_opens_under_a_name_that_is_free() {
    let alert = entry("threshold-alert");
    assert_eq!(Form::of(&alert, |_| false).app, "threshold");
    assert_eq!(
        Form::of(&entry("check-records"), |_| false).app,
        "check-records"
    );
    let taken = ["threshold-alert", "threshold-2-alert"];
    let form = Form::of(&alert, |id| taken.contains(&id));
    assert_eq!(form.app, "threshold-3");
}

#[test]
fn every_entry_in_the_library_can_be_filled_in() {
    let needed: &[(&str, &[(&str, &str)])] = &[
        (
            "caddy",
            &[
                ("domain", "git.example.com"),
                ("upstream", "10.42.0.10:3000"),
            ],
        ),
        ("calibrate-scale", &[("preset", "c-to-f")]),
        ("check-records", &[("schema", r#"{"type":"object"}"#)]),
        ("counter-totalizer", &[("mode", "integrate")]),
        ("excursion-budget", &[("above", "-15")]),
        (
            "filter-and-route",
            &[("field", "/level"), ("routes", "a=b")],
        ),
        ("forgejo", &[("domain", "git.example.com")]),
        ("heartbeat-watch", &[]),
        ("join-streams", &[("key", "/id")]),
        ("latest-value", &[("key", "/id")]),
        ("machine-state", &[]),
        ("mask-fields", &[("remove", "/email")]),
        ("mqtt-normalize", &[]),
        ("only-changes", &[]),
        ("openbao", &[("domain", "vault.internal")]),
        ("order-check", &[]),
        ("postgres", &[]),
        ("rate-of-change", &[("max-rise", "5")]),
        ("remove-duplicates", &[]),
        ("rolling-summary", &[]),
        ("sensor-correlate", &[]),
        ("sensor-quality", &[]),
        ("smooth-signal", &[]),
        ("threshold-alert", &[("above", " 80 ")]),
    ];
    assert_eq!(needed.len(), sample().len());
    for (name, pairs) in needed {
        let entry = entry(name);
        let mut form = filled(&entry, pairs);
        // One of its streams can be new, and the others are picked.
        for program in &entry.programs {
            for asked in program.names.iter().skip(1) {
                let from = format!("plant.{}", asked.name);
                form.streams.insert(stream(program, &asked.name), from);
            }
        }
        assert_eq!(form.problems(&entry), BTreeMap::new(), "{name}");
    }
    let forgejo = entry("forgejo");
    let mut form = filled(&forgejo, &[("domain", "git.home.arpa"), ("network", "lan")]);
    form.app = "my-git".to_string();
    assert_eq!(
        form.command(&forgejo),
        "fx app start my-git getfelix/forgejo \\\n  --set domain=git.home.arpa \\\n  --set network=lan"
    );
}

#[test]
fn a_problem_is_beside_its_field_once_it_is_time() {
    let alert = entry("threshold-alert");
    let program = alert.programs.first().unwrap();
    let above = setting(program, "above");
    let mut form = filled(&alert, &[]);
    let problems = form.problems(&alert);
    assert!(problems.contains_key(&above), "{problems:?}");
    assert_eq!(form.said(&problems, &above), None, "nobody was in it yet");
    form.tried = true;
    assert!(form.said(&problems, &above).is_some());

    let mut form = filled(&alert, &[("above", "hot")]);
    form.seen.insert(above.clone());
    let problems = form.problems(&alert);
    assert_eq!(form.said(&problems, &above), Some("is not a number"));
}

#[test]
fn a_name_and_a_stream_are_checked_too() {
    let alert = entry("threshold-alert");
    let program = alert.programs.first().unwrap();
    let mut form = filled(&alert, &[("above", "80")]);
    form.app = "Boiler room".to_string();
    let from = stream(program, "in");
    form.streams.insert(from.clone(), "sys.specs".to_string());
    let problems = form.problems(&alert);
    assert!(problems.contains_key(APP), "{problems:?}");
    assert_eq!(
        problems.get(&from).map(String::as_str),
        Some("is one of the system's own streams")
    );
}

#[test]
fn a_module_the_cluster_lacks_is_no_mistake_in_the_form() {
    let alert = entry("threshold-alert");
    let form = filled(&alert, &[("above", "80")]);
    assert_eq!(form.problems(&alert), BTreeMap::new());
    let given = form.given(&alert, &BTreeMap::new());
    assert!(given.values().all(|g| g.module_bytes == 0));
}

#[test]
fn the_command_starts_the_same() {
    let alert = entry("threshold-alert");
    let program = alert.programs.first().unwrap();
    let mut form = filled(&alert, &[("above", "80"), ("for", "3m"), ("below", " ")]);
    form.app = "boiler".to_string();
    assert_eq!(
        form.command(&alert),
        "fx library start getfelix/threshold-alert \\\n  --as boiler \\\n  --set above=80 \\\n  --set for=3m"
    );
    let from = stream(program, "in");
    form.streams.insert(from, "plant.temp".to_string());
    assert!(form.command(&alert).contains("--in in=plant.temp"));

    let check = entry("check-records");
    let form = filled(&check, &[("schema", r#"{"title":"it's"}"#)]);
    assert!(
        form.command(&check)
            .ends_with(r#"--set 'schema={"title":"it'\''s"}'"#),
        "{}",
        form.command(&check)
    );
}

#[test]
fn copies_are_a_whole_number_above_zero() {
    let alert = entry("threshold-alert");
    let mut form = filled(&alert, &[("above", "80")]);
    assert_eq!(form.copies(), Ok(None));
    assert!(!form.command(&alert).contains("--copies"));
    assert_eq!(form.problems(&alert), BTreeMap::new());
    form.copies = " 1 ".to_string();
    assert_eq!(form.problems(&alert), BTreeMap::new());
    assert!(form.command(&alert).contains("  --copies 1 "));
    assert_eq!(form.copies(), Ok(Some(1)));
    for wrong in ["0", "-1", "two", "1.5", "100"] {
        form.copies = wrong.to_string();
        assert!(form.problems(&alert).contains_key(COPIES), "{wrong:?}");
    }
}

#[test]
fn the_field_for_the_copies_says_what_this_cluster_gives() {
    assert!(copies_hint(Some(1)).contains("empty it is 1, as this cluster has one"));
    assert!(copies_hint(Some(2)).contains("empty it is 2, by"));
    assert!(copies_hint(None).contains("up to 3"));
}

#[test]
fn a_name_that_makes_too_long_an_id_is_said_at_the_name() {
    let alert = entry("threshold-alert");
    let mut form = filled(&alert, &[("above", "80")]);
    form.app = "a".repeat(48);
    let problems = form.problems(&alert);
    // The app's own bound is the shorter one for this entry.
    assert_eq!(problems, BTreeMap::new());
    form.app = "a".repeat(49);
    assert!(form.problems(&alert).contains_key(APP));
}

#[test]
fn a_fault_is_a_sentence() {
    assert_eq!(fault("is needed"), "This is needed.");
    assert_eq!(
        fault("one of \"Alert above\" (above), \"Alert below\" (below) is needed"),
        "One of \"Alert above\" (above), \"Alert below\" (below) is needed."
    );
    assert_eq!(fault("holds no pair"), "This holds no pair.");
}

#[test]
fn settings_that_are_too_long_together_are_not_the_names_fault() {
    let mut alert = entry("threshold-alert");
    let program = alert.programs.first_mut().unwrap();
    program.one_of.clear();
    let text = Setting {
        kind: Kind::Text,
        ..program.settings.remove(0)
    };
    program.settings = (0..9)
        .map(|n| Setting {
            id: format!("text-{n}"),
            ..text.clone()
        })
        .collect();
    let program = program.clone();
    let mut form = Form::of(&alert, |_| false);
    for s in &program.settings {
        form.settings
            .insert(setting(&program, &s.id), "a".repeat(4000));
    }
    let problems = form.problems(&alert);
    let places: Vec<&String> = problems.keys().collect();
    assert_eq!(places, [&super::program(&program)]);
}

#[test]
fn another_programs_output_is_what_it_reads() {
    let alert = entry("threshold-alert");
    let mut form = filled(&alert, &[("above", "4"), ("value", "/mean")]);
    form.app = "load".to_string();
    let form = form.reading(&alert, "/proc/load-summary/summary");
    assert_eq!(form.problems(&alert), BTreeMap::new());
    assert_eq!(
        form.command(&alert),
        "fx library start getfelix/threshold-alert \\\n  --as load \\\n  \
         --in in=/proc/load-summary/summary \\\n  --set above=4 \\\n  --set value=/mean"
    );
    // An address can say anything.
    for other in ["", "/proc/", "plant.load", "/proc/A B/c"] {
        let form = filled(&alert, &[]).reading(&alert, other);
        assert_eq!(form.streams, BTreeMap::new(), "{other}");
    }
    // It would feed itself.
    let form = form.reading(&alert, "/proc/load-alert/alert");
    assert_eq!(form.problems(&alert).len(), 1);
}

#[test]
fn a_second_one_has_the_settings_of_the_first_and_a_name_after_its() {
    let latest = entry("latest-value");
    let settings = [("key", "/room"), ("not-its", "x")]
        .map(|(id, value)| (id.to_string(), value.to_string()))
        .into();
    let taken = |id: &str| id == "load-latest";
    let form = Form::of(&latest, taken).like(&latest, "load-latest", &settings, taken);
    assert_eq!(form.app, "load-2");
    let program = latest.programs.first().unwrap();
    let want = BTreeMap::from([(setting(program, "key"), "/room".to_string())]);
    assert_eq!(form.settings, want);
}
