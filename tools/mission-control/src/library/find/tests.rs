use super::*;
use crate::library::sample;

fn find(words: &str) -> Vec<String> {
    let find = Find {
        words: words.to_string(),
        category: None,
    };
    let sections = find.sections(&sample());
    let entries = sections.into_iter().flat_map(|s| s.entries);
    entries.map(|e| e.id.name).collect()
}

#[test]
fn every_entry_is_under_what_it_does() {
    let sections = Find::default().sections(&sample());
    let all: Vec<(&str, Vec<&str>)> = sections
        .iter()
        .map(|s| {
            let names = s.entries.iter().map(|e| e.id.name.as_str());
            (s.id.as_str(), names.collect())
        })
        .collect();
    assert_eq!(
        all,
        [
            ("apps", vec!["caddy", "forgejo", "openbao", "postgres"]),
            (
                "sensors",
                vec![
                    "calibrate-scale",
                    "counter-totalizer",
                    "excursion-budget",
                    "heartbeat-watch",
                    "mqtt-normalize",
                    "machine-state",
                    "rate-of-change",
                    "sensor-correlate",
                    "sensor-quality",
                    "smooth-signal",
                ],
            ),
            ("decisions", vec!["order-check"]),
            ("alerts", vec!["threshold-alert"]),
            ("summaries", vec!["latest-value", "rolling-summary"]),
            (
                "routing",
                vec![
                    "filter-and-route",
                    "join-streams",
                    "only-changes",
                    "remove-duplicates"
                ]
            ),
            ("checks", vec!["check-records", "mask-fields"]),
        ]
    );
    for section in &sections {
        assert!(about(&section.id).is_some(), "{} has no words", section.id);
    }
}

#[test]
fn a_category_this_build_does_not_know_is_shown_by_its_id() {
    let mut entries = sample();
    for entry in &mut entries {
        match entry.id.name.as_str() {
            "threshold-alert" => entry.category = Some("home-automation".to_string()),
            "order-check" => entry.category = None,
            _ => {}
        }
    }
    let sections = Find::default().sections(&entries);
    let titles: Vec<String> = sections.iter().map(|s| title(&s.id)).collect();
    assert_eq!(
        titles,
        [
            "Apps",
            "Sensors & IoT",
            "Summaries",
            "Routing",
            "Checks and privacy",
            "Home automation",
            "Other"
        ]
    );
    assert_eq!(about("home-automation"), None);
}

#[test]
fn a_search_holds_every_word_wherever_it_is() {
    assert_eq!(find("freezer"), ["threshold-alert"]);
    assert_eq!(find("DEDUPE"), ["remove-duplicates"], "a program's name");
    assert_eq!(find("json schema"), ["check-records"], "a setting's help");
    assert_eq!(find("personal digest"), ["mask-fields"], "the summary");
    assert_eq!(find("git forge"), ["forgejo"]);
    assert_eq!(
        find("mqtt sparkplug"),
        ["mqtt-normalize", "heartbeat-watch"]
    );
    assert_eq!(find("alert kubernetes"), [""; 0]);
    assert_eq!(find("  ").len(), sample().len());
}

#[test]
fn the_closest_comes_first() {
    let mut entries = sample();
    entries.truncate(2);
    let [far, near] = entries.as_mut_slice() else {
        panic!("the library has two entries");
    };
    // By name alone, the one that only mentions it would come first.
    far.name = "A".to_string();
    far.summary = "Counts otters.".to_string();
    near.name = "Otters".to_string();
    near.category = far.category.clone();
    let find = Find {
        words: "otter".to_string(),
        category: None,
    };
    let sections = find.sections(&entries);
    let names: Vec<&str> = sections[0].entries.iter().map(|e| &*e.name).collect();
    assert_eq!(names, ["Otters", "A"]);
}

#[test]
fn an_empty_category_keeps_its_place() {
    let find = Find {
        words: "freezer".to_string(),
        category: Some("routing".to_string()),
    };
    let counts: Vec<usize> = find
        .sections(&sample())
        .iter()
        .map(|s| s.entries.len())
        .collect();
    assert_eq!(counts, [0, 0, 0, 1, 0, 0, 0]);
}

/// I11: a search survives its own address.
#[test]
fn round_trip() {
    for (words, category) in [
        ("", None),
        ("a b;c=d&e/f?# ünïcode", None),
        ("", Some("home-automation")),
        ("alert ", Some("alerts")),
    ] {
        let find = Find {
            words: words.to_string(),
            category: category.map(str::to_string),
        };
        let address = find.to_string();
        let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_');
        assert!(address.chars().all(plain), "{address}");
        assert_eq!(address.parse::<Find>(), Ok(find));
    }
}

#[test]
fn junk_is_dropped() {
    for junk in ["q-zz", "in-", "in-A/b", "zz", "_-_"] {
        assert_eq!(junk.parse::<Find>(), Ok(Find::default()), "{junk}");
    }
}
