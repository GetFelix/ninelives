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
            ("alerts", vec!["threshold-alert"]),
            ("summaries", vec!["latest-value", "rolling-summary"]),
            (
                "routing",
                vec!["filter-and-route", "only-changes", "remove-duplicates"]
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
    for (entry, category) in entries.iter_mut().zip([Some("home-automation"), None]) {
        entry.category = category.map(str::to_string);
    }
    let sections = Find::default().sections(&entries);
    let titles: Vec<String> = sections.iter().map(|s| title(&s.id)).collect();
    assert_eq!(
        titles,
        [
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
    assert_eq!(find("alert"), ["threshold-alert"]);
    assert_eq!(find("DEDUPE"), ["remove-duplicates"], "a program's name");
    assert_eq!(find("json schema"), ["check-records"], "a setting's help");
    assert_eq!(find("personal digest"), ["mask-fields"], "the summary");
    assert_eq!(find("alert kubernetes"), [""; 0]);
    assert_eq!(find("  ").len(), sample().len());
}

#[test]
fn the_closest_comes_first() {
    let mut entries = sample();
    entries.retain(|e| ["only-changes", "remove-duplicates"].contains(&e.id.name.as_str()));
    let words = |words: &str| Find {
        words: words.to_string(),
        category: None,
    };
    let first = |find: Find| {
        let sections = find.sections(&entries);
        sections[0].entries[0].id.name.clone()
    };
    // Both summaries hold "record".
    assert_eq!(first(words("record")), "only-changes");
    assert_eq!(first(words("remove")), "remove-duplicates");
}

#[test]
fn an_empty_category_keeps_its_place() {
    let find = Find {
        words: "alert".to_string(),
        category: Some("routing".to_string()),
    };
    let counts: Vec<usize> = find
        .sections(&sample())
        .iter()
        .map(|s| s.entries.len())
        .collect();
    assert_eq!(counts, [1, 0, 0, 0]);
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
