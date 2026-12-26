//! The workload library's entries, in the words its pages show
//! (docs/components/library.md). `nl-library` checked their text: it is short,
//! and holds no markup and no character that hides another.

use nl_library::entry::{
    Alert, Audience, Figure, Kind, Name, Program, Setting, Show, Source, Watch,
};
use nl_library::rule::{Healthy, Op};
use nl_library::{Entry, manifest};

use crate::Route;
use crate::data::thousands;

pub(crate) mod find;
pub(crate) mod form;

/// The entries kept in the repository, which come with the app. No cluster
/// serves any yet.
const SAMPLE: [&str; 9] = [
    include_str!("../../../library/entries/getfelix/threshold-alert.toml"),
    include_str!("../../../library/entries/getfelix/rolling-summary.toml"),
    include_str!("../../../library/entries/getfelix/latest-value.toml"),
    include_str!("../../../library/entries/getfelix/filter-and-route.toml"),
    include_str!("../../../library/entries/getfelix/check-records.toml"),
    include_str!("../../../library/entries/getfelix/mask-fields.toml"),
    include_str!("../../../library/entries/getfelix/only-changes.toml"),
    include_str!("../../../library/entries/getfelix/remove-duplicates.toml"),
    include_str!("../../../library/entries/getfelix/join-streams.toml"),
];

pub(crate) fn sample() -> Vec<Entry> {
    let read = |text: &&str| manifest::read(text.as_bytes()).ok();
    SAMPLE.iter().filter_map(read).collect()
}

/// The manifest `entry` was read from, whose hash its request names.
#[cfg(all(feature = "desktop", unix))]
pub(crate) fn source(entry: &Entry) -> Option<&'static str> {
    let same = |text: &&str| manifest::read(text.as_bytes()).is_ok_and(|e| e.id == entry.id);
    SAMPLE.into_iter().find(same)
}

/// The page of the first entry whose name holds `words`, in lower case.
pub(crate) fn named(words: &str) -> Option<Route> {
    let entries = sample();
    let holds = |e: &&Entry| e.name.to_lowercase().contains(words);
    entries.iter().find(holds).map(page)
}

/// The address of an entry's page.
pub(crate) fn page(entry: &Entry) -> Route {
    Route::Entry {
        publisher: entry.id.publisher.clone(),
        name: entry.id.name.clone(),
    }
}

/// The address of the form that starts an entry.
pub(crate) fn start(entry: &Entry) -> Route {
    Route::Start {
        publisher: entry.id.publisher.clone(),
        name: entry.id.name.clone(),
    }
}

/// Whom it is for.
pub(crate) fn audience(entry: &Entry) -> String {
    let named = |a: &Audience| match a {
        Audience::Home => "homes",
        Audience::Company => "companies",
    };
    let all: Vec<&str> = entry.audience.iter().map(named).collect();
    all.join(" and ")
}

/// The module's hash. An entry kept before its module is built has zeros.
pub(crate) fn module(program: &Program) -> Option<&str> {
    let built = program.module.bytes().any(|b| b != b'0');
    built.then_some(program.module.as_str())
}

/// Why it can't be started on any cluster, if it can't.
pub(crate) fn start_off(entry: &Entry) -> Option<&'static str> {
    let unpublished = entry.programs.iter().any(|p| module(p).is_none());
    unpublished.then_some(
        "It can't be started yet, because its program is not published. You can fill in the form to see what it asks for.",
    )
}

/// All a program sees: each name, and what is behind it.
pub(crate) fn sees(program: &Program) -> Vec<(String, String)> {
    let one = |name: &Name| {
        let from = match &name.read {
            Source::Asked => "a stream you pick when you start it".to_string(),
            Source::Program(other) => format!("what {other} writes"),
        };
        (name.name.clone(), format!("{}: {from}", name.label))
    };
    program.names.iter().map(one).collect()
}

/// What a person gives to start it: a stream for each name it asks for, and
/// the settings it can't do without.
pub(crate) fn gives(entry: &Entry) -> Vec<String> {
    let one = |program: &Program| {
        let asked = program.names.iter().filter(|n| n.read == Source::Asked);
        let streams = asked.map(|n| n.label.clone());
        let needed = program.settings.iter().filter(|s| s.required);
        let settings = needed.map(|s| s.label.clone());
        let label = |id: &String| {
            let found = program.settings.iter().find(|s| s.id == *id);
            found.map_or_else(|| id.clone(), |s| s.label.clone())
        };
        let any = program.one_of.iter().map(|ids| {
            let labels: Vec<String> = ids.iter().map(label).collect();
            labels.join(" or ")
        });
        streams.chain(settings).chain(any).collect::<Vec<_>>()
    };
    entry.programs.iter().flat_map(one).collect()
}

/// What a setting takes.
pub(crate) fn takes(setting: &Setting) -> String {
    match &setting.kind {
        Kind::Text => "Text".to_string(),
        Kind::Number { min, max, whole } => {
            let what = if *whole { "A whole number" } else { "A number" };
            match (min, max) {
                (Some(min), Some(max)) => {
                    format!("{what} from {} to {}", number(*min), number(*max))
                }
                (Some(min), None) => format!("{what}, {} or more", number(*min)),
                (None, Some(max)) => format!("{what}, {} or less", number(*max)),
                (None, None) => what.to_string(),
            }
        }
        Kind::Duration { min } => {
            let least = min.as_ref().map(|m| format!(", {m} or longer"));
            format!("A time, such as 90s or 5m{}", least.unwrap_or_default())
        }
        Kind::Field => "A field of the record, such as /value".to_string(),
        Kind::Fields => "Fields of the record, such as /name,/people/*/email".to_string(),
        Kind::Json => "A JSON object".to_string(),
        Kind::Pairs => "Pairs, such as error=errors,warn=warnings".to_string(),
        Kind::Output => "An output's name, 1 to 64 of a-z, 0-9 and -".to_string(),
    }
}

/// What happens when a setting is left out.
pub(crate) fn left_out(setting: &Setting) -> String {
    match &setting.default {
        _ if setting.required => "It has to be given".to_string(),
        Some(default) => default.clone(),
        None => "Not used".to_string(),
    }
}

/// The settings of which at least one is needed, by their labels.
pub(crate) fn needed(program: &Program) -> Vec<String> {
    let label = |id: &String| {
        let found = program.settings.iter().find(|s| s.id == *id);
        found.map_or_else(|| id.clone(), |s| s.label.clone())
    };
    let one = |ids: &Vec<String>| {
        let labels: Vec<String> = ids.iter().map(label).collect();
        format!("Give at least one of: {}.", labels.join(", "))
    };
    program.one_of.iter().map(one).collect()
}

/// When a run counts as healthy.
pub(crate) fn healthy(rule: &Healthy) -> String {
    let behind = rule
        .behind
        .map(|(op, n)| format!("it is {} {} records behind", than(op), number(n)));
    let input = rule
        .last_input
        .map(|(op, s)| format!("its last input is {} {} old", than(op), span(s)));
    let all: Vec<String> = behind.into_iter().chain(input).collect();
    if all.is_empty() {
        "The entry does not say.".to_string()
    } else {
        format!("While {}.", all.join(" and "))
    }
}

/// The figures a run's page shows: each one's label, and what it is.
pub(crate) fn figures(watch: &Watch) -> Vec<(String, String)> {
    let one = |figure: &Figure| {
        let of = figure.of.as_deref().unwrap_or("value");
        let what = match (figure.show, &figure.is) {
            (Show::Count, Some(is)) => format!("how many have “{is}” as their {of}"),
            (Show::Count, None) => "how many it keeps a record of".to_string(),
            (Show::Sum, _) => format!("the sum of {of}"),
            (Show::Min, _) => format!("the least {of}"),
            (Show::Max, _) => format!("the most {of}"),
        };
        let bad = figure
            .bad
            .map(|(op, n)| format!("; a bad sign when {} {}", than(op), number(n)));
        (
            figure.label.clone(),
            format!("{what}{}", bad.unwrap_or_default()),
        )
    };
    watch.figures.iter().map(one).collect()
}

/// When an alert is raised, and what it says, with `[name]` for the thing it
/// is about.
pub(crate) fn alert(alert: &Alert, watch: &Watch) -> (String, String) {
    let id = &alert.when.figure;
    let found = watch.figures.iter().find(|f| f.id == *id);
    let label = found.map_or(id.as_str(), |f| f.label.as_str());
    let lasts = alert.lasts.as_ref().map(|t| format!(" for {t}"));
    (
        format!(
            "“{label}” is {} {}{}",
            than(alert.when.op),
            number(alert.when.limit),
            lasts.unwrap_or_default()
        ),
        alert.say.replace("{key}", "[name]"),
    )
}

fn than(op: Op) -> &'static str {
    match op {
        Op::Less => "under",
        Op::AtMost => "at most",
        Op::More => "over",
        Op::AtLeast => "at least",
        Op::Is => "exactly",
    }
}

fn number(n: f64) -> String {
    let text = n.to_string();
    text.parse().map(thousands).unwrap_or(text)
}

/// Seconds in the largest unit that says them exactly.
fn span(seconds: f64) -> String {
    let text = seconds.to_string();
    let Ok(whole) = text.parse::<u64>() else {
        return format!("{text} seconds");
    };
    for (size, unit) in [(86_400, "day"), (3_600, "hour"), (60, "minute")] {
        let n = whole.checked_div(size).unwrap_or(0);
        if n > 0 && whole.is_multiple_of(size) {
            let many = if n == 1 { "" } else { "s" };
            return format!("{} {unit}{many}", thousands(n));
        }
    }
    format!("{} seconds", thousands(whole))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str) -> Entry {
        sample().into_iter().find(|e| e.id.name == name).unwrap()
    }

    /// An entry as it is before a release has its module.
    fn unpublished(name: &str) -> Entry {
        let mut entry = entry(name);
        for program in &mut entry.programs {
            program.module = "0".repeat(64);
        }
        entry
    }

    fn setting(name: &str, id: &str) -> (String, String) {
        let entry = entry(name);
        let mut of = entry.programs.iter().flat_map(|p| &p.settings);
        let found = of.find(|s| s.id == id).unwrap();
        (takes(found), left_out(found))
    }

    #[test]
    fn every_entry_in_the_repository_is_in_the_sample() {
        let kept = concat!(env!("CARGO_MANIFEST_DIR"), "/../../library/entries");
        let list = |at: &std::path::Path| {
            let found = std::fs::read_dir(at).unwrap();
            found.map(|e| e.unwrap().path()).collect::<Vec<_>>()
        };
        let publishers = list(kept.as_ref()).into_iter().filter(|p| p.is_dir());
        let mut files: Vec<String> = publishers
            .flat_map(|p| list(&p))
            .map(|f| {
                let publisher = f.parent().and_then(|p| p.file_name()).unwrap();
                let name = f.file_stem().unwrap();
                format!("{}/{}", publisher.display(), name.display())
            })
            .collect();
        let mut shown: Vec<String> = sample().iter().map(|e| e.id.to_string()).collect();
        files.sort();
        shown.sort();
        assert_eq!(shown, files);
    }

    #[test]
    fn a_start_that_is_off_names_what_is_missing() {
        let off = start_off(&unpublished("mask-fields"));
        assert!(off.is_some_and(|w| w.contains("not published")));
        assert_eq!(start_off(&entry("threshold-alert")), None);
    }

    #[test]
    fn an_entry_is_found_by_part_of_its_name() {
        let found = |words: &str| match named(words) {
            Some(Route::Entry { publisher, name }) => Some((publisher, name)),
            _ => None,
        };
        let alert = ("getfelix".to_string(), "threshold-alert".to_string());
        assert_eq!(found("hold al"), Some(alert));
        assert_eq!(found("no such"), None);
    }

    #[test]
    fn a_program_is_said_with_all_it_sees() {
        let alert = entry("threshold-alert");
        let program = alert.programs.first().unwrap();
        assert_eq!(
            sees(program),
            [(
                "in".to_string(),
                "Readings: a stream you pick when you start it".to_string()
            )]
        );
        assert_eq!(
            needed(program),
            ["Give at least one of: Alert above, Alert below."]
        );
        assert_eq!(gives(&alert), ["Readings", "Alert above or Alert below"]);
        assert_eq!(module(program).map(|m| m.len()), Some(64));
        let off = unpublished("mask-fields");
        let unpublished = off.programs.first().unwrap();
        assert_eq!(module(unpublished), None, "zeros are no module");
        assert_eq!(audience(&alert), "homes and companies");
    }

    #[test]
    fn a_setting_says_what_it_takes_and_what_leaving_it_out_does() {
        for (entry, id, takes, left_out) in [
            (
                "threshold-alert",
                "max-keys",
                "A whole number from 1 to 10,000",
                "1000",
            ),
            ("threshold-alert", "above", "A number", "Not used"),
            (
                "rolling-summary",
                "every",
                "A time, such as 90s or 5m, 1s or longer",
                "1m",
            ),
            (
                "check-records",
                "schema",
                "A JSON object",
                "It has to be given",
            ),
            (
                "mask-fields",
                "remove",
                "Fields of the record, such as /name,/people/*/email",
                "none",
            ),
            (
                "latest-value",
                "key",
                "A field of the record, such as /value",
                "It has to be given",
            ),
        ] {
            assert_eq!(
                setting(entry, id),
                (takes.to_string(), left_out.to_string()),
                "{entry} {id}"
            );
        }
    }

    #[test]
    fn what_a_run_shows_is_said_in_words() {
        let watch = entry("threshold-alert").watch;
        assert_eq!(
            healthy(&watch.healthy),
            "While it is under 100 records behind and its last input is under 5 minutes old."
        );
        assert_eq!(healthy(&Healthy::default()), "The entry does not say.");
        let figures: Vec<String> = figures(&watch).into_iter().map(|(_, what)| what).collect();
        assert_eq!(
            figures,
            [
                "how many have “alert” as their state; a bad sign when over 0",
                "how many it keeps a record of"
            ]
        );
        let (when, says) = watch.alerts.first().map(|a| alert(a, &watch)).unwrap();
        assert_eq!(when, "“Past the limit now” is over 0");
        assert_eq!(says, "[name] is past its limit");
    }

    #[test]
    fn numbers_and_times_are_never_rounded() {
        assert_eq!(
            [number(10_000.0), number(0.5), number(-2.0)],
            ["10,000", "0.5", "-2"]
        );
        assert_eq!(
            [span(90.0), span(3_600.0), span(0.5)],
            ["90 seconds", "1 hour", "0.5 seconds"]
        );
    }
}
