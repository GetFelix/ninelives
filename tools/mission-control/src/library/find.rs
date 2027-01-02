//! Finding an entry: the library by what each does, and a search over what an
//! entry says of itself. What is asked is the page's address, so a search can
//! be bookmarked or sent, as a table's view can (I11).

use std::convert::Infallible;
use std::fmt;
use std::str::FromStr;

use nl_library::Entry;

use crate::view::{hex, unhex};

/// The category of an entry that names none.
const OTHER: &str = "other";

/// The categories this build has words for, in the order they are shown. An
/// entry may name another, which is shown after them under its own id.
const KNOWN: [(&str, &str, &str); 7] = [
    (
        "apps",
        "Apps",
        "Self-hosted applications that run in their own isolated VM.",
    ),
    (
        "sensors",
        "Sensors & IoT",
        "Normalize MQTT telemetry, calibrate, clean, totalize, and monitor industrial and IoT streams.",
    ),
    (
        "decisions",
        "Decisions",
        "Decide about each record by rules, and say why.",
    ),
    ("alerts", "Alerts", "Say when something needs a person."),
    (
        "summaries",
        "Summaries",
        "Turn many records into the few you look up.",
    ),
    (
        "routing",
        "Routing",
        "Decide which records go on, and where to.",
    ),
    (
        "checks",
        "Checks and privacy",
        "Refuse what is wrong, and take out what is private.",
    ),
];

/// What was asked for: words, and one category or all of them.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub(crate) struct Find {
    pub(crate) words: String,
    pub(crate) category: Option<String>,
}

/// One category, and the entries in it that match.
#[derive(Clone, PartialEq, Debug)]
pub(crate) struct Section {
    pub(crate) id: String,
    pub(crate) entries: Vec<Entry>,
}

impl Find {
    /// Whether any words were given.
    pub(crate) fn searching(&self) -> bool {
        !self.words.trim().is_empty()
    }

    /// Every category of `entries` in the order shown, each with what matches
    /// the words. One with no match stays, so the tabs hold still while typing.
    pub(crate) fn sections(&self, entries: &[Entry]) -> Vec<Section> {
        let mut ids: Vec<&str> = entries.iter().map(category).collect();
        ids.sort_by_key(|id| (order(id), *id));
        ids.dedup();
        let of = |id: &str| Section {
            id: id.to_string(),
            entries: self.matching(entries.iter().filter(|e| category(e) == id)),
        };
        ids.into_iter().map(of).collect()
    }

    /// The entries that hold every word, the closest first: a word in the name
    /// counts for more than one in the summary, and that for more than one in
    /// a setting.
    fn matching<'a>(&self, entries: impl Iterator<Item = &'a Entry>) -> Vec<Entry> {
        let words: Vec<String> = self
            .words
            .split_whitespace()
            .map(str::to_lowercase)
            .collect();
        let far = |entry: &Entry| {
            let says = says(entry);
            let one = |word: &String| says.iter().position(|text| text.contains(word.as_str()));
            words.iter().map(one).sum::<Option<usize>>()
        };
        let mut found: Vec<(usize, &Entry)> = entries
            .filter_map(|entry| far(entry).map(|far| (far, entry)))
            .collect();
        found.sort_by(|(a, x), (b, y)| a.cmp(b).then_with(|| x.name.cmp(&y.name)));
        found.into_iter().map(|(_, entry)| entry.clone()).collect()
    }

    fn encode(&self) -> String {
        // As typed: the box shows this, and a space at its end is a word begun.
        let words = (!self.words.is_empty()).then(|| format!("q-{}", hex(&self.words)));
        let category = self.category.as_ref().map(|id| format!("in-{id}"));
        let parts: Vec<String> = words.into_iter().chain(category).collect();
        parts.join("_")
    }

    fn decode(text: &str) -> Find {
        let mut find = Find::default();
        for part in text.split('_') {
            match part.split_once('-') {
                Some(("q", words)) => find.words = unhex(words).unwrap_or_default(),
                Some(("in", id)) if is_id(id) => find.category = Some(id.to_string()),
                _ => {}
            }
        }
        find
    }
}

impl FromStr for Find {
    type Err = Infallible;

    fn from_str(s: &str) -> Result<Find, Infallible> {
        Ok(Find::decode(s))
    }
}

impl fmt::Display for Find {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.encode())
    }
}

/// The category's id.
pub(crate) fn category(entry: &Entry) -> &str {
    entry.category.as_deref().unwrap_or(OTHER)
}

/// A category's name: this build's words for it, or its id as words.
pub(crate) fn title(id: &str) -> String {
    if let Some((_, title, _)) = KNOWN.iter().find(|(known, _, _)| *known == id) {
        return (*title).to_string();
    }
    let words = id.replace('-', " ");
    let mut letters = words.chars();
    let first = letters.next().map(|c| c.to_ascii_uppercase());
    first.into_iter().chain(letters).collect()
}

/// What a category is for, if this build has words for it.
pub(crate) fn about(id: &str) -> Option<&'static str> {
    let known = KNOWN.iter().find(|(known, _, _)| *known == id);
    known.map(|(_, _, about)| *about)
}

/// The known ones first, `other` last.
fn order(id: &str) -> usize {
    let after = KNOWN.len();
    match KNOWN.iter().position(|(known, _, _)| *known == id) {
        Some(at) => at,
        None if id == OTHER => after.saturating_add(1),
        None => after,
    }
}

/// All an entry says of itself, in lower case, the most telling first.
fn says(entry: &Entry) -> [String; 4] {
    let mut rest = vec![
        entry.id.to_string(),
        title(category(entry)),
        super::audience(entry),
    ];
    for program in &entry.programs {
        rest.push(program.name.clone());
        rest.extend(program.names.iter().map(|n| n.label.clone()));
        for setting in &program.settings {
            rest.push(setting.label.clone());
            rest.extend(setting.help.clone());
        }
    }
    let name = entry.name.to_lowercase();
    // A match is looked for from the front, so a name that starts with the
    // word comes before one that only holds it.
    [
        name.split_whitespace().next().unwrap_or("").to_string(),
        name.clone(),
        entry.summary.to_lowercase(),
        rest.join("\n").to_lowercase(),
    ]
}

fn is_id(text: &str) -> bool {
    let plain = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
    (1..=32).contains(&text.len()) && text.bytes().all(plain)
}

#[cfg(test)]
mod tests;
