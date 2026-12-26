//! What a person fills in to start an entry: the form's own state, what is
//! wrong with it field by field, and the `fx` command that starts the same.
//! `nl_library::start` builds and checks the request, for `fx` and for here.

use std::collections::{BTreeMap, BTreeSet};

use nl_library::Entry;
use nl_library::entry::{Program, Source};
use nl_library::start::{self, Given, Stream};

/// The form of one entry. A field is named by its place in the entry, as
/// [`nl_library::Problem::at`] is.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub(crate) struct Form {
    /// The name it is started under.
    pub(crate) app: String,
    /// By [`setting`].
    pub(crate) settings: BTreeMap<String, String>,
    /// The stream there is already, by [`stream`]. A name that is not here
    /// gets a new one.
    pub(crate) streams: BTreeMap<String, String>,
    /// The fields the person has been in. What is only missing is said of
    /// these, and of all once a start was tried.
    pub(crate) seen: BTreeSet<String>,
    pub(crate) tried: bool,
    /// How many machines keep each stream.
    pub(crate) copies: String,
}

/// The places of the name and of the copies.
pub(crate) const APP: &str = "app";
pub(crate) const COPIES: &str = "copies";
/// As `fx` takes when none is given.
const USUAL_COPIES: &str = "3";
const MOST_COPIES: u32 = 99;

/// The place of what is wrong with a program's settings together.
pub(crate) fn program(program: &Program) -> String {
    format!("program.{}", program.name)
}

pub(crate) fn setting(program: &Program, id: &str) -> String {
    format!("program.{}.setting.{id}", program.name)
}

pub(crate) fn stream(program: &Program, name: &str) -> String {
    format!("program.{}.names.{name}", program.name)
}

impl Form {
    /// The form as it opens: the entry's name, or that name and a number
    /// when `taken` says a workload has it.
    pub(crate) fn of(entry: &Entry, taken: impl Fn(&str) -> bool) -> Form {
        // threshold-alert's program is alert, and threshold-alert-alert says
        // it twice.
        let twice = entry.programs.iter().find_map(|p| {
            let short = entry.id.name.strip_suffix(p.name.as_str())?;
            short.strip_suffix('-')
        });
        let name = twice.unwrap_or(&entry.id.name);
        let first = std::iter::once(name.to_string());
        let numbered = (2..100).map(|n| format!("{name}-{n}"));
        let free = |app: &String| !ids(entry, app).iter().any(|id| taken(id));
        let app = first.chain(numbered).find(free).unwrap_or_default();
        Form {
            app,
            copies: USUAL_COPIES.to_string(),
            ..Form::default()
        }
    }

    /// What was given to each program. `module_bytes` is by the module's hash,
    /// as the cluster has them.
    pub(crate) fn given(
        &self,
        entry: &Entry,
        module_bytes: &BTreeMap<String, u64>,
    ) -> BTreeMap<String, Given> {
        let one = |program: &Program| {
            let set = program.settings.iter().filter_map(|s| {
                let value = self.settings.get(&setting(program, &s.id))?.trim();
                (!value.is_empty()).then(|| (s.id.clone(), value.to_string()))
            });
            let asked = program.names.iter().filter(|n| n.read == Source::Asked);
            let streams = asked.map(|n| {
                let named = self.streams.get(&stream(program, &n.name));
                let from = named.map_or(Stream::New, |s| Stream::Named(s.trim().to_string()));
                (n.name.clone(), from)
            });
            let given = Given {
                settings: set.collect(),
                streams: streams.collect(),
                module_bytes: module_bytes.get(&program.module).copied().unwrap_or(0),
            };
            (program.name.clone(), given)
        };
        entry.programs.iter().map(one).collect()
    }

    /// What is wrong, by field. A module the cluster lacks is not the
    /// person's to put right here, so it is not among them.
    pub(crate) fn problems(&self, entry: &Entry) -> BTreeMap<String, String> {
        let all = entry.programs.iter().map(|p| (p.module.clone(), 1));
        let given = self.given(entry, &all.collect());
        let none = "0".repeat(64);
        let copies = self.copies();
        let found = start::body(entry, &none, &self.app, &given, copies.unwrap_or(1));
        let mut by_field = BTreeMap::new();
        if copies.is_none() {
            by_field.insert(
                COPIES.to_string(),
                format!("is not a whole number from 1 to {MOST_COPIES}"),
            );
        }
        for problem in found.err().unwrap_or_default() {
            // What is wrong with a program's id is the name's to put right.
            // Of the program itself, the other thing is too much in all.
            let of = |p: &Program| problem.at == program(p);
            let id = problem.what.starts_with("would be ");
            let at = if id && entry.programs.iter().any(of) {
                APP.to_string()
            } else {
                problem.at
            };
            by_field.entry(at).or_insert(problem.what);
        }
        by_field
    }

    /// How many machines keep each stream, if that is a number `fx` takes.
    pub(crate) fn copies(&self) -> Option<u32> {
        let copies = self.copies.trim().parse().ok()?;
        (1..=MOST_COPIES).contains(&copies).then_some(copies)
    }

    /// The problem to show beside the field at `place`, if it is time to.
    pub(crate) fn said<'a>(
        &self,
        problems: &'a BTreeMap<String, String>,
        place: &str,
    ) -> Option<&'a str> {
        let shown = self.tried || self.seen.contains(place);
        problems.get(place).filter(|_| shown).map(String::as_str)
    }

    /// The command that starts the same, a flag a line.
    pub(crate) fn command(&self, entry: &Entry) -> String {
        let mut words = vec![format!("fx library start {}", entry.id)];
        words.push(format!("--as {}", quoted(&self.app)));
        if self.copies.trim() != USUAL_COPIES {
            words.push(format!("--copies {}", quoted(self.copies.trim())));
        }
        for (_, given) in self.given(entry, &BTreeMap::new()) {
            for (name, from) in given.streams {
                if let Stream::Named(stream) = from {
                    words.push(format!("--in {}", quoted(&format!("{name}={stream}"))));
                }
            }
            for (id, value) in given.settings {
                words.push(format!("--set {}", quoted(&format!("{id}={value}"))));
            }
        }
        words.join(" \\\n  ")
    }
}

/// The ids of the workloads `entry` becomes as `app`.
pub(crate) fn ids(entry: &Entry, app: &str) -> Vec<String> {
    let one = |program: &Program| start::id(app, &program.name);
    entry.programs.iter().map(one).collect()
}

/// What is wrong with a field, as the sentence under it.
pub(crate) fn fault(what: &str) -> String {
    let of_it = ["is ", "holds ", "would be "];
    let what = what.trim_end_matches('.');
    if of_it.iter().any(|start| what.starts_with(start)) {
        return format!("This {what}.");
    }
    let mut chars = what.chars();
    let first = chars.next().map(|c| c.to_uppercase().to_string());
    format!("{}{}.", first.unwrap_or_default(), chars.as_str())
}

/// `text` as one word of a shell's command.
pub(crate) fn quoted(text: &str) -> String {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"-_./=,:@%+".contains(&b);
    if !text.is_empty() && text.bytes().all(plain) {
        text.to_string()
    } else {
        format!("'{}'", text.replace('\'', r"'\''"))
    }
}

#[cfg(test)]
mod tests;
