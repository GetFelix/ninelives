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
    /// How many machines keep each stream. Empty for as many as the cluster
    /// has room for, which is what `fx` takes when none is given.
    pub(crate) copies: String,
}

/// The places of the name and of the copies.
pub(crate) const APP: &str = "app";
pub(crate) const COPIES: &str = "copies";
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
        Form {
            app: free(entry, name, taken),
            ..Form::default()
        }
    }

    /// With what `source` writes as the first stream it asks for. What is no
    /// program's output is left.
    pub(crate) fn reading(mut self, entry: &Entry, source: &str) -> Form {
        let asked = entry.programs.iter().find_map(|p| {
            let name = p.names.iter().find(|n| n.read == Source::Asked)?;
            Some(stream(p, &name.name))
        });
        if let (Stream::Output { .. }, Some(place)) = (Stream::of(source), asked) {
            self.streams.insert(place, source.to_string());
        }
        self
    }

    /// With the settings of the program `id`, started from the same entry, and
    /// a name after its own.
    pub(crate) fn like(
        mut self,
        entry: &Entry,
        id: &str,
        settings: &BTreeMap<String, String>,
        taken: impl Fn(&str) -> bool,
    ) -> Form {
        let Some(program) = entry.programs.first() else {
            return self;
        };
        if let Some(app) = id.strip_suffix(&format!("-{}", program.name)) {
            self.app = free(entry, app, taken);
        }
        let known = |id: &&String| program.settings.iter().any(|s| s.id == **id);
        for id in settings.keys().filter(known) {
            let value = settings.get(id).cloned().unwrap_or_default();
            self.settings.insert(setting(program, id), value);
        }
        self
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
                let from = named.map_or(Stream::New, |s| Stream::of(s.trim()));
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
        let any = copies.clone().ok().flatten().unwrap_or(1);
        let found = start::body(entry, &none, &self.app, &given, any);
        let mut by_field = BTreeMap::new();
        if let Err(why) = copies {
            by_field.insert(COPIES.to_string(), why);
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

    /// How many machines keep each stream, if that was given.
    pub(crate) fn copies(&self) -> Result<Option<u32>, String> {
        copies(&self.copies)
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
        let mut words = if entry.is_container_only() {
            vec![format!("fx app start {} {}", quoted(&self.app), entry.id)]
        } else {
            let mut w = vec![format!("fx library start {}", entry.id)];
            w.push(format!("--as {}", quoted(&self.app)));
            if !self.copies.trim().is_empty() {
                w.push(format!("--copies {}", quoted(self.copies.trim())));
            }
            w
        };
        for (program, given) in self.given(entry, &BTreeMap::new()) {
            let id = start::id(&self.app, &program);
            for (name, from) in given.streams {
                if from != Stream::New {
                    let from = from.shown(&id);
                    words.push(format!("--in {}", quoted(&format!("{name}={from}"))));
                }
            }
            for (id, value) in given.settings {
                words.push(format!("--set {}", quoted(&format!("{id}={value}"))));
            }
        }
        words.join(" \\\n  ")
    }
}

/// The copies typed in `text`, `None` when it is empty, or what is wrong.
pub(crate) fn copies(text: &str) -> Result<Option<u32>, String> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    let copies = text.parse().ok().filter(|n| (1..=MOST_COPIES).contains(n));
    copies
        .map(Some)
        .ok_or_else(|| format!("is not a whole number from 1 to {MOST_COPIES}"))
}

/// What the field for the copies says under it. `room` is how many a program
/// gets on this cluster when the field is empty.
pub(crate) fn copies_hint(room: Option<u32>) -> String {
    let room = match room {
        Some(1) => " Left empty it is 1, as this cluster has one storage machine: if its disk is \
                    lost, so is what the program wrote."
            .to_string(),
        Some(n) => format!(" Left empty it is {n}, by the storage machines this cluster has."),
        None => " Left empty it is what the cluster has room for, up to 3.".to_string(),
    };
    format!(
        "How many storage machines keep each of its streams.{room} With 3, one can fail and nothing is lost."
    )
}

/// `name`, or it and a number when a workload it would start is there.
fn free(entry: &Entry, name: &str, taken: impl Fn(&str) -> bool) -> String {
    let first = std::iter::once(name.to_string());
    let numbered = (2..100).map(|n| format!("{name}-{n}"));
    let free = |app: &String| !ids(entry, app).iter().any(|id| taken(id));
    first.chain(numbered).find(free).unwrap_or_default()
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
