//! Running a module of one's own on a cluster, as `fx run` does: what a person
//! fills in, what a look found, and what became of the request. The desktop
//! build asks the cluster (src/running.rs). The web build sends nothing (I2),
//! so there, and on the sample, the page only shows what would be sent.

// Only the desktop build makes most of these; the page shows them all.
#![cfg_attr(not(all(feature = "desktop", unix)), allow(dead_code))]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use dioxus::prelude::*;

use crate::connect;
use crate::feed::Place;
use crate::library::form::{self, quoted};

/// The largest module felixd runs. A desktop test holds it to felixd's.
pub(crate) const MOST_BYTES: u64 = 64 << 20;

/// What `fx run` sends for what it has no flag for. A desktop test holds these
/// to felixd's defaults.
const SNAPSHOT: &str = "1000";
const FUEL: &str = "50000000";
const MEMORY: &str = "64";

/// The fields' places, which are also their ids on the page.
pub(crate) const FILE: &str = "run-file";
pub(crate) const NAME: &str = "run-name";
pub(crate) const INPUTS: &str = "run-inputs";
pub(crate) const COPIES_AT: &str = "run-copies";
pub(crate) const SETTINGS: &str = "run-settings";
pub(crate) const SNAPSHOT_AT: &str = "run-snapshot";
pub(crate) const FUEL_AT: &str = "run-fuel";
pub(crate) const MEMORY_AT: &str = "run-memory";

/// The chosen module file.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Module {
    pub(crate) file: String,
    pub(crate) bytes: Arc<Vec<u8>>,
}

/// What would be sent. A look is good for exactly one of these.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Filled {
    pub(crate) module: Option<Module>,
    pub(crate) name: String,
    /// A stream or a path a line.
    pub(crate) inputs: String,
    /// `name=value` a line.
    pub(crate) settings: String,
    /// Empty for as many as the cluster has room for.
    pub(crate) copies: String,
    pub(crate) snapshot: String,
    pub(crate) fuel: String,
    /// In MiB.
    pub(crate) memory: String,
}

impl Default for Filled {
    fn default() -> Filled {
        Filled {
            module: None,
            name: String::new(),
            inputs: String::new(),
            settings: String::new(),
            copies: String::new(),
            snapshot: SNAPSHOT.to_string(),
            fuel: FUEL.to_string(),
            memory: MEMORY.to_string(),
        }
    }
}

fn whole(text: &str) -> Option<u64> {
    text.trim().parse().ok().filter(|n| *n > 0)
}

impl Filled {
    /// The inputs as the paths `fx run --in` takes. A bare name is a stream's.
    pub(crate) fn paths(&self) -> Vec<String> {
        let lines = self.inputs.lines().map(str::trim);
        lines
            .filter(|line| !line.is_empty())
            .map(|line| {
                if line.starts_with('/') {
                    line.to_string()
                } else {
                    format!("/stream/{line}")
                }
            })
            .collect()
    }

    /// The settings, as `fx run --set` takes each.
    pub(crate) fn set_lines(&self) -> Vec<&str> {
        let lines = self.settings.lines().map(str::trim_start);
        lines.filter(|line| !line.is_empty()).collect()
    }

    /// How many machines keep what it writes, if that was given.
    pub(crate) fn copies(&self) -> Result<Option<u32>, String> {
        form::copies(&self.copies)
    }

    pub(crate) fn snapshot(&self) -> Option<u64> {
        whole(&self.snapshot)
    }

    pub(crate) fn fuel(&self) -> Option<u64> {
        whole(&self.fuel)
    }

    pub(crate) fn memory_bytes(&self) -> Option<u64> {
        whole(&self.memory)?.checked_mul(1 << 20)
    }

    /// What is wrong, by field, as far as can be said without the cluster.
    pub(crate) fn problems(&self) -> BTreeMap<&'static str, String> {
        let mut found = BTreeMap::new();
        if self.module.is_none() {
            found.insert(FILE, "is needed: choose a .wasm file".to_string());
        }
        let named = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
        if self.name.is_empty() || self.name.len() > 64 || !self.name.bytes().all(named) {
            found.insert(NAME, "is 1 to 64 characters of a-z, 0-9 and -".to_string());
        }
        if self.paths().is_empty() {
            found.insert(INPUTS, "is needed: at least one stream to read".to_string());
        }
        if let Some(line) = self.set_lines().iter().find(|l| !l.contains('=')) {
            found.insert(SETTINGS, format!("holds a line with no =: {line}"));
        }
        if let Err(why) = self.copies() {
            found.insert(COPIES_AT, why);
        }
        let number = "is not a whole number above 0";
        if self.snapshot().is_none() {
            found.insert(SNAPSHOT_AT, number.to_string());
        }
        if self.fuel().is_none() {
            found.insert(FUEL_AT, number.to_string());
        }
        if self.memory_bytes().is_none() {
            found.insert(MEMORY_AT, number.to_string());
        }
        found
    }

    /// The `fx run` command for the same module, a flag a line.
    pub(crate) fn command(&self) -> String {
        let file = self.module.as_ref().map_or("module.wasm", |m| &m.file);
        let mut words = vec![format!("fx run {}", quoted(file))];
        for path in self.paths() {
            words.push(format!("--in {}", quoted(&path)));
        }
        for line in self.set_lines() {
            words.push(format!("--set {}", quoted(line)));
        }
        if !self.copies.trim().is_empty() {
            words.push(format!("--copies {}", quoted(self.copies.trim())));
        }
        words.push(format!("--as {}", quoted(&format!("/proc/{}", self.name))));
        words.join(" \\\n  ")
    }

    /// What the command leaves at its default, because `fx run` has no flag
    /// for it.
    pub(crate) fn beyond_fx(&self) -> Option<String> {
        let changed: Vec<&str> = [
            ("snapshot cadence", &self.snapshot, SNAPSHOT),
            ("fuel", &self.fuel, FUEL),
            ("memory", &self.memory, MEMORY),
        ]
        .iter()
        .filter(|(_, is, usual)| is.trim() != *usual)
        .map(|(what, ..)| *what)
        .collect();
        (!changed.is_empty()).then(|| {
            format!(
                "fx run has no flag for {}, so this command would ask for the default.",
                changed.join(", ")
            )
        })
    }
}

/// A name for a module file: its own, as far as a program's id allows.
pub(crate) fn suggested(file: &str) -> String {
    let stem = file.rsplit_once('.').map_or(file, |(stem, _)| stem);
    let mut name = String::new();
    for c in stem.chars().map(|c| c.to_ascii_lowercase()) {
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            name.push(c);
        } else if !name.is_empty() && !name.ends_with('-') {
            name.push('-');
        }
        if name.len() == 64 {
            break;
        }
    }
    name.trim_end_matches('-').to_string()
}

/// A file's length as a person reads it.
pub(crate) fn size(bytes: u64) -> String {
    match bytes {
        0..1024 => format!("{bytes} bytes"),
        1024..1_048_576 => format!("{} KiB", bytes >> 10),
        _ => format!("{} MiB", bytes >> 20),
    }
}

/// Why a file of `bytes` bytes is not read at all.
pub(crate) fn unfit(bytes: u64) -> Option<String> {
    if bytes == 0 {
        Some("is empty".to_string())
    } else if bytes > MOST_BYTES {
        Some(format!(
            "is {}, and a module is at most {}. It was not read",
            size(bytes),
            size(MOST_BYTES)
        ))
    } else {
        None
    }
}

/// The form as it stands on the page.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub(crate) struct Form {
    pub(crate) filled: Filled,
    /// What is wrong with the file last chosen.
    pub(crate) file_fault: Option<String>,
    /// The person typed a name, so a file no longer suggests one.
    pub(crate) named: bool,
    /// Counts the files chosen: one that is read late is dropped.
    pub(crate) picked: u32,
    /// The file the name was last suggested from, by that count. The name's
    /// field is made anew when this changes, so typing must not change it.
    pub(crate) suggested: u32,
    /// The fields the person has been in.
    pub(crate) seen: BTreeSet<&'static str>,
}

impl Form {
    /// A file was chosen and is about to be read. The last one is let go.
    pub(crate) fn pick(&mut self) -> u32 {
        self.picked = self.picked.wrapping_add(1);
        self.filled.module = None;
        self.file_fault = None;
        self.seen.insert(FILE);
        self.picked
    }

    /// File `picked`, called `file`, as it was read.
    pub(crate) fn read(&mut self, picked: u32, file: String, read: Result<Vec<u8>, String>) {
        if picked != self.picked {
            return;
        }
        if !self.named {
            self.filled.name = suggested(&file);
            self.suggested = picked;
        }
        let read = read.and_then(|bytes| {
            let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
            unfit(len).map_or(Ok(bytes), Err)
        });
        match read {
            Ok(bytes) => {
                let bytes = Arc::new(bytes);
                self.filled.module = Some(Module { file, bytes });
            }
            Err(why) => self.file_fault = Some(why),
        }
    }

    /// The person typed in the name's field. Emptied, it takes a file's again.
    pub(crate) fn type_name(&mut self, text: String) {
        self.named = !text.is_empty();
        self.filled.name = text;
    }

    /// The problem to show beside the field at `place`, if it is time to.
    pub(crate) fn said(&self, place: &str) -> Option<String> {
        if place == FILE && self.file_fault.is_some() {
            return self.file_fault.clone();
        }
        let shown = self.seen.contains(place);
        self.filled.problems().remove(place).filter(|_| shown)
    }
}

/// What a look at the module and the cluster says.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum Look {
    Looking,
    Found(Box<Found>),
    /// The cluster did not answer, and is asked again.
    Failed(String),
}

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub(crate) struct Found {
    /// What was looked at.
    pub(crate) about: Filled,
    /// What the check of the module found.
    pub(crate) module: Vec<String>,
    /// Every reason it cannot run.
    pub(crate) missing: Vec<String>,
    pub(crate) unchecked: Vec<String>,
    /// What a person should know before pressing Run.
    pub(crate) note: Option<String>,
    /// The request, once there is enough to make one.
    pub(crate) request: Option<String>,
    /// The copies a program gets here when none are given.
    pub(crate) room: Option<u32>,
}

impl Look {
    /// Whether the check passed for exactly `filled`.
    pub(crate) fn ready(&self, filled: &Filled) -> bool {
        matches!(self, Look::Found(f)
            if f.about == *filled && f.missing.is_empty() && f.request.is_some())
    }

    /// The copies a program gets here when none are given, once it is known.
    pub(crate) fn room(&self) -> Option<u32> {
        match self {
            Look::Found(found) => found.room,
            _ => None,
        }
    }
}

/// How much of the module a request that was not sent left on the cluster.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Left {
    Nothing,
    Partly,
    Module,
}

/// What became of a request.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum Sent {
    Asking,
    Accepted {
        id: String,
        /// Where admission's answer is, as a path.
        decision: String,
        unchecked: Vec<String>,
    },
    Refused {
        reason: String,
        detail: String,
        decision: String,
    },
    /// No request was sent, and why.
    Kept {
        why: String,
        left: Left,
    },
    /// It is not known whether the request arrived.
    Maybe(String),
    /// The request arrived, and was not answered as it should be.
    Unsettled(String),
}

const STORED: &str = "The module is stored on the cluster";

impl Sent {
    /// What to tell of program `name`: whether all is well, a title and the
    /// rest. `None` while it waits.
    pub(crate) fn said(&self, name: &str) -> Option<(bool, String, String)> {
        Some(match self {
            Sent::Asking => return None,
            Sent::Accepted { .. } => (
                true,
                format!("{name} was accepted."),
                "A machine that can run it takes it next. Whether it runs is on the program's \
                 page."
                    .to_string(),
            ),
            Sent::Refused { reason, detail, .. } => (
                false,
                format!("Admission refused {name}: {reason}."),
                format!("{detail} {STORED}, and this request started nothing."),
            ),
            Sent::Kept { why, left } => {
                let left = match left {
                    Left::Nothing => "Nothing was written.".to_string(),
                    Left::Partly => "Part of the module may be stored on the cluster. No request \
                                     was sent, so nothing runs from it."
                        .to_string(),
                    Left::Module => {
                        format!("{STORED}. No request was sent, so nothing runs from it.")
                    }
                };
                (
                    false,
                    format!("{name} was not sent."),
                    format!("{why} {left}"),
                )
            }
            Sent::Maybe(why) => (
                false,
                format!("{name} may have been asked for."),
                format!(
                    "{why} {STORED}. Whether anything runs is not known. Look for it under \
                     Activity before you try again."
                ),
            ),
            // Admission may still take it, so a second try could run it twice.
            Sent::Unsettled(why) => (
                false,
                format!("{name} was asked for."),
                format!(
                    "{why} {STORED}. It may run already, or still be accepted. Look for it under \
                     Activity before you try again."
                ),
            ),
        })
    }
}

/// The last request this window sent, and what became of it.
#[derive(Clone, PartialEq, Debug)]
pub(crate) struct Last {
    /// The cluster it was sent to.
    pub(crate) place: Place,
    pub(crate) name: String,
    pub(crate) sent: Sent,
}

/// Sends one request at a time, and never one by itself. The app holds it, not
/// the page: a person who goes elsewhere meanwhile still finds the answer.
#[derive(Clone, Copy)]
pub(crate) struct Runner {
    pub(crate) last: Signal<Option<Last>>,
    pub(crate) send: Callback<Filled>,
    /// The state the page check asked the sample for. Read once: the router
    /// writes the address anew without it.
    pub(crate) shown: Signal<Option<String>>,
}

impl Runner {
    pub(crate) fn asking(&self) -> bool {
        waits(self.last.read().as_ref())
    }
}

fn waits(last: Option<&Last>) -> bool {
    last.is_some_and(|l| l.sent == Sent::Asking)
}

/// A runner for the cluster `on` names when a request is sent. For the app
/// alone.
pub(crate) fn use_runner(on: Signal<Option<connect::Form>>) -> Runner {
    let shown = use_signal(sample::asked);
    let mut last = use_signal(|| shown.peek().as_deref().and_then(sample::sent));
    let send = use_callback(move |filled: Filled| {
        let asking = waits(last.peek().as_ref());
        let Some(on) = on.peek().clone().filter(|_| !asking) else {
            return;
        };
        let asked = Last {
            place: on.place(),
            name: filled.name.clone(),
            sent: Sent::Asking,
        };
        last.set(Some(asked.clone()));
        spawn(async move {
            let sent = send(on, filled).await;
            last.set(Some(Last { sent, ..asked }));
        });
    });
    Runner { last, send, shown }
}

/// The form, and what the module and the cluster say of it, looked at again
/// when it changes and every few seconds.
pub(crate) fn use_run_form() -> (Signal<Form>, Signal<Look>) {
    let on = use_context::<connect::First>().cluster;
    let shown = use_context::<Runner>().shown;
    let form = use_signal(|| sample::form(shown.peek().as_deref()));
    let look = use_signal(|| match &*on.peek() {
        Some(_) => Look::Looking,
        None => sample::look(shown.peek().as_deref(), &form.peek().filled),
    });
    use_future(move || {
        let on = on.peek().clone();
        async move {
            if let Some(on) = on {
                follow(on, form, look).await;
            }
        }
    });
    (form, look)
}

#[cfg(all(feature = "desktop", unix))]
use crate::running::{follow, send};

/// Never called: only the desktop build has a cluster.
#[cfg(not(all(feature = "desktop", unix)))]
async fn follow(_: connect::Form, _: Signal<Form>, _: Signal<Look>) {}

#[cfg(not(all(feature = "desktop", unix)))]
async fn send(_: connect::Form, _: Filled) -> Sent {
    Sent::Kept {
        why: "This build sends nothing.".to_string(),
        left: Left::Nothing,
    }
}

/// What the sample shows. The page check asks for each state by address
/// (`?state=run-refused`), so it can look at them without a cluster.
mod sample {
    use super::{Arc, Filled, Form, Found, Last, Left, Look, Module, Place, Sent};

    pub(super) fn asked() -> Option<String> {
        let state = crate::page::asked_state()?;
        state.strip_prefix("run-").map(str::to_string)
    }

    pub(super) fn form(asked: Option<&str>) -> Form {
        let mut form = Form::default();
        if asked.is_some() {
            form.filled = Filled {
                module: Some(Module {
                    file: "stats.wasm".to_string(),
                    bytes: Arc::new(vec![0; 48 << 10]),
                }),
                name: "stats".to_string(),
                inputs: "/stream/orders".to_string(),
                ..Filled::default()
            };
        }
        form
    }

    pub(super) fn look(asked: Option<&str>, filled: &Filled) -> Look {
        let found = |missing: &[&str]| {
            Look::Found(Box::new(Found {
                about: filled.clone(),
                module: vec!["Workload contract 0.4.0. It takes no settings.".to_string()],
                missing: missing.iter().map(|m| (*m).to_string()).collect(),
                request: Some(
                    "{\n  \"id\": \"stats\",\n  \"replication_factor\": 3\n}".to_string(),
                ),
                ..Found::default()
            }))
        };
        match asked {
            Some("looking") => Look::Looking,
            Some("failed") => Look::Failed("No broker answered within 5 seconds.".to_string()),
            Some("missing") => found(&[
                "There is no stream orders, so the workload would have nothing to read. Nothing was written.",
                "No machine is up to run it.",
            ]),
            Some(_) => found(&[]),
            None => Look::Found(Box::default()),
        }
    }

    pub(super) fn sent(asked: &str) -> Option<Last> {
        let sent = match asked {
            "asking" => Sent::Asking,
            "accepted" => Sent::Accepted {
                id: "stats".to_string(),
                decision: "/proc/admission@4122".to_string(),
                unchecked: Vec::new(),
            },
            "refused" => Sent::Refused {
                reason: "quota".to_string(),
                detail: "The namespace may have 8 workloads, and has 8.".to_string(),
                decision: "/proc/admission@4123".to_string(),
            },
            "maybe" => Sent::Maybe(
                "No answer within 5 seconds. The request may be at sys.intake:9402.".to_string(),
            ),
            "denied" => Sent::Kept {
                why: "Your token may not write modules: that takes the grant cache.write on the \
                      modules cache, which an operator gives."
                    .to_string(),
                left: Left::Nothing,
            },
            _ => return None,
        };
        Some(Last {
            place: Place::Sample,
            name: "stats".to_string(),
            sent,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filled() -> Filled {
        sample::form(Some("ready")).filled
    }

    #[test]
    fn the_command_is_fx_runs_for_what_is_typed() {
        let mut filled = filled();
        filled.inputs = "orders\n\n /proc/prices \n".to_string();
        filled.settings = "above=80\nnote=a b".to_string();
        assert_eq!(filled.paths(), ["/stream/orders", "/proc/prices"]);
        assert_eq!(
            filled.command(),
            "fx run stats.wasm \\\n  --in /stream/orders \\\n  --in /proc/prices \\\n  \
             --set above=80 \\\n  --set 'note=a b' \\\n  --as /proc/stats"
        );
        assert_eq!(filled.beyond_fx(), None);
        filled.copies = "2".to_string();
        assert!(filled.command().contains("  --copies 2 \\\n  --as"));
        assert_eq!(filled.beyond_fx(), None);
        filled.fuel = "1".to_string();
        assert!(filled.beyond_fx().unwrap().contains("no flag for fuel"));
    }

    #[test]
    fn what_can_be_said_of_a_form_without_a_cluster() {
        assert!(filled().problems().is_empty());
        let empty = Filled::default().problems();
        assert_eq!(empty.keys().collect::<Vec<_>>(), [&FILE, &INPUTS, &NAME]);
        let wrong = Filled {
            name: "Stats".to_string(),
            settings: "above".to_string(),
            copies: "0".to_string(),
            snapshot: "0".to_string(),
            fuel: "x".to_string(),
            memory: u64::MAX.to_string(),
            ..filled()
        };
        assert_eq!(wrong.problems().len(), 6);
    }

    #[test]
    fn a_file_suggests_a_name_until_one_is_typed() {
        assert_eq!(suggested("My_Stats.v2.wasm"), "my-stats-v2");
        assert_eq!(suggested("--.wasm"), "");
        assert_eq!(suggested(&"a".repeat(80)).len(), 64);
        let mut form = Form::default();
        let picked = form.pick();
        form.read(picked, "stats.wasm".to_string(), Ok(vec![1]));
        assert_eq!(form.filled.name, "stats");
        assert_eq!(form.suggested, picked);
        // Another number here would make the field anew under a person typing.
        form.type_name("t".to_string());
        assert_eq!(form.suggested, picked);
        let picked = form.pick();
        form.read(picked, "other.wasm".to_string(), Ok(vec![1]));
        assert_eq!(form.filled.name, "t");
    }

    #[test]
    fn a_file_too_large_or_read_late_is_not_taken() {
        assert_eq!(unfit(MOST_BYTES), None);
        let why = unfit(MOST_BYTES.saturating_add(1)).unwrap();
        assert!(why.contains("at most 64 MiB"), "{why}");
        let mut form = Form::default();
        let first = form.pick();
        let second = form.pick();
        form.read(first, "first.wasm".to_string(), Ok(vec![1]));
        assert_eq!(form.filled.module, None);
        form.read(second, "second.wasm".to_string(), Ok(Vec::new()));
        assert_eq!(form.filled.module, None);
        assert_eq!(form.said(FILE).as_deref(), Some("is empty"));
    }

    #[test]
    fn a_look_is_good_only_for_what_was_looked_at() {
        let filled = filled();
        let look = sample::look(Some("ready"), &filled);
        assert!(look.ready(&filled));
        let other = Filled {
            name: "other".to_string(),
            ..filled.clone()
        };
        assert!(!look.ready(&other));
        assert!(!sample::look(Some("missing"), &filled).ready(&filled));
        assert!(!Look::Looking.ready(&filled));
    }

    #[test]
    fn the_next_request_waits_for_the_last_ones_answer() {
        assert!(!waits(None));
        assert!(waits(sample::sent("asking").as_ref()));
        for answered in ["accepted", "refused", "maybe", "denied"] {
            assert!(!waits(sample::sent(answered).as_ref()), "{answered}");
        }
    }

    #[test]
    fn every_outcome_says_what_is_left_behind() {
        let said = |sent: Sent| sent.said("stats").unwrap().2;
        assert_eq!(Sent::Asking.said("stats"), None);
        let refused = sample::sent("refused").unwrap().sent;
        assert!(said(refused).contains("is stored on the cluster, and this request started"));
        let kept = |left| {
            said(Sent::Kept {
                why: "Why.".to_string(),
                left,
            })
        };
        assert_eq!(kept(Left::Nothing), "Why. Nothing was written.");
        assert!(kept(Left::Partly).contains("Part of the module may be stored"));
        assert!(kept(Left::Module).contains("nothing runs from it"));
        for lost in [
            Sent::Maybe("Why.".to_string()),
            Sent::Unsettled("Why.".to_string()),
        ] {
            assert!(said(lost).contains("before you try again"));
        }
    }
}
