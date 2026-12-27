//! What each app is, from admission's decisions and nothing else ([apps.md],
//! decision 0025).
//!
//! Admission holds an [`Apps`] and asks it before it accepts a request about an
//! app. A client folds the accepted ones through the same functions, so both
//! have the same apps at the same offset. Who may ask is not checked here: the
//! rule table has the grants, and takes a step from the program `apps` alone.
//!
//! [apps.md]: ../../docs/components/apps.md

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::request::{self, App, Item, Less, Refused, invalid, refused, shown};
use crate::text::is_id;

/// Every app there is or was.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Apps {
    apps: BTreeMap<String, Kept>,
    /// Each program an app ever started, whose it is, and as it was last. It
    /// stays when the program goes, since its streams do. One that an update
    /// has yet to start is not here: it is its app's while the update goes on.
    programs: BTreeMap<String, (String, Item)>,
}

/// One app.
#[derive(Clone, Debug, PartialEq)]
pub struct Kept {
    /// What it was last asked to be, and is once no update is under way.
    pub app: App,
    /// What it was before its last update, for going back to.
    pub before: Option<App>,
    /// The offset of the decision that made it so, and who asked.
    pub at: u64,
    pub by: String,
    pub state: State,
    /// Set for a copy of another app, which is there for some hours.
    pub copy: Option<Copied>,
}

/// What a copy is of ([copies-and-undo.md]).
///
/// [copies-and-undo.md]: ../../docs/components/copies-and-undo.md
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Copied {
    /// The app.
    pub of: String,
    /// The request that made it. A later request is about the same copy.
    pub at: u64,
    /// How long it was asked to be there from then on. Somebody may have kept it,
    /// or it may be over sooner: `vm-placement` says so.
    pub hours: u64,
}

#[derive(Clone, Debug, PartialEq)]
pub enum State {
    Running,
    Stopped,
    Updating(Update),
    /// An update ended with some programs on the new version and some not.
    Halfway,
}

/// An update under way.
#[derive(Clone, Debug, PartialEq)]
pub struct Update {
    /// All it does, in order, but for the wait before anything stops.
    pub steps: Vec<Step>,
    /// How many of them were decided.
    pub decided: usize,
    /// The programs that went back, once it is going back.
    pub back: BTreeSet<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    pub does: Do,
    pub program: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Do {
    BackUp,
    Change,
    Stop,
}

impl Do {
    pub fn as_str(self) -> &'static str {
        match self {
            Do::BackUp => "back-up",
            Do::Change => "change",
            Do::Stop => "stop",
        }
    }

    pub(crate) fn named(name: &str) -> Option<Do> {
        let all = [Do::BackUp, Do::Change, Do::Stop];
        all.into_iter().find(|does| does.as_str() == name)
    }
}

/// What an accepted request makes happen, for whoever runs the item.
#[derive(Clone, Debug, PartialEq)]
pub enum Act {
    /// Run the item as it says: start it, or change what runs to it.
    Run(Item),
    Stop(Item),
    /// Stop a VM, by its name, and back it up. It stays stopped until it is
    /// changed or goes back, so nothing is written that the backup lacks.
    BackUp(String),
    /// Put a VM back to what the update's own backup holds.
    Restore(Item),
    /// Copy these VMs of another app.
    Copy(Copying),
    /// The app is a copy, and stays.
    Keep,
    /// The app is a copy, and goes now.
    End,
}

/// The VMs of an app's copy, all from one moment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Copying {
    pub hours: u64,
    /// Each of the copy's VMs, by its name.
    pub vms: BTreeMap<String, CopiedVm>,
    /// Every network that a card of theirs is on.
    pub networks: BTreeSet<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CopiedVm {
    /// The VM it is a copy of.
    pub of: String,
    pub less: Less,
}

/// What an update does to one program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    Same,
    New,
    /// The fields that differ, such as `module` or `settings`.
    Changed(Vec<String>),
    Gone,
}

impl Apps {
    pub fn get(&self, name: &str) -> Option<&Kept> {
        self.apps.get(name)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &Kept)> {
        self.apps.iter().map(|(name, kept)| (name.as_str(), kept))
    }

    /// Each program the app `key` ever started, and as it was last.
    pub fn programs_of(&self, key: &str) -> impl Iterator<Item = (&str, &Item)> {
        let all = self.programs.iter();
        all.filter(move |(_, (app, _))| app == key)
            .map(|(name, (_, item))| (name.as_str(), item))
    }

    /// Every program of every app, with its app.
    pub(crate) fn programs(&self) -> impl Iterator<Item = (&str, &Item)> {
        self.programs
            .values()
            .map(|(app, item)| (app.as_str(), item))
    }

    pub(crate) fn put(&mut self, key: &str, kept: Kept, programs: Vec<Item>) {
        self.apps.insert(key.to_owned(), kept);
        for item in programs {
            let name = item.name().to_owned();
            self.programs.insert(name, (key.to_owned(), item));
        }
    }

    /// The app that program `name` is of. The name alone does not say:
    /// `web-db-x` can be `db-x` of `web` or `x` of `web-db`.
    pub fn whose(&self, name: &str) -> Option<&str> {
        let ran = self.programs.get(name).map(|(app, _)| app.as_str());
        ran.or_else(|| {
            let mut updating = self
                .iter()
                .filter(|(_, kept)| matches!(kept.state, State::Updating(_)));
            updating
                .find(|(_, kept)| kept.app.items.iter().any(|item| item.name() == name))
                .map(|(app, _)| app)
        })
    }

    /// Takes the accepted request at `at`. For a client that folds the
    /// decisions: a type that is not about apps changes nothing.
    pub fn take(
        &mut self,
        at: u64,
        by: &str,
        kind: &str,
        key: &str,
        body: &Value,
    ) -> Result<Vec<Act>, Refused> {
        match kind {
            "ninelives:app/start@1" => self.start(at, by, key, body),
            "ninelives:app/update@1" => self.update(at, by, key, body),
            "ninelives:app/stop@1" => self.stop(at, by, key, body),
            "ninelives:app/step@1" => self.step(key, body),
            "ninelives:app/copy@1" => self.copy(at, by, key, body),
            "ninelives:app/keep@1" => self.keep_copy(key, body),
            "ninelives:app/end@1" => self.end_copy(key, body),
            _ => Ok(Vec::new()),
        }
    }

    /// An `app/start@1` request. An app that was stopped starts again as what
    /// it was: its programs go on from their own streams.
    pub fn start(
        &mut self,
        at: u64,
        by: &str,
        key: &str,
        body: &Value,
    ) -> Result<Vec<Act>, Refused> {
        let app = request::start(key, body)?;
        let (mut before, mut copy) = (None, None);
        if let Some(kept) = self.apps.get(key) {
            if kept.state != State::Stopped {
                return refused("exists", format!("{key} is there already"));
            }
            same_entry(key, &kept.app, &app)?;
            before = Some(kept.app.clone()).filter(|before| *before != app);
            copy.clone_from(&kept.copy);
        }
        self.may_hold(key, &app)?;
        let acts = app.items.iter().cloned().map(Act::Run).collect();
        for item in &app.items {
            self.programs
                .insert(item.name().to_owned(), (key.to_owned(), item.clone()));
        }
        let kept = Kept {
            app,
            before,
            at,
            by: by.to_owned(),
            state: State::Running,
            copy,
        };
        self.apps.insert(key.to_owned(), kept);
        Ok(acts)
    }

    /// An `app/copy@1` request: another app as it is now, under the name `key`.
    ///
    /// Its programs are held as the app's are described, on the app's networks, so
    /// that the update that the app gets is the same for its copy.
    pub fn copy(
        &mut self,
        at: u64,
        by: &str,
        key: &str,
        body: &Value,
    ) -> Result<Vec<Act>, Refused> {
        let asked = request::copy(key, body)?;
        if self.apps.contains_key(key) {
            return refused("exists", format!("{key} is there already"));
        }
        let Some(original) = self.apps.get(&asked.of) else {
            return no_such(&asked.of);
        };
        if original.copy.is_some() {
            let why = format!("{} is a copy itself", asked.of);
            return refused("is_copy", why);
        }
        if matches!(original.state, State::Updating(_)) {
            return refused("update_running", format!("{} is being updated", asked.of));
        }
        let mut named = asked.without.iter().chain(asked.less.keys());
        if let Some(name) = named.find(|name| original.app.items.iter().all(|i| i.name() != *name))
        {
            return refused(
                "no_such",
                format!("{} has no program {}", asked.of, shown(name)),
            );
        }
        let mut copying = Copying {
            hours: asked.hours,
            vms: BTreeMap::new(),
            networks: BTreeSet::new(),
        };
        let mut items = Vec::new();
        let copied = (original.app.items.iter()).filter(|i| !asked.without.contains(i.name()));
        for item in copied {
            let Item::Resource {
                kind,
                key: of,
                body,
            } = item
            else {
                // It would need the state it has now, and felixd starts none from
                // another's.
                let what = format!("copying {}, which isn't a VM,", item.name());
                return refused("not_supported", format!("{what} isn't built yet"));
            };
            let name = copied_name(&asked.of, key, of);
            if !is_id(&name, 64) {
                return invalid(format!("{name} would be too long a name"));
            }
            let less = asked.less.get(of).copied().unwrap_or_default();
            let mut body = body.clone();
            if let Some(body) = body.as_object_mut() {
                for (field, less) in [("vcpus", less.vcpus), ("memory_mib", less.memory_mib)] {
                    if let Some(less) = less {
                        body.insert(field.to_owned(), less.into());
                    }
                }
            }
            let cards = body.get("nics").and_then(Value::as_array);
            let networks = cards.into_iter().flatten().filter_map(|n| n.get("network"));
            let networks = networks.filter_map(Value::as_str).map(str::to_owned);
            copying.networks.extend(networks);
            let of = of.clone();
            copying.vms.insert(name.clone(), CopiedVm { of, less });
            items.push(Item::Resource {
                kind: kind.clone(),
                key: name,
                body,
            });
        }
        if items.is_empty() {
            return invalid("nothing is left to copy");
        }
        let app = App {
            entry: original.app.entry.clone(),
            items,
        };
        let state = match original.state {
            State::Stopped => State::Stopped,
            _ => State::Running,
        };
        self.may_hold(key, &app)?;
        let programs = app.items.clone();
        let kept = Kept {
            app,
            before: None,
            at,
            by: by.to_owned(),
            state,
            copy: Some(Copied {
                of: asked.of,
                at,
                hours: asked.hours,
            }),
        };
        self.put(key, kept, programs);
        Ok(vec![Act::Copy(copying)])
    }

    /// An `app/keep@1` request. Whether there is the room for it is
    /// `vm-placement`'s to say.
    pub fn keep_copy(&self, key: &str, body: &Value) -> Result<Vec<Act>, Refused> {
        request::of_copy(key, body)?;
        self.a_copy(key).map(|_| vec![Act::Keep])
    }

    /// An `app/end@1` request. The copy is here until `vm-placement` says that
    /// nothing of it is left.
    pub fn end_copy(&self, key: &str, body: &Value) -> Result<Vec<Act>, Refused> {
        request::of_copy(key, body)?;
        self.a_copy(key).map(|_| vec![Act::End])
    }

    fn a_copy(&self, key: &str) -> Result<&Copied, Refused> {
        let Some(kept) = self.apps.get(key) else {
            return no_such(key);
        };
        let why = || format!("{key} is no copy, and nothing of it goes by itself");
        kept.copy
            .as_ref()
            .map_or_else(|| refused("not_a_copy", why()), Ok)
    }

    /// An `app/update@1` request. Nothing happens yet: its steps are asked for
    /// one by one.
    pub fn update(
        &mut self,
        at: u64,
        by: &str,
        key: &str,
        body: &Value,
    ) -> Result<Vec<Act>, Refused> {
        let next = request::start(key, body)?;
        let changes = self.changes(key, &next)?;
        self.updated(at, by, key, next, &changes)?;
        Ok(Vec::new())
    }

    /// The same for who has read the request, and has its [`Apps::changes`].
    pub fn updated(
        &mut self,
        at: u64,
        by: &str,
        key: &str,
        next: App,
        changes: &[(String, Change)],
    ) -> Result<(), Refused> {
        let steps = steps(&next, changes);
        let Some(kept) = self.apps.get_mut(key) else {
            return no_such(key);
        };
        let before = std::mem::replace(&mut kept.app, next);
        *kept = Kept {
            app: kept.app.clone(),
            before: Some(before),
            at,
            by: by.to_owned(),
            state: State::Updating(Update {
                steps,
                decided: 0,
                back: BTreeSet::new(),
            }),
            copy: kept.copy.clone(),
        };
        Ok(())
    }

    /// An `app/stop@1` request. It ends an update that is under way.
    pub fn stop(
        &mut self,
        at: u64,
        by: &str,
        key: &str,
        body: &Value,
    ) -> Result<Vec<Act>, Refused> {
        request::stop(key, body)?;
        let runs = self.running(key);
        let Some(kept) = self.apps.get_mut(key) else {
            return no_such(key);
        };
        if kept.state == State::Stopped {
            return refused("not_running", format!("{key} is stopped"));
        }
        // What it is now, where an update got only so far.
        kept.app.items.clone_from(&runs);
        kept.at = at;
        by.clone_into(&mut kept.by);
        kept.state = State::Stopped;
        Ok(runs.into_iter().map(Act::Stop).collect())
    }

    /// What an update of `key` to `next` would change, for the page to show
    /// before it is asked for, and for admission to refuse. In the order of
    /// `next`, then what is gone.
    pub fn changes(&self, key: &str, next: &App) -> Result<Vec<(String, Change)>, Refused> {
        let Some(kept) = self.apps.get(key) else {
            return no_such(key);
        };
        match &kept.state {
            State::Running | State::Halfway => {}
            State::Stopped => {
                return refused(
                    "not_running",
                    format!("{key} is stopped, so start it instead"),
                );
            }
            State::Updating(_) => {
                return refused("update_running", format!("{key} is being updated"));
            }
        }
        same_entry(key, &kept.app, next)?;
        self.may_hold(key, next)?;
        let runs = self.running(key);
        let find = |items: &[Item], name: &str| items.iter().find(|i| i.name() == name).cloned();
        let mut changes = Vec::with_capacity(next.items.len());
        for item in &next.items {
            let change = match find(&runs, item.name()) {
                None => Change::New,
                Some(was) => match differ(&was, item) {
                    fields if fields.is_empty() => Change::Same,
                    fields => Change::Changed(fields),
                },
            };
            changes.push((item.name().to_owned(), change));
        }
        for was in &runs {
            if find(&next.items, was.name()).is_none() {
                changes.push((was.name().to_owned(), Change::Gone));
            }
        }
        Ok(changes)
    }

    /// An `app/step@1` request for `key`, which only `apps` makes:
    /// `{"update": 9120, "do": "change", "program": "receipts-desk"}`. With `gone`
    /// it says that a copy is over, and then `update` is the request for it.
    pub fn step(&mut self, key: &str, body: &Value) -> Result<Vec<Act>, Refused> {
        let asked = Asked::read(body)?;
        if asked.what == What::Gone {
            if self.a_copy(key)?.at != asked.update {
                return refused("no_such", format!("{key} is another copy by now"));
            }
            self.apps.remove(key);
            self.programs.retain(|_, (app, _)| app != key);
            return Ok(Vec::new());
        }
        let Some(kept) = self.apps.get_mut(key) else {
            return no_such(key);
        };
        let Kept {
            app,
            before: Some(before),
            state: State::Updating(update),
            at,
            ..
        } = kept
        else {
            return refused("no_such_update", format!("{key} is not being updated"));
        };
        if asked.update != *at {
            return refused(
                "no_such_update",
                format!(
                    "the update of {key} is the one at {at}, not {}",
                    asked.update
                ),
            );
        }
        let item = |app: &App, name: &str| app.items.iter().find(|i| i.name() == name).cloned();
        match asked.what {
            What::Forward(step) => {
                // One by one, in order, and never on after going back began.
                let next = update.steps.get(update.decided);
                if !update.back.is_empty() || next != Some(&step) {
                    return refused("not_next", format!("{} is not the next step", step.shown()));
                }
                let found = match step.does {
                    Do::Stop => item(before, &step.program),
                    Do::BackUp | Do::Change => item(app, &step.program),
                };
                let Some(found) = found else {
                    return refused("not_next", format!("{} is not of {key}", step.shown()));
                };
                update.decided = update.decided.saturating_add(1);
                Ok(vec![match step.does {
                    Do::BackUp => Act::BackUp(step.program),
                    Do::Stop => Act::Stop(found),
                    Do::Change => {
                        self.programs
                            .insert(step.program, (key.to_owned(), found.clone()));
                        Act::Run(found)
                    }
                }])
            }
            What::Back(program) => {
                let did = update
                    .last_steps()
                    .into_iter()
                    .find(|step| step.program == program)
                    .map(|step| step.does)
                    .filter(|_| !update.back.contains(&program));
                let act = match (did, item(before, &program), item(app, &program)) {
                    (Some(Do::Change), Some(was @ Item::Resource { .. }), _) => Act::Restore(was),
                    // A VM that was only backed up starts again as it stopped.
                    (Some(_), Some(was), _) => Act::Run(was),
                    // It was new, so there is nothing it was before.
                    (Some(_), None, Some(new)) => Act::Stop(new),
                    _ => {
                        return refused(
                            "not_next",
                            format!("{} has nothing to go back from", shown(&program)),
                        );
                    }
                };
                if let Act::Restore(was) | Act::Run(was) = &act {
                    self.programs
                        .insert(program.clone(), (key.to_owned(), was.clone()));
                }
                update.back.insert(program);
                Ok(vec![act])
            }
            // Taken above.
            What::Gone => Ok(Vec::new()),
            What::End => {
                let last = update.last_steps().into_iter();
                let (stopped, left): (Vec<&Step>, Vec<&Step>) = last
                    .filter(|step| !update.back.contains(&step.program))
                    .partition(|step| step.does == Do::BackUp);
                let left = !left.is_empty();
                // A VM whose change never came is not left stopped.
                let acts = stopped
                    .iter()
                    .filter_map(|step| item(before, &step.program).map(Act::Run))
                    .collect();
                let whole = update.back.is_empty() && update.decided == update.steps.len();
                let runs = self.running(key);
                let Some(kept) = self.apps.get_mut(key) else {
                    return no_such(key);
                };
                kept.state = if whole || !left {
                    State::Running
                } else {
                    State::Halfway
                };
                if !whole
                    && !left
                    && let Some(before) = kept.before.take()
                {
                    // Nothing of the new version is left.
                    kept.app = before;
                }
                kept.app.items = runs;
                Ok(acts)
            }
        }
    }

    /// The programs of `key` that run now, each as it is, whatever an update
    /// has done so far.
    pub fn running(&self, key: &str) -> Vec<Item> {
        let Some(kept) = self.apps.get(key) else {
            return Vec::new();
        };
        let names: Vec<&str> = match (&kept.state, &kept.before) {
            (State::Stopped, _) => Vec::new(),
            (State::Updating(update), Some(before)) => {
                update.running(&before.items, &kept.app.items)
            }
            _ => kept.app.items.iter().map(Item::name).collect(),
        };
        let last = |name| self.programs.get(name).map(|(_, item)| item.clone());
        names.into_iter().filter_map(last).collect()
    }

    /// Whether `key` may hold every program of `app`: none is another app's,
    /// and none that ran before would find other streams under its name.
    fn may_hold(&self, key: &str, app: &App) -> Result<(), Refused> {
        for item in &app.items {
            let name = item.name();
            if let Some(holder) = self.whose(name)
                && holder != key
            {
                return refused("exists", format!("{name} is of the app {holder}"));
            }
            let Some((_, was)) = self.programs.get(name) else {
                continue;
            };
            match (was, item) {
                (Item::Workload { request: was, .. }, Item::Workload { request, .. }) => {
                    if streams(was) != streams(request) {
                        return refused(
                            "other_streams",
                            format!("{name} would read or write other streams than it did"),
                        );
                    }
                }
                (Item::Resource { kind: was, .. }, Item::Resource { kind, .. }) if was == kind => {}
                _ => return refused("another_kind", format!("{name} was not the same kind")),
            }
        }
        Ok(())
    }
}

impl Update {
    fn done(&self) -> impl DoubleEndedIterator<Item = &Step> {
        self.steps.iter().take(self.decided)
    }

    /// The last step decided of each program, newest first: what there is to
    /// go back from, in the order to do it.
    pub fn last_steps(&self) -> Vec<&Step> {
        let mut seen = BTreeSet::new();
        let last = self.done().rev();
        last.filter(|step| seen.insert(&step.program)).collect()
    }

    /// The names of what runs now, between `before` and `next`.
    fn running<'a>(&self, before: &'a [Item], next: &'a [Item]) -> Vec<&'a str> {
        let did = |does: Do, name: &str| {
            !self.back.contains(name)
                && self
                    .done()
                    .any(|step| step.does == does && step.program == name)
        };
        let old = before
            .iter()
            .map(Item::name)
            .filter(|name| !did(Do::Stop, name));
        let new = next.iter().map(Item::name).filter(|name| {
            did(Do::Change, name) && !before.iter().any(|item| item.name() == *name)
        });
        old.chain(new).collect()
    }
}

impl Step {
    fn shown(&self) -> String {
        format!("{} {}", self.does.as_str(), shown(&self.program))
    }
}

/// What an update does, in order: change and start in the order of the entry,
/// each VM backed up right before its own change, and stop what is gone last.
fn steps(next: &App, changes: &[(String, Change)]) -> Vec<Step> {
    let resource = |name: &str| {
        let item = next.items.iter().find(|item| item.name() == name);
        matches!(item, Some(Item::Resource { .. }))
    };
    let step = |does: Do, name: &str| Step {
        does,
        program: name.to_owned(),
    };
    let mut steps = Vec::new();
    for (name, change) in changes {
        if matches!(change, Change::Changed(_)) && resource(name) {
            steps.push(step(Do::BackUp, name));
        }
        if matches!(change, Change::Changed(_) | Change::New) {
            steps.push(step(Do::Change, name));
        }
    }
    let gone = changes.iter().filter(|(_, change)| *change == Change::Gone);
    steps.extend(gone.map(|(name, _)| step(Do::Stop, name)));
    steps
}

/// The body of an `app/step@1` request.
struct Asked {
    update: u64,
    what: What,
}

#[derive(PartialEq)]
enum What {
    Forward(Step),
    /// The program goes back to what it was before the update.
    Back(String),
    End,
    /// The app is a copy of which nothing is left. `update` is the request that
    /// made it.
    Gone,
}

impl Asked {
    fn read(body: &Value) -> Result<Asked, Refused> {
        let mut body = request::Body::new(body)?;
        let update = body.offset("update")?;
        let does = body.text("do")?;
        let what = match does.as_str() {
            "end" => What::End,
            "gone" => What::Gone,
            "back" => What::Back(body.text("program")?),
            _ => {
                let Some(does) = Do::named(&does) else {
                    return invalid(format!("{} is not a step", shown(&does)));
                };
                What::Forward(Step {
                    does,
                    program: body.text("program")?,
                })
            }
        };
        body.end()?;
        Ok(Asked { update, what })
    }
}

/// The name in the copy `copy` of the program `name` of the app `of`.
pub(crate) fn copied_name(of: &str, copy: &str, name: &str) -> String {
    let own = name.strip_prefix(of).unwrap_or(name);
    format!("{copy}-{}", own.trim_start_matches('-'))
}

fn no_such<T>(key: &str) -> Result<T, Refused> {
    refused("no_such", format!("there is no app {}", shown(key)))
}

fn same_entry(key: &str, runs: &App, next: &App) -> Result<(), Refused> {
    // Another program under the name would take over streams it cannot read.
    if runs.entry.entry == next.entry.entry {
        Ok(())
    } else {
        refused(
            "another_entry",
            format!("{key} is {}, not {}", runs.entry.entry, next.entry.entry),
        )
    }
}

/// What a workload cannot change once it has run: the streams it reads and
/// writes, and how many copies there are of each.
fn streams(request: &Value) -> [Option<&Value>; 4] {
    let spec = |field: &str| request.get("spec").and_then(|spec| spec.get(field));
    [
        spec("input"),
        spec("inputs"),
        spec("output"),
        request.get("replication_factor"),
    ]
}

/// The fields in which `was` and `next` differ, sorted. The library's own
/// labels don't count: a new version of the entry would otherwise restart every
/// program in it.
fn differ(was: &Item, next: &Item) -> Vec<String> {
    let fields = |item: &Item| -> BTreeMap<String, Value> {
        let whole = match item {
            Item::Workload { request, .. } => request.get("spec"),
            Item::Resource { body, .. } => Some(body),
        };
        let mut fields: BTreeMap<String, Value> = match whole {
            Some(Value::Object(fields)) => fields.clone().into_iter().collect(),
            Some(other) => [("body".to_owned(), other.clone())].into(),
            None => BTreeMap::new(),
        };
        if let Some(Value::Object(labels)) = fields.get_mut("labels") {
            labels.retain(|label, _| !label.starts_with("library."));
        }
        fields.retain(|_, value| !matches!(value, Value::Object(map) if map.is_empty()));
        fields
    };
    let (was, next) = (fields(was), fields(next));
    let names: BTreeSet<&String> = was.keys().chain(next.keys()).collect();
    names
        .into_iter()
        .filter(|name| was.get(*name) != next.get(*name))
        .cloned()
        .collect()
}
