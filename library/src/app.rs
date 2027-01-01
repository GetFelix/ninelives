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

use serde_json::{Map, Value, json};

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

/// The VMs and Wasm programs of an app's copy, all from one moment.
#[derive(Clone, Debug, PartialEq)]
pub struct Copying {
    pub hours: u64,
    /// Each of the copy's VMs, by its name.
    pub vms: BTreeMap<String, CopiedVm>,
    /// Every network that a card of theirs is on.
    pub networks: BTreeSet<String>,
    /// Each of the copy's Wasm programs, isolated onto copy-private streams.
    pub workloads: Vec<CopiedWorkload>,
}

/// One Wasm program copied into an app copy (copies-and-undo.md, "Programs in a copy").
#[derive(Clone, Debug, PartialEq)]
pub struct CopiedWorkload {
    /// The original workload id it is a copy of.
    pub of: String,
    /// The copied workload's id.
    pub id: String,
    /// The workload request for felixd, isolated onto copy-private streams.
    pub request: Value,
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
    /// that the update that the app gets is the same for its copy. Wasm programs
    /// run from their `start_from` seed (or fresh when given `null`) on streams
    /// isolated to the copy, with no credentials and no external effects.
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
        let mut named = asked
            .without
            .iter()
            .chain(asked.less.keys())
            .chain(asked.seeds.keys());
        if let Some(name) = named.find(|name| original.app.items.iter().all(|i| i.name() != *name))
        {
            return refused(
                "no_such",
                format!("{} has no program {}", asked.of, shown(name)),
            );
        }
        for name in asked.less.keys() {
            let is_vm = original
                .app
                .items
                .iter()
                .any(|i| matches!(i, Item::Resource { key: k, .. } if k == name));
            if !is_vm {
                return invalid(format!(
                    "{} is not a VM, so less does not apply",
                    shown(name)
                ));
            }
        }
        for name in asked.seeds.keys() {
            if asked.without.contains(name) {
                return invalid(format!(
                    "{} cannot be in both without and seeds",
                    shown(name)
                ));
            }
            let is_wl = original
                .app
                .items
                .iter()
                .any(|i| matches!(i, Item::Workload { id, .. } if id == name));
            if !is_wl {
                return invalid(format!(
                    "{} is not a Wasm program, so seeds does not apply",
                    shown(name)
                ));
            }
        }
        let kept_items: Vec<&Item> = original
            .app
            .items
            .iter()
            .filter(|i| !asked.without.contains(i.name()))
            .collect();
        if kept_items.is_empty() {
            return invalid("nothing is left to copy");
        }
        // Build the mapping of copied Wasm program ids first so intra-copy
        // streams (`wl.<sibling>.out`) rewrite consistently in any item order.
        let mut sibling_map = BTreeMap::new();
        for item in &kept_items {
            if let Item::Workload { id: of, .. } = item {
                let name = copied_name(&asked.of, key, of);
                if !is_id(&name, 64) {
                    return invalid(format!("{name} would be too long a name"));
                }
                sibling_map.insert(of.clone(), name);
            }
        }
        let state = match original.state {
            State::Stopped => State::Stopped,
            _ => State::Running,
        };
        let stopped = state == State::Stopped;
        let mut copying = Copying {
            hours: asked.hours,
            vms: BTreeMap::new(),
            networks: BTreeSet::new(),
            workloads: Vec::new(),
        };
        let mut items = Vec::with_capacity(kept_items.len());
        for item in kept_items {
            match item {
                Item::Resource {
                    kind,
                    key: of,
                    body,
                } => {
                    let name = copied_name(&asked.of, key, of);
                    if !is_id(&name, 64) {
                        return invalid(format!("{name} would be too long a name"));
                    }
                    let less = asked.less.get(of).copied().unwrap_or_default();
                    let mut body = body.clone();
                    if let Some(body) = body.as_object_mut() {
                        for (field, less) in
                            [("vcpus", less.vcpus), ("memory_mib", less.memory_mib)]
                        {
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
                Item::Workload { id: of, request } => {
                    let Some(seed) = asked.seeds.get(of) else {
                        return invalid(format!(
                            "program {} needs an entry in seeds (a felixd seed or null)",
                            shown(of)
                        ));
                    };
                    let Some(name) = sibling_map.get(of).cloned() else {
                        return invalid(format!("missing copied name for {}", shown(of)));
                    };
                    let copied_req = copy_workload_request(
                        of,
                        &name,
                        request,
                        seed.as_ref(),
                        &sibling_map,
                        stopped,
                    )?;
                    copying.workloads.push(CopiedWorkload {
                        of: of.clone(),
                        id: name.clone(),
                        request: copied_req.clone(),
                    });
                    items.push(Item::Workload {
                        id: name,
                        request: copied_req,
                    });
                }
            }
        }
        let app = App {
            entry: original.app.entry.clone(),
            items,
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
    /// `vm-placement`'s to say when the copy has VMs; a workloads-only copy is
    /// kept directly.
    pub fn keep_copy(&mut self, key: &str, body: &Value) -> Result<Vec<Act>, Refused> {
        request::of_copy(key, body)?;
        let _ = self.a_copy(key)?;
        let has_vms = self.apps.get(key).is_some_and(|k| {
            k.app
                .items
                .iter()
                .any(|i| matches!(i, Item::Resource { .. }))
        });
        if has_vms {
            Ok(vec![Act::Keep])
        } else {
            if let Some(kept) = self.apps.get_mut(key) {
                kept.copy = None;
            }
            Ok(Vec::new())
        }
    }

    /// An `app/end@1` request. Stops any running copied Wasm programs right
    /// away. If the copy has VMs it stays until `vm-placement` says nothing of
    /// it is left; a workloads-only copy is removed at once.
    pub fn end_copy(&mut self, key: &str, body: &Value) -> Result<Vec<Act>, Refused> {
        request::of_copy(key, body)?;
        let _ = self.a_copy(key)?;
        let has_vms = self.apps.get(key).is_some_and(|k| {
            k.app
                .items
                .iter()
                .any(|i| matches!(i, Item::Resource { .. }))
        });
        let mut acts: Vec<Act> = self
            .running(key)
            .into_iter()
            .filter(|i| matches!(i, Item::Workload { .. }))
            .map(Act::Stop)
            .collect();
        if has_vms {
            acts.push(Act::End);
        } else {
            self.apps.remove(key);
            self.programs.retain(|_, (app, _)| app != key);
        }
        Ok(acts)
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
            let stop: Vec<Act> = self
                .running(key)
                .into_iter()
                .filter(|item| matches!(item, Item::Workload { .. }))
                .map(Act::Stop)
                .collect();
            self.apps.remove(key);
            self.programs.retain(|_, (app, _)| app != key);
            return Ok(stop);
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

/// The minimum `spec.reads` level that felixd requires for `start_from`
/// (`felixd_core::seed::READS`).
const SEED_READS: u64 = 18;

/// Rewrites an original app's workload request into an isolated copy's request:
/// - New workload `id` (`copy_id`) and output stream (`wl.<copy_id>.out`).
/// - Intra-copy sibling outputs (`wl.<orig_sibling>.out`) point to the copy's
///   siblings (`wl.<copy_sibling>.out`); all other inputs are isolated onto
///   fresh copy-private `wl.<copy_id>.in` streams (invariant K1).
/// - External effects and credentials are stripped (`effects` removed, `names`
///   retains only `read` bindings remapped to the copy's streams).
/// - Optional `start_from` seed attached, bumping `reads` to at least 18.
fn copy_workload_request(
    of: &str,
    copy_id: &str,
    request: &Value,
    seed: Option<&Value>,
    siblings: &BTreeMap<String, String>,
    stopped: bool,
) -> Result<Value, Refused> {
    let mut copied = request.clone();
    let Some(req_obj) = copied.as_object_mut() else {
        return invalid(format!("workload {} is not a JSON object", shown(of)));
    };
    req_obj.insert("id".to_owned(), json!(copy_id));
    let Some(spec) = req_obj.get_mut("spec").and_then(Value::as_object_mut) else {
        return invalid(format!("workload {} has no spec object", shown(of)));
    };

    // Collect existing inputs (from `inputs` or single `input`).
    let mut old_inputs: Vec<String> = Vec::new();
    if let Some(arr) = spec.remove("inputs").and_then(|v| match v {
        Value::Array(a) => Some(a),
        _ => None,
    }) {
        for v in arr {
            if let Some(s) = v.as_str() {
                old_inputs.push(s.to_owned());
            }
        }
    }
    if let Some(Value::String(s)) = spec.remove("input") {
        old_inputs.push(s);
    }

    // Map each input stream to either the copied sibling's output or a fresh
    // copy-private input stream.
    let mut stream_map: BTreeMap<String, String> = BTreeMap::new();
    let mut sibling_streams: BTreeSet<String> = BTreeSet::new();
    let mut new_inputs: Vec<String> = Vec::with_capacity(old_inputs.len());
    let mut isolated_n: usize = 0;
    for old in old_inputs {
        let mapped = if let Some(orig_writer) =
            old.strip_prefix("wl.").and_then(|s| s.strip_suffix(".out"))
            && let Some(copy_writer) = siblings.get(orig_writer)
        {
            let target = format!("wl.{copy_writer}.out");
            sibling_streams.insert(old.clone());
            target
        } else {
            let target = if isolated_n == 0 {
                format!("wl.{copy_id}.in")
            } else {
                format!("wl.{copy_id}.in.{isolated_n}")
            };
            isolated_n = isolated_n.saturating_add(1);
            target
        };
        stream_map.insert(old, mapped.clone());
        new_inputs.push(mapped);
    }
    match new_inputs.as_slice() {
        [single] => {
            spec.insert("input".to_owned(), json!(single));
        }
        many if !many.is_empty() => {
            spec.insert("inputs".to_owned(), json!(many));
        }
        _ => {
            spec.insert("input".to_owned(), json!(format!("wl.{copy_id}.in")));
        }
    }

    spec.insert("output".to_owned(), json!(format!("wl.{copy_id}.out")));

    // Keep `reads_output` only for intra-copy sibling output streams.
    if let Some(Value::Object(ro)) = spec.remove("reads_output") {
        let mut new_ro = Map::new();
        for (old_stream, output_name) in ro {
            if sibling_streams.contains(&old_stream)
                && let Some(new_stream) = stream_map.get(&old_stream)
            {
                new_ro.insert(new_stream.clone(), output_name);
            }
        }
        if !new_ro.is_empty() {
            spec.insert("reads_output".to_owned(), Value::Object(new_ro));
        }
    }

    // Rewrite `names`: remap `read` bindings to isolated streams; strip all
    // `ask` (external effect/credential) bindings (invariant K1).
    if let Some(Value::Object(names)) = spec.remove("names") {
        let mut new_names = Map::new();
        for (logical, binding) in names {
            if let Some(old_stream) = binding.get("read").and_then(Value::as_str)
                && let Some(new_stream) = stream_map.get(old_stream)
            {
                new_names.insert(logical, json!({"read": new_stream}));
            }
        }
        if !new_names.is_empty() {
            spec.insert("names".to_owned(), Value::Object(new_names));
        }
    }

    // Strip external effects, credentials, and runtime/history fields.
    spec.remove("effects");
    for field in ["upgrades", "skips", "change", "owner", "record", "failure"] {
        spec.remove(field);
    }

    spec.insert(
        "state".to_owned(),
        json!(if stopped { "stopped" } else { "running" }),
    );

    if let Some(seed_val) = seed {
        spec.insert("start_from".to_owned(), seed_val.clone());
        let reads = spec.get("reads").and_then(Value::as_u64).unwrap_or(0);
        if reads < SEED_READS {
            spec.insert("reads".to_owned(), json!(SEED_READS));
        }
    } else {
        spec.remove("start_from");
    }

    Ok(copied)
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
