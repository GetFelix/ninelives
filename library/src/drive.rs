//! Carries out the updates of apps, one step at a time ([apps.md]): what the
//! system program `apps` does with each of its inputs.
//!
//! It asks admission for the next step and waits until that was decided and has
//! had its effect. When something fails it asks for the way back, and leaves
//! alone what cannot go back without losing something.
//!
//! It also says when nothing is left of a copy of an app, so that the copy's name is
//! free again ([copies-and-undo.md]).
//!
//! An ask can be lost, or its answer can be. So it is made again after a while.
//! Admission takes each step of an update once, and refuses the second.
//!
//! [apps.md]: ../../docs/components/apps.md
//! [copies-and-undo.md]: ../../docs/components/copies-and-undo.md

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};

use crate::app::{Apps, Do, State, Step, Update};
use crate::kept::{Text, value_to};
use crate::request::{Body, Item, Offer, Refused, invalid};

/// How long the changed programs have to become healthy, in milliseconds.
pub const WAIT: u64 = 10 * 60 * 1000;
/// Between two looks at them, and before the first after a change.
pub const LOOK: u64 = 10 * 1000;
/// How many looks in a row have to find all of them healthy. A program that starts
/// and dies over and over can be up at any one of them.
pub const LOOKS: u64 = 2;
/// Before an ask or a look that failed is made again.
pub const RETRY: u64 = 30 * 1000;
/// Before one is made again that nothing was heard of. Admission may be down.
pub const PATIENCE: u64 = 5 * 60 * 1000;

/// The most refusals kept until it is known which request was the ask. Anybody
/// who may ask admission for something can be refused about an app.
const MAX_REFUSALS: usize = 64;

/// One input of `apps`.
#[derive(Clone, Debug, PartialEq)]
pub enum Event {
    /// Admission accepted the request at `at`, of a person or of `apps`.
    Accepted {
        at: u64,
        by: String,
        kind: String,
        key: String,
        body: Value,
    },
    /// Admission refused the request at `at`, about the app `key`. It may be
    /// anybody's.
    Refused { at: u64, key: String, why: String },
    /// The ask `n` is the request at `at`. Without it, the ask failed or nobody
    /// knows.
    Asked { n: u64, at: Option<u64> },
    /// What the look `n` found of each program: nothing where it is healthy, and
    /// else why it isn't. Without `found`, the look failed.
    Looked {
        n: u64,
        found: Option<BTreeMap<String, Option<String>>>,
    },
    /// The backup of a VM that the step decided at `step` asked for ended.
    BackedUp { step: u64, ok: bool },
    /// Nothing is left of the copy `key` that the request at `at` asked for: its
    /// time was over, somebody ended it, or it was never made. This can come before
    /// the request.
    Over { key: String, at: u64 },
    /// Nothing but the time.
    Time,
}

/// What `apps` wants done. Each has a number of its own, by which the event that
/// answers it names it.
#[derive(Clone, Debug, PartialEq)]
pub enum Wish {
    Ask(Ask),
    Look(Look),
}

/// The app a step is asked for, and the body of the `app/step@1` request.
#[derive(Clone, Debug, PartialEq)]
pub struct Ask {
    pub n: u64,
    pub key: String,
    pub body: Value,
}

/// A look at how the programs of the app `key` do.
#[derive(Clone, Debug, PartialEq)]
pub struct Look {
    pub n: u64,
    pub key: String,
    /// The version whose rules say when each is healthy.
    pub entry: Offer,
    pub programs: BTreeMap<String, Program>,
}

/// A program to look at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Program {
    /// Whether it is a VM, and else a workload. The two may have one name.
    pub vm: bool,
    /// The request under which it is to run. What it did before that says
    /// nothing about the change.
    pub under: u64,
}

/// What one input comes to.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Moved {
    pub wishes: Vec<Wish>,
    /// How far each app's update is, where that changed, for people.
    pub told: Vec<(String, Value)>,
}

/// Every app, and where each update is.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Drive {
    apps: Apps,
    going: BTreeMap<String, Going>,
    /// The copies of which nothing is left, until admission has let them go.
    over: BTreeMap<String, Over>,
    /// The number of the last wish.
    wished: u64,
    /// What was told of each app last.
    told: BTreeMap<String, Value>,
}

/// What is known of one update beside what admission decided.
#[derive(Clone, Debug, Default, PartialEq)]
struct Going {
    asking: Option<Asking>,
    looking: Option<Wished>,
    /// Neither an ask nor a look is made before these.
    ask_from: u64,
    look_from: u64,
    /// When the last look that found anything was made.
    looked: Option<u64>,
    /// The decision whose backup has not ended.
    backing_up: Option<u64>,
    /// The decision that changed each program.
    changed: BTreeMap<String, u64>,
    /// The changed programs that were healthy at any time since.
    was_healthy: BTreeSet<String>,
    /// How many looks in a row found all of them healthy, and why each that isn't
    /// is not.
    well: u64,
    ill: BTreeMap<String, String>,
    /// When the last program was changed.
    since: u64,
    /// Why it goes back, once it does.
    failed: Option<String>,
    /// The programs admission did not let go back. They stay as they are.
    kept: BTreeSet<String>,
    /// Admission refused to end it. Asked again it would refuse again.
    stuck: bool,
}

/// A copy of which nothing is left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Over {
    /// The request that made it.
    at: u64,
    asking: Option<Wished>,
    ask_from: u64,
}

/// A wish that wasn't answered, and when it was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Wished {
    n: u64,
    since: u64,
}

/// A step that was asked for and is not decided yet.
#[derive(Clone, Debug, PartialEq)]
struct Asking {
    wished: Wished,
    does: String,
    program: Option<String>,
    /// The request it is, once that is known.
    at: Option<u64>,
    /// Until then, the refusals about this app: one can come first.
    refused: BTreeMap<u64, String>,
}

impl Drive {
    pub fn apps(&self) -> &Apps {
        &self.apps
    }

    /// Why the update of `key` goes back, if it does.
    pub fn failed(&self, key: &str) -> Option<&str> {
        self.going
            .get(key)
            .and_then(|going| going.failed.as_deref())
    }

    /// How many updates are under way.
    pub fn under_way(&self) -> usize {
        self.going.len()
    }

    /// Takes one input, appended at `now` (Unix time in milliseconds).
    pub fn step(&mut self, now: u64, event: &Event) -> Moved {
        let mut told = Vec::new();
        match event {
            Event::Accepted {
                at,
                by,
                kind,
                key,
                body,
            } => {
                self.decided(*at);
                told.extend(self.accepted(now, *at, (by, kind, key), body));
            }
            Event::Refused { at, key, why } => {
                self.decided(*at);
                if let Some(going) = self.going.get_mut(key) {
                    going.refused(*at, why);
                }
            }
            Event::Asked { n, at } => {
                for going in self.going.values_mut() {
                    going.asked(now, *n, *at);
                }
                for over in self.over.values_mut() {
                    if at.is_none() && over.asking.is_some_and(|a| a.n == *n) {
                        over.asking = None;
                        over.ask_from = now.saturating_add(RETRY);
                    }
                }
            }
            Event::Looked { n, found } => {
                for going in self.going.values_mut() {
                    going.looked(now, *n, found.as_ref());
                }
            }
            Event::BackedUp { step, ok } => {
                for going in self.going.values_mut() {
                    if going.backing_up == Some(*step) {
                        going.backing_up = None;
                        if !ok {
                            going.fail("the backup before its change failed");
                        }
                    }
                }
            }
            Event::Over { key, at } => {
                let over = Over {
                    at: *at,
                    asking: None,
                    ask_from: now,
                };
                self.over.insert(key.clone(), over);
            }
            Event::Time => {}
        }
        let mut wishes = Vec::new();
        for (key, over) in &mut self.over {
            if !is_copy(&self.apps, key, over.at) || over.wake() > now {
                continue;
            }
            self.wished = self.wished.saturating_add(1);
            let n = self.wished;
            over.asking = Some(Wished { n, since: now });
            wishes.push(Wish::Ask(Ask {
                n,
                key: key.clone(),
                body: json!({"update": over.at, "do": "gone"}),
            }));
        }
        for (key, going) in &mut self.going {
            let Some(kept) = self.apps.get(key) else {
                continue;
            };
            let State::Updating(update) = &kept.state else {
                continue;
            };
            let before = kept.before.as_ref().map_or(&[][..], |app| &app.items);
            if let Some(body) = going.next(now, kept.at, update, before) {
                self.wished = self.wished.saturating_add(1);
                going.ask(now, self.wished, &body);
                wishes.push(Wish::Ask(Ask {
                    n: self.wished,
                    key: key.clone(),
                    body,
                }));
            }
            if going.wants_a_look() && going.look_from <= now {
                self.wished = self.wished.saturating_add(1);
                let n = self.wished;
                going.looking = Some(Wished { n, since: now });
                wishes.push(Wish::Look(Look {
                    n,
                    key: key.clone(),
                    entry: kept.app.entry.clone(),
                    programs: going.programs(&kept.app.items),
                }));
            }
            told.push((key.clone(), going.tell(kept.at, update)));
        }
        told.retain(|(key, value)| {
            let new = self.told.get(key) != Some(value);
            if new {
                self.told.insert(key.clone(), value.clone());
            }
            new
        });
        Moved { wishes, told }
    }

    /// When the time alone is an input next, if nothing else comes before.
    pub fn wake(&self) -> Option<u64> {
        let over = self.over.iter();
        let over = over.filter(|(key, over)| is_copy(&self.apps, key, over.at));
        let going = self.going.values().filter_map(Going::wake);
        going.chain(over.map(|(_, over)| over.wake())).min()
    }

    /// Admission decided the request at `at`, and all before it. A copy that isn't
    /// there by then is one that it refused.
    fn decided(&mut self, at: u64) {
        let apps = &self.apps;
        self.over
            .retain(|key, over| over.at >= at || is_copy(apps, key, over.at));
    }

    fn accepted(
        &mut self,
        now: u64,
        at: u64,
        asked: (&str, &str, &str),
        body: &Value,
    ) -> Option<(String, Value)> {
        let (by, kind, key) = asked;
        // Admission took it by the same rules, so it is only refused here if
        // the two are of different builds. Then nothing is done about it.
        self.apps.take(at, by, kind, key, body).ok()?;
        let Some(kept) = self.apps.get(key) else {
            // It was a copy, and nothing is left to be said of it.
            self.over.remove(key);
            self.told.remove(key);
            self.going.remove(key);
            return None;
        };
        let State::Updating(update) = &kept.state else {
            // What came of it, if there was one.
            let going = self.going.remove(key)?;
            let of = self.told.get(key).and_then(|told| told.get("update"))?;
            let state = match (&kept.state, &going.failed) {
                (State::Stopped, _) => "stopped",
                (State::Halfway, _) => "halfway",
                (_, None) => "done",
                (_, Some(_)) => "went-back",
            };
            let mut told = json!({"format": 1, "update": of, "state": state});
            if let (Some(why), Some(told)) = (going.failed, told.as_object_mut()) {
                told.insert("why".to_owned(), why.into());
            }
            return Some((key.to_owned(), told));
        };
        if kind == "ninelives:app/update@1" {
            self.going.insert(key.to_owned(), Going::default());
            return None;
        }
        let going = self.going.entry(key.to_owned()).or_default();
        going.asking = None;
        going.ask_from = now;
        if update.back.is_empty()
            && let Some(last) = update.decided.checked_sub(1)
            && let Some(step) = update.steps.get(last)
        {
            match step.does {
                Do::BackUp => going.backing_up = Some(at),
                Do::Change => {
                    going.changed.insert(step.program.clone(), at);
                    going.since = now;
                    going.well = 0;
                    // A look that is under way doesn't know of it.
                    going.looking = None;
                    going.look_from = now.saturating_add(LOOK);
                }
                Do::Stop => {}
            }
        }
        None
    }
}

/// Whether the app `key` is the copy that the request at `at` asked for.
fn is_copy(apps: &Apps, key: &str, at: u64) -> bool {
    let copy = apps.get(key).and_then(|kept| kept.copy.as_ref());
    copy.is_some_and(|copy| copy.at == at)
}

impl Over {
    /// When it is asked for next, if nothing is heard before.
    fn wake(self) -> u64 {
        let late = |asking: Wished| asking.since.saturating_add(PATIENCE);
        self.asking.map_or(self.ask_from, late)
    }
}

impl Going {
    fn fail(&mut self, why: &str) {
        self.failed.get_or_insert_with(|| why.to_owned());
    }

    fn ask(&mut self, now: u64, n: u64, body: &Value) {
        let of = |field: &str| body.get(field).and_then(Value::as_str);
        self.asking = Some(Asking {
            wished: Wished { n, since: now },
            does: of("do").unwrap_or_default().to_owned(),
            program: of("program").map(str::to_owned),
            at: None,
            refused: BTreeMap::new(),
        });
    }

    fn asked(&mut self, now: u64, n: u64, at: Option<u64>) {
        let Some(asking) = self.asking.as_mut().filter(|a| a.wished.n == n) else {
            return;
        };
        let Some(at) = at else {
            self.asking = None;
            self.ask_from = now.saturating_add(RETRY);
            return;
        };
        asking.at = Some(at);
        if let Some(why) = std::mem::take(&mut asking.refused).remove(&at) {
            self.refused(at, &why);
        }
    }

    fn refused(&mut self, at: u64, why: &str) {
        let Some(asking) = self.asking.as_mut() else {
            return;
        };
        if asking.at.is_none() {
            asking.refused.insert(at, why.to_owned());
            if asking.refused.len() > MAX_REFUSALS {
                asking.refused.pop_first();
            }
            return;
        }
        if asking.at != Some(at) {
            return;
        }
        let Some(Asking { does, program, .. }) = self.asking.take() else {
            return;
        };
        match (does.as_str(), program) {
            // A person's stop ends it.
            ("end", _) => self.stuck = true,
            ("back", Some(program)) => {
                self.kept.insert(program);
            }
            _ => self.fail(why),
        }
    }

    fn looked(&mut self, now: u64, n: u64, found: Option<&BTreeMap<String, Option<String>>>) {
        let Some(looking) = self.looking.filter(|l| l.n == n) else {
            return;
        };
        self.looking = None;
        let Some(found) = found else {
            self.look_from = now.saturating_add(RETRY);
            return;
        };
        self.look_from = looking.since.saturating_add(LOOK);
        self.looked = Some(looking.since);
        self.ill.clear();
        for name in self.changed.keys() {
            match found.get(name) {
                Some(None) => {
                    self.was_healthy.insert(name.clone());
                }
                Some(Some(why)) => {
                    self.ill.insert(name.clone(), why.clone());
                }
                None => {
                    let why = "nothing is known of it".to_owned();
                    self.ill.insert(name.clone(), why);
                }
            }
        }
        self.well = match self.ill.is_empty() {
            true => self.well.saturating_add(1),
            false => 0,
        };
    }

    /// Whether all that was changed is healthy, and stays so.
    fn well(&self) -> bool {
        self.changed.is_empty() || self.well >= LOOKS
    }

    /// The changed programs, as `items` has them.
    fn programs(&self, items: &[Item]) -> BTreeMap<String, Program> {
        let vm = |name: &String| {
            let mut of = items.iter().filter(|item| item.name() == name);
            of.any(|item| matches!(item, Item::Resource { .. }))
        };
        let all = self.changed.iter();
        all.map(|(name, &under)| {
            let vm = vm(name);
            (name.clone(), Program { vm, under })
        })
        .collect()
    }

    fn wants_a_look(&self) -> bool {
        self.failed.is_none() && self.looking.is_none() && !self.well()
    }

    /// The body of the next step to ask for, if it is time for one.
    fn next(&mut self, now: u64, at: u64, update: &Update, before: &[Item]) -> Option<Value> {
        let late = |wished: Wished| now >= wished.since.saturating_add(PATIENCE);
        if self.asking.as_ref().is_some_and(|a| late(a.wished)) {
            self.asking = None;
        }
        if self.looking.is_some_and(late) {
            self.looking = None;
            self.look_from = now;
        }
        if self.stuck || self.asking.is_some() || self.backing_up.is_some() || now < self.ask_from {
            return None;
        }
        let ask = |does: &str, program: Option<&str>| {
            let mut body = json!({"update": at, "do": does});
            if let (Some(program), Some(body)) = (program, body.as_object_mut()) {
                body.insert("program".to_owned(), json!(program));
            }
            body
        };
        if self.failed.is_none() {
            let step = update.steps.get(update.decided);
            match step {
                Some(step) if step.does != Do::Stop => {}
                _ if self.well() => {}
                // It isn't too late before somebody looked when it was.
                _ if self.looked < Some(self.since.saturating_add(WAIT)) => return None,
                // All of them are, and were not at the look before.
                _ if self.ill.is_empty() => return None,
                _ => {
                    let (ill, why) = self.ill.first_key_value()?;
                    self.fail(&format!("{ill} was not healthy after 10 minutes: {why}"));
                }
            }
            if self.failed.is_none() {
                return Some(step.map_or_else(
                    || ask("end", None),
                    |step| ask(step.does.as_str(), Some(&step.program)),
                ));
            }
        }
        Some(self.back(update, before, ask))
    }

    /// The next thing to put back, last changed first, or the end.
    fn back(
        &self,
        update: &Update,
        before: &[Item],
        ask: impl Fn(&str, Option<&str>) -> Value,
    ) -> Value {
        // A VM that worked on its new version may hold what somebody wrote
        // since. Whether to lose that is a person's to say.
        let loses = |step: &Step| {
            let vm =
                |item: &Item| item.name() == step.program && matches!(item, Item::Resource { .. });
            step.does == Do::Change
                && before.iter().any(vm)
                && self.was_healthy.contains(&step.program)
        };
        let next = update.last_steps().into_iter().find(|step| {
            !update.back.contains(&step.program)
                && !self.kept.contains(&step.program)
                && !loses(step)
        });
        match next {
            Some(step) => ask("back", Some(&step.program)),
            None => ask("end", None),
        }
    }

    fn wake(&self) -> Option<u64> {
        let late = |wished: Wished| wished.since.saturating_add(PATIENCE);
        let ask = match &self.asking {
            Some(asking) => Some(late(asking.wished)),
            None if self.stuck || self.backing_up.is_some() => None,
            None => (self.failed.is_some() || self.well()).then_some(self.ask_from),
        };
        let look = match self.looking {
            Some(looking) => Some(late(looking)),
            None => self.wants_a_look().then_some(self.look_from),
        };
        ask.into_iter().chain(look).min()
    }

    /// How far it is, for the app's page.
    fn tell(&self, at: u64, update: &Update) -> Value {
        let steps = update.steps.get(update.decided);
        let state = if self.failed.is_some() {
            "going-back"
        } else if steps.is_some_and(|step| step.does != Do::Stop) {
            "changing"
        } else if self.well() {
            "ending"
        } else {
            "waiting"
        };
        let mut told = json!({"format": 1, "update": at, "state": state});
        if let Some(told) = told.as_object_mut() {
            if let Some(why) = &self.failed {
                told.insert("why".to_owned(), json!(why));
            } else if !self.ill.is_empty() {
                told.insert("ill".to_owned(), json!(self.ill));
            }
        }
        told
    }
}

/// The state between two inputs, as JSON for a snapshot.
impl Drive {
    pub fn write(&self) -> String {
        let going = self.going.iter();
        let going: Map<String, Value> = going
            .map(|(key, going)| (key.clone(), going.write()))
            .collect();
        let over = self.over.iter().map(|(key, over)| {
            let asking = over.asking.map(wished);
            let over = json!({"at": over.at, "asking": asking, "ask_from": over.ask_from});
            (key.clone(), over)
        });
        let over: Map<String, Value> = over.collect();
        let rest = json!({"going": going, "over": over, "wished": self.wished,
            "told": self.told});
        let mut all = Text::default();
        all.field("apps", |out| out.push_str(&self.apps.write()));
        all.field("rest", |out| value_to(&rest, out));
        all.end()
    }

    pub fn read(value: Value) -> Result<Drive, Refused> {
        let mut all = Body::of(value)?;
        let apps = object(all.value("apps")?)?;
        let mut rest = Body::of(all.value("rest")?)?;
        let going = object(rest.value("going")?)?;
        let drive = Drive {
            apps: Apps::read(apps)?,
            going: going
                .into_iter()
                .map(|(key, value)| Ok((key, Going::read(value)?)))
                .collect::<Result<_, _>>()?,
            over: map(rest.value("over")?, |over| {
                let mut over = Body::of(over)?;
                let read = Over {
                    at: over.offset("at")?,
                    asking: maybe(over.value("asking")?, read_wished)?,
                    ask_from: over.offset("ask_from")?,
                };
                over.end()?;
                Ok(read)
            })?,
            wished: rest.offset("wished")?,
            told: object(rest.value("told")?)?.into_iter().collect(),
        };
        rest.end()?;
        all.end()?;
        Ok(drive)
    }
}

impl Going {
    fn write(&self) -> Value {
        let asking = self.asking.as_ref().map(|a| {
            // JSON's keys are text.
            let refused: BTreeMap<String, &String> = a
                .refused
                .iter()
                .map(|(at, why)| (at.to_string(), why))
                .collect();
            json!({"wished": wished(a.wished), "do": a.does, "program": a.program, "at": a.at,
                "refused": refused})
        });
        json!({
            "asking": asking,
            "looking": self.looking.map(wished),
            "ask_from": self.ask_from,
            "look_from": self.look_from,
            "looked": self.looked,
            "backing_up": self.backing_up,
            "changed": self.changed,
            "was_healthy": self.was_healthy,
            "well": self.well,
            "ill": self.ill,
            "since": self.since,
            "failed": self.failed,
            "kept": self.kept,
            "stuck": self.stuck,
        })
    }

    fn read(value: Value) -> Result<Going, Refused> {
        let mut all = Body::of(value)?;
        let asking = match all.value("asking")? {
            Value::Null => None,
            asking => {
                let mut asking = Body::of(asking)?;
                let read = Asking {
                    wished: read_wished(asking.value("wished")?)?,
                    does: asking.text("do")?,
                    program: maybe(asking.value("program")?, text)?,
                    at: maybe(asking.value("at")?, number)?,
                    refused: object(asking.value("refused")?)?
                        .into_iter()
                        .map(|(at, why)| match at.parse() {
                            Ok(at) => Ok((at, text(why)?)),
                            Err(_) => invalid("a refusal is of no request"),
                        })
                        .collect::<Result<_, _>>()?,
                };
                asking.end()?;
                Some(read)
            }
        };
        let going = Going {
            asking,
            looking: maybe(all.value("looking")?, read_wished)?,
            ask_from: all.offset("ask_from")?,
            look_from: all.offset("look_from")?,
            looked: maybe(all.value("looked")?, number)?,
            backing_up: maybe(all.value("backing_up")?, number)?,
            changed: map(all.value("changed")?, number)?,
            was_healthy: names(all.value("was_healthy")?)?,
            well: all.offset("well")?,
            ill: map(all.value("ill")?, text)?,
            since: all.offset("since")?,
            failed: maybe(all.value("failed")?, text)?,
            kept: names(all.value("kept")?)?,
            stuck: all.value("stuck")? == Value::Bool(true),
        };
        all.end()?;
        Ok(going)
    }
}

fn wished(wished: Wished) -> Value {
    json!({"n": wished.n, "since": wished.since})
}

fn read_wished(value: Value) -> Result<Wished, Refused> {
    let mut wished = Body::of(value)?;
    Ok(Wished {
        n: wished.offset("n")?,
        since: wished.offset("since")?,
    })
}

fn object(value: Value) -> Result<Map<String, Value>, Refused> {
    match value {
        Value::Object(map) => Ok(map),
        _ => invalid("it is not an object"),
    }
}

fn text(value: Value) -> Result<String, Refused> {
    match value {
        Value::String(text) => Ok(text),
        _ => invalid("it is not text"),
    }
}

fn number(value: Value) -> Result<u64, Refused> {
    value.as_u64().map_or_else(|| invalid("not a number"), Ok)
}

fn maybe<T>(
    value: Value,
    read: impl FnOnce(Value) -> Result<T, Refused>,
) -> Result<Option<T>, Refused> {
    match value {
        Value::Null => Ok(None),
        value => read(value).map(Some),
    }
}

fn map<T>(
    value: Value,
    read: impl Fn(Value) -> Result<T, Refused>,
) -> Result<BTreeMap<String, T>, Refused> {
    let all = object(value)?.into_iter();
    all.map(|(name, value)| Ok((name, read(value)?))).collect()
}

fn names(value: Value) -> Result<BTreeSet<String>, Refused> {
    match value {
        Value::Array(all) => all.into_iter().map(text).collect(),
        _ => invalid("it is not a list"),
    }
}
