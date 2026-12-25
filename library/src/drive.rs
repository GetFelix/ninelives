//! Carries out the updates of apps, one step at a time ([apps.md]): what the
//! system program `apps` does with each of its inputs.
//!
//! It asks admission for the next step and waits until that was decided and has
//! had its effect. When something fails it asks for the way back, and leaves
//! alone what cannot go back without losing something.
//!
//! [apps.md]: ../../docs/components/apps.md

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

use crate::app::{Apps, Do, State, Step, Update};
use crate::request::Item;

/// How long the changed programs have to become healthy, in milliseconds.
pub const WAIT: u64 = 10 * 60 * 1000;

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
    /// Admission refused the step `ask`, which `apps` asked for.
    Refused { ask: Ask, why: String },
    /// The backup of a VM that the step decided at `step` asked for ended.
    BackedUp { step: u64, ok: bool },
    /// How the program does under what was decided at `under`, or later.
    Health {
        program: String,
        under: u64,
        healthy: bool,
    },
    /// Nothing but the time.
    Time,
}

/// The app a step is asked for, and the body of the `app/step@1` request.
#[derive(Clone, Debug, PartialEq)]
pub struct Ask {
    pub key: String,
    pub body: Value,
}

/// Every app, and where each update is.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Drive {
    apps: Apps,
    going: BTreeMap<String, Going>,
}

/// What is known of one update beside what admission decided.
#[derive(Clone, Debug, Default, PartialEq)]
struct Going {
    /// A step was asked for and is not decided yet.
    asked: bool,
    /// The decision whose backup has not ended.
    backing_up: Option<u64>,
    /// The decision that changed each program.
    changed: BTreeMap<String, u64>,
    /// The changed programs that were healthy at any time since, and those
    /// that are now.
    was_healthy: BTreeSet<String>,
    healthy: BTreeSet<String>,
    /// When the last program was changed.
    since: u64,
    /// Why it goes back, once it does.
    failed: Option<String>,
    /// The programs admission did not let go back. They stay as they are.
    kept: BTreeSet<String>,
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

    /// Takes one input, appended at `now` (Unix time in milliseconds), and
    /// says what to ask admission for.
    pub fn step(&mut self, now: u64, event: &Event) -> Vec<Ask> {
        match event {
            Event::Accepted {
                at,
                by,
                kind,
                key,
                body,
            } => self.accepted(now, *at, (by, kind, key), body),
            Event::Refused { ask, why } => {
                if let Some(going) = self.going.get_mut(&ask.key) {
                    going.refused(&ask.body, why);
                }
            }
            Event::BackedUp { step, ok } => {
                for going in self.going.values_mut() {
                    if going.backing_up == Some(*step) {
                        going.backing_up = None;
                        if !ok {
                            going.fail("a backup failed, so nothing was changed");
                        }
                    }
                }
            }
            Event::Health {
                program,
                under,
                healthy,
            } => {
                for going in self.going.values_mut() {
                    // What it did before the change says nothing about it.
                    if going.changed.get(program).is_some_and(|at| under >= at) {
                        if *healthy {
                            going.healthy.insert(program.clone());
                            going.was_healthy.insert(program.clone());
                        } else {
                            going.healthy.remove(program);
                        }
                    }
                }
            }
            Event::Time => {}
        }
        let keys: Vec<String> = self.going.keys().cloned().collect();
        keys.into_iter()
            .filter_map(|key| self.next(now, key))
            .collect()
    }

    fn accepted(&mut self, now: u64, at: u64, asked: (&str, &str, &str), body: &Value) {
        let (by, kind, key) = asked;
        // Admission took it by the same rules, so it is only refused here if
        // the two are of different builds. Then nothing is done about it.
        if self.apps.take(at, by, kind, key, body).is_err() {
            return;
        }
        let Some(State::Updating(update)) = self.apps.get(key).map(|kept| &kept.state) else {
            self.going.remove(key);
            return;
        };
        let going = match kind {
            "ninelives:app/update@1" => {
                let new = Going::default();
                self.going.insert(key.to_owned(), new);
                return;
            }
            "ninelives:app/step@1" => self.going.entry(key.to_owned()).or_default(),
            _ => return,
        };
        going.asked = false;
        if update.back.is_empty()
            && let Some(last) = update.decided.checked_sub(1)
            && let Some(step) = update.steps.get(last)
        {
            match step.does {
                Do::BackUp => going.backing_up = Some(at),
                Do::Change => {
                    going.changed.insert(step.program.clone(), at);
                    going.since = now;
                }
                Do::Stop => {}
            }
        }
    }

    /// The next step to ask for in the update of `key`, if it is time for one.
    fn next(&mut self, now: u64, key: String) -> Option<Ask> {
        let kept = self.apps.get(&key)?;
        let going = self.going.get_mut(&key)?;
        let State::Updating(update) = &kept.state else {
            return None;
        };
        if going.asked || going.backing_up.is_some() {
            return None;
        }
        let ask = |does: &str, program: Option<&str>| {
            let mut body = json!({"update": kept.at, "do": does});
            if let (Some(program), Some(body)) = (program, body.as_object_mut()) {
                body.insert("program".to_owned(), json!(program));
            }
            body
        };
        let forward = |step: &Step| ask(step.does.as_str(), Some(&step.program));
        let body = if going.failed.is_some() {
            going.back(update, &kept.before.as_ref()?.items, ask)
        } else {
            match update.steps.get(update.decided) {
                Some(step) if step.does != Do::Stop => forward(step),
                rest if going
                    .changed
                    .keys()
                    .all(|name| going.healthy.contains(name)) =>
                {
                    rest.map_or_else(|| ask("end", None), forward)
                }
                _ if now.saturating_sub(going.since) < WAIT => return None,
                _ => {
                    let ill = going.changed.keys().find(|p| !going.healthy.contains(*p))?;
                    let why = format!("{ill} was not healthy after 10 minutes");
                    going.fail(&why);
                    going.back(update, &kept.before.as_ref()?.items, ask)
                }
            }
        };
        going.asked = true;
        Some(Ask { key, body })
    }
}

impl Going {
    fn fail(&mut self, why: &str) {
        self.failed.get_or_insert_with(|| why.to_owned());
    }

    fn refused(&mut self, body: &Value, why: &str) {
        let of = |field: &str| body.get(field).and_then(Value::as_str);
        match (of("do"), of("program")) {
            // Asked again it would be refused again. The update stays open, and
            // a person's stop ends it.
            (Some("end"), _) => return,
            (Some("back"), Some(program)) => {
                self.kept.insert(program.to_owned());
            }
            _ => self.fail(why),
        }
        self.asked = false;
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
        let done = update.steps.iter().take(update.decided);
        let next = done.rev().find(|step| {
            step.does != Do::BackUp
                && !update.back.contains(&step.program)
                && !self.kept.contains(&step.program)
                && !loses(step)
        });
        match next {
            Some(step) => ask("back", Some(&step.program)),
            None => ask("end", None),
        }
    }
}
