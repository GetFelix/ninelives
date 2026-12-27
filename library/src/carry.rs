//! The program `apps` over records ([apps.md]): what it reads of admission's
//! decisions, what it asks of the service beside it, and what it writes. What
//! it does is [`crate::drive`]. The felixd workload around it
//! (`system/controllers/apps`) and the service (`system/apps-service`) have
//! nothing to decide.
//!
//! [apps.md]: ../../docs/components/apps.md

use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::drive::{Ask, Drive, Event, Look, Moved, Program, Wish};
use crate::kept::{Text, value_to};
use crate::request::{Body, Refused, invalid};

/// Admission's decisions.
pub const DECISIONS: &str = "wl.admission.out";
/// What `vm-placement` says to other workloads.
pub const PLACEMENT: &str = "wl.vm-placement.out";
/// The key there of how far a copy of an app is, before its name.
const COPY: &str = "copy/";
/// The output that says how far each update is, which felixd keeps as a view.
pub const TOLD: &str = "update";
/// Asks admission for a step. The body is an [`Ask`]'s, and the answer
/// [`write_asked`]'s.
///
/// Both answers say which wish they are for. felixd names the request that it
/// answers by the place of the step among all of the workload's, which contract 0.5
/// doesn't tell a workload with more than one input.
pub const ASK: &str = "ninelives:app/ask@0.1.0";
/// Looks at how an app's programs do.
pub const LOOK: &str = "ninelives:app/look@0.1.0";
/// The one time that felixd is asked to wake it at.
pub const ALARM: &str = "felixd:time/alarm@0.1.0";

/// The type of the request an ask makes.
pub const STEP: &str = "ninelives:app/step@1";

/// One output, in the order they are to be written.
#[derive(Clone, Debug, PartialEq)]
pub enum Out {
    Ask(Vec<u8>),
    Look(Vec<u8>),
    /// In milliseconds. It takes the place of the one before.
    Alarm(u64),
    Told {
        app: String,
        value: Vec<u8>,
    },
}

/// The program's state.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Carry {
    drive: Drive,
    /// The wishes not answered yet, by their numbers, and whether each is a look.
    waits: BTreeMap<u64, bool>,
    alarm: Option<u64>,
    /// The latest time an input had. Those of two streams can go back.
    now: u64,
}

impl Carry {
    pub fn drive(&self) -> &Drive {
        &self.drive
    }

    /// Takes one of admission's decisions, appended at `at_ms`.
    pub fn decided(&mut self, at_ms: u64, payload: &[u8]) -> Result<Vec<Out>, &'static str> {
        let decision: Value = serde_json::from_slice(payload).map_err(|_| "it isn't a decision")?;
        let text = |field: &str| decision.get(field).and_then(Value::as_str);
        let (Some(1), Some(at), Some(outcome)) = (
            decision.get("format").and_then(Value::as_u64),
            decision.get("request").and_then(Value::as_u64),
            text("outcome"),
        ) else {
            return Err("it isn't a decision");
        };
        let event = match outcome {
            "granted" => {
                let (Some(kind), Some(key)) = (text("type"), text("key")) else {
                    return Err("a granted request without a type or key");
                };
                if !kind.starts_with("ninelives:app/") {
                    return Ok(Vec::new());
                }
                Event::Accepted {
                    at,
                    by: text("requester").unwrap_or_default().to_owned(),
                    kind: kind.to_owned(),
                    key: key.to_owned(),
                    body: decision.get("body").cloned().unwrap_or(Value::Null),
                }
            }
            "rejected" => {
                let Some(key) = text("id").and_then(|id| id.strip_prefix("app/")) else {
                    return Ok(Vec::new());
                };
                let word = text("word").or(text("reason")).unwrap_or("refused");
                let detail = text("detail").unwrap_or_default();
                Event::Refused {
                    at,
                    key: key.to_owned(),
                    why: short(&format!("{word}: {detail}")),
                }
            }
            _ => return Ok(Vec::new()),
        };
        Ok(self.step(at_ms, &event))
    }

    /// Takes a record of [`PLACEMENT`], of which it hears when nothing is left of a
    /// copy. The rest is for others.
    pub fn placed(
        &mut self,
        at_ms: u64,
        key: &[u8],
        payload: &[u8],
    ) -> Result<Vec<Out>, &'static str> {
        let Some(key) = key.strip_prefix(COPY.as_bytes()) else {
            return Ok(Vec::new());
        };
        let said: Option<Value> = serde_json::from_slice(payload).ok();
        let said = said.filter(|said| said.get("format").and_then(Value::as_u64) == Some(1));
        let request = |said: &Value| said.get("request").and_then(Value::as_u64);
        let (Ok(key), Some(said)) = (std::str::from_utf8(key), said) else {
            return Err("it doesn't say how far a copy is");
        };
        match (said.get("state").and_then(Value::as_str), request(&said)) {
            (Some("over"), Some(at)) => {
                let key = key.to_owned();
                Ok(self.step(at_ms, &Event::Over { key, at }))
            }
            (Some(_), Some(_)) => Ok(Vec::new()),
            _ => Err("it doesn't say how far a copy is"),
        }
    }

    /// Takes the answer to one of its own effects. `answer` is nothing unless the
    /// effect was done.
    ///
    /// Which one failed isn't known then, so all that it waits for count as failed
    /// and are asked for again in a while: admission takes a step once. An error is
    /// an alarm that can't be set: without one, nobody would notice that a program
    /// is ill.
    pub fn answered(
        &mut self,
        at_ms: u64,
        answer: Option<&[u8]>,
    ) -> Result<Vec<Out>, &'static str> {
        let Some(answer) = answer else {
            if self.waits.is_empty() {
                return Err("no alarm");
            }
            let failed = std::mem::take(&mut self.waits);
            let failed = failed.into_iter().map(|(n, look)| match look {
                false => Event::Asked { n, at: None },
                true => Event::Looked { n, found: None },
            });
            return Ok(failed.flat_map(|event| self.step(at_ms, &event)).collect());
        };
        let event = match Answer::read(answer) {
            // One that counts as failed by now. Its decision comes all the same.
            Some(Answer::Asked { n, .. } | Answer::Found { n, .. })
                if self.waits.remove(&n).is_none() =>
            {
                Event::Time
            }
            Some(Answer::Asked { n, at }) => Event::Asked { n, at: Some(at) },
            Some(Answer::Found { n, found }) => Event::Looked {
                n,
                found: Some(found),
            },
            // The alarm's is the time.
            None if answer.len() == 8 => {
                self.alarm = None;
                Event::Time
            }
            None => return Err("an answer that is none of its effects'"),
        };
        Ok(self.step(at_ms, &event))
    }

    fn step(&mut self, at_ms: u64, event: &Event) -> Vec<Out> {
        self.now = self.now.max(at_ms);
        let Moved { wishes, told } = self.drive.step(self.now, event);
        let mut out = Vec::new();
        for wish in wishes {
            match wish {
                Wish::Ask(ask) => {
                    out.push(Out::Ask(ask.write()));
                    self.waits.insert(ask.n, false);
                }
                Wish::Look(look) => {
                    out.push(Out::Look(look.write()));
                    self.waits.insert(look.n, true);
                }
            }
        }
        if let Some(wake) = self.drive.wake()
            && self.alarm.is_none_or(|alarm| wake < alarm)
        {
            self.alarm = Some(wake);
            out.push(Out::Alarm(wake));
        }
        out.extend(told.into_iter().map(|(app, value)| Out::Told {
            app,
            value: value.to_string().into_bytes(),
        }));
        out
    }

    /// The state for a person: how many apps there are, and the updates under
    /// way.
    pub fn inspect(&self) -> Value {
        let apps = self.drive.apps().iter().count();
        json!({"format": 1, "apps": apps, "updates": self.drive.under_way(),
            "waits": self.waits.len(), "alarm": self.alarm})
    }

    /// The state as a snapshot has it.
    pub fn write(&self) -> String {
        let waits: Vec<Value> = self
            .waits
            .iter()
            .map(|(n, look)| json!([n, look]))
            .collect();
        let rest = json!({"format": 1, "waits": waits, "alarm": self.alarm, "now": self.now});
        let mut all = Text::default();
        all.field("carry", |out| value_to(&rest, out));
        all.field("drive", |out| out.push_str(&self.drive.write()));
        all.end()
    }

    pub fn read(value: Value) -> Result<Carry, Refused> {
        let mut whole = Body::of(value)?;
        let mut all = Body::of(whole.value("carry")?)?;
        if all.offset("format")? != 1 {
            return invalid("a snapshot of another format");
        }
        let Value::Array(waits) = all.value("waits")? else {
            return invalid("waits is not a list");
        };
        let waits = waits.iter().map(|wait| {
            let of = |i: usize| wait.get(i);
            match (
                of(0).and_then(Value::as_u64),
                of(1).and_then(Value::as_bool),
            ) {
                (Some(n), Some(look)) => Ok((n, look)),
                _ => invalid("it waits for no wish"),
            }
        });
        let carry = Carry {
            drive: Drive::read(whole.value("drive")?)?,
            waits: waits.collect::<Result<_, _>>()?,
            alarm: all.value("alarm")?.as_u64(),
            now: all.offset("now")?,
        };
        all.end()?;
        whole.end()?;
        Ok(carry)
    }
}

/// What the service answers.
enum Answer {
    Asked {
        n: u64,
        at: u64,
    },
    Found {
        n: u64,
        found: BTreeMap<String, Option<String>>,
    },
}

impl Answer {
    fn read(bytes: &[u8]) -> Option<Answer> {
        let answer: Value = serde_json::from_slice(bytes).ok()?;
        let of = |field: &str| answer.get(field);
        let n = of("n")?.as_u64()?;
        match (of("at"), of("found")) {
            (Some(at), None) => Some(Answer::Asked {
                n,
                at: at.as_u64()?,
            }),
            (None, Some(found)) => Some(Answer::Found {
                n,
                found: self::found(found)?,
            }),
            _ => None,
        }
    }
}

impl Ask {
    /// The body of an [`ASK`].
    pub fn write(&self) -> Vec<u8> {
        json!({"n": self.n, "key": self.key, "body": self.body})
            .to_string()
            .into_bytes()
    }

    /// The request that an [`ASK`] is for. Whether it is a step is admission's to
    /// say.
    pub fn read(bytes: &[u8]) -> Result<Ask, Refused> {
        let mut ask = whole(bytes)?;
        let read = Ask {
            n: ask.offset("n")?,
            key: ask.text("key")?,
            body: ask.value("body")?,
        };
        ask.end()?;
        Ok(read)
    }
}

/// The answer to the [`ASK`] `n`, whose request is at `at`.
pub fn write_asked(n: u64, at: u64) -> Vec<u8> {
    json!({"n": n, "at": at}).to_string().into_bytes()
}

/// What a [`LOOK`] is for, as the service reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Watched {
    /// The wish, for the answer.
    pub n: u64,
    pub app: String,
    /// The entry, `publisher/name`, its version and the sha256 of that one's
    /// manifest.
    pub entry: String,
    pub version: String,
    pub manifest: String,
    pub programs: BTreeMap<String, Program>,
}

impl Look {
    /// The body of a [`LOOK`].
    pub fn write(&self) -> Vec<u8> {
        let programs: BTreeMap<&str, Value> = self
            .programs
            .iter()
            .map(|(name, Program { vm, under })| {
                let is = if *vm { "vm" } else { "workload" };
                (name.as_str(), json!({"is": is, "under": under}))
            })
            .collect();
        json!({"n": self.n, "app": self.key, "entry": self.entry.entry.to_string(),
            "version": self.entry.version.to_string(), "manifest": self.entry.manifest,
            "programs": programs})
        .to_string()
        .into_bytes()
    }
}

impl Watched {
    pub fn read(bytes: &[u8]) -> Result<Watched, Refused> {
        let mut look = whole(bytes)?;
        let Value::Object(programs) = look.value("programs")? else {
            return invalid("programs is not an object");
        };
        let programs = programs.into_iter().map(|(name, value)| {
            let mut program = Body::of(value)?;
            let read = Program {
                vm: match program.text("is")?.as_str() {
                    "vm" => true,
                    "workload" => false,
                    _ => return invalid("a program is a vm or a workload"),
                },
                under: program.offset("under")?,
            };
            program.end()?;
            Ok((name, read))
        });
        let watched = Watched {
            n: look.offset("n")?,
            app: look.text("app")?,
            entry: look.text("entry")?,
            version: look.text("version")?,
            manifest: look.text("manifest")?,
            programs: programs.collect::<Result<_, _>>()?,
        };
        look.end()?;
        Ok(watched)
    }
}

fn whole(bytes: &[u8]) -> Result<Body, Refused> {
    match serde_json::from_slice(bytes) {
        Ok(value) => Body::of(value),
        Err(_) => invalid("the body is not JSON"),
    }
}

/// The answer to the [`LOOK`] `n`: each program, with nothing where it is healthy
/// and else why it isn't.
pub fn write_found(n: u64, found: &BTreeMap<String, Option<String>>) -> Vec<u8> {
    json!({"n": n, "found": found}).to_string().into_bytes()
}

/// The longest reason kept. It is told again in each record about the update.
const MAX_WHY: usize = 200;

fn short(why: &str) -> String {
    why.chars().take(MAX_WHY).collect()
}

fn found(found: &Value) -> Option<BTreeMap<String, Option<String>>> {
    let found = found.as_object()?.iter().map(|(name, why)| match why {
        Value::Null => Some((name.clone(), None)),
        Value::String(why) => Some((name.clone(), Some(short(why)))),
        _ => None,
    });
    found.collect()
}
