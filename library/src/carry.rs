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
/// The output that says how far each update is, which felixd keeps as a view.
pub const TOLD: &str = "update";
/// Asks admission for a step. The body is an [`Ask`]'s, and the answer the
/// offset that the request got, 8 bytes, the first the highest.
pub const ASK: &str = "ninelives:app/ask@0.1.0";
/// Looks at how an app's programs do.
pub const LOOK: &str = "ninelives:app/look@0.1.0";
/// The one time that felixd is asked to wake it at.
pub const ALARM: &str = "felixd:time/alarm@0.1.0";

/// The type of the request an ask makes.
pub const STEP: &str = "ninelives:app/step@1";

/// An effect by the place of its request: the offset of the input that caused
/// it and its number among that input's outputs.
pub type Effect = (u64, u32);

/// One output, in the order they are to be written: an effect's answer names it
/// by its number.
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
    /// The effects not answered yet, and which wish each is.
    waits: BTreeMap<Effect, Waits>,
    alarm: Option<u64>,
    /// The latest time an input had. Those of two streams can go back.
    now: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Waits {
    n: u64,
    look: bool,
}

impl Carry {
    pub fn drive(&self) -> &Drive {
        &self.drive
    }

    /// Takes one of admission's decisions, the input at `offset`, appended at
    /// `at_ms`.
    pub fn decided(
        &mut self,
        offset: u64,
        at_ms: u64,
        payload: &[u8],
    ) -> Result<Vec<Out>, &'static str> {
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
        Ok(self.step(offset, at_ms, &event))
    }

    /// Takes the answer to one of its own effects, the input at `offset`.
    /// `answer` is nothing unless the effect was done. An error is an alarm that
    /// can't be set: without one, nobody would notice that a program is ill.
    pub fn answered(
        &mut self,
        offset: u64,
        at_ms: u64,
        effect: Effect,
        answer: Option<&[u8]>,
    ) -> Result<Vec<Out>, &'static str> {
        let event = match self.waits.remove(&effect) {
            Some(Waits { n, look: false }) => {
                let at = answer.and_then(|bytes| <[u8; 8]>::try_from(bytes).ok());
                Event::Asked {
                    n,
                    at: at.map(u64::from_be_bytes),
                }
            }
            Some(Waits { n, look: true }) => Event::Looked {
                n,
                found: answer.and_then(found),
            },
            None if answer.is_none() => return Err("no alarm"),
            None => {
                self.alarm = None;
                Event::Time
            }
        };
        Ok(self.step(offset, at_ms, &event))
    }

    fn step(&mut self, offset: u64, at_ms: u64, event: &Event) -> Vec<Out> {
        self.now = self.now.max(at_ms);
        let Moved { wishes, told } = self.drive.step(self.now, event);
        let mut out = Vec::new();
        for (index, wish) in (0..).zip(wishes) {
            let (n, look) = match wish {
                Wish::Ask(ask) => {
                    out.push(Out::Ask(ask.write()));
                    (ask.n, false)
                }
                Wish::Look(look) => {
                    out.push(Out::Look(look.write()));
                    (look.n, true)
                }
            };
            self.waits.insert((offset, index), Waits { n, look });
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
            .map(|((offset, index), w)| json!([offset, index, w.n, u64::from(w.look)]))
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
            let of = |i: usize| wait.get(i).and_then(Value::as_u64);
            match (
                of(0),
                of(1).and_then(|i| u32::try_from(i).ok()),
                of(2),
                of(3),
            ) {
                (Some(offset), Some(index), Some(n), Some(look @ 0..=1)) => {
                    let look = look == 1;
                    Ok(((offset, index), Waits { n, look }))
                }
                _ => invalid("it waits for no effect"),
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

impl Ask {
    /// The body of an [`ASK`].
    pub fn write(&self) -> Vec<u8> {
        json!({"key": self.key, "body": self.body})
            .to_string()
            .into_bytes()
    }

    /// The key and the body of the request that an [`ASK`] is for. Whether it is
    /// a step is admission's to say.
    pub fn read(bytes: &[u8]) -> Result<(String, Value), Refused> {
        let mut ask = whole(bytes)?;
        let read = (ask.text("key")?, ask.value("body")?);
        ask.end()?;
        Ok(read)
    }
}

/// What a [`LOOK`] is for, as the service reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Watched {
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
        json!({"app": self.key, "entry": self.entry.entry.to_string(),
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

/// The answer to a [`LOOK`]: each program, with nothing where it is healthy and
/// else why it isn't.
pub fn write_found(found: &BTreeMap<String, Option<String>>) -> Vec<u8> {
    json!(found).to_string().into_bytes()
}

/// The longest reason kept. It is told again in each record about the update.
const MAX_WHY: usize = 200;

fn short(why: &str) -> String {
    why.chars().take(MAX_WHY).collect()
}

fn found(bytes: &[u8]) -> Option<BTreeMap<String, Option<String>>> {
    let Ok(Value::Object(found)) = serde_json::from_slice(bytes) else {
        return None;
    };
    let found = found.into_iter().map(|(name, why)| match why {
        Value::Null => Some((name, None)),
        Value::String(why) => Some((name, Some(short(&why)))),
        _ => None,
    });
    found.collect()
}
