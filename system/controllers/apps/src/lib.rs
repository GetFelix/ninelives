//! `apps`: carries out the updates of apps, one step at a time
//! (docs/components/apps.md, decision 0025), and says when a copy of one is gone. What it does is
//! `nl_library::carry`.

#![deny(unsafe_code)]

use std::cell::RefCell;
use std::thread::LocalKey;

use nl_controller_shell::*;
use nl_library::carry::{self, Carry, Out};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

/// The program's state, which a snapshot has as JSON: it holds requests, whose
/// shape is their own types'.
#[derive(Default)]
struct State(Carry);

impl Serialize for State {
    fn serialize<S: Serializer>(&self, to: S) -> Result<S::Ok, S::Error> {
        to.serialize_bytes(self.0.write().as_bytes())
    }
}

impl<'de> Deserialize<'de> for State {
    fn deserialize<D: Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        from.deserialize_bytes(Whole)
    }
}

/// Reads the bytes where they are. One by one they would take most of a restore.
struct Whole;

impl de::Visitor<'_> for Whole {
    type Value = State;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("the state as JSON")
    }

    fn visit_bytes<E: de::Error>(self, whole: &[u8]) -> Result<State, E> {
        let whole = serde_json::from_slice(whole).map_err(E::custom)?;
        let carry = Carry::read(whole).map_err(|no| E::custom(no.detail))?;
        Ok(State(carry))
    }
}

thread_local! {
    static STATE: RefCell<State> = RefCell::default();
    static SETTINGS: RefCell<Option<()>> = const { RefCell::new(None) };
}

struct AppsProgram;

impl Program for AppsProgram {
    type State = State;
    type Settings = ();

    fn state() -> &'static LocalKey<RefCell<State>> {
        &STATE
    }

    fn settings() -> &'static LocalKey<RefCell<Option<()>>> {
        &SETTINGS
    }

    /// It has none.
    fn configure(set: &[(&str, &str)]) -> Result<(), String> {
        match set.first() {
            None => Ok(()),
            Some((name, _)) => Err(format!("no setting is called {name}")),
        }
    }

    fn inspect(state: &State) -> String {
        state.0.inspect().to_string()
    }

    fn step(state: &mut State, (): &(), input: Input) -> Result<Vec<Output>, StepError> {
        let at_ms = input.timestamp_micros / 1000;
        let out = match input.body {
            InputBody::Record(record) if input.source.stream == carry::DECISIONS => state
                .0
                .decided(at_ms, &record.payload)
                .map_err(unreadable)?,
            InputBody::Record(record) if input.source.stream == carry::PLACEMENT => {
                let key = record.key.as_deref().unwrap_or_default();
                let taken = state.0.placed(at_ms, key, &record.payload);
                taken.map_err(unreadable)?
            }
            InputBody::Record(_) => {
                let why = format!("apps doesn't read {}", input.source.stream);
                return Err(StepError::Poison(why));
            }
            InputBody::Response(response) => {
                let answer = match &response.outcome {
                    Outcome::Ok(body) => Some(body.as_slice()),
                    _ => None,
                };
                let taken = state.0.answered(at_ms, answer);
                taken.map_err(|why| StepError::Poison(format!("{why}: {:?}", response.outcome)))?
            }
        };
        Ok(out.into_iter().map(written).collect())
    }
}

fn written(out: Out) -> Output {
    match out {
        Out::Ask(body) => effect(carry::ASK, body),
        Out::Look(body) => effect(carry::LOOK, body),
        Out::Alarm(at) => effect(carry::ALARM, at.saturating_mul(1000).to_be_bytes().to_vec()),
        Out::Told { app, value } => record(carry::TOLD, app, Some(value)),
    }
}

/// What felixd calls, and the layout of the snapshots.
#[allow(unsafe_code)]
mod sys;
