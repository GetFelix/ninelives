//! An app as admission keeps it between requests: [`Apps`], one JSON value for
//! each app.
//!
//! Admission is a felixd workload whose state is snapshotted, and it keeps one
//! value for each key of a request type. An app's holds all there is to say of
//! it, the programs it ever had included, so the values together are the
//! [`Apps`] that the requests before made.

use std::collections::BTreeSet;

use serde_json::{Map, Value, json};

use crate::app::{Apps, Do, Kept, State, Step, Update};
use crate::request::{App, Body, Item, Offer, Refused, invalid};

impl Apps {
    /// What to keep for the app `key`, if there is one.
    pub fn keep(&self, key: &str) -> Option<Value> {
        let kept = self.get(key)?;
        let programs: Map<String, Value> = self
            .programs_of(key)
            .map(|(name, item)| (name.to_owned(), item.write()))
            .collect();
        Some(json!({
            "app": write(&kept.app),
            "before": kept.before.as_ref().map(write),
            "at": kept.at,
            "by": kept.by,
            "state": state(&kept.state),
            "programs": programs,
        }))
    }

    /// The apps of `kept` that a request about the app `key` with `body` is
    /// decided by: itself, and each that has, or had, a program of a name in
    /// it. There can be many apps, and reading them all takes a step longer
    /// than felixd gives it.
    pub fn for_request<'a>(
        key: &str,
        body: &Value,
        kept: impl IntoIterator<Item = (&'a str, &'a Value)>,
    ) -> Result<Apps, Refused> {
        let items = body.get("items").and_then(Value::as_array);
        let names: Vec<&str> = items
            .into_iter()
            .flatten()
            .filter_map(|item| match item.get("workload") {
                Some(request) => request.get("id"),
                None => item.get("key"),
            })
            .filter_map(Value::as_str)
            .collect();
        let has = |kept: &Value| {
            let programs = kept.get("programs").and_then(Value::as_object);
            // What an update has yet to start is its app's too.
            kept.get("state").is_none_or(Value::is_object)
                || programs.is_none_or(|p| names.iter().any(|name| p.contains_key(*name)))
        };
        let kept = kept.into_iter();
        Apps::from_kept(kept.filter(|(name, kept)| *name == key || has(kept)))
    }

    /// The apps that `kept` holds, by their names. A value that [`Apps::keep`]
    /// didn't write is an error, since an app left out would be started again.
    pub fn from_kept<'a>(
        kept: impl IntoIterator<Item = (&'a str, &'a Value)>,
    ) -> Result<Apps, Refused> {
        let mut apps = Apps::default();
        for (key, value) in kept {
            let mut fields = Body::new(value)?;
            let before = match fields.value("before")? {
                Value::Null => None,
                before => Some(read(&before)?),
            };
            let kept = Kept {
                app: read(&fields.value("app")?)?,
                before,
                at: fields.offset("at")?,
                by: fields.text("by")?,
                state: read_state(&fields.value("state")?)?,
            };
            let Value::Object(programs) = fields.value("programs")? else {
                return invalid("programs is not an object");
            };
            fields.end()?;
            let programs: Vec<Item> = programs
                .into_values()
                .map(Item::read)
                .collect::<Result<_, _>>()?;
            apps.put(key, kept, programs);
        }
        Ok(apps)
    }
}

fn write(app: &App) -> Value {
    json!({
        "entry": app.entry.entry.to_string(),
        "version": app.entry.version.to_string(),
        "manifest": format!("sha256:{}", app.entry.manifest),
        "items": app.items.iter().map(Item::write).collect::<Vec<_>>(),
    })
}

fn read(value: &Value) -> Result<App, Refused> {
    let mut body = Body::new(value)?;
    let app = App {
        entry: Offer {
            entry: body.entry()?,
            version: body.version()?,
            manifest: body.manifest()?,
        },
        items: list(body.value("items")?)?
            .into_iter()
            .map(Item::read)
            .collect::<Result<_, _>>()?,
    };
    body.end()?;
    Ok(app)
}

fn state(state: &State) -> Value {
    match state {
        State::Running => "running".into(),
        State::Stopped => "stopped".into(),
        State::Halfway => "halfway".into(),
        State::Updating(update) => {
            let steps = update.steps.iter();
            json!({
                "steps": steps.map(|s| json!({"do": s.does.as_str(), "program": s.program}))
                    .collect::<Vec<_>>(),
                "decided": update.decided,
                "back": update.back,
            })
        }
    }
}

fn read_state(value: &Value) -> Result<State, Refused> {
    match value.as_str() {
        Some("running") => return Ok(State::Running),
        Some("stopped") => return Ok(State::Stopped),
        Some("halfway") => return Ok(State::Halfway),
        _ => {}
    }
    let mut update = Body::new(value)?;
    let steps = list(update.value("steps")?)?;
    let steps = steps.iter().map(|step| {
        let mut step = Body::new(step)?;
        let does = step.text("do")?;
        let program = step.text("program")?;
        step.end()?;
        match Do::named(&does) {
            Some(does) => Ok(Step { does, program }),
            None => invalid("a step does nothing known"),
        }
    });
    let steps = steps.collect::<Result<Vec<_>, _>>()?;
    let decided = usize::try_from(update.offset("decided")?).unwrap_or(usize::MAX);
    let back = list(update.value("back")?)?;
    let back = back.iter().map(|name| match name.as_str() {
        Some(name) => Ok(name.to_owned()),
        None => invalid("what went back is not a name"),
    });
    let back = back.collect::<Result<BTreeSet<_>, _>>()?;
    update.end()?;
    Ok(State::Updating(Update {
        steps,
        decided,
        back,
    }))
}

fn list(value: Value) -> Result<Vec<Value>, Refused> {
    match value {
        Value::Array(list) => Ok(list),
        _ => invalid("it is not a list"),
    }
}
