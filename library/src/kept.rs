//! An app as admission keeps it between requests: [`Apps`], one JSON value for
//! each app.
//!
//! Admission is a felixd workload whose state is snapshotted, and it keeps one
//! value for each key of a request type. An app's holds all there is to say of
//! it, the programs it ever had included, so the values together are the
//! [`Apps`] that the requests before made.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde_json::{Map, Value, json};

use crate::app::{Apps, Copied, Do, Kept, State, Step, Update, copied_name};
use crate::request::{App, Body, Item, Offer, Refused, invalid};

impl Apps {
    /// What to keep for the app `key`, if there is one.
    pub fn keep(&self, key: &str) -> Option<Value> {
        let kept = self.get(key)?;
        let programs: Map<String, Value> = self
            .programs_of(key)
            .map(|(name, item)| (name.to_owned(), item.write()))
            .collect();
        let mut value = json!({
            "app": write(&kept.app),
            "before": kept.before.as_ref().map(write),
            "at": kept.at,
            "by": kept.by,
            "state": state(&kept.state),
            "programs": programs,
        });
        if let (Some(copied), Some(value)) = (&kept.copy, value.as_object_mut()) {
            value.insert("copy".to_owned(), copy(copied));
        }
        Some(value)
    }

    /// The same for each app, as one JSON object. Nothing in it is copied, since
    /// it is all there is.
    pub(crate) fn write(&self) -> String {
        let mut programs: BTreeMap<&str, Vec<&Item>> = BTreeMap::new();
        for (app, item) in self.programs() {
            programs.entry(app).or_default().push(item);
        }
        let mut all = Text::default();
        for (key, kept) in self.iter() {
            let mut one = Text::default();
            one.field("app", |out| app_to(&kept.app, out));
            one.field("before", |out| match &kept.before {
                Some(before) => app_to(before, out),
                None => out.push_str("null"),
            });
            one.field("at", |out| out.push_str(&kept.at.to_string()));
            one.field("by", |out| text_to(&kept.by, out));
            one.field("state", |out| value_to(&state(&kept.state), out));
            one.field("programs", |out| {
                let mut all = Text::default();
                for item in programs.get(key).into_iter().flatten() {
                    all.field(item.name(), |out| item_to(item, out));
                }
                out.push_str(&all.end());
            });
            if let Some(copied) = &kept.copy {
                one.field("copy", |out| value_to(&copy(copied), out));
            }
            all.field(key, |out| out.push_str(&one.end()));
        }
        all.end()
    }

    /// The apps of `kept` that a request about the app `key` with `body` is
    /// decided by: itself, and each that has, or had, a program of a name in
    /// it, and for a copy the one it is of. There can be many apps, and reading them all takes a step longer
    /// than felixd gives it.
    pub fn for_request<'a>(
        key: &str,
        body: &Value,
        kept: impl IntoIterator<Item = (&'a str, &'a Value)>,
    ) -> Result<Apps, Refused> {
        let names = |app: &Value| -> Vec<String> {
            let items = app.get("items").and_then(Value::as_array);
            let names = items
                .into_iter()
                .flatten()
                .filter_map(|item| match item.get("workload") {
                    Some(request) => request.get("id"),
                    None => item.get("key"),
                });
            names.filter_map(Value::as_str).map(str::to_owned).collect()
        };
        let kept: Vec<(&str, &Value)> = kept.into_iter().collect();
        // A copy has the names of another app's programs under its own.
        let of = body.get("of").and_then(Value::as_str);
        let names = match of {
            None => names(body),
            Some(of) => {
                let original = kept.iter().find(|(name, _)| *name == of);
                let theirs = original.and_then(|(_, kept)| kept.get("app")).map(names);
                let theirs = theirs.into_iter().flatten();
                theirs.map(|name| copied_name(of, key, &name)).collect()
            }
        };
        let has = |kept: &Value| {
            let programs = kept.get("programs").and_then(Value::as_object);
            // What an update has yet to start is its app's too.
            kept.get("state").is_none_or(Value::is_object)
                || programs.is_none_or(|p| names.iter().any(|name| p.contains_key(name)))
        };
        let kept = kept.into_iter();
        Apps::from_kept(kept.filter(|(name, kept)| {
            // The one it is of, whatever else.
            *name == key || Some(*name) == of || has(kept)
        }))
    }

    /// The apps that `kept` holds, by their names. A value that [`Apps::keep`]
    /// didn't write is an error, since an app left out would be started again.
    pub fn from_kept<'a>(
        kept: impl IntoIterator<Item = (&'a str, &'a Value)>,
    ) -> Result<Apps, Refused> {
        Apps::read(kept.into_iter().map(|(key, value)| (key, value.clone())))
    }

    pub(crate) fn read<K: AsRef<str>>(
        kept: impl IntoIterator<Item = (K, Value)>,
    ) -> Result<Apps, Refused> {
        let mut apps = Apps::default();
        for (key, value) in kept {
            let mut fields = Body::of(value)?;
            let before = match fields.value("before")? {
                Value::Null => None,
                before => Some(read(before)?),
            };
            let kept = Kept {
                app: read(fields.value("app")?)?,
                before,
                at: fields.offset("at")?,
                by: fields.text("by")?,
                state: read_state(fields.value("state")?)?,
                copy: fields.optional("copy").map(read_copy).transpose()?,
            };
            let Value::Object(programs) = fields.value("programs")? else {
                return invalid("programs is not an object");
            };
            fields.end()?;
            let programs: Vec<Item> = programs
                .into_values()
                .map(Item::read)
                .collect::<Result<_, _>>()?;
            apps.put(key.as_ref(), kept, programs);
        }
        Ok(apps)
    }
}

/// A JSON object under way.
#[derive(Default)]
pub(crate) struct Text(String);

impl Text {
    pub(crate) fn field(&mut self, name: &str, value: impl FnOnce(&mut String)) {
        self.0.push(if self.0.is_empty() { '{' } else { ',' });
        text_to(name, &mut self.0);
        self.0.push(':');
        value(&mut self.0);
    }

    pub(crate) fn end(mut self) -> String {
        if self.0.is_empty() {
            self.0.push('{');
        }
        self.0.push('}');
        self.0
    }
}

fn text_to(text: &str, out: &mut String) {
    value_to(&text.into(), out);
}

pub(crate) fn value_to(value: &Value, out: &mut String) {
    // A String takes all that is written.
    let _ = write!(out, "{value}");
}

fn app_to(app: &App, out: &mut String) {
    let mut text = Text::default();
    text.field("entry", |out| text_to(&app.entry.entry.to_string(), out));
    text.field("version", |out| {
        text_to(&app.entry.version.to_string(), out);
    });
    text.field("manifest", |out| {
        text_to(&format!("sha256:{}", app.entry.manifest), out);
    });
    text.field("items", |out| {
        for (n, item) in app.items.iter().enumerate() {
            out.push(if n == 0 { '[' } else { ',' });
            item_to(item, out);
        }
        out.push_str(if app.items.is_empty() { "[]" } else { "]" });
    });
    out.push_str(&text.end());
}

fn item_to(item: &Item, out: &mut String) {
    let mut text = Text::default();
    match item {
        Item::Workload { request, .. } => text.field("workload", |out| value_to(request, out)),
        Item::Resource { kind, key, body } => {
            text.field("type", |out| text_to(kind, out));
            text.field("key", |out| text_to(key, out));
            text.field("body", |out| value_to(body, out));
        }
    }
    out.push_str(&text.end());
}

fn write(app: &App) -> Value {
    json!({
        "entry": app.entry.entry.to_string(),
        "version": app.entry.version.to_string(),
        "manifest": format!("sha256:{}", app.entry.manifest),
        "items": app.items.iter().map(Item::write).collect::<Vec<_>>(),
    })
}

fn read(value: Value) -> Result<App, Refused> {
    let mut body = Body::of(value)?;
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

fn copy(copy: &Copied) -> Value {
    json!({"of": copy.of, "at": copy.at, "hours": copy.hours})
}

fn read_copy(value: Value) -> Result<Copied, Refused> {
    let mut fields = Body::of(value)?;
    let copy = Copied {
        of: fields.text("of")?,
        at: fields.offset("at")?,
        hours: fields.offset("hours")?,
    };
    fields.end()?;
    Ok(copy)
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

fn read_state(value: Value) -> Result<State, Refused> {
    match value.as_str() {
        Some("running") => return Ok(State::Running),
        Some("stopped") => return Ok(State::Stopped),
        Some("halfway") => return Ok(State::Halfway),
        _ => {}
    }
    let mut update = Body::of(value)?;
    let steps = list(update.value("steps")?)?;
    let steps = steps.into_iter().map(|step| {
        let mut step = Body::of(step)?;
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
