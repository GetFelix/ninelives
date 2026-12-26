//! Requests about apps (docs/components/apps.md): several workloads and VMs
//! from one library entry, started whole or not at all.
//!
//! Each of an app's programs becomes an item of the request, which admission
//! decides by its own type's rule and with the person's own grants. So what
//! acts on them, felixd and `vm-placement`, needs to know nothing of apps.
//!
//! An update is accepted whole, and nothing happens by that. Then the program
//! `apps` asks for its steps one by one. Each is decided here again, as asked for
//! by the person who asked for the update.

use felixd_core::admission::{Allowed, Asked, Change, Item as Decided, Refusal};
use nl_library::app::{Act, Apps, Change as Differs};
use nl_library::request::Item;
use serde_json::{Value, json};

use crate::library::refused;
use crate::vms;

/// The apps this request is decided by, as the requests before left them.
fn apps(asked: &Asked) -> Result<Apps, Refusal> {
    let kept = asked.resources.get("app").into_iter().flatten();
    let kept = kept.map(|(name, held)| (name.as_str(), &held.body));
    Apps::for_request(&asked.request.key, &asked.request.body, kept).map_err(refused)
}

fn keep(asked: &Asked, apps: &Apps, items: Vec<Decided>) -> Result<Allowed, Refusal> {
    let kept = apps.keep(&asked.request.key).unwrap_or(Value::Null);
    Ok(Allowed {
        change: Change::Hold(kept),
        items,
        tried: Vec::new(),
    })
}

pub(crate) fn start(asked: &Asked) -> Result<Allowed, Refusal> {
    let request = asked.request;
    let before = apps(asked)?;
    let mut apps = before.clone();
    let acts = apps
        .start(asked.offset, asked.requester, &request.key, &request.body)
        .map_err(refused)?;
    let mut items = Vec::new();
    for act in acts {
        if let Act::Run(item) = act {
            may_run(asked, &item)?;
            items.extend(run(asked, &before, item)?);
        }
    }
    keep(asked, &apps, items)
}

/// A grant to start a program of an app that felixd runs, on
/// `<namespace>.<id>`. It would run in this admission's own namespace, beside
/// the controllers on core machines, so only an operator holds it (decision
/// 0036).
pub(crate) const RUN: &str = "workload.run";
/// What starting and updating an app also need.
pub(crate) const ALSO: &[&str] = &[RUN];

/// Refuses a felixd workload that whoever asks may not run here.
fn may_run(asked: &Asked, item: &Item) -> Result<(), Refusal> {
    match item {
        Item::Workload { id, .. } => asked.holds(RUN, &format!("system.{id}")),
        Item::Resource { .. } => Ok(()),
    }
}

/// What starts `item`, as the apps were `before` it.
fn run(asked: &Asked, before: &Apps, item: Item) -> Result<Vec<Decided>, Refusal> {
    let name = item.name();
    let mut had = before.programs_of(&asked.request.key);
    Ok(match (had.find(|(n, _)| *n == name), &item) {
        // A workload or a VM that somebody started by itself would be
        // changed into the app's, and stopped with it.
        (None, _) if taken(asked, &item) => {
            return Err(Refusal::new(
                "exists",
                format!("{name} is there already, and isn't of this app"),
            ));
        }
        (_, Item::Workload { request, .. }) => vec![Decided::workload(request.clone())],
        (None, Item::Resource { kind, key, body }) => {
            vec![Decided::typed(kind, key, body.clone())]
        }
        (Some((_, was)), Item::Resource { kind, key, body }) => {
            // Its description names the disks to make, which are made.
            if *was != item {
                return Err(crate::not_supported(&format!(
                    "changing {name}, a VM the app ran before,"
                )));
            }
            // It was made before if there was room for it then. If not
            // it is made now, and else `vm-placement` answers that it
            // exists, and starts it.
            vec![
                Decided::typed(kind, key, body.clone()),
                Decided::typed(vms::START, key, json!({})),
            ]
        }
    })
}

/// What stops `item`. Its streams and volumes stay.
fn halt(item: Item) -> Option<Decided> {
    match item {
        Item::Workload { mut request, .. } => {
            let spec = request.get_mut("spec")?.as_object_mut()?;
            spec.insert("state".to_owned(), "stopped".into());
            Some(Decided::workload(request))
        }
        Item::Resource { key, .. } => {
            Some(Decided::typed(vms::STOP, &key, json!({"how": "clean"})))
        }
    }
}

/// Whether what `item` would start is there.
fn taken(asked: &Asked, item: &Item) -> bool {
    match item {
        Item::Workload { id, .. } => asked.workload_owner(id).is_some(),
        Item::Resource { key, .. } => asked.other("vm", key).is_some(),
    }
}

/// Stops every program. Their streams and volumes stay, and the app can be
/// started again on them.
pub(crate) fn stop(asked: &Asked) -> Result<Allowed, Refusal> {
    let request = asked.request;
    let mut apps = apps(asked)?;
    let acts = apps
        .stop(asked.offset, asked.requester, &request.key, &request.body)
        .map_err(refused)?;
    let stopped = acts.into_iter().filter_map(|act| match act {
        Act::Stop(item) => halt(item),
        _ => None,
    });
    let stopped = stopped.collect();
    keep(asked, &apps, stopped)
}

/// Accepts an update and all that it will do, so that no step of it is refused
/// later for want of a grant.
pub(crate) fn update(asked: &Asked) -> Result<Allowed, Refusal> {
    let request = asked.request;
    let before = apps(asked)?;
    let next = nl_library::request::start(&request.key, &request.body).map_err(refused)?;
    let changes = before.changes(&request.key, &next).map_err(refused)?;
    let runs = before.running(&request.key);
    let mut tried = Vec::new();
    for (name, differs) in &changes {
        let item = |items: &[Item]| items.iter().find(|item| item.name() == name).cloned();
        match differs {
            Differs::Same => {}
            Differs::New => {
                if let Some(item) = item(&next.items) {
                    may_run(asked, &item)?;
                    tried.extend(run(asked, &before, item)?);
                }
            }
            Differs::Gone => tried.extend(item(&runs).and_then(halt)),
            // felixd takes no request to change a workload that runs, and
            // nothing makes the backup that a VM's change needs first.
            Differs::Changed(fields) => {
                return Err(crate::not_supported(&format!(
                    "changing {} of {name}, which runs,",
                    fields.join(" and ")
                )));
            }
        }
    }
    let mut apps = before;
    apps.updated(asked.offset, asked.requester, &request.key, next, &changes)
        .map_err(refused)?;
    Ok(Allowed {
        tried,
        ..keep(asked, &apps, Vec::new())?
    })
}

/// Who may ask for the steps of updates: the service that asks for `apps`.
pub(crate) const STEP: &str = "app.step";

/// One step of an update, which `apps` asks for. It says which, and what is done
/// is what the update says, as whoever asked for that.
pub(crate) fn step(asked: &Asked) -> Result<Allowed, Refusal> {
    let request = asked.request;
    let before = apps(asked)?;
    let mut apps = before.clone();
    let acts = apps.step(&request.key, &request.body).map_err(refused)?;
    let Some(by) = before.get(&request.key).map(|kept| kept.by.as_str()) else {
        return Err(Refusal::new("no_such", "there is no such app"));
    };
    let mut items = Vec::new();
    for act in acts {
        match act {
            Act::Run(item) => items.extend(run(asked, &before, item)?),
            Act::Stop(item) => items.extend(halt(item)),
            // No update that has one is accepted.
            Act::BackUp(name) => {
                return Err(crate::not_supported(&format!("backing {name} up first")));
            }
            Act::Restore(item) => {
                let what = format!("putting {} back to its backup", item.name());
                return Err(crate::not_supported(&what));
            }
        }
    }
    let items = items
        .into_iter()
        .map(|item| item.as_requester(by))
        .collect();
    keep(asked, &apps, items)
}
