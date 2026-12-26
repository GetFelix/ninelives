//! Requests about apps (docs/components/apps.md): several workloads and VMs
//! from one library entry, started whole or not at all.
//!
//! Each of an app's programs becomes an item of the request, which admission
//! decides by its own type's rule and with the person's own grants. So what
//! acts on them, felixd and `vm-placement`, needs to know nothing of apps.
//!
//! An update isn't decided yet: it changes workloads that run, which felixd
//! takes no request for.

use felixd_core::admission::{Allowed, Asked, Change, Item as Decided, Refusal};
use nl_library::app::{Act, Apps};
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
        let Act::Run(item) = act else { continue };
        let name = item.name();
        let had = before.programs_of(&request.key).find(|(n, _)| *n == name);
        match (had, &item) {
            // A workload or a VM that somebody started by itself would be
            // changed into the app's, and stopped with it.
            (None, _) if taken(asked, &item) => {
                return Err(Refusal::new(
                    "exists",
                    format!("{name} is there already, and isn't of this app"),
                ));
            }
            (_, Item::Workload { request, .. }) => {
                items.push(Decided::workload(request.clone()));
            }
            (None, Item::Resource { kind, key, body }) => {
                items.push(Decided::typed(kind, key, body.clone()));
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
                items.push(Decided::typed(kind, key, body.clone()));
                items.push(Decided::typed(vms::START, key, json!({})));
            }
        }
    }
    keep(asked, &apps, items)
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
        Act::Stop(Item::Workload { mut request, .. }) => {
            let spec = request.get_mut("spec")?.as_object_mut()?;
            spec.insert("state".to_owned(), "stopped".into());
            Some(Decided::workload(request))
        }
        Act::Stop(Item::Resource { key, .. }) => {
            Some(Decided::typed(vms::STOP, &key, json!({"how": "clean"})))
        }
        _ => None,
    });
    let stopped = stopped.collect();
    keep(asked, &apps, stopped)
}
