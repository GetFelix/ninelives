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
use nl_library::app::{Act, Apps, Change as Differs, Copying};
use nl_library::request::Item;
use serde_json::{Map, Value, json};

use crate::library::refused;
use crate::{invalid, networks, trust, vms};

/// The apps this request is decided by, as the requests before left them.
fn apps(asked: &Asked) -> Result<Apps, Refusal> {
    let kept = asked.resources.get("app").into_iter().flatten();
    let kept = kept.map(|(name, held)| (name.as_str(), &held.body));
    Apps::for_request(&asked.request.key, &asked.request.body, kept).map_err(refused)
}

fn keep(asked: &Asked, apps: &Apps, items: Vec<Decided>) -> Result<Allowed, Refusal> {
    // One that isn't there any more is a copy, whose name is free again.
    let kept = apps.keep(&asked.request.key);
    Ok(Allowed {
        change: kept.map_or(Change::Delete, Change::Hold),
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
/// `<namespace>_<id>`. It would run in this admission's own namespace, beside
/// the controllers on core machines, so only an operator holds it (decision
/// 0036).
pub(crate) const RUN: &str = "workload.run";
/// What starting and updating an app also need.
pub(crate) const ALSO: &[&str] = &[RUN];
/// Synthetic owner for Wasm workloads started inside an app copy. Distinct from
/// the original app's owner so felixd's `NotReader` check isolates copied
/// workloads from the original's outputs while allowing intra-copy sibling
/// reads (invariant K1), and listed in `Policy::seeders` only while deciding
/// app-copy requests.
pub(crate) const COPY_SEEDER: &str = "nl/app-copy";
pub(crate) const COPY_SEEDERS: &[&str] = &[COPY_SEEDER];
/// Grants needed alongside `app.copy` when a copy includes Wasm programs.
pub(crate) const COPY_ALSO: &[&str] = &[COPY, RUN];

/// Refuses a felixd workload that whoever asks may not run here, violates
/// system-tenant isolation (#273), or violates their trust class (#348).
fn may_run(asked: &Asked, item: &Item) -> Result<(), Refusal> {
    match item {
        Item::Workload { id, request, .. } => {
            crate::system_tenant::check_tenant_app_workload(id, request)?;
            asked.holds(RUN, &format!("system_{id}"))?;
            trust::check_workload_value(asked.resources, asked.requester, request)
        }
        Item::Resource { .. } => Ok(()),
    }
}

/// What starts `item`, as the apps were `before` it.
fn run(asked: &Asked, before: &Apps, item: Item) -> Result<Vec<Decided>, Refusal> {
    let name = item.name();
    let key = &asked.request.key;
    let mut had = before.programs_of(key);
    if before.get(key).is_some_and(|kept| kept.copy.is_some()) {
        return again(asked, had.find(|(n, _)| *n == name), item);
    }
    Ok(match (had.find(|(n, _)| *n == name), &item) {
        // A workload or a VM that somebody started by itself would be
        // changed into the app's, and stopped with it.
        (None, _) if taken(asked, &item) => {
            return Err(Refusal::new(
                "exists",
                format!("{name} is there already, and isn't of this app"),
            ));
        }
        (_, Item::Workload { id, request }) => {
            let decided = Decided::workload(request.clone());
            let decided = if asked.workload_owner(id) == Some(COPY_SEEDER) {
                decided.as_requester(COPY_SEEDER)
            } else {
                decided
            };
            vec![decided]
        }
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

/// What starts `item` of an app's copy, which `had` it. It is never made again: a
/// new VM of its description would have empty disks, be on the app's own networks,
/// and stay when the copy goes.
fn again(asked: &Asked, had: Option<(&str, &Item)>, item: Item) -> Result<Vec<Decided>, Refusal> {
    match (had, &item) {
        (Some((_, was)), Item::Resource { key, .. }) if *was == item => {
            Ok(vec![Decided::typed(vms::START, key, json!({}))])
        }
        (Some((_, was)), Item::Workload { id, request }) if same_copied_workload(was, &item) => {
            let decided = Decided::workload(request.clone());
            let decided = if asked.workload_owner(id) == Some(COPY_SEEDER) {
                decided.as_requester(COPY_SEEDER)
            } else {
                decided
            };
            Ok(vec![decided])
        }
        _ => {
            let what = format!("a new or changed {} in a copy", item.name());
            Err(crate::not_supported(&what))
        }
    }
}

/// Whether a workload item being started again in a copy matches what the copy
/// previously held, allowing `spec.state` to transition from `"stopped"` to
/// `"running"`.
fn same_copied_workload(was: &Item, next: &Item) -> bool {
    let (
        Item::Workload {
            id: w_id,
            request: w_req,
        },
        Item::Workload {
            id: n_id,
            request: n_req,
        },
    ) = (was, next)
    else {
        return false;
    };
    if w_id != n_id {
        return false;
    }
    let mut w = w_req.clone();
    let mut n = n_req.clone();
    if let Some(s) = w.get_mut("spec").and_then(Value::as_object_mut) {
        s.remove("state");
    }
    if let Some(s) = n.get_mut("spec").and_then(Value::as_object_mut) {
        s.remove("state");
    }
    w == n
}

/// What stops `item`. Its streams and volumes stay.
fn halt(asked: &Asked, item: Item) -> Option<Decided> {
    match item {
        Item::Workload { id, mut request } => {
            let spec = request.get_mut("spec")?.as_object_mut()?;
            spec.insert("state".to_owned(), "stopped".into());
            let decided = Decided::workload(request);
            Some(if asked.workload_owner(&id) == Some(COPY_SEEDER) {
                decided.as_requester(COPY_SEEDER)
            } else {
                decided
            })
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
        Act::Stop(item) => halt(asked, item),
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
            Differs::Gone => tried.extend(item(&runs).and_then(|item| halt(asked, item))),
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
            Act::Run(item) => {
                let copy_owned = matches!(&item, Item::Workload { id, .. } if asked.workload_owner(id) == Some(COPY_SEEDER));
                if let Item::Workload { request, .. } = &item {
                    trust::check_workload_value(asked.resources, by, request)?;
                }
                for decided in run(asked, &before, item)? {
                    items.push(if copy_owned {
                        decided.as_requester(COPY_SEEDER)
                    } else {
                        decided.as_requester(by)
                    });
                }
            }
            Act::Stop(item) => {
                let copy_owned = matches!(&item, Item::Workload { id, .. } if asked.workload_owner(id) == Some(COPY_SEEDER));
                if let Some(decided) = halt(asked, item) {
                    items.push(if copy_owned {
                        decided.as_requester(COPY_SEEDER)
                    } else {
                        decided.as_requester(by)
                    });
                }
            }
            // Only a request for one of them has it.
            Act::Copy(_) | Act::Keep | Act::End => {}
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
    keep(asked, &apps, items)
}

/// The grant to copy an app, on the app and on the copy's own name. A copy has all
/// the data that the app has.
pub(crate) const COPY: &str = "app.copy";
/// The items of a request about a copy. They are asked for together, and here
/// alone.
pub(crate) const COPY_VMS: &str = "ninelives:vm/copy@1";
pub(crate) const COPY_NETWORK: &str = "ninelives:network/copy@1";
pub(crate) const KEEP_VMS: &str = "ninelives:vm/keep@1";
pub(crate) const END_VMS: &str = "ninelives:vm/end@1";

/// A copy of an app, to try something on ([copies-and-undo.md]): its VMs from one
/// moment, each private network they are on a second time, and its Wasm programs
/// started from their `start_from` seeds on copy-private streams.
///
/// [copies-and-undo.md]: ../../../docs/components/copies-and-undo.md
pub(crate) fn copy(asked: &Asked) -> Result<Allowed, Refusal> {
    let Asked {
        request, offset, ..
    } = asked;
    if let Some(of) = request.body.get("of").and_then(Value::as_str) {
        asked.holds(COPY, of)?;
    }
    let mut apps = apps(asked)?;
    let acts = apps
        .copy(*offset, asked.requester, &request.key, &request.body)
        .map_err(refused)?;
    let mut items = Vec::new();
    for act in acts {
        if let Act::Copy(copying) = act {
            items.extend(copied(asked, copying)?);
        }
    }
    keep(asked, &apps, items)
}

/// What makes the networks, VMs, and Wasm programs of `copying`. Whether another
/// has one of the VM names is for `vm-placement` to say; copied workloads are
/// validated and checked for conflicts and valid `start_from` seeds here.
fn copied(asked: &Asked, copying: Copying) -> Result<Vec<Decided>, Refusal> {
    let copy = &asked.request.key;
    let mut items = Vec::new();
    if !copying.vms.is_empty() {
        let mut networks = Map::new();
        for of in copying.networks {
            // Its card has the cable out, as on any network that isn't copied.
            if networks::is_lan(asked, &of) {
                continue;
            }
            let name = format!("{copy}-{of}");
            if !nl_ipam::alloc::name_ok(&name) {
                return Err(invalid(format!(
                    "the copy's network would be {name}, and a network's name has at most 32 \
                     characters: a shorter name for the copy would do"
                )));
            }
            let body = json!({"of": of, "copy": copy});
            items.push(Decided::typed(COPY_NETWORK, &name, body));
            networks.insert(of, name.into());
        }
        let mut vms = Map::new();
        for (name, vm) in copying.vms {
            let mut body = json!({"of": vm.of});
            let less = [("vcpus", vm.less.vcpus), ("memory_mib", vm.less.memory_mib)];
            for (field, less) in less {
                if let (Some(less), Some(body)) = (less, body.as_object_mut()) {
                    body.insert(field.to_owned(), less.into());
                }
            }
            vms.insert(name, body);
        }
        let now = asked.timestamp_micros / 1_000_000;
        let ends = now.saturating_add(copying.hours.saturating_mul(3600));
        let body = json!({"ends": ends, "vms": vms, "networks": networks});
        items.push(Decided::typed(COPY_VMS, copy, body));
    }
    for wl in copying.workloads {
        let item = Item::Workload {
            id: wl.id.clone(),
            request: wl.request.clone(),
        };
        may_run(asked, &item)?;
        if taken(asked, &item) {
            return Err(Refusal::new(
                "exists",
                format!("{} is there already, and isn't of this copy", wl.id),
            ));
        }
        if let Some(seed_val) = wl.request.pointer("/spec/start_from") {
            let seed: felixd_core::seed::Seed =
                serde_json::from_value(seed_val.clone()).map_err(invalid)?;
            if seed.workload != wl.of {
                return Err(invalid(format!(
                    "seed for {} is of workload {}, not {}",
                    wl.id, seed.workload, wl.of
                )));
            }
            let module = wl
                .request
                .pointer("/spec/module")
                .and_then(Value::as_str)
                .unwrap_or("");
            seed.validate(module).map_err(invalid)?;
        }
        items.push(Decided::workload(wl.request).as_requester(COPY_SEEDER));
    }
    Ok(items)
}

pub(crate) fn keep_copy(asked: &Asked) -> Result<Allowed, Refusal> {
    let mut apps = apps(asked)?;
    let Asked { request, .. } = asked;
    let acts = apps
        .keep_copy(&request.key, &request.body)
        .map_err(refused)?;
    let mut items = Vec::new();
    for act in acts {
        if act == Act::Keep {
            items.push(Decided::typed(KEEP_VMS, &request.key, json!({})));
        }
    }
    keep(asked, &apps, items)
}

pub(crate) fn end_copy(asked: &Asked) -> Result<Allowed, Refusal> {
    let mut apps = apps(asked)?;
    let Asked { request, .. } = asked;
    let acts = apps
        .end_copy(&request.key, &request.body)
        .map_err(refused)?;
    let mut items = Vec::new();
    for act in acts {
        match act {
            Act::Stop(item) => items.extend(halt(asked, item)),
            Act::End => items.push(Decided::typed(END_VMS, &request.key, json!({}))),
            _ => {}
        }
    }
    keep(asked, &apps, items)
}

/// Refuses what is no item of the request about the copy `copy` that is being
/// decided. Its networks and VMs are of one copy, and nobody asks for some.
fn part_of(asked: &Asked, copy: &str) -> Result<Allowed, Refusal> {
    let app = asked
        .other("app", copy)
        .filter(|app| app.at == asked.offset);
    if app.is_none_or(|app| app.body.get("copy").is_none()) {
        return Err(Refusal::new(
            "not_by_itself",
            "it is a part of a request about an app's copy",
        ));
    }
    // It goes without a request, so nothing here would say when its names are free.
    Ok(Change::Keep.into())
}

pub(crate) fn copy_vms(asked: &Asked) -> Result<Allowed, Refusal> {
    nl_vm_placement::body::copy(&asked.request.body).map_err(invalid)?;
    part_of(asked, &asked.request.key)
}

/// [`KEEP_VMS`] and [`END_VMS`].
pub(crate) fn whole_copy(asked: &Asked) -> Result<Allowed, Refusal> {
    networks::nothing(asked)?;
    part_of(asked, &asked.request.key)
}

pub(crate) fn copy_network(asked: &Asked) -> Result<Allowed, Refusal> {
    let (_, copy) = nl_ipam::body::copy(&asked.request.body).map_err(invalid)?;
    part_of(asked, &copy)
}
