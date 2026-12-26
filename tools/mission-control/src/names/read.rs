//! What a cluster's name service and drivers hold, as the pages take it.

use ninelives_reader::names::{self, Names, Seen};
use ninelives_reader::resources::{Listed, Resource, observed, power};

use super::{Bound, Name, Target, Thing};
use crate::follow::clean;

/// The names the person whose view is `own` sees.
pub(crate) fn bound(own: Option<&str>, found: &Names) -> Bound {
    let Names::Read(read) = found else {
        return Bound::default();
    };
    let names = names::seen(&read.tree, own)
        .into_iter()
        .map(|(path, bound)| Name {
            path,
            target: target(&bound.entry.target),
            own: bound.seen == Seen::Own,
            hides_root: bound.shadows_root,
            by: clean(&bound.entry.bound_by),
            request: bound.entry.request,
        })
        .collect();
    Bound { runs: true, names }
}

fn target(of: &names::Target) -> Target {
    match of {
        names::Target::Stream { stream } => Target::Stream(clean(stream)),
        names::Target::Workload { workload } => Target::Workload(clean(workload)),
        names::Target::Cache { cache, key } => Target::Entry {
            cache: clean(cache),
            key: clean(key),
        },
    }
}

/// The virtual machines, each with what is wanted and what was last seen.
pub(crate) fn vms(found: &Listed) -> Vec<Thing> {
    let named = found.resources.iter().map(|(id, r)| vm(id, r));
    // One with no name for a path is only counted, as `fx ls /vm` does.
    let unnamed = Thing {
        id: String::new(),
        says: String::new(),
        dot: "",
        host: None,
    };
    named
        .chain(std::iter::repeat_n(unnamed, found.unnamed))
        .collect()
}

fn vm(id: &str, found: &Resource) -> Thing {
    let wants = power(&found.desired);
    let mut host = None;
    let (says, dot) = match (&found.observed, &wants) {
        (None, Some(power)) => (format!("wanted {}, not seen yet", clean(power)), "warn"),
        (None, None) => ("not seen yet".to_string(), "warn"),
        (Some(entry), _) => match observed(entry) {
            Err(why) => (format!("not readable: {}", clean(&why)), "bad"),
            // What a lost machine said last says nothing of now.
            Ok(seen) if found.silent => {
                let state = seen.state().map_or("no state".to_string(), clean);
                let host = clean(&seen.host);
                (
                    format!("{host} is lost or off, {state} when last seen"),
                    "bad",
                )
            }
            Ok(seen) => {
                let state = seen.state().map_or("no state".to_string(), clean);
                // Off is well only for one that is wanted off.
                let dot = match (state.as_str(), wants.as_deref()) {
                    ("running", Some("on")) => "ok",
                    ("stopped", Some("off")) => "dim",
                    _ => "warn",
                };
                let on = clean(&seen.host);
                let says = format!("{state} on {on}");
                host = Some(on);
                (says, dot)
            }
        },
    };
    Thing {
        id: id.to_string(),
        says,
        dot,
        host,
    }
}

#[cfg(test)]
mod tests;
