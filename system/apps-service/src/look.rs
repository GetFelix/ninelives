//! How an app's programs do: whether each runs, and is healthy by its entry's
//! own rule. It is read from felixd's records and the drivers', as `felixd ps`
//! and `fx` read them.

use std::collections::BTreeMap;

use felixd_core::names;
use felixd_core::status::State;
use felixd_core::views::{Entry, Value as Held, entry_key};
use ninelives_reader::cluster::{self, Caches, Memory, Unread};
use ninelives_reader::library;
use ninelives_reader::resources::observed;
use ninelives_reader::walk::{Log, ReadError};
use nl_library::carry::Watched;
use nl_library::drive::Program;
use nl_library::rule::{Healthy, Op};
use nl_library::view;

/// What a look at one program found: nothing where it is healthy, or why it
/// isn't.
pub type Found = Option<String>;

/// Looks at each program of `watched`. An error is a look that couldn't be made,
/// which says nothing about any of them.
///
/// `log` reads the namespace where admission and the controllers run, and
/// `machines` the one whose nodes are all machines. A driver says there what it
/// sees, since it can write nothing in the other (names.md, "Where a kind's
/// records are").
pub async fn look<L: Log + Caches>(
    log: &L,
    machines: &L,
    watched: &Watched,
) -> Result<BTreeMap<String, Found>, ReadError> {
    let rule = rule(log, watched).await?;
    let mut all = BTreeMap::new();
    for (name, Program { vm, .. }) in &watched.programs {
        let found = match vm {
            true => machine(log, machines, name).await?,
            false => workload(log, name, rule.as_ref()).await?,
        };
        all.insert(name.clone(), found);
    }
    Ok(all)
}

/// When a program of this version of the entry is healthy. An entry that the
/// cluster's library no longer holds, or that this build can't read, gives no
/// rule, and then it is enough that a program runs.
async fn rule<L: Log>(log: &L, watched: &Watched) -> Result<Option<Healthy>, ReadError> {
    let Some((publisher, name)) = watched.entry.split_once('/') else {
        return Ok(None);
    };
    // The newest version is under the entry's name, and an older one beside it.
    let older = format!("{name}@{}", watched.version);
    for name in [name, &older] {
        let entry = library::one(log, publisher, name).await?;
        let json = entry.and_then(|entry| entry.json);
        let shown = json.and_then(|json| view::read(&json).ok());
        if let Some(shown) = shown.filter(|shown| shown.manifest == watched.manifest) {
            return Ok(Some(shown.entry.watch.healthy));
        }
    }
    Ok(None)
}

/// A workload that an update starts had no spec before it, or one that said
/// `stopped`. So one that runs does so under what the update asked for.
async fn workload<L: Log + Caches>(
    log: &L,
    id: &str,
    rule: Option<&Healthy>,
) -> Result<Found, ReadError> {
    let row = cluster::one(log, &Memory::default(), id).await?;
    let found = match row.map(|row| row.found) {
        None => return Ok(Some("it hasn't been made yet".to_owned())),
        Some(Err(Unread::Read(why))) => return Err(why),
        Some(Err(Unread::Records(why))) => return Ok(Some(why)),
        Some(Err(Unread::Short(held))) => return Ok(Some(held.short.to_string())),
        Some(Ok(found)) => found,
    };
    if found.state != State::Running {
        return Ok(Some(found.state.to_string()));
    }
    // The rule on its last input isn't asked for: a stream on which nothing
    // comes in says nothing about who reads it. Where nobody can tell how far
    // behind it is, that isn't held against it either.
    let rule = rule.and_then(|rule| rule.behind).zip(found.behind);
    Ok(rule.and_then(|((op, limit), behind)| {
        let only = Healthy {
            behind: Some((op, limit)),
            last_input: None,
        };
        let ill = !only.holds(behind.at_most, None);
        ill.then(|| {
            let op = if op == Op::Is { "" } else { op.as_str() };
            format!(
                "it is {} records behind, and healthy at {op} {limit}",
                behind.at_most
            )
        })
    }))
}

/// vm-placement's view of what the VM driver is to do, and the driver's claim.
const PLACEMENT: &str = "vm-placement";
const DESIRED: &str = "desired";

/// A VM is healthy once it runs as it is asked to. What is in it says nothing
/// yet (app-runner.md).
async fn machine<L: Log>(log: &L, machines: &L, name: &str) -> Result<Found, ReadError> {
    let key = format!("vm-qemu.vm.{name}");
    let view = entry_key(PLACEMENT, DESIRED, &key);
    let wanted = log.cache_get(names::VIEWS, &view).await?;
    let wanted = wanted.and_then(|bytes| Entry::decode(&bytes).ok());
    let Some(at) = wanted.filter(|w| w.value != Held::Deleted).map(|w| w.at) else {
        return Ok(Some("it is on no machine yet".to_owned()));
    };
    let Some(seen) = machines.cache_get(names::OBSERVED, &key).await? else {
        return Ok(Some("its machine hasn't said anything of it".to_owned()));
    };
    let seen = match observed(&seen) {
        Ok(seen) => seen,
        Err(why) => return Ok(Some(why)),
    };
    let state = seen.state().unwrap_or("in no state it says");
    Ok(match state {
        "running" if seen.acted_on >= at => None,
        "running" => Some("it runs as it did before".to_owned()),
        state => Some(state.to_owned()),
    })
}
