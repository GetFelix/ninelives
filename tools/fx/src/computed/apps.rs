//! `/app`: apps, directories of programs (0025), computed from admission's
//! accepted decisions about them (names.md, "Computed paths").
//!
//! | Path | Is |
//! |---|---|
//! | `/app/` | every app an accepted `app/start@1` made |
//! | `/app/<name>/spec` | the start or update decision that set what it holds, on `wl.admission.out` |
//! | `/app/<name>/<program>` | the workload `/proc/<name>-<program>` or the VM `/vm/<name>-<program>` it started |
//!
//! A program's path is the other path: fx reads that one in its place, so
//! `fx cat /app/receipts/db/state` is `fx cat /vm/receipts-db/state`. An app
//! that was stopped is still listed, since stopping deletes nothing it
//! started. NineLives' admission decides apps in `system` (0019), so all of
//! it is read there. A program's path is read where fx reads that path:
//! `/proc/<id>` in the namespace connected to, which is `system` for an app's
//! workloads (admission.md, "Requests"), and `/vm` as `/vm` is.

use anyhow::{Result, anyhow};

use ninelives_reader::apps::{self, App, Apps};
use ninelives_reader::path::{At, StreamRef, valid_id};
use ninelives_reader::walk::{self, Bytes, Log, Meta, Rec};

use super::{File, Item, Listing, Picked, Points, Then, read_error};
use crate::at::{self as replay, Target};
use crate::cat::{self, Catted, Line, Through};
use crate::render::escape;

/// The directory.
pub(crate) const TOP: &str = "app";

/// A path under `/app`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Path {
    /// As given.
    pub(crate) text: String,
    pub(crate) app: Option<String>,
    pub(crate) below: Option<Below>,
}

/// A name in an app's directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Below {
    /// The decision that set what the app holds.
    Spec,
    /// One of its programs, and the rest of the path under it.
    Program { name: String, rest: String },
}

/// Parses `/app`, `/app/<name>`, `/app/<name>/`, `/app/<name>/spec` and
/// `/app/<name>/<program>[/…]`. `None` for a path not under `/app`.
pub(crate) fn parse(text: &str) -> Option<Result<Path, String>> {
    let rest = text.strip_prefix('/')?.strip_prefix(TOP)?;
    let below = match rest {
        "" | "/" => "",
        rest => rest.strip_prefix('/')?,
    };
    let path = |app: Option<&str>, below| Path {
        text: text.to_owned(),
        app: app.map(str::to_owned),
        below,
    };
    if below.is_empty() {
        return Some(Ok(path(None, None)));
    }
    let (app, under) = below.split_once('/').unwrap_or((below, ""));
    if !valid_id(app) {
        return Some(Err(format!(
            "/{TOP}/{}: an app is named by a-z, 0-9 and '-', at most 48 of them",
            escape(app.as_bytes())
        )));
    }
    if under.is_empty() {
        return Some(Ok(path(Some(app), None)));
    }
    let (name, rest) = under.split_once('/').unwrap_or((under, ""));
    if name == File::Spec.word() {
        if !rest.is_empty() {
            return Some(Err(format!(
                "/{TOP}/{app}/spec is one decision, with nothing under it"
            )));
        }
        return Some(Ok(path(Some(app), Some(Below::Spec))));
    }
    if !valid_id(name) {
        return Some(Err(format!(
            "/{TOP}/{app}/{}: an app's program is named by 1 to 64 characters of a-z, 0-9 and '-'",
            escape(name.as_bytes())
        )));
    }
    let program = Below::Program {
        name: name.to_owned(),
        rest: rest.to_owned(),
    };
    Some(Ok(path(Some(app), Some(program))))
}

/// What an app's line says.
fn says(app: &App) -> String {
    let items = match app.items.len() {
        1 => "1 program".to_owned(),
        n => format!("{n} programs"),
    };
    let stopped = app.stopped_at.map_or_else(String::new, |at| {
        format!(", stopped at {}@{at}", apps::stream())
    });
    if app.entry.is_empty() {
        return format!("{items}{stopped}");
    }
    format!(
        "{} {}, {items}{stopped}",
        escape(app.entry.as_bytes()),
        escape(app.version.as_bytes())
    )
}

/// Where a read looked, and what it may have missed.
fn read_from(apps: &Apps) -> String {
    let missed = if apps.whole {
        String::new()
    } else {
        format!(
            "; an app started before {}@{} is not found, since fx reads {} records back and Felix \
             may have trimmed what was before",
            apps::stream(),
            apps.from,
            apps::SCAN
        )
    };
    format!(
        "admission's accepted app decisions, {}@{}..{}{missed}",
        apps::stream(),
        apps.from,
        apps.tail
    )
}

fn missing(name: &str, apps: &Apps) -> String {
    format!(
        "no app {name}: {} holds no accepted {} for it{}",
        apps::stream(),
        apps::START,
        if apps.whole {
            String::new()
        } else {
            format!(
                " from offset {} on, and fx reads no further back",
                apps.from
            )
        }
    )
}

/// The app `name` and the read it came from.
async fn app<L: Log>(log: &L, name: &str) -> Result<(App, Apps), String> {
    let mut read = apps::read(log)
        .await
        .map_err(|e| read_error("admission's output stream and the", e))?;
    match read.apps.remove(name) {
        Some(app) => Ok((app, read)),
        None => Err(missing(name, &read)),
    }
}

/// The decision a spec points at.
fn spec_points(app: &App) -> Points {
    Points::Record {
        stream: apps::stream(),
        offset: app.set_at,
        about: "the accepted decision that set what it holds".to_owned(),
    }
}

/// The path an app's program is, with the rest of `path` under it: where fx
/// reads a program's path in its place. `None` for a path that names no
/// program.
pub(crate) async fn followed<L: Log>(log: &L, path: &Path) -> Option<Result<String, String>> {
    let (
        Some(name),
        Some(Below::Program {
            name: program,
            rest,
        }),
    ) = (&path.app, &path.below)
    else {
        return None;
    };
    Some(match app(log, name).await {
        Ok((app, _)) => match app.items.get(program) {
            Some(target) if rest.is_empty() => Ok(target.path()),
            Some(target) => Ok(format!("{}/{rest}", target.path())),
            None => Err(format!(
                "app {name} has no program {program}: {} holds {}",
                apps::stream(),
                held(&app)
            )),
        },
        Err(why) => Err(why),
    })
}

fn held(app: &App) -> String {
    let names: Vec<&str> = app.items.keys().map(String::as_str).collect();
    match names.split_last() {
        None => "none".to_owned(),
        Some((last, [])) => (*last).to_owned(),
        Some((last, rest)) => format!("{} and {last}", rest.join(", ")),
    }
}

/// `fx ls` on `/app`, `/app/<name>` or `/app/<name>/spec`. A program's path
/// is read in its place, by the caller, from [`followed`].
pub(crate) async fn ls<L: Log>(log: &L, path: &Path) -> Result<Listing, String> {
    let Some(name) = &path.app else {
        let read = apps::read(log)
            .await
            .map_err(|e| read_error("admission's output stream and the", e))?;
        let items: Vec<Item> = read
            .apps
            .iter()
            .map(|(name, app)| Item::Resource {
                name: name.clone(),
                says: says(app),
            })
            .collect();
        let from = format!("/{TOP}: {} from {}", items.len(), read_from(&read));
        return Ok(Listing {
            path: format!("/{TOP}/"),
            directory: true,
            heading: "computed: apps".to_owned(),
            items,
            from,
        });
    };
    let (app, read) = app(log, name).await?;
    let spec = Item::File {
        file: File::Spec,
        points: spec_points(&app),
    };
    let from = format!("/{TOP}/{name}: computed from {}", read_from(&read));
    if path.below == Some(Below::Spec) {
        return Ok(Listing {
            path: path.text.clone(),
            directory: false,
            heading: format!("computed: app {name}"),
            items: vec![spec],
            from,
        });
    }
    let mut items = vec![spec];
    items.extend(app.items.iter().map(|(program, target)| Item::Link {
        name: program.clone(),
        to: target.path(),
    }));
    Ok(Listing {
        path: format!("/{TOP}/{name}/"),
        directory: true,
        heading: format!("computed: app {name}, {}", says(&app)),
        items,
        from,
    })
}

/// The app a path names for `command`, which takes one app or its spec.
fn named<'a>(path: &'a Path, command: &str) -> Result<&'a str, String> {
    match (&path.app, &path.below) {
        (Some(name), None | Some(Below::Spec)) => Ok(name),
        (Some(name), Some(Below::Program { .. })) => Err(format!(
            "/{TOP}/{name}/<program> is another path, which fx {command} reads in its place"
        )),
        (None, _) => Err(format!(
            "/{TOP}/ is a directory; fx {command} takes one app, such as /{TOP}/<name>/spec"
        )),
    }
}

/// `fx cat /app/<name>/spec`: the decision record that set what it holds.
pub(crate) async fn cat<L: Log>(log: &L, path: &Path) -> Result<Catted, String> {
    let name = named(path, "cat")?;
    if path.below.is_none() {
        return Err(format!(
            "/{TOP}/{name}/ is a directory; fx ls lists it, and fx cat shows its spec or one of \
             its programs' paths"
        ));
    }
    let (app, _) = app(log, name).await?;
    let stream = StreamRef::named(&apps::stream());
    let end = app.set_at.saturating_add(1);
    let records = walk::read(log, &stream, app.set_at, end)
        .await
        .map_err(|e| format!("{:#}", ninelives_reader::error::failed(&stream, e)))?;
    let lines = records
        .into_iter()
        .map(|rec| Line {
            offset: rec.offset,
            meta: Meta {
                timestamp_micros: rec.timestamp_micros,
                publisher: rec.publisher.as_deref().map(|p| Bytes::of(p.as_bytes())),
            },
            what: cat::decoded(&rec.payload),
        })
        .collect();
    Ok(Catted {
        path: path.text.clone(),
        through: Through::Computed {
            points: spec_points(&app).about(),
        },
        shown: cat::Shown::Records {
            stream,
            workload: Some("admission".to_owned()),
            from: app.set_at,
            tail: end,
            records: lines,
        },
    })
}

/// Admission's last accepted decision about app `name` in `rec`, if it holds
/// one: a start, an update or a stop.
fn about(rec: &Rec, name: &str) -> Option<Picked> {
    let decided = apps::decided(rec)?;
    (decided.key == name).then(|| Picked {
        step: None,
        payload: rec.payload.clone(),
    })
}

/// `fx at <position> /app/<name>`: admission's last accepted decision about
/// the app as of `target` on its output stream: the start or update that set
/// it, or the stop after one.
pub(crate) async fn at<L: Log>(log: &L, path: &Path, target: Target) -> Result<Then> {
    let name = named(path, "at").map_err(|e| anyhow!(e))?.to_owned();
    let stream = StreamRef::named(&apps::stream());
    let tail = replay::tail(log, &stream).await?;
    let end = replay::end_of(log, &stream, target, tail).await?;
    let wanted = name.clone();
    let pick = move |rec: &Rec| about(rec, &wanted);
    let found = super::last_picked(log, &stream, end, &pick).await?;
    Ok(Then {
        path: path.text.clone(),
        stream,
        end,
        namespace: Some(apps::NAMESPACE),
        what: format!("admission's accepted decisions about app {name}"),
        found,
    })
}

/// `fx why /app/<name>`: the decision that set what it holds, to walk back
/// from to the request on `sys.intake`.
pub(crate) async fn why_from<L: Log>(log: &L, path: &Path) -> Result<(String, At), String> {
    let name = named(path, "why")?;
    let (app, _) = app(log, name).await?;
    let at = At {
        stream: StreamRef::named(&apps::stream()),
        offset: app.set_at,
    };
    let lead = format!(
        "{}  what it holds was set by admission's decision {}",
        escape(path.text.as_bytes()),
        at.path()
    );
    Ok((lead, at))
}

#[cfg(test)]
mod tests;
