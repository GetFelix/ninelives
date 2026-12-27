//! `/vol`: volumes, by name, as `vm-placement` keeps them
//! (vm-placement.md, "Outputs"; names.md, "Computed paths").
//!
//! | Path | Is |
//! |---|---|
//! | `/vol/` | every volume: `vm-placement`'s latest `out` output keyed `volume/<name>` on `wl.vm-placement.out`, for each name |
//! | `/vol/<name>` | that record, which `fx cat` shows; as a directory, the three names below |
//! | `/vol/<name>/state` | `observed`, key `storage-local.volume.<id>`: what storage-local's driver last saw of its file |
//! | `/vol/<name>/spec` | `views`, key `vm-placement/desired/storage-local.volume.<id>`: what `vm-placement` asks storage-local for |
//! | `/vol/<name>/log` | `obs.storage-local`, the events about that key, which every machine's storage-local driver writes to |
//!
//! The record names the volume's id, its file's, and the `state`, `spec` and
//! `log` are read by it. The record, the view, their history and the
//! drivers' event stream are read in `system`, where `vm-placement` runs
//! (0019); `observed` in the namespace connected to. A volume made by itself and not
//! used by a VM yet is on no machine, so it has a record and no `spec`.
//! `fx at` and `fx why` read a volume's records, and its spec's `desired`
//! outputs, on `wl.vm-placement.out`.

use std::fmt::Write as _;

use anyhow::{Result, anyhow};
use felixd_core::names;
use serde_json::{Value, json};

use ninelives_reader::path::{At, StreamRef, valid_id};
use ninelives_reader::resources::{self, Wanted, event_about, view_key};
use ninelives_reader::volumes::{self as kept, Copies, NAMESPACE, OUTPUT, One, Volume, Volumes};
use ninelives_reader::walk::{self, Bytes, Log, Meta, Rec};

use super::{
    DESIRED_OUTPUT, File, Found, Item, Listing, Points, Then, keyed_output, last_picked, matching,
    read_error, size, too_large, words,
};
use crate::at::{self as replay, Target};
use crate::cat::{self, Catted, Line, Through};
use crate::render::escape;

/// The directory.
pub(crate) const TOP: &str = "vol";

/// The names in a volume's directory.
const FILES: [File; 3] = [File::State, File::Spec, File::Log];

/// A path under `/vol`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Path {
    /// As given.
    pub(crate) text: String,
    /// The volume, if the path names one.
    pub(crate) name: Option<String>,
    /// The name in its directory, if the path names one.
    pub(crate) file: Option<File>,
}

/// Parses `/vol`, `/vol/`, `/vol/<name>`, `/vol/<name>/` and
/// `/vol/<name>/<state|spec|log>`. `None` for a path not under `/vol`.
pub(crate) fn parse(text: &str) -> Option<Result<Path, String>> {
    let rest = text.strip_prefix('/')?.strip_prefix(TOP)?;
    let below = match rest {
        "" => "",
        rest => rest.strip_prefix('/')?,
    };
    let path = |name: Option<&str>, file| Path {
        text: text.to_owned(),
        name: name.map(str::to_owned),
        file,
    };
    if below.is_empty() {
        return Some(Ok(path(None, None)));
    }
    let (name, file) = below.split_once('/').unwrap_or((below, ""));
    if !valid_id(name) {
        return Some(Err(format!(
            "/{TOP}/{}: a volume is named by its name, 1 to 64 characters of a-z, 0-9 and '-'",
            escape(name.as_bytes())
        )));
    }
    if file.is_empty() {
        return Some(Ok(path(Some(name), None)));
    }
    match FILES.iter().find(|f| f.word() == file) {
        Some(found) => Some(Ok(path(Some(name), Some(*found)))),
        None => Some(Err(format!(
            "/{TOP}/{name}/ holds {}, not {}",
            words(&FILES),
            escape(file.as_bytes())
        ))),
    }
}

fn stream() -> StreamRef {
    StreamRef::named(&kept::stream())
}

/// What a volume's record says, in a few words: whether it is attached,
/// detached or being deleted, its size, whose it is, where it is, the
/// decision that made it, its image, its id, and what its machine refuses.
fn says(found: &kept::Found, copies: &Kept) -> String {
    let volume = match &found.volume {
        Ok(volume) => volume,
        Err(why) => {
            return format!(
                "record unreadable: {} ({}@{})",
                escape(why.as_bytes()),
                kept::stream(),
                found.at
            );
        }
    };
    let vm = volume.vm.as_ref().map_or_else(
        || "in no VM".to_owned(),
        |vm| format!("in VM {}", escape(vm.as_bytes())),
    );
    let place = match (&volume.vm, &volume.host) {
        _ if volume.copies > 1 => format!("{vm}, {}", copies.says(volume.copies)),
        (Some(vm), Some(host)) => format!(
            "in VM {} on {}",
            escape(vm.as_bytes()),
            escape(host.as_bytes())
        ),
        (Some(vm), None) => format!("in VM {}, on no machine yet", escape(vm.as_bytes())),
        (None, Some(host)) => format!("in no VM, on {}", escape(host.as_bytes())),
        (None, None) => "in no VM, on no machine yet".to_owned(),
    };
    let place = match &volume.storage {
        Some(storage) => format!("{place}, on the storage box {}", escape(storage.as_bytes())),
        None => place,
    };
    let image = match (&volume.image, &volume.from) {
        (Some(image), _) => format!(", from image {}", escape(image.as_bytes())),
        (None, Some(from)) => format!(", from snapshot {}", escape(from.as_bytes())),
        (None, None) => String::new(),
    };
    let snapshots = match volume.snapshots.len() {
        0 => String::new(),
        1 => ", 1 snapshot".to_owned(),
        n => format!(", {n} snapshots"),
    };
    let back = volume.restoring.as_ref().map_or_else(String::new, |to| {
        format!("; being put back to its snapshot {}", escape(to.as_bytes()))
    });
    let refused = volume.refused.as_ref().map_or_else(String::new, |why| {
        format!("; its machine refuses: {}", escape(why.as_bytes()))
    });
    format!(
        "{}: {}, of {}, {place}, made by decision {}{image}, id {}{snapshots}{back}{refused}",
        state(volume),
        size(volume.length),
        escape(volume.owner.as_bytes()),
        volume.made,
        escape(volume.id.as_bytes())
    )
}

/// What is known of a volume's copies: nothing for a volume of one.
struct Kept(Option<Result<Copies, String>>);

impl Kept {
    async fn of<C: Log>(control: &C, found: &kept::Found) -> Result<Kept, String> {
        match &found.volume {
            Ok(volume) if volume.copies > 1 => kept::copies(control, &volume.id)
                .await
                .map(Kept)
                .map_err(|e| read_error(names::VIEWS, e)),
            _ => Ok(Kept(None)),
        }
    }

    /// Where the copies are and which of them have every write. A machine that
    /// is lost keeps the word its copy had, until the other one goes on
    /// without it.
    fn says(&self, wanted: u64) -> String {
        let copies = match &self.0 {
            None => return format!("{wanted} copies, on no machine yet"),
            Some(Err(why)) => {
                return format!(
                    "{wanted} copies, whose record is unreadable: {}",
                    escape(why.as_bytes())
                );
            }
            Some(Ok(copies)) => copies,
        };
        let on: Vec<String> = copies
            .on
            .iter()
            .map(|(machine, current)| {
                let holder = copies.holder.as_ref() == Some(machine);
                format!(
                    "{} ({}{})",
                    escape(machine.as_bytes()),
                    if holder { "in use, " } else { "" },
                    if *current { "up to date" } else { "behind" }
                )
            })
            .collect();
        format!("{wanted} copies: {}", on.join(", "))
    }

    fn json(&self) -> Value {
        match &self.0 {
            None => Value::Null,
            Some(Err(why)) => json!({"error": why}),
            Some(Ok(copies)) => json!({
                "holder": copies.holder,
                "on": copies.on.iter().map(|(machine, current)| json!({
                    "machine": machine, "current": current,
                })).collect::<Vec<Value>>(),
            }),
        }
    }
}

/// A volume's state, from its record: `deleting` once its delete was asked
/// for, else `attached` while a VM has it and `detached` while none does.
fn state(volume: &Volume) -> &'static str {
    if volume.deleting {
        "deleting"
    } else if volume.vm.is_some() {
        "attached"
    } else {
        "detached"
    }
}

/// The record's fields, for `--json`, with where it is.
fn record(found: &kept::Found, copies: &Kept) -> Value {
    match &found.volume {
        Ok(v) => json!({
            "state": state(v),
            "id": v.id,
            "length": v.length,
            "owner": v.owner,
            "made": v.made,
            "image": v.image,
            "host": v.host,
            "vm": v.vm,
            "deleting": v.deleting,
            "refused": v.refused,
            "copies": v.copies,
            "kept": copies.json(),
            "snapshots": v.snapshots.iter().map(|s| json!({"name": s.name,
                "length": s.length, "made": s.made, "state": s.state})).collect::<Vec<_>>(),
            "restoring": v.restoring,
            "from": v.from,
            "storage": v.storage,
            "stream": kept::stream(),
            "offset": found.at,
        }),
        Err(why) => json!({
            "error": why,
            "stream": kept::stream(),
            "offset": found.at,
        }),
    }
}

/// Volume `name`'s latest record, or why there is none.
async fn found<C: Log>(control: &C, name: &str) -> Result<kept::Found, String> {
    let stream = kept::stream();
    match kept::one(control, name).await {
        Ok(One::There(found)) => Ok(*found),
        Ok(One::Gone { at }) => Err(format!(
            "no volume {name}: vm-placement's last record of it, {stream}@{at} in {NAMESPACE}, \
             says it is gone; fx at <time> /{TOP}/{name} shows it as it was"
        )),
        Ok(One::Never) => Err(format!(
            "no volume {name}: {stream} in {NAMESPACE} holds no record of it (never made)"
        )),
        Ok(One::Unread { from }) => Err(format!(
            "no record of volume {name} on {stream} in {NAMESPACE} from offset {from} on, and \
             fx reads back no further: what is before is trimmed, or more than {} records back",
            kept::SCAN
        )),
        Err(e) => Err(format!(
            "read {stream} in {NAMESPACE}: {:#}",
            ninelives_reader::error::said(e)
        )),
    }
}

/// The volume a record says, or why it can't be read as one.
fn readable(name: &str, found: &kept::Found) -> Result<Volume, String> {
    found.volume.clone().map_err(|why| {
        format!(
            "volume {name}'s record, {}@{} in {NAMESPACE}, does not read: {}; fx cat /{TOP}/{name} \
             shows it",
            kept::stream(),
            found.at,
            escape(why.as_bytes())
        )
    })
}

/// What each name in a volume's directory points at, and what
/// `vm-placement` wants of its file, if anything yet.
async fn files<L: Log, C: Log>(
    log: &L,
    control: &C,
    volume: &Volume,
) -> Result<(Vec<Item>, Option<Wanted>), String> {
    let copies = match volume.copies {
        0 | 1 => None,
        _ => kept::copies(control, &volume.id)
            .await
            .map_err(|e| read_error(names::VIEWS, e))?
            .and_then(Result::ok),
    };
    // Of two copies, the one that the VM writes: each machine's driver
    // reports its own.
    let holder = copies.as_ref().and_then(|copies| copies.holder.as_deref());
    let (plugin, by, spec, key) = match volume.copies {
        0 | 1 => {
            let key = volume.file_key();
            (volume.plugin(), kept::WORKLOAD, key.clone(), key)
        }
        _ => {
            let spec = kept::copies_key(&volume.id);
            let key = holder.map_or_else(|| spec.clone(), |on| format!("{spec}.{on}"));
            (kept::COPIES_PLUGIN, kept::COPIES_WORKLOAD, spec, key)
        }
    };
    let observed = log
        .cache_get(names::OBSERVED, &key)
        .await
        .map_err(|e| read_error(names::OBSERVED, e))?
        .filter(|v| !v.is_empty());
    let wanted = resources::wanted(control, by, &spec)
        .await
        .map_err(|e| read_error(names::VIEWS, e))?;
    let items = FILES
        .iter()
        .map(|file| {
            let points = match file {
                File::State => Points::Cache {
                    cache: names::OBSERVED,
                    key: key.clone(),
                    there: observed.is_some(),
                    by: format!("what {plugin}'s driver last saw"),
                },
                File::Spec => Points::Cache {
                    cache: names::VIEWS,
                    key: view_key(by, &spec),
                    there: wanted.is_some(),
                    by: format!("what {by} wants, from its {DESIRED_OUTPUT} outputs"),
                },
                File::Log => Points::Stream {
                    stream: Some(resources::events(plugin)),
                    namespace: Some(NAMESPACE),
                    about: key.clone(),
                },
            };
            Item::File {
                file: *file,
                points,
            }
        })
        .collect();
    Ok((items, wanted))
}

/// `fx ls` on a `/vol` path: every volume, or one volume's directory, or
/// one name in it. The records and `desired` are read in `control`,
/// `observed` in `log`.
pub(crate) async fn ls<L: Log, C: Log>(
    log: &L,
    control: &C,
    path: &Path,
) -> Result<Listing, String> {
    let Some(name) = &path.name else {
        return list(control).await;
    };
    let found = found(control, name).await?;
    let volume = readable(name, &found)?;
    let (mut items, _) = files(log, control, &volume).await?;
    let directory = path.file.is_none();
    if let Some(file) = path.file {
        items.retain(|i| matches!(i, Item::File { file: f, .. } if *f == file));
    }
    Ok(Listing {
        path: if directory {
            format!("/{TOP}/{name}/")
        } else {
            path.text.clone()
        },
        directory,
        heading: format!(
            "computed: volume {name}, {}",
            says(&found, &Kept::of(control, &found).await?)
        ),
        items,
        from: format!(
            "/{TOP}: computed from vm-placement's {OUTPUT} output {} at {}@{} in {NAMESPACE}, \
             its view {DESIRED_OUTPUT} in the {} cache in {NAMESPACE} and the {} cache here",
            kept::key(name),
            kept::stream(),
            found.at,
            names::VIEWS,
            names::OBSERVED
        ),
    })
}

async fn list<C: Log>(control: &C) -> Result<Listing, String> {
    let stream = kept::stream();
    let volumes = Volumes::read(control).await.map_err(|e| {
        format!(
            "read {stream} in {NAMESPACE}: {:#}",
            ninelives_reader::error::said(e)
        )
    })?;
    let mut items: Vec<Item> = Vec::with_capacity(volumes.volumes.len());
    for (name, found) in &volumes.volumes {
        let copies = Kept::of(control, found).await?;
        items.push(Item::Described {
            name: name.clone(),
            says: says(found, &copies),
            record: record(found, &copies),
        });
    }
    let mut from = format!(
        "/{TOP}: {} from vm-placement's {OUTPUT} outputs {}* on {stream} in {NAMESPACE}, offsets {} \
         to {}",
        items.len(),
        kept::PREFIX,
        volumes.from,
        volumes.next
    );
    if !volumes.whole {
        let _ = write!(
            from,
            "; what is below {} is not read (trimmed, or more than {} records back), so a volume \
             last written there is not listed",
            volumes.from,
            kept::SCAN
        );
    }
    if volumes.unnamed() > 0 {
        let _ = write!(
            from,
            "; {} more whose names are no path segment, left out",
            volumes.unnamed()
        );
    }
    Ok(Listing {
        path: format!("/{TOP}/"),
        directory: true,
        heading: "computed: vm-placement's volumes".to_owned(),
        items,
        from,
    })
}

/// `fx cat` on a `/vol` path: a volume's record, or the value of its `state`
/// or `spec`, or the last `last` records of its `log`.
pub(crate) async fn cat<L: Log, C: Log>(
    log: &L,
    control: &C,
    path: &Path,
    last: u64,
) -> Result<Catted, String> {
    let Some(name) = &path.name else {
        return Err(format!(
            "/{TOP}/ is a directory; fx ls lists it, and fx cat shows one volume, such as \
             /{TOP}/<name>"
        ));
    };
    let found = found(control, name).await?;
    let Some(file) = path.file else {
        return the_record(control, path, name, &found).await;
    };
    let volume = readable(name, &found)?;
    let (items, wanted) = files(log, control, &volume).await?;
    let points = items
        .into_iter()
        .find_map(|i| match i {
            Item::File { file: f, points } if f == file => Some(points),
            _ => None,
        })
        .ok_or_else(|| format!("/{TOP}/{name}/ has no {}", file.word()))?;
    let mut through = Through::Computed {
        points: points.about(),
    };
    let shown = match &points {
        Points::Cache { cache, key, .. } if file == File::Spec => {
            let Some(wanted) = wanted else {
                return Err(format!(
                    "volume {name} has no spec yet: {} writes its {DESIRED_OUTPUT} output once \
                     the volume is on a machine, which it is with the first VM that uses it",
                    kept::WORKLOAD
                ));
            };
            let stream = names::output_stream(match volume.copies {
                0 | 1 => kept::WORKLOAD,
                _ => kept::COPIES_WORKLOAD,
            });
            if wanted.value.is_empty() {
                return Err(format!("volume {name}: {}", too_large(&stream, wanted.at)));
            }
            through = Through::Computed {
                points: format!("{}, folded from {stream}@{}", points.about(), wanted.at),
            };
            cat::Shown::Value {
                cache: (*cache).to_owned(),
                key: key.clone(),
                value: Bytes::of(&wanted.value),
            }
        }
        Points::Cache { cache, key, .. } => match log.cache_get(cache, key).await {
            Ok(Some(value)) if !value.is_empty() => cat::Shown::Value {
                cache: (*cache).to_owned(),
                key: key.clone(),
                value: Bytes::of(&value),
            },
            Ok(_) => {
                return Err(format!(
                    "volume {name} has no {} yet: no driver has reported it",
                    file.word()
                ));
            }
            Err(e) => return Err(read_error(cache, e)),
        },
        Points::Stream { stream: None, .. } => {
            return Err(format!("volume {name} has no log"));
        }
        Points::Stream {
            stream: Some(stream),
            about,
            ..
        } => {
            matching(control, StreamRef::named(stream), last, |rec| {
                event_about(&rec.payload, about)
            })
            .await?
        }
        Points::Record { .. } => {
            return Err(format!("{} is one record; fx why shows it", path.text));
        }
    };
    Ok(Catted {
        path: path.text.clone(),
        through,
        shown,
    })
}

/// The output record a volume's latest record is, as `fx cat` shows a
/// workload's outputs.
async fn the_record<C: Log>(
    control: &C,
    path: &Path,
    name: &str,
    found: &kept::Found,
) -> Result<Catted, String> {
    let points = format!(
        "vm-placement's {OUTPUT} output {} in {NAMESPACE}, {}@{}: {}",
        kept::key(name),
        escape(kept::stream().as_bytes()),
        found.at,
        says(found, &Kept::of(control, found).await?)
    );
    one_record(control, &path.text, found.at, points).await
}

/// The record at `at` on `vm-placement`'s output stream in `control`, as
/// `fx cat` shows a workload's outputs, shown for `text` as `points` says:
/// a volume's record, or a VM's.
pub(super) async fn one_record<C: Log>(
    control: &C,
    text: &str,
    at: u64,
    points: String,
) -> Result<Catted, String> {
    let stream = stream();
    let end = at.saturating_add(1);
    let records = walk::read(control, &stream, at, end)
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
        path: text.to_owned(),
        through: Through::Computed { points },
        shown: cat::Shown::Records {
            stream,
            workload: Some(kept::WORKLOAD.to_owned()),
            from: at,
            tail: end,
            records: lines,
        },
    })
}

/// The volume a path names, or why `fx <command>` takes none: a directory,
/// or a name whose history is not on the log.
fn history_of<'a>(path: &'a Path, command: &str) -> Result<&'a str, String> {
    let Some(name) = &path.name else {
        return Err(format!(
            "/{TOP}/ is a directory; fx {command} takes one volume, such as /{TOP}/<name>"
        ));
    };
    match path.file {
        None | Some(File::Spec) => Ok(name),
        Some(File::State) => Err(format!(
            "/{TOP}/{name}/state is what {}'s driver last saw, kept in the {} cache, which keeps \
             no history and is written by a driver, not replayed; its events are on its drivers' \
             stream: fx cat /{TOP}/{name}/log. What is on the log is the volume's record and its \
             spec: fx {command} /{TOP}/{name} or /{TOP}/{name}/spec",
            kept::PLUGIN,
            names::OBSERVED
        )),
        Some(File::Log) => Err(format!(
            "/{TOP}/{name}/log is a stream; fx cat /{TOP}/{name}/log shows its records, and \
             fx why /stream/<its stream>@<offset> one of them"
        )),
    }
}

/// `fx at <position> /vol/<name>[/spec]`: the volume's last record below
/// the point, or, for its spec, the last `desired` output for the file its
/// record named then.
pub(crate) async fn at<C: Log>(control: &C, path: &Path, target: Target) -> Result<Then> {
    let name = history_of(path, "at").map_err(|e| anyhow!(e))?;
    let stream = stream();
    let tail = replay::tail(control, &stream).await?;
    let end = replay::end_of(control, &stream, target, tail).await?;
    let key = kept::key(name);
    let pick = |rec: &Rec| keyed_output(&rec.payload, OUTPUT, &key);
    let then = last_picked(control, &stream, end, &pick).await?;
    if path.file.is_none() {
        return Ok(Then {
            path: path.text.clone(),
            stream,
            end,
            namespace: Some(NAMESPACE),
            what: format!("vm-placement's {OUTPUT} outputs for {key}, in {NAMESPACE}"),
            found: then,
        });
    }
    let file = match &then {
        Found::Record {
            payload,
            deleted: false,
            ..
        } => kept::decode(&payload.kept)
            .map(|v| v.file_key())
            .map_err(|why| anyhow!("volume {name}'s record below {end} does not read: {why}"))?,
        _ => {
            return Err(anyhow!(
                "volume {name} was not there below offset {end} of {}, so it had no spec; fx at \
                 shows its record: fx at <offset|time> /{TOP}/{name}",
                stream.name
            ));
        }
    };
    let pick = |rec: &Rec| keyed_output(&rec.payload, DESIRED_OUTPUT, &file);
    let found = last_picked(control, &stream, end, &pick).await?;
    Ok(Then {
        path: path.text.clone(),
        stream,
        end,
        namespace: Some(NAMESPACE),
        what: format!(
            "vm-placement's {DESIRED_OUTPUT} outputs for {file}, volume {name}'s file then, in \
             {NAMESPACE}"
        ),
        found,
    })
}

/// `fx why /vol/<name>[/spec]`: the record that says what the volume is
/// now, or the `desired` output that set its spec, to walk back from.
pub(crate) async fn why_from<C: Log>(control: &C, path: &Path) -> Result<(String, At), String> {
    let name = history_of(path, "why")?;
    let found = found(control, name).await?;
    let stream = stream();
    if path.file.is_none() {
        let at = At {
            stream,
            offset: found.at,
        };
        let lead = format!(
            "{}  its record, vm-placement's {OUTPUT} output {} in {NAMESPACE}, was last written \
             at {}",
            escape(path.text.as_bytes()),
            kept::key(name),
            at.path()
        );
        return Ok((lead, at));
    }
    let volume = readable(name, &found)?;
    let file = volume.file_key();
    let wanted = kept::wanted(control, &file)
        .await
        .map_err(|e| read_error(names::VIEWS, e))?;
    let Some(wanted) = wanted else {
        return Err(format!(
            "{}'s view {DESIRED_OUTPUT} holds nothing for {file}: volume {name} is on no machine \
             yet, so {} has asked {} for nothing; fx why /{TOP}/{name} walks back from \
             its record",
            kept::WORKLOAD,
            kept::WORKLOAD,
            volume.plugin()
        ));
    };
    let at = At {
        stream,
        offset: wanted.at,
    };
    let lead = format!(
        "{}  its spec, {} key {} in {NAMESPACE}, was last written by {}: {}",
        escape(path.text.as_bytes()),
        names::VIEWS,
        escape(view_key(kept::WORKLOAD, &file).as_bytes()),
        kept::WORKLOAD,
        at.path()
    );
    Ok((lead, at))
}

#[cfg(test)]
mod tests;
