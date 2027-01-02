//! `fx app start|update|stop|describe`: apps by typed request (decision 0025;
//! apps.md, admission.md "An app").
//!
//! An app is one library entry's programs, started, updated and stopped
//! together under one name. Each command but `describe` sends one typed
//! request on `sys.intake` in `system`, where NineLives' admission decides it
//! (0019, 0031), and waits for the decision, as `fx vm` does ([`crate::typed`]).
//! Nothing else answers: a start's and a stop's programs are acted on by
//! felixd and `vm-placement` from the decisions that follow the app's own,
//! and an update's steps are asked for by the program `apps`, which says how
//! far it is on its view `apps/update/<app>` in `system`. `fx app update`
//! reads that view until the update is over.
//!
//! - `start`: `ninelives:app/start@1`, the app whole, every program's request
//!   made by `nl_library::start::body` from the entry and the flags, as
//!   Mission control makes it.
//! - `update`: `ninelives:app/update@1`, the same body for the new version,
//!   with the settings, streams and copies the app has now carried over, or a
//!   body given whole with `-f`.
//! - `stop`: `ninelives:app/stop@1`, which deletes nothing: streams and
//!   volumes stay, and each is deleted by its own request. So there is no
//!   `fx app delete`.
//! - `describe`: the app as admission's decisions say (`/app`), and how far
//!   its latest update is.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Read as _;
use std::time::Duration;

use felixd_core::module::KEYED_READS;
use nl_library::Problem;
use nl_library::entry::{Entry, Program, Source};
use nl_library::request::MAX_APP;
use nl_library::start::{Given as Filled, Stream, body, level};
use serde_json::{Map, Value, json};
use tokio::time::Instant;

use ninelives_reader::apps::{self, App, Apps, Progress};
use ninelives_reader::cluster::Caches;
use ninelives_reader::conn::Conn;
use ninelives_reader::path::{StreamRef, valid_id};
use ninelives_reader::settings::Setting as Connection;
use ninelives_reader::walk::{self, Log, ReadError};
use ninelives_start::typed::{self as sent, CONTROL, Request, Settled};
use ninelives_start::writes::Requests;
use ninelives_start::{Reason, Stopped, Stored};

use crate::config::{Command, WAIT_SECS, conn};
use crate::library::{self, Kept};
use crate::render::{escape, escaped};
use crate::run::REPLICATION_FACTOR;

/// How long `fx app update` reads how far the update is, unless
/// `--follow-secs` says otherwise: `apps` waits up to 10 minutes for the
/// changed programs to be healthy, and takes its steps around that.
pub(crate) const FOLLOW_SECS: u64 = 1200;

/// The pause between two reads of the update's progress.
pub(crate) const POLL: Duration = Duration::from_secs(1);

/// Largest file `-f` reads.
const MAX_FILE: u64 = 1 << 20;

/// What `fx app` was asked to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Ask {
    /// `ninelives:app/start@1` of entry `id` as `app`.
    Start {
        app: String,
        /// `publisher/name`.
        id: String,
        form: Form,
        /// `--copies`, if given.
        copies: Option<u32>,
    },
    /// `ninelives:app/update@1` of `app`.
    Update { app: String, to: To },
    /// `ninelives:app/stop@1` of `app`.
    Stop { app: String },
    /// `ninelives:app/copy@1`: copy `of` under the name `name`.
    Copy {
        of: String,
        name: String,
        hours: Option<u64>,
        without: Vec<String>,
        less: BTreeMap<String, (Option<u64>, Option<u64>)>,
        /// `<program>` -> `None` for `null` (fresh start) or `Some(path)` for a seed JSON file.
        seeds: BTreeMap<String, Option<String>>,
    },
    /// `ninelives:app/keep@1`: keep copy `app` permanently.
    Keep { app: String },
    /// `ninelives:app/end@1`: end copy `app` now.
    End { app: String },
    /// The app as admission's decisions say, and its latest update.
    Describe { app: String },
}

/// What an update goes to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum To {
    /// Another version of the app's entry, with what the flags change.
    Version { version: String, form: Form },
    /// The body whole, from this file.
    File(String),
}

/// What the flags fill in.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Form {
    /// `--set`, as given: `<program>.<id>` or, for an entry of one program,
    /// `<id>`, and the value.
    pub(crate) set: Vec<(String, String)>,
    /// `--in`, as given: `<program>.<name>` or `<name>`, and the stream.
    pub(crate) streams: Vec<(String, String)>,
    /// The file the entry is read from, not the cluster's library.
    pub(crate) entry: Option<String>,
    /// Takes the entry as this fx carries it.
    pub(crate) built_in: bool,
}

/// A command to run, as given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Given {
    pub(crate) ask: Ask,
    /// How long to wait for admission's decision.
    pub(crate) wait: Duration,
    /// How long an update's progress is read; zero for not at all.
    pub(crate) follow: Duration,
    pub(crate) json: bool,
    pub(crate) conn: Box<Conn>,
}

impl Ask {
    /// The command, for messages.
    pub(crate) fn command(&self) -> &'static str {
        match self {
            Ask::Start { .. } => "app start",
            Ask::Update { .. } => "app update",
            Ask::Stop { .. } => "app stop",
            Ask::Copy { .. } => "app copy",
            Ask::Keep { .. } => "app keep",
            Ask::End { .. } => "app end",
            Ask::Describe { .. } => "app describe",
        }
    }
}

const USAGE: &str = "give fx app start <app> <publisher>/<name>, fx app update <app> <version>, \
                     fx app update <app> -f <body.json>, fx app stop <app>, fx app copy <of> [<as>], \
                     fx app keep <copy>, fx app end <copy> or fx app describe <app>";

/// `fx app`'s words and flags, after the word `app`.
pub(crate) fn parse(
    args: &[String],
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Command, String> {
    let mut args = args.iter();
    let mut words: Vec<&str> = Vec::new();
    let mut json = false;
    let mut form = Form::default();
    let mut without: Vec<String> = Vec::new();
    let mut less: BTreeMap<String, (Option<u64>, Option<u64>)> = BTreeMap::new();
    let mut seeds: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut once: BTreeMap<&str, String> = BTreeMap::new();
    let mut given: Vec<(&str, String)> = Vec::new();
    while let Some(arg) = args.next() {
        let mut value = |what: &str| {
            args.next()
                .cloned()
                .ok_or_else(|| format!("{arg} needs {what}"))
        };
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--json" => json = true,
            "--built-in" => form.built_in = true,
            "--set" => form.set.push(pair(arg, &value("<id>=<value>")?)?),
            "--in" => form.streams.push(pair(arg, &value("<name>=<stream>")?)?),
            "--without" => without.push(value("<program>")?),
            "--less" => {
                let (prog, spec) = pair(arg, &value("<program>=<vcpus>v,<mem>MiB")?)?;
                let parsed = parse_less(&spec)?;
                if less.insert(prog.clone(), parsed).is_some() {
                    return Err(format!(
                        "--less given twice for {}",
                        escape(prog.as_bytes())
                    ));
                }
            }
            "--seed" => {
                let (prog, path) = pair(arg, &value("<program>=<seed.json|null>")?)?;
                let entry = if path == "null" { None } else { Some(path) };
                if seeds.insert(prog.clone(), entry).is_some() {
                    return Err(format!(
                        "--seed given twice for {}",
                        escape(prog.as_bytes())
                    ));
                }
            }
            flag
            @ ("-f" | "--entry" | "--copies" | "--hours" | "--wait-secs" | "--follow-secs") => {
                let value = value("a value")?;
                if once.insert(flag, value).is_some() {
                    return Err(format!("{flag} given twice"));
                }
            }
            flag if flag.starts_with('-') => {
                let known = Connection::ALL.iter().map(|s| s.flag());
                let Some(flag) = known.into_iter().find(|f| *f == flag) else {
                    return Err(format!(
                        "unknown flag {:?} for fx app",
                        escape(arg.as_bytes())
                    ));
                };
                if given.iter().any(|(f, _)| *f == flag) {
                    return Err(format!("{flag} given twice"));
                }
                given.push((flag, value("a value")?));
            }
            word => words.push(word),
        }
    }
    let number = |flag: &str, most: u64, or: u64| -> Result<u64, String> {
        once.get(flag).map_or(Ok(or), |v| {
            v.parse::<u64>()
                .ok()
                .filter(|n| (1..=most).contains(n) || (flag == "--follow-secs" && *n == 0))
                .ok_or_else(|| match flag {
                    "--follow-secs" => format!("{flag} is 0 to {most}"),
                    _ => format!("{flag} is 1 to {most}"),
                })
        })
    };
    let wait = number("--wait-secs", 3600, WAIT_SECS)?;
    let follow = number("--follow-secs", 86_400, FOLLOW_SECS)?;
    let copies = match once.contains_key("--copies") {
        true => Some(number("--copies", 99, 1)?),
        false => None,
    };
    let hours = match once.contains_key("--hours") {
        true => Some(number(
            "--hours",
            nl_library::request::MAX_HOURS,
            nl_library::request::HOURS,
        )?),
        false => None,
    };
    if form.built_in && once.contains_key("--entry") {
        return Err("give --entry or --built-in, not both".to_owned());
    }
    form.entry = once.remove("--entry");
    let file = once.remove("-f");
    let ask = match words.as_slice() {
        ["delete", ..] => {
            return Err(
                "there is no fx app delete: a stop keeps the app's streams and volumes, \
                        and each is deleted by its own request, with fx volume delete, \
                        fx network delete or fx vm delete"
                    .to_owned(),
            );
        }
        ["start", app, id] => Ask::Start {
            app: app_name(app)?,
            id: entry_id(id)?,
            form: form.clone(),
            copies: copies
                .map(u32::try_from)
                .transpose()
                .map_err(|e| e.to_string())?,
        },
        ["update", app] => match &file {
            Some(file) => Ask::Update {
                app: app_name(app)?,
                to: To::File(file.clone()),
            },
            None => return Err("give the version to update to, or the body with -f".to_owned()),
        },
        ["update", app, version] if file.is_none() => Ask::Update {
            app: app_name(app)?,
            to: To::Version {
                version: version_text(version)?,
                form: form.clone(),
            },
        },
        ["update", _, _] => return Err("give a version or -f, not both".to_owned()),
        ["stop", app] => Ask::Stop {
            app: app_name(app)?,
        },
        ["copy", of] => {
            let of = app_name(of)?;
            let name = app_name(&format!("{of}-copy"))?;
            Ask::Copy {
                of,
                name,
                hours,
                without: without.clone(),
                less: less.clone(),
                seeds: seeds.clone(),
            }
        }
        ["copy", of, as_name] => Ask::Copy {
            of: app_name(of)?,
            name: app_name(as_name)?,
            hours,
            without: without.clone(),
            less: less.clone(),
            seeds: seeds.clone(),
        },
        ["keep", app] => Ask::Keep {
            app: app_name(app)?,
        },
        ["end", app] => Ask::End {
            app: app_name(app)?,
        },
        ["describe", app] => Ask::Describe {
            app: app_name(app)?,
        },
        _ => return Err(USAGE.to_owned()),
    };
    // A flag that the words don't take is said, not passed over.
    let fills = matches!(
        ask,
        Ask::Start { .. }
            | Ask::Update {
                to: To::Version { .. },
                ..
            }
    );
    let mut wrong: Vec<&str> = Vec::new();
    if !fills {
        let filled = [
            ("--set", !form.set.is_empty()),
            ("--in", !form.streams.is_empty()),
            ("--entry", form.entry.is_some()),
            ("--built-in", form.built_in),
        ];
        wrong.extend(filled.iter().filter(|(_, g)| *g).map(|(f, _)| *f));
    }
    if !matches!(ask, Ask::Copy { .. }) {
        let copy_only = [
            ("--hours", hours.is_some()),
            ("--without", !without.is_empty()),
            ("--less", !less.is_empty()),
            ("--seed", !seeds.is_empty()),
        ];
        wrong.extend(copy_only.iter().filter(|(_, g)| *g).map(|(f, _)| *f));
    }
    if file.is_some() && !matches!(ask, Ask::Update { .. }) {
        wrong.push("-f");
    }
    if once.contains_key("--copies") && !matches!(ask, Ask::Start { .. }) {
        wrong.push("--copies");
    }
    if once.contains_key("--follow-secs") && !matches!(ask, Ask::Update { .. }) {
        wrong.push("--follow-secs");
    }
    if once.contains_key("--wait-secs") && matches!(ask, Ask::Describe { .. }) {
        wrong.push("--wait-secs");
    }
    if let Some(flag) = wrong.first() {
        return Err(format!("{flag} is not for fx {}", ask.command()));
    }
    Ok(Command::App(Box::new(Given {
        ask,
        wait: Duration::from_secs(wait),
        follow: Duration::from_secs(follow),
        json,
        conn: conn(&given, env)?,
    })))
}

/// Parses `--less <program>=<spec>` where `<spec>` is comma-separated `<n>v`
/// (vCPUs) and/or `<n>MiB` / `<n>GiB` (memory).
fn parse_less(spec: &str) -> Result<(Option<u64>, Option<u64>), String> {
    let mut vcpus = None;
    let mut memory_mib = None;
    for part in spec.split(',').filter(|p| !p.is_empty()) {
        if let Some(v) = part.strip_suffix('v') {
            let n = v.parse::<u64>().ok().filter(|n| *n > 0).ok_or_else(|| {
                format!("--less: {} is not vCPUs (e.g. 2v)", escape(part.as_bytes()))
            })?;
            if vcpus.replace(n).is_some() {
                return Err("--less: vCPUs given twice".to_owned());
            }
        } else if let Some(m) = part.strip_suffix("MiB") {
            let n = m.parse::<u64>().ok().filter(|n| *n > 0).ok_or_else(|| {
                format!(
                    "--less: {} is not memory (e.g. 2048MiB)",
                    escape(part.as_bytes())
                )
            })?;
            if memory_mib.replace(n).is_some() {
                return Err("--less: memory given twice".to_owned());
            }
        } else if let Some(g) = part.strip_suffix("GiB") {
            let n = g
                .parse::<u64>()
                .ok()
                .filter(|n| *n > 0)
                .and_then(|n| n.checked_mul(1024))
                .ok_or_else(|| {
                    format!(
                        "--less: {} is not memory (e.g. 4GiB)",
                        escape(part.as_bytes())
                    )
                })?;
            if memory_mib.replace(n).is_some() {
                return Err("--less: memory given twice".to_owned());
            }
        } else {
            return Err(format!(
                "--less: {} is not <n>v, <n>MiB or <n>GiB",
                escape(part.as_bytes())
            ));
        }
    }
    if vcpus.is_none() && memory_mib.is_none() {
        return Err("--less needs <n>v, <n>MiB or <n>GiB".to_owned());
    }
    Ok((vcpus, memory_mib))
}

/// `<key>=<value>`, split at the first `=`.
fn pair(flag: &str, text: &str) -> Result<(String, String), String> {
    text.split_once('=')
        .filter(|(key, _)| !key.is_empty())
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .ok_or_else(|| {
            let like = if flag == "--in" {
                "in=orders"
            } else {
                "for=3m"
            };
            format!(
                "{flag} {} has no = after a name; write it like {flag} {like}",
                escape(text.as_bytes())
            )
        })
}

fn app_name(text: &str) -> Result<String, String> {
    if valid_id(text) && text.len() <= MAX_APP {
        return Ok(text.to_owned());
    }
    Err(format!(
        "{} is not an app's name: 1 to {MAX_APP} of a-z, 0-9 and '-'",
        escape(text.as_bytes())
    ))
}

fn entry_id(text: &str) -> Result<String, String> {
    match text.split_once('/') {
        Some((publisher, name)) if valid_id(publisher) && valid_id(name) => Ok(text.to_owned()),
        _ => Err(format!(
            "{} is not an entry: <publisher>/<name>, such as getfelix/threshold-alert",
            escape(text.as_bytes())
        )),
    }
}

/// `1.2.3`, each part a number written the one way, as entries name them.
fn version_text(text: &str) -> Result<String, String> {
    let parts: Vec<&str> = text.split('.').collect();
    let number = |part: &&str| part.parse::<u32>().is_ok_and(|n| n.to_string() == **part);
    if parts.len() == 3 && parts.iter().all(number) {
        return Ok(text.to_owned());
    }
    Err(format!(
        "{} is not a version such as 1.2.0",
        escape(text.as_bytes())
    ))
}

/// The entry a start takes from a file or from this fx, read before
/// connecting; `None` when it is the cluster's to say.
pub(crate) fn early(ask: &Ask) -> Option<Result<Kept, Vec<String>>> {
    let Ask::Start { id, form, .. } = ask else {
        return None;
    };
    match &form.entry {
        Some(path) => Some(library::from_file(path, id)),
        None if form.built_in => Some(library::find(id, None).map_err(|why| vec![why])),
        None => None,
    }
}

/// Why nothing was sent.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum NotSent {
    /// What was given is wrong: everything that is, one a line.
    Form(Vec<String>),
    /// The cluster can't take it: each reason, one a line.
    NotReady(Vec<String>),
    /// A read failed, so nothing is known.
    Read(String),
}

/// A request, made and checked, to send.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Prepared {
    pub(crate) command: &'static str,
    pub(crate) request: Request,
    /// The entry and version, for people: `getfelix/shop 1.1.0`.
    pub(crate) about: String,
    /// The programs' names in the app.
    pub(crate) programs: Vec<String>,
    /// The record level admission and the machines have to read, when the
    /// body was made here.
    pub(crate) needs: Option<u32>,
    /// What the app had that the new version doesn't take.
    pub(crate) left_out: Vec<String>,
    /// What could not be checked before sending.
    pub(crate) unchecked: Vec<String>,
}

/// Reads what `ask` needs in `control`, the namespace admission, the library
/// and `apps` run in, and makes its request. `early` is the entry a start
/// read from a file or this fx.
pub(crate) async fn prepare<L: Log + Caches>(
    control: &L,
    ask: &Ask,
    early: Option<Kept>,
) -> Result<Prepared, NotSent> {
    match ask {
        Ask::Start {
            app,
            id,
            form,
            copies,
        } => {
            let kept = match early {
                Some(kept) => kept,
                None => library::entry(control, id, true)
                    .await
                    .map_err(|why| NotSent::Form(vec![why]))?,
            };
            let modules = modules(control, kept.entry()).await?;
            let room = ninelives_start::copies(control, *copies).await;
            let mut made = made(app, &kept, form, None, &modules, room.copies)?;
            if let Some(reason) = room.reason {
                return Err(NotSent::NotReady(vec![reason.to_string()]));
            }
            made.unchecked.extend(room.unchecked);
            Ok(Prepared {
                command: ask.command(),
                request: request(apps::START, app, made.body),
                about: about(&kept),
                programs: made.programs,
                needs: Some(made.needs),
                left_out: Vec::new(),
                unchecked: made.unchecked,
            })
        }
        Ask::Update {
            app,
            to: To::Version { version, form },
        } => {
            let current = current(control, app).await?;
            let kept = updated_entry(control, &current.app.entry, version, form).await?;
            let modules = modules(control, kept.entry()).await?;
            let made = made(app, &kept, form, Some(&current), &modules, current.copies)?;
            Ok(Prepared {
                command: ask.command(),
                request: request(apps::UPDATE, app, made.body),
                about: about(&kept),
                programs: made.programs,
                needs: Some(made.needs),
                left_out: made.left_out,
                unchecked: made.unchecked,
            })
        }
        Ask::Update {
            app,
            to: To::File(path),
        } => {
            let body = from_file(path).map_err(|why| NotSent::Form(vec![why]))?;
            let text = |field: &str| body.get(field).and_then(Value::as_str).unwrap_or("?");
            let about = format!("{} {}", text("entry"), text("version"));
            let programs = item_names(app, &body);
            Ok(Prepared {
                command: ask.command(),
                request: request(apps::UPDATE, app, body),
                about,
                programs,
                needs: None,
                left_out: Vec::new(),
                unchecked: Vec::new(),
            })
        }
        Ask::Stop { app } => {
            let read = apps::read(control).await.map_err(|e| read_failed(&e))?;
            let about = match read.apps.get(app.as_str()) {
                Some(found) if found.stopped_at.is_none() => {
                    format!("{} {}", found.entry, found.version)
                }
                // Admission says why; whether it was found is only a guess
                // over the records fx reads.
                _ => String::new(),
            };
            let programs = read
                .apps
                .get(app.as_str())
                .map(|found| found.items.keys().cloned().collect())
                .unwrap_or_default();
            Ok(Prepared {
                command: ask.command(),
                request: request(apps::STOP, app, json!({})),
                about,
                programs,
                needs: None,
                left_out: Vec::new(),
                unchecked: Vec::new(),
            })
        }
        Ask::Copy {
            of,
            name,
            hours,
            without,
            less,
            seeds,
        } => {
            let mut body = Map::new();
            body.insert("of".to_owned(), json!(of));
            if let Some(hours) = hours {
                body.insert("hours".to_owned(), json!(hours));
            }
            if !without.is_empty() {
                body.insert("without".to_owned(), json!(without));
            }
            if !less.is_empty() {
                let mut map = Map::new();
                for (prog, (vcpus, memory_mib)) in less {
                    let mut entry = Map::new();
                    if let Some(v) = vcpus {
                        entry.insert("vcpus".to_owned(), json!(v));
                    }
                    if let Some(m) = memory_mib {
                        entry.insert("memory_mib".to_owned(), json!(m));
                    }
                    map.insert(prog.clone(), Value::Object(entry));
                }
                body.insert("less".to_owned(), Value::Object(map));
            }
            if !seeds.is_empty() {
                let mut map = Map::new();
                for (prog, path) in seeds {
                    let value = match path {
                        None => Value::Null,
                        Some(path) => from_file(path).map_err(|why| NotSent::Form(vec![why]))?,
                    };
                    map.insert(prog.clone(), value);
                }
                body.insert("seeds".to_owned(), Value::Object(map));
            }
            let body = Value::Object(body);
            nl_library::request::copy(name, &body).map_err(|e| NotSent::Form(vec![e.detail]))?;
            Ok(Prepared {
                command: ask.command(),
                request: request(apps::COPY, name, body),
                about: format!("copy of {of}"),
                programs: Vec::new(),
                needs: None,
                left_out: Vec::new(),
                unchecked: Vec::new(),
            })
        }
        Ask::Keep { app } => Ok(Prepared {
            command: ask.command(),
            request: request(apps::KEEP, app, json!({})),
            about: String::new(),
            programs: Vec::new(),
            needs: None,
            left_out: Vec::new(),
            unchecked: Vec::new(),
        }),
        Ask::End { app } => Ok(Prepared {
            command: ask.command(),
            request: request(apps::END, app, json!({})),
            about: String::new(),
            programs: Vec::new(),
            needs: None,
            left_out: Vec::new(),
            unchecked: Vec::new(),
        }),
        Ask::Describe { .. } => Err(NotSent::Form(vec!["fx app describe sends nothing".into()])),
    }
}

/// Whether admission, the machine it runs on and one more that is up read
/// the record level the request needs, as `fx library start` checks; what
/// can't be checked is added to `prepared`. For a body given whole, nothing.
pub(crate) async fn ready<L: Log + Caches>(
    control: &L,
    prepared: &mut Prepared,
) -> Result<(), NotSent> {
    let Some(needs) = prepared.needs else {
        return Ok(());
    };
    let found = ninelives_start::reads(control, needs)
        .await
        .map_err(|e| NotSent::Read(format!("{e:#}")))?;
    if !found.reasons.is_empty() {
        let wrong = found.reasons.iter().map(ToString::to_string).collect();
        return Err(NotSent::NotReady(wrong));
    }
    prepared.unchecked.extend(found.unchecked);
    Ok(())
}

/// Whether admission granted it.
pub(crate) fn granted(settled: &Settled) -> bool {
    matches!(settled, Settled::Granted { .. })
}

fn request(kind: &str, app: &str, body: Value) -> Request {
    Request {
        kind: kind.to_owned(),
        key: app.to_owned(),
        // `if` names the latest request about the key that was granted; for
        // an app that is often a step of `apps`, which nobody looked at. A
        // second update while one is under way is refused as
        // `update_running` (apps.md, A5).
        seen: None,
        body,
    }
}

fn about(kept: &Kept) -> String {
    format!("{} {}", kept.entry().id, kept.entry().version)
}

fn read_failed(error: &ReadError) -> NotSent {
    NotSent::Read(format!(
        "read in {CONTROL}: {:#}",
        ninelives_reader::error::said(error.clone())
    ))
}

/// The names in the app of the items of an `app/*` body.
fn item_names(app: &str, body: &Value) -> Vec<String> {
    let items = body.get("items").and_then(Value::as_array);
    let name = |item: &Value| {
        let full = item
            .pointer("/workload/id")
            .or_else(|| item.get("key"))
            .and_then(Value::as_str)?;
        full.strip_prefix(app)?.strip_prefix('-').map(str::to_owned)
    };
    items.into_iter().flatten().filter_map(name).collect()
}

/// The body of `-f`: one JSON object.
fn from_file(path: &str) -> Result<Value, String> {
    let file = std::fs::File::open(path).map_err(|e| format!("-f {path}: {e}"))?;
    let mut bytes = Vec::new();
    file.take(MAX_FILE.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| format!("-f {path}: {e}"))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_FILE {
        return Err(format!("-f {path}: longer than {MAX_FILE} bytes"));
    }
    match serde_json::from_slice::<Value>(&bytes) {
        Ok(value @ Value::Object(_)) => Ok(value),
        Ok(_) => Err(format!(
            "-f {path}: not a JSON object, as an app/update@1 body is"
        )),
        Err(e) => Err(format!("-f {path}: {e}")),
    }
}

/// Each program's module in the `modules` cache of `control`, where the
/// app's programs run, or why the entry can't start there.
async fn modules<L: Log>(control: &L, entry: &Entry) -> Result<BTreeMap<String, Stored>, NotSent> {
    let mut found = BTreeMap::new();
    let mut reasons = Vec::new();
    for program in &entry.programs {
        if program.is_container() {
            continue;
        }
        if program.module.bytes().all(|b| b == b'0') {
            let program = program.name.clone();
            reasons.push(Reason::NotPublished { program }.to_string());
            continue;
        }
        match ninelives_start::stored(control, &program.module).await {
            Ok(Ok(stored)) => {
                found.insert(program.name.clone(), stored);
            }
            Ok(Err(reason)) => reasons.push(format!("its program {}: {reason}", program.name)),
            Err(e) => {
                return Err(NotSent::Read(format!(
                    "{e:#}, for its program {} in {CONTROL}",
                    program.name
                )));
            }
        }
    }
    match reasons.is_empty() {
        true => Ok(found),
        false => Err(NotSent::NotReady(reasons)),
    }
}

/// What a body was made of.
struct Made {
    body: Value,
    programs: Vec<String>,
    needs: u32,
    left_out: Vec<String>,
    unchecked: Vec<String>,
}

/// The body for `kept` as `app`: what the flags fill in, over what the app
/// has now (`current`, for an update), and each module's length.
fn made(
    app: &str,
    kept: &Kept,
    form: &Form,
    current: Option<&Current>,
    modules: &BTreeMap<String, Stored>,
    copies: u32,
) -> Result<Made, NotSent> {
    let entry = kept.entry();
    if let Some(ended) = kept.ended() {
        return Err(NotSent::Form(vec![format!(
            "{} {} was {ended}",
            entry.id, entry.version
        )]));
    }
    let several = entry.programs.len() > 1;
    let mut wrong = Vec::new();
    let set = by_program(entry, "--set", &form.set, &mut wrong);
    let streams = by_program(entry, "--in", &form.streams, &mut wrong);
    let mut given: BTreeMap<String, Filled> = BTreeMap::new();
    let mut left_out = Vec::new();
    let mut needs = 0;
    let mut unchecked = Vec::new();
    for program in &entry.programs {
        let name = &program.name;
        let had = current.and_then(|c| c.items.get(name));
        let mut filled = Filled::default();
        if let Some(had) = had {
            for (id, value) in &had.settings {
                if program.settings.iter().any(|s| s.id == *id) {
                    filled.settings.insert(id.clone(), value.clone());
                } else {
                    left_out.push(format!(
                        "{name}'s setting {id} = {value}, which version {} doesn't have",
                        entry.version
                    ));
                }
            }
            carry_streams(
                app,
                program,
                had,
                &mut filled,
                &streams,
                several,
                &mut wrong,
            );
        }
        for (id, value) in set.get(name).into_iter().flatten() {
            filled.settings.insert(id.clone(), value.clone());
        }
        for (id, stream) in streams.get(name).into_iter().flatten() {
            let stream = Stream::of(stream);
            filled.streams.insert(id.clone(), stream);
        }
        for asked in program.names.iter().filter(|n| n.read == Source::Asked) {
            let new = filled.streams.entry(asked.name.clone());
            new.or_insert(Stream::New);
        }
        let stored = modules.get(name);
        filled.module_bytes = stored.map_or(0, |s| s.bytes);
        let keyed = stored.is_some_and(|s| s.keyed);
        let asks = level(entry, &filled);
        needs = needs.max(if keyed { asks.max(KEYED_READS) } else { asks });
        unchecked.extend(stored.and_then(|s| s.unchecked.clone()));
        given.insert(name.clone(), filled);
    }
    let made = body(entry, kept.manifest(), app, &given, copies);
    let mut body = match made {
        Ok(body) => body,
        Err(problems) => {
            wrong.extend(problems.iter().map(|p| said(p, app, several)));
            Value::Null
        }
    };
    if !wrong.is_empty() {
        return Err(NotSent::Form(wrong));
    }
    // A machine below this level would take a program and fail on its module,
    // as `fx library start` and felixd's own submit ask for it.
    let items = body.get_mut("items").and_then(Value::as_array_mut);
    for (item, program) in items.into_iter().flatten().zip(&entry.programs) {
        let keyed = modules.get(&program.name).is_some_and(|s| s.keyed);
        if keyed && let Some(reads) = item.pointer_mut("/workload/spec/reads") {
            let level = reads.as_u64().unwrap_or(0).max(u64::from(KEYED_READS));
            *reads = level.into();
        }
    }
    Ok(Made {
        body,
        programs: entry.programs.iter().map(|p| p.name.clone()).collect(),
        needs,
        left_out,
        unchecked,
    })
}

/// The streams a program of the app reads now, kept for its new version by
/// the names it reads them under, where `--in` gives none.
fn carry_streams(
    app: &str,
    program: &Program,
    had: &Item,
    filled: &mut Filled,
    given: &BTreeMap<String, BTreeMap<String, String>>,
    several: bool,
    wrong: &mut Vec<String>,
) {
    let name = &program.name;
    let given = given.get(name);
    let asked = program.names.iter().filter(|n| n.read == Source::Asked);
    let missing = |n: &&nl_library::entry::Name| !given.is_some_and(|g| g.contains_key(&n.name));
    if let Some(names) = &had.names {
        for n in asked.filter(missing) {
            if let Some(stream) = names.get(&n.name) {
                filled
                    .streams
                    .insert(n.name.clone(), Stream::Named(stream.clone()));
            }
        }
        return;
    }
    // A spec without names reads its inputs in the order of the program's
    // names: those of the version that runs, which are taken to be the new
    // one's when there are as many. Admission refuses an update that would
    // read other streams (`other_streams`), so a wrong guess sends nothing
    // that runs.
    if had.inputs.len() != program.names.len() {
        for n in asked.filter(missing) {
            let prefix = if several {
                format!("{name}.")
            } else {
                String::new()
            };
            wrong.push(format!(
                "--in {prefix}{}: {app}-{name} reads {} streams and version names {}, so which \
                 one this is isn't known; give it",
                n.name,
                had.inputs.len(),
                program.names.len()
            ));
        }
        return;
    }
    for (n, stream) in program.names.iter().zip(&had.inputs) {
        if n.read == Source::Asked && missing(&n) {
            filled
                .streams
                .insert(n.name.clone(), Stream::Named(stream.clone()));
        }
    }
}

/// `--set` or `--in`, given as `<program>.<key>` or, for an entry of one
/// program, `<key>`, by program. What names no program is said in `wrong`.
pub(crate) fn by_program(
    entry: &Entry,
    flag: &str,
    given: &[(String, String)],
    wrong: &mut Vec<String>,
) -> BTreeMap<String, BTreeMap<String, String>> {
    let mut all: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let only = match entry.programs.as_slice() {
        [program] => Some(program.name.as_str()),
        _ => None,
    };
    for (key, value) in given {
        let named = key
            .split_once('.')
            .filter(|(program, _)| entry.programs.iter().any(|p| p.name == *program));
        let (program, key) = match (named, only) {
            (Some((program, key)), _) => (program, key),
            (None, Some(program)) => (program, key.as_str()),
            (None, None) => {
                let names: Vec<&str> = entry.programs.iter().map(|p| p.name.as_str()).collect();
                wrong.push(format!(
                    "{flag} {}: {} has the programs {}, so give it as <program>.{}",
                    escape(key.as_bytes()),
                    entry.id,
                    names.join(", "),
                    escape(key.as_bytes())
                ));
                continue;
            }
        };
        let mine = all.entry(program.to_owned()).or_default();
        if mine.insert(key.to_owned(), value.clone()).is_some() {
            wrong.push(format!("{flag} {} given twice", escape(key.as_bytes())));
        }
    }
    all
}

/// A problem with what was filled in, by the flag that fills it in.
fn said(problem: &Problem, app: &str, several: bool) -> String {
    let place = problem.at.splitn(4, '.').collect::<Vec<_>>();
    let prefix = |program: &str| match several {
        true => format!("{program}."),
        false => String::new(),
    };
    let at = match place.as_slice() {
        ["app"] => format!("the app's name {app}"),
        // The program's name and the app's make the workload's id.
        ["program", _] if problem.what.starts_with("would be ") => {
            format!("the app's name {app}")
        }
        ["copies"] => "--copies".to_owned(),
        ["program", program, "setting", id] => format!("--set {}{id}", prefix(program)),
        ["program", program, "names", name] => format!("--in {}{name}", prefix(program)),
        _ => return problem.to_string(),
    };
    format!("{at}: {}", problem.what)
}

/// The version an update goes to: from `--entry`, from this fx with
/// `--built-in`, or from the cluster's library.
pub(crate) async fn updated_entry<L: Log>(
    control: &L,
    id: &str,
    version: &str,
    form: &Form,
) -> Result<Kept, NotSent> {
    let kept = match (&form.entry, form.built_in) {
        (Some(path), _) => library::from_file(path, id).map_err(NotSent::Form)?,
        (None, true) => library::find(id, None).map_err(|why| NotSent::Form(vec![why]))?,
        (None, false) => {
            let found = library::entry_version(control, id, version).await;
            found.map_err(|why| NotSent::Form(vec![why]))?
        }
    };
    let is = kept.entry().version.to_string();
    if is != version {
        return Err(NotSent::Form(vec![format!(
            "{id} {} is version {is}, not {version}",
            kept.source()
        )]));
    }
    Ok(kept)
}

/// One workload of the app, as the decision that set it holds it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Item {
    pub(crate) settings: BTreeMap<String, String>,
    /// The streams it reads by name, when its spec names them.
    pub(crate) names: Option<BTreeMap<String, String>>,
    /// The streams it reads, in order.
    pub(crate) inputs: Vec<String>,
}

/// An app as it runs, for its update.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Current {
    pub(crate) app: App,
    /// Its workloads, by their names in the app.
    pub(crate) items: BTreeMap<String, Item>,
    /// How many machines keep each stream.
    pub(crate) copies: u32,
}

/// The app `name`, and the decision that set it, read in `control`.
pub(crate) async fn current<L: Log>(control: &L, name: &str) -> Result<Current, NotSent> {
    let read = apps::read(control).await.map_err(|e| read_failed(&e))?;
    let app = found(name, &read).map_err(|why| NotSent::Form(vec![why]))?;
    if let Some(at) = app.stopped_at {
        return Err(NotSent::Form(vec![format!(
            "app {name} was stopped by {}@{at}; fx app start starts it again",
            apps::stream()
        )]));
    }
    let stream = StreamRef::named(&apps::stream());
    let end = app.set_at.saturating_add(1);
    let records = walk::read(control, &stream, app.set_at, end)
        .await
        .map_err(|e| read_failed(&e))?;
    let decided = records.first().and_then(apps::decided);
    let Some(decided) = decided.filter(|d| d.key == name) else {
        return Err(NotSent::Read(format!(
            "{}@{} is not the decision about {name} it was read as",
            stream.name, app.set_at
        )));
    };
    let mut items = BTreeMap::new();
    let mut copies = None;
    let list = decided.body.get("items").and_then(Value::as_array);
    for workload in list.into_iter().flatten().filter_map(|i| i.get("workload")) {
        let Some(id) = workload.get("id").and_then(Value::as_str) else {
            continue;
        };
        let Some(program) = id.strip_prefix(name).and_then(|r| r.strip_prefix('-')) else {
            continue;
        };
        let factor = workload.get("replication_factor").and_then(Value::as_u64);
        copies = copies.or(factor.and_then(|f| u32::try_from(f).ok()));
        let spec = workload.get("spec").cloned().unwrap_or_default();
        items.insert(program.to_owned(), item(&spec));
    }
    Ok(Current {
        app,
        items,
        copies: copies.unwrap_or(REPLICATION_FACTOR),
    })
}

/// What a program's spec reads and is set to.
fn item(spec: &Value) -> Item {
    let text = |v: &Value| v.as_str().map(str::to_owned);
    let settings = spec.get("settings").and_then(Value::as_object);
    let settings = settings.into_iter().flatten();
    let names = spec.get("names").and_then(Value::as_object).map(|names| {
        let read = |(n, v): (&String, &Value)| Some((n.clone(), text(v.get("read")?)?));
        names.iter().filter_map(read).collect()
    });
    let inputs = match (spec.get("input"), spec.get("inputs")) {
        (Some(input), _) => text(input).into_iter().collect(),
        (None, Some(Value::Array(inputs))) => inputs.iter().filter_map(text).collect(),
        _ => Vec::new(),
    };
    Item {
        settings: settings
            .filter_map(|(id, v)| Some((id.clone(), text(v)?)))
            .collect(),
        names,
        inputs,
    }
}

fn found(name: &str, read: &Apps) -> Result<App, String> {
    match read.apps.get(name) {
        Some(app) => Ok(app.clone()),
        None => Err(format!(
            "admission in {CONTROL} has granted no app {name}{}",
            match read.whole {
                true => String::new(),
                false => format!(
                    " from {}@{} on, and fx reads no further back",
                    apps::stream(),
                    read.from
                ),
            }
        )),
    }
}

/// How reading an update's progress ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Followed {
    /// `--follow-secs 0`.
    Not,
    /// It ended in this state.
    Ended(Progress),
    /// A later update's took its place before this one's end was read.
    Replaced(Progress),
    /// Nothing ended it within the time; the last read, if any.
    Quiet {
        last: Option<Progress>,
        within: Duration,
    },
    /// A read that will not go better: refused, or what this build can't read.
    Unread(String),
}

/// Reads `apps`' progress of update `update`, the request on `sys.intake`,
/// of app `app` in `control` every `poll`, until it ends or `within` has
/// passed. `seen` is given each state as it changes.
pub(crate) async fn follow<L: Log>(
    control: &L,
    app: &str,
    update: u64,
    within: Duration,
    poll: Duration,
    seen: &mut dyn FnMut(&Progress),
) -> Followed {
    if within.is_zero() {
        return Followed::Not;
    }
    let deadline = Instant::now().checked_add(within);
    let mut last: Option<Progress> = None;
    loop {
        match apps::progress(control, app).await {
            Ok(Some(Ok(found))) if found.update == update => {
                let new = last.as_ref().is_none_or(|l| {
                    (&l.state, &l.ill, &l.why) != (&found.state, &found.ill, &found.why)
                });
                if new {
                    seen(&found);
                }
                if found.ended() {
                    return Followed::Ended(found);
                }
                last = Some(found);
            }
            Ok(Some(Ok(found))) if found.update > update => return Followed::Replaced(found),
            // An earlier update's, or none yet: `apps` hasn't taken it.
            Ok(Some(Ok(_)) | None) => {}
            Ok(Some(Err(why))) => return Followed::Unread(why),
            Err(ReadError::Refused(why)) => {
                return Followed::Unread(format!(
                    "the views cache in {CONTROL} may not be read: {why}"
                ));
            }
            // Felix busy or moving: the next look may do.
            Err(_) => {}
        }
        if deadline.is_none_or(|d| Instant::now() >= d) {
            return Followed::Quiet { last, within };
        }
        tokio::time::sleep(poll).await;
    }
}

/// What was sent, and what came of it.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Done {
    pub(crate) prepared: Prepared,
    /// Its offset on `sys.intake`.
    pub(crate) sent: u64,
    pub(crate) settled: Settled,
    /// Each state of the update read, in order.
    pub(crate) states: Vec<Progress>,
    pub(crate) followed: Followed,
}

/// Sends what was prepared through `intake`, and waits up to `wait` for
/// admission's decision, read in `control`.
pub(crate) async fn send<L: Log, R: Requests>(
    control: &L,
    intake: &R,
    prepared: &Prepared,
    wait: Duration,
) -> Result<(u64, Settled), Stopped> {
    sent::decide(control, intake, &prepared.request, wait).await
}

impl Done {
    /// 0 when granted and, for an update, done; 1 otherwise.
    pub(crate) fn code(&self) -> u8 {
        match (&self.settled, &self.followed) {
            (Settled::Refused { .. }, _) => 1,
            (_, Followed::Not) => 0,
            (_, Followed::Ended(p)) if p.state == "done" => 0,
            _ if self.prepared.command != "app update" => 0,
            _ => 1,
        }
    }
}

/// The lines before an update's progress: what was sent and what admission
/// decided.
pub(crate) fn head(done: &Done) -> String {
    let p = &done.prepared;
    let r = &p.request;
    let mut out = String::new();
    let _ = write!(out, "{} {}: {}", p.command, e(&r.key), r.kind);
    if !p.about.is_empty() {
        let _ = write!(out, ", {}", e(&p.about));
    }
    out.push('\n');
    for left in &p.left_out {
        let _ = writeln!(out, "left out: {}", e(left));
    }
    for unchecked in &p.unchecked {
        let _ = writeln!(out, "not checked: {}", e(unchecked));
    }
    let _ = writeln!(out, "request sys.intake:{} in {CONTROL}", done.sent);
    match &done.settled {
        Settled::Refused {
            decision,
            reason,
            word,
            detail,
        } => {
            let why = word.as_deref().unwrap_or(reason);
            let _ = writeln!(
                out,
                "refused by wl.admission.out:{decision}: {}: {}",
                e(why),
                e(detail)
            );
        }
        Settled::Granted { decision, .. } => {
            let _ = writeln!(
                out,
                "granted by wl.admission.out:{decision}{}",
                meaning(done)
            );
        }
    }
    out
}

/// What a grant means, after it.
fn meaning(done: &Done) -> String {
    let p = &done.prepared;
    let app = e(&p.request.key);
    let (programs, s) = match p.programs.as_slice() {
        [] => ("s".to_owned(), ""),
        [one] => (format!(" {}", e(one)), "s"),
        [rest @ .., last] => {
            let rest: Vec<String> = rest.iter().map(|n| e(n)).collect();
            (format!("s {} and {}", rest.join(", "), e(last)), "")
        }
    };
    match p.command {
        "app start" => format!(
            ": its program{programs} start{s} from the decisions after it; fx app describe \
             {app} shows them"
        ),
        "app stop" => format!(
            ": its program{programs} stop{s}. Its streams and volumes stay, each deleted by its \
             own request"
        ),
        _ => format!(": apps carries it out, and says how far it is on apps/update/{app}"),
    }
}

/// One state of an update, as it is read.
pub(crate) fn line(progress: &Progress) -> String {
    let mut out = format!("apps: {}", e(&progress.state));
    if !progress.ill.is_empty() {
        let ill: Vec<String> = progress
            .ill
            .iter()
            .map(|(program, why)| format!("{}: {}", e(program), e(why)))
            .collect();
        let _ = write!(out, "; not healthy yet: {}", ill.join("; "));
    }
    if let Some(why) = &progress.why {
        let _ = write!(out, "; why: {}", e(why));
    }
    out.push('\n');
    out
}

/// The line after an update's progress: how it ended, or why it isn't known.
pub(crate) fn end(done: &Done) -> String {
    let app = e(&done.prepared.request.key);
    let stream = apps::program_stream();
    if !granted(&done.settled) {
        return String::new();
    }
    match &done.followed {
        Followed::Not if done.prepared.command == "app update" => {
            format!("fx app describe {app} shows how far it is\n")
        }
        Followed::Not => String::new(),
        Followed::Ended(p) => {
            let what = match p.state.as_str() {
                "done" => "done: every program is on the new version",
                "went-back" => "it went back: every program is on the version before",
                "halfway" => {
                    "it is halfway: some programs are on each version, and going back is a \
                     person's choice"
                }
                "stopped" => "the app was stopped before the update ended",
                _ => "it ended",
            };
            format!("{what} ({stream}@{})\n", p.at)
        }
        Followed::Replaced(p) => format!(
            "a later update, sys.intake:{}, took its place before its end was read; fx app \
             describe {app} shows it\n",
            p.update
        ),
        Followed::Quiet { last: None, within } => format!(
            "apps said nothing of it on apps/update/{app} in {CONTROL} within {} seconds: is it \
             running?\n",
            within.as_secs()
        ),
        Followed::Quiet {
            last: Some(p),
            within,
        } => format!(
            "still {} after {} seconds; fx app describe {app} shows how far it is\n",
            e(&p.state),
            within.as_secs()
        ),
        Followed::Unread(why) => format!("how far it is can't be read: {}\n", e(why)),
    }
}

/// [`head`], each state and [`end`], as one text, which `fx app` prints a
/// piece at a time.
#[cfg(test)]
pub(crate) fn text(done: &Done) -> String {
    let mut out = head(done);
    for progress in &done.states {
        out.push_str(&line(progress));
    }
    out.push_str(&end(done));
    out
}

fn progress_json(p: &Progress) -> Value {
    json!({"at": p.at, "update": p.update, "state": p.state, "ill": p.ill, "why": p.why})
}

/// [`text`] as one JSON object.
pub(crate) fn json(done: &Done) -> String {
    let p = &done.prepared;
    let mut value = Map::new();
    let mut put = |key: &str, v: Value| value.insert(key.to_owned(), v);
    put("command", json!(p.command));
    put("app", json!(p.request.key));
    put("request", sent::json_of(&p.request));
    put("intake", json!(done.sent));
    put("namespace", json!(CONTROL));
    put("left-out", json!(p.left_out));
    put("unchecked", json!(p.unchecked));
    match &done.settled {
        Settled::Refused {
            decision,
            reason,
            word,
            detail,
        } => {
            put("outcome", json!("refused"));
            put("decision", json!(decision));
            put("reason", json!(reason));
            put("word", json!(word));
            put("detail", json!(detail));
        }
        Settled::Granted { decision, .. } => {
            put("outcome", json!("granted"));
            put("decision", json!(decision));
        }
    }
    let states: Vec<Value> = done.states.iter().map(progress_json).collect();
    put("progress", Value::Array(states));
    let (followed, ended) = match &done.followed {
        Followed::Not => ("not", Value::Null),
        Followed::Ended(p) => ("ended", json!(p.state)),
        Followed::Replaced(_) => ("replaced", Value::Null),
        Followed::Quiet { .. } => ("quiet", Value::Null),
        Followed::Unread(why) => {
            put("unread", json!(why));
            ("unread", Value::Null)
        }
    };
    put("followed", json!(followed));
    put("ended", ended);
    put("complete", json!(true));
    escaped(Value::Object(value)).to_string()
}

/// An app as `fx app describe` shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Described {
    pub(crate) name: String,
    pub(crate) app: App,
    /// Its latest update, as `apps` told it; `Err` when that can't be read.
    pub(crate) progress: Option<Result<Progress, String>>,
}

/// App `name` and its latest update, read in `control`.
pub(crate) async fn describe<L: Log>(control: &L, name: &str) -> Result<Described, String> {
    let read = apps::read(control).await.map_err(|e| {
        let e = ninelives_reader::error::said(e);
        format!("read {} in {CONTROL}: {e:#}", apps::stream())
    })?;
    let app = found(name, &read)?;
    let progress = match apps::progress(control, name).await {
        Ok(progress) => progress,
        Err(e) => Some(Err(format!(
            "read apps/update/{name} in the views cache: {:#}",
            ninelives_reader::error::said(e)
        ))),
    };
    Ok(Described {
        name: name.to_owned(),
        app,
        progress,
    })
}

/// What `describe` read, for people.
pub(crate) fn described_text(d: &Described) -> String {
    let mut out = String::new();
    let a = &d.app;
    let stream = apps::stream();
    let _ = writeln!(
        out,
        "app {}: {} {}, set by {stream}@{} in {CONTROL}",
        e(&d.name),
        e(&a.entry),
        e(&a.version),
        a.set_at
    );
    if let Some(at) = a.stopped_at {
        let _ = writeln!(
            out,
            "stopped by {stream}@{at}: its streams and volumes stay"
        );
    }
    let wide = a.items.keys().map(String::len).max().unwrap_or(0);
    for (name, target) in &a.items {
        let _ = writeln!(out, "  {:wide$}  {}", e(name), e(&target.path()));
    }
    match &d.progress {
        None => {
            let _ = writeln!(out, "no update, by apps/update/{} in {CONTROL}", e(&d.name));
        }
        Some(Ok(p)) => {
            let _ = write!(
                out,
                "latest update: sys.intake:{}, {}",
                p.update,
                line(p).trim_start_matches("apps: ")
            );
            let _ = writeln!(out, "  as {}@{}", apps::program_stream(), p.at);
        }
        Some(Err(why)) => {
            let _ = writeln!(out, "latest update can't be read: {}", e(why));
        }
    }
    out
}

/// [`described_text`] as one JSON object.
pub(crate) fn described_json(d: &Described) -> String {
    let a = &d.app;
    let items: Map<String, Value> = a
        .items
        .iter()
        .map(|(name, target)| (name.clone(), json!(target.path())))
        .collect();
    let (update, unread) = match &d.progress {
        None => (Value::Null, Value::Null),
        Some(Ok(p)) => (progress_json(p), Value::Null),
        Some(Err(why)) => (Value::Null, json!(why)),
    };
    let value = json!({
        "app": d.name,
        "namespace": CONTROL,
        "entry": a.entry,
        "version": a.version,
        "decision": a.set_at,
        "stopped": a.stopped_at,
        "items": items,
        "update": update,
        "update-unread": unread,
        "complete": true,
    });
    escaped(value).to_string()
}

/// `text` made safe to print.
fn e(text: &str) -> String {
    escape(text.as_bytes())
}

#[cfg(test)]
mod tests;
