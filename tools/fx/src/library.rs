//! `fx library`: the workload library's entries, and starting one
//! (docs/workload-library.md).
//!
//! The entries are the cluster's own, which its `library` program keeps. This
//! fx carries those it was built with, for a cluster that keeps none yet, one
//! that can't be read, and for no cluster at all; what it prints says which.
//! `start` fills one in from flags, and `ninelives-start` checks the cluster,
//! asks and waits, as it does for mission control.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use felixd_runtime::Runtime;
use nl_library::entry::{Entry, Kind, Program, Setting, Source};
use nl_library::shipped::SHIPPED;
use nl_library::start::{Given, Stream, USUAL_OUTPUT};
use nl_library::view::{self, Shown, State};
use nl_library::{Problem, manifest};
use serde_json::{Value, json};

use ninelives_reader::cluster::Caches;
use ninelives_reader::conn::Conn;
use ninelives_reader::library::NAMESPACE;
use ninelives_reader::path::{Space, parse_path};
use ninelives_reader::settings::Setting as Connection;
use ninelives_reader::walk::{Log, ReadError};
use ninelives_start::library::{self as here, Listed};
use ninelives_start::writes::Intake;
use ninelives_start::{Module, Reason, Settled, Start, Started};

pub(crate) use ninelives_start::{NotStarted, Stopped};

use crate::computed::read_error;
use crate::config::{Command, WAIT_SECS, conn};
use crate::instance::Instance;
use crate::render::{escape, escaped};
use crate::run::read_module;

/// What `fx library` was asked to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Ask {
    /// With no connection, of the entries this fx carries.
    List {
        json: bool,
        conn: Option<Box<Conn>>,
    },
    Show {
        id: String,
        json: bool,
        conn: Option<Box<Conn>>,
    },
    Start(Box<StartAsk>),
}

/// An entry to start, as given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StartAsk {
    /// `publisher/name`.
    pub(crate) id: String,
    pub(crate) app: String,
    /// `--set`, by the setting's id.
    pub(crate) set: BTreeMap<String, String>,
    /// `--in`, by the program's name for the stream.
    pub(crate) streams: BTreeMap<String, String>,
    /// The file the entry is read from, not fx's own.
    pub(crate) entry: Option<String>,
    /// Takes the entry as this fx carries it, whatever the cluster has.
    pub(crate) built_in: bool,
    /// The file the module is uploaded from.
    pub(crate) module: Option<String>,
    /// `--copies`, if given.
    pub(crate) copies: Option<u32>,
    pub(crate) wait: Duration,
    pub(crate) json: bool,
    pub(crate) conn: Box<Conn>,
}

/// `fx library`'s words and flags, after the word `library`.
pub(crate) fn parse(
    args: &[String],
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Command, String> {
    let mut args = args.iter();
    let mut words: Vec<&str> = Vec::new();
    let (mut json, mut built_in) = (false, false);
    let (mut set, mut streams) = (BTreeMap::new(), BTreeMap::new());
    let mut given: Vec<(&str, String)> = Vec::new();
    let mut once: BTreeMap<&str, String> = BTreeMap::new();
    // What `list` and `show` do not take.
    let mut starts = None;
    while let Some(arg) = args.next() {
        let mut value = |what: &str| {
            args.next()
                .cloned()
                .ok_or_else(|| format!("{arg} needs {what}"))
        };
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--json" => {
                json = true;
                continue;
            }
            "--built-in" => {
                built_in = true;
                continue;
            }
            "--set" => pair(&mut set, arg, &value("<id>=<value>")?)?,
            "--in" => {
                let value = value("<name>=<stream>")?;
                let (name, stream) = split(arg, &value)?;
                put(&mut streams, arg, name, stream_name(arg, stream)?)?;
            }
            "--as" | "--entry" | "--module" | "--copies" | "--wait-secs" => {
                let value = value("a value")?;
                if once.insert(arg, value).is_some() {
                    return Err(format!("{arg} given twice"));
                }
            }
            flag if flag.starts_with('-') => {
                let known = Connection::ALL.iter().map(|s| s.flag());
                let Some(flag) = known.into_iter().find(|f| *f == flag) else {
                    return Err(format!("unknown flag {:?}", escape(arg.as_bytes())));
                };
                if given.iter().any(|(f, _)| *f == flag) {
                    return Err(format!("{flag} given twice"));
                }
                given.push((flag, value("a value")?));
                continue;
            }
            word => {
                words.push(word);
                continue;
            }
        }
        starts = Some(arg);
    }
    let shown = "such as getfelix/threshold-alert";
    match words.as_slice() {
        ["start", id] => {
            let app = once.remove("--as").ok_or(
                "give the new app's name with --as <app>, such as --as boiler; its workload's id \
                 begins with it",
            )?;
            if built_in && once.contains_key("--entry") {
                return Err("give --entry or --built-in, not both".to_owned());
            }
            let copies = once
                .remove("--copies")
                .map(|v| {
                    v.parse::<u32>()
                        .ok()
                        .filter(|n| (1..=99).contains(n))
                        .ok_or("--copies is 1 to 99")
                })
                .transpose()?;
            let wait = once
                .remove("--wait-secs")
                .map(|v| {
                    v.parse::<u64>()
                        .ok()
                        .filter(|n| (1..=3600).contains(n))
                        .ok_or("--wait-secs is 1 to 3600")
                })
                .transpose()?;
            Ok(Command::Library(Ask::Start(Box::new(StartAsk {
                id: (*id).to_owned(),
                app,
                set,
                streams,
                entry: once.remove("--entry"),
                built_in,
                module: once.remove("--module"),
                copies,
                wait: Duration::from_secs(wait.unwrap_or(WAIT_SECS)),
                json,
                conn: conn(&given, env)?,
            }))))
        }
        ["start", ..] => Err(format!(
            "give fx library start <publisher>/<name> --as <app>, {shown}"
        )),
        ["list" | "show", ..] if starts.is_some() => Err(format!(
            "{} is for fx library start",
            starts.map_or("", String::as_str)
        )),
        ["list"] => Ok(Command::Library(Ask::List {
            json,
            conn: any_conn(built_in, &given, env)?,
        })),
        ["show", id] => Ok(Command::Library(Ask::Show {
            id: (*id).to_owned(),
            json,
            conn: any_conn(built_in, &given, env)?,
        })),
        ["show", ..] => Err(format!("give one entry, {shown}")),
        _ => Err(
            "give fx library list, fx library show <publisher>/<name> or fx library start \
             <publisher>/<name> --as <app>"
                .to_owned(),
        ),
    }
}

/// The cluster `list` and `show` read, if any is named: with no setting at
/// all there is none, and with some of them the rest are missing.
fn any_conn(
    built_in: bool,
    given: &[(&str, String)],
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Option<Box<Conn>>, String> {
    let named = !given.is_empty() || Connection::ALL.iter().any(|s| env(s.var()).is_some());
    match named && !built_in {
        true => conn(given, env).map(Some),
        false => Ok(None),
    }
}

/// `<id>=<value>`, split at the first `=`: a value may hold more.
fn split<'a>(flag: &str, text: &'a str) -> Result<(&'a str, &'a str), String> {
    text.split_once('=')
        .filter(|(id, _)| !id.is_empty())
        .ok_or_else(|| {
            let shown = escape(text.as_bytes());
            let like = if flag == "--in" {
                "in=orders"
            } else {
                "for=3m"
            };
            format!("{flag} {shown} has no = after a name; write it like {flag} {like}")
        })
}

fn put(
    all: &mut BTreeMap<String, String>,
    flag: &str,
    id: &str,
    value: String,
) -> Result<(), String> {
    match all.insert(id.to_owned(), value) {
        None => Ok(()),
        Some(_) => Err(format!("{flag} {} given twice", escape(id.as_bytes()))),
    }
}

fn pair(all: &mut BTreeMap<String, String>, flag: &str, text: &str) -> Result<(), String> {
    let (id, value) = split(flag, text)?;
    put(all, flag, id, value.to_owned())
}

/// A stream by its name, or by the path every other command takes. No
/// stream's name holds a `/`. `/proc/<id>/<output>`, a program's output under
/// that name, stays the path it is, and [`Stream::of`] reads it.
fn stream_name(flag: &str, text: &str) -> Result<String, String> {
    if !text.starts_with('/') {
        return Ok(text.to_owned());
    }
    if let Stream::Output { output, .. } = Stream::of(text)
        && output != USUAL_OUTPUT
    {
        return Ok(text.to_owned());
    }
    let shown = escape(text.as_bytes());
    match parse_path(text) {
        Ok(stream) if stream.space == Space::Workload => Ok(stream.name),
        Ok(_) => Err(format!("{flag} {shown}: a workload reads no system stream")),
        Err(error) => Err(format!("{flag} {shown}: {error}")),
    }
}

/// An entry, and the sha256 of its manifest.
#[derive(Clone, Debug)]
pub(crate) struct Kept {
    entry: Entry,
    manifest: String,
    from: From,
}

/// Where an entry was read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum From {
    /// The cluster's library, which has it in this state since then.
    Cluster { state: State, since: String },
    /// This fx, with why it is not from the cluster when one was asked.
    Fx { why: Option<String> },
    /// The file given with `--entry`.
    File,
}

impl From {
    /// The word for programs.
    fn word(&self) -> &'static str {
        match self {
            From::Cluster { .. } => "cluster",
            From::Fx { .. } => "fx",
            From::File => "file",
        }
    }

    fn why(&self) -> Option<&str> {
        match self {
            From::Fx { why } => why.as_deref(),
            From::Cluster { .. } | From::File => None,
        }
    }
}

impl Kept {
    fn read(bytes: &[u8], from: From) -> Result<Kept, Vec<Problem>> {
        Ok(Kept {
            entry: manifest::read(bytes)?,
            // Named as a module is: by the sha256 of its bytes.
            manifest: felixd_core::module::hash(bytes),
            from,
        })
    }

    fn of(shown: Shown) -> Kept {
        Kept {
            entry: shown.entry,
            manifest: shown.manifest,
            from: From::Cluster {
                state: shown.state,
                since: shown.since,
            },
        }
    }

    pub(crate) fn entry(&self) -> &Entry {
        &self.entry
    }

    /// The sha256 of its manifest, 64 hex digits.
    pub(crate) fn manifest(&self) -> &str {
        &self.manifest
    }

    /// Where it was read, for people.
    pub(crate) fn source(&self) -> String {
        match &self.from {
            From::Cluster { .. } => "in the cluster's library".to_owned(),
            From::Fx { why: None } => "as it came with this fx".to_owned(),
            From::Fx { why: Some(why) } => format!("as it came with this fx: {why}"),
            From::File => "from the file".to_owned(),
        }
    }

    /// Why nobody may start it any more, in the publisher's words.
    pub(crate) fn ended(&self) -> Option<String> {
        let From::Cluster { state, .. } = &self.from else {
            return None;
        };
        let (word, why, instead) = match state {
            State::Offered => return None,
            State::Withdrawn { why, instead } => ("withdrawn", why, instead),
            State::Blocked { why, instead } => ("blocked", why, instead),
        };
        let why = escape(why.as_bytes());
        let instead = instead.as_ref().map_or(String::new(), |id| {
            format!("; {} takes its place", escape(id.as_bytes()))
        });
        Some(format!("{word}: {why}{instead}"))
    }
}

/// The entries that `list` prints.
#[derive(Clone, Debug)]
pub(crate) struct Shelf {
    all: Vec<Kept>,
    /// Entries of the cluster's this fx can't use, and why.
    unread: Vec<(String, String)>,
    /// As [`Kept::from`], of all of them. `None` when they are the cluster's.
    built_in: Option<Option<String>>,
}

/// The entries fx carries, by id. A test reads each, so none is left out.
/// `why` says why they are not the cluster's, when one was asked.
pub(crate) fn shipped(why: Option<String>) -> Shelf {
    let from = From::Fx { why: why.clone() };
    let read = |text: &&str| Kept::read(text.as_bytes(), from.clone()).ok();
    Shelf {
        all: SHIPPED.iter().filter_map(read).collect(),
        unread: Vec::new(),
        built_in: Some(why),
    }
}

const NO_LIBRARY: &str = "the cluster keeps no library: the program library has not run there";

/// The cluster's library, read in `control`, the namespace its program runs
/// in, or the entries fx carries when it has none or it can't be read.
pub(crate) async fn list<C: Log + Caches>(control: &C) -> Shelf {
    let listed = match here::list(control).await {
        Ok(listed) if listed.is_empty() => return shipped(Some(NO_LIBRARY.to_owned())),
        Ok(listed) => listed,
        Err(error) => return shipped(Some(not_read(error))),
    };
    let mut shelf = Shelf {
        all: Vec::new(),
        unread: Vec::new(),
        built_in: None,
    };
    for Listed { id, read } in listed {
        match read {
            Ok(shown) => shelf.all.push(Kept::of(shown)),
            Err(why) => shelf.unread.push((id, why)),
        }
    }
    shelf
}

fn not_read(error: ReadError) -> String {
    let error = read_error(felixd_core::names::VIEWS, error);
    format!(
        "the cluster's library in {NAMESPACE} can't be read: {}",
        escape(error.as_bytes())
    )
}

/// The entry `id` of the cluster's library. The one fx carries, when the
/// cluster doesn't have it or can't be read. The latter not to start it
/// (`starts`): the cluster may have it withdrawn or blocked.
pub(crate) async fn entry<C: Log>(control: &C, id: &str, starts: bool) -> Result<Kept, String> {
    let Some((publisher, name)) = id.split_once('/') else {
        return find(id, None);
    };
    let why = match here::find(control, publisher, name).await {
        Ok(Some(Listed { read, .. })) => {
            return read.map(Kept::of).map_err(|why| {
                format!(
                    "the cluster's library has {}, and this fx can't use it: {}",
                    escape(id.as_bytes()),
                    escape(why.as_bytes())
                )
            });
        }
        Ok(None) => "the cluster's library does not have it".to_owned(),
        // Nothing of the namespace is there, so no program ever ran in it.
        Err(ReadError::NoStream) => NO_LIBRARY.to_owned(),
        Err(error) if starts => {
            return Err(format!(
                "{}, so whether it was withdrawn isn't known; --built-in starts it as it came \
                 with this fx",
                not_read(error)
            ));
        }
        Err(error) => not_read(error),
    };
    find(id, Some(why))
}

/// The entry `id` among those fx carries. `why` says why it isn't looked for
/// in a cluster, when one was asked.
pub(crate) fn find(id: &str, why: Option<String>) -> Result<Kept, String> {
    let after = why
        .as_ref()
        .map_or(String::new(), |why| format!(", and {why}"));
    let mut found = shipped(why).all.into_iter();
    found.find(|k| k.entry.id.to_string() == id).ok_or_else(|| {
        format!(
            "there is no entry {} in this fx{after}; fx library list shows those there are",
            escape(id.as_bytes())
        )
    })
}

/// Version `version` of the entry `id` in the cluster's library, read in
/// `control`, the namespace its program runs in. Unlike [`entry`], never the
/// one fx carries: an app is updated to what the cluster offers.
pub(crate) async fn entry_version<C: Log>(
    control: &C,
    id: &str,
    version: &str,
) -> Result<Kept, String> {
    let shown = escape(id.as_bytes());
    let Some((publisher, name)) = id.split_once('/') else {
        return Err(format!("{shown} is not <publisher>/<name>"));
    };
    match here::find_version(control, publisher, name, version).await {
        Ok(Some(Listed { read, .. })) => read.map(Kept::of).map_err(|why| {
            format!(
                "the cluster's library has {shown} {version}, and this fx can't use it: {}",
                escape(why.as_bytes())
            )
        }),
        Ok(None) => Err(format!(
            "the cluster's library has no version {} of {shown}; --entry <file> or --built-in \
             gives it from elsewhere",
            escape(version.as_bytes())
        )),
        Err(ReadError::NoStream) => Err(NO_LIBRARY.to_owned()),
        Err(error) => Err(not_read(error)),
    }
}

/// The entry `id` from the manifest at `path`, or everything wrong with it.
pub(crate) fn from_file(path: &str, id: &str) -> Result<Kept, Vec<String>> {
    let one = |why: String| vec![format!("--entry {path}: {why}")];
    // One byte past the bound is enough for the check to say it is too long.
    let mut bytes = Vec::new();
    let most = u64::try_from(manifest::MAX_BYTES).unwrap_or(u64::MAX);
    std::fs::File::open(path)
        .and_then(|file| {
            use std::io::Read as _;
            file.take(most.saturating_add(1)).read_to_end(&mut bytes)
        })
        .map_err(|e| one(e.to_string()))?;
    let kept = Kept::read(&bytes, From::File).map_err(|problems| {
        let said = problems.iter().map(|p| format!("--entry {path}: {p}"));
        said.collect::<Vec<_>>()
    })?;
    if kept.entry.id.to_string() != id {
        return Err(one(format!("it is {}, not {id}", kept.entry.id)));
    }
    Ok(kept)
}

/// A start with nothing left to find wrong but on the cluster.
#[derive(Debug)]
pub(crate) struct Prepared {
    kept: Kept,
    given: Given,
    module: Option<Module>,
}

impl Prepared {
    pub(crate) fn kept(&self) -> &Kept {
        &self.kept
    }

    fn start<'a>(&'a self, ask: &'a StartAsk) -> Start<'a> {
        Start {
            entry: &self.kept.entry,
            manifest: &self.kept.manifest,
            app: &ask.app,
            given: &self.given,
            copies: ask.copies,
        }
    }
}

/// The entry to start, when it isn't the cluster's to say: from the file or
/// from this fx, as `ask` says.
pub(crate) fn given(ask: &StartAsk) -> Option<Result<Kept, Vec<String>>> {
    match &ask.entry {
        Some(path) => Some(from_file(path, &ask.id)),
        None if ask.built_in => Some(find(&ask.id, None).map_err(|why| vec![why])),
        None => None,
    }
}

/// Reads what else `ask` names and checks all of it that needs no cluster.
/// Refused with everything that is wrong, one a line.
pub(crate) fn prepare(ask: &StartAsk, kept: Kept) -> Result<Prepared, Vec<String>> {
    if let Some(ended) = kept.ended() {
        return Err(vec![format!("{} was {ended}", kept.entry.id)]);
    }
    let mut wrong = Vec::new();
    let module = ask.module.as_deref().and_then(|path| {
        read_module(path)
            .map_err(|why| wrong.push(format!("--module: {why:#}")))
            .ok()
    });
    // One that NineLives builds itself comes with fx, so nobody has to fetch it.
    let brought = || {
        let program = kept.entry.programs.first()?;
        let bytes = nl_library::shipped::module(&program.module)?;
        Some(Module::new(bytes.to_vec()))
    };
    let module = match ask.module {
        Some(_) => module,
        None => brought(),
    };
    let mut streams: BTreeMap<String, Stream> = ask
        .streams
        .iter()
        .map(|(name, stream)| (name.clone(), Stream::of(stream)))
        .collect();
    if let [program] = kept.entry.programs.as_slice() {
        for name in program.names.iter().filter(|n| n.read == Source::Asked) {
            streams.entry(name.name.clone()).or_insert(Stream::New);
        }
    }
    let prepared = Prepared {
        kept,
        given: Given {
            settings: ask.set.clone(),
            streams,
            module_bytes: 0,
        },
        module,
    };
    let start = prepared.start(ask);
    let reasons = start.never(prepared.module.as_ref());
    // With several programs there is no telling whose setting is meant.
    if prepared.kept.entry.programs.len() == 1 {
        wrong.extend(start.problems().iter().map(by_flag));
    }
    let mut all: Vec<String> = reasons.iter().map(ToString::to_string).collect();
    all.append(&mut wrong);
    if all.is_empty()
        && let Some(module) = &prepared.module
        && let Err(why) = configured(module, &start)
    {
        all.push(format!("--module: {why:#}"));
    }
    if all.is_empty() {
        Ok(prepared)
    } else {
        Err(all)
    }
}

/// Runs `module` on the settings `start` gives it, as each node will and as
/// felixd's own submit does. The form knows each setting alone, and a module
/// may refuse them together: the workload would then fail on every node.
fn configured(module: &Module, start: &Start<'_>) -> Result<()> {
    let spec = start.spec().map_err(|wrong| {
        let wrong: Vec<String> = wrong.iter().map(by_flag).collect();
        anyhow!("{}", wrong.join("; "))
    })?;
    let runtime = Runtime::new().map_err(|e| anyhow!("start the Wasm host: {e}"))?;
    let Module { hash, bytes } = module;
    Instance::new(&runtime, hash, bytes, spec.limits, &spec.given_at(0)).map(drop)
}

/// A problem with what was filled in, by the flag that fills it in.
pub(crate) fn by_flag(problem: &Problem) -> String {
    let place = problem.at.splitn(4, '.').collect::<Vec<_>>();
    let at = match place.as_slice() {
        ["app"] => "--as".to_owned(),
        // The program's name and the app's make the workload's id.
        ["program", _] if problem.what.starts_with("would be ") => "--as".to_owned(),
        ["copies"] => "--copies".to_owned(),
        ["program", _, "setting", id] => format!("--set {id}"),
        ["program", _, "names", name] => format!("--in {name}"),
        _ => return problem.to_string(),
    };
    format!("{at}: {}", problem.what)
}

/// Starts what was prepared, and waits for admission.
pub(crate) async fn start<L: Log + Caches, I: Intake>(
    log: &L,
    intake: &I,
    ask: &StartAsk,
    prepared: &Prepared,
) -> Result<Started, NotStarted> {
    let start = prepared.start(ask);
    let module = prepared.module.as_ref();
    // A module from a file was run on the settings before connecting.
    let takes = |held: &Module| {
        configured(held, &start).context("the cluster's copy of the entry's module")
    };
    ninelives_start::start_checked(log, intake, &start, module, ask.wait, takes).await
}

fn published(entry: &Entry) -> bool {
    let zeros = |p: &Program| p.module.bytes().all(|b| b == b'0');
    !entry.programs.iter().any(zeros)
}

/// Every entry, for people.
pub(crate) fn list_text(shelf: &Shelf) -> String {
    let all = &shelf.all;
    let id = |k: &Kept| k.entry.id.to_string();
    let category = |k: &Kept| k.entry.category.clone().unwrap_or_default();
    let ids = all.iter().map(|k| id(k).len()).max().unwrap_or(0);
    let categories = all.iter().map(|k| category(k).len()).max().unwrap_or(0);
    let mut out = String::new();
    for kept in all {
        let after = match kept.ended() {
            Some(ended) => format!(" ({ended})"),
            None if !published(&kept.entry) => " (can't be started yet)".to_owned(),
            None => String::new(),
        };
        let _ = writeln!(
            out,
            "{:ids$}  {:categories$}  {}{after}",
            id(kept),
            category(kept),
            escape(kept.entry.summary.as_bytes()),
        );
    }
    for (id, why) in &shelf.unread {
        let (id, why) = (escape(id.as_bytes()), escape(why.as_bytes()));
        let _ = writeln!(out, "{id}: this fx can't use it: {why}");
    }
    if let Some(Some(why)) = &shelf.built_in {
        let _ = writeln!(out, "these came with this fx: {why}");
    }
    out
}

pub(crate) fn list_json(shelf: &Shelf) -> String {
    let one = |kept: &Kept| {
        let entry = &kept.entry;
        let mut value = json!({
            "id": entry.id.to_string(),
            "version": entry.version.to_string(),
            "name": entry.name,
            "category": entry.category,
            "summary": entry.summary,
            "published": published(entry),
        });
        if let (Value::Object(map), Value::Object(all)) = (&mut value, whole(kept)) {
            map.extend(all.into_iter().filter(|(k, _)| ENDED.contains(&k.as_str())));
        }
        value
    };
    let entries: Vec<Value> = shelf.all.iter().map(one).collect();
    let unread: Vec<Value> = shelf
        .unread
        .iter()
        .map(|(id, why)| json!({"id": id, "why": why}))
        .collect();
    escaped(json!({
        "from": if shelf.built_in.is_some() { "fx" } else { "cluster" },
        "not-cluster": shelf.built_in.as_ref().and_then(Option::as_ref),
        "complete": unread.is_empty(),
        "entries": entries,
        "unread": unread,
    }))
    .to_string()
}

/// The fields that only a cluster's own library has.
const ENDED: [&str; 4] = ["state", "since", "why", "replaced-by"];

/// The entry as every client of the library reads it, less what only a
/// cluster says when it is not from one.
fn whole(kept: &Kept) -> Value {
    if let From::Cluster { state, since } = &kept.from {
        return view::json(&kept.entry, state, since);
    }
    let mut value = view::json(&kept.entry, &State::Offered, "");
    if let Value::Object(map) = &mut value {
        for unknown in ENDED {
            map.remove(unknown);
        }
    }
    value
}

/// What an entry reads and takes, for people.
pub(crate) fn show_text(kept: &Kept) -> String {
    let entry = &kept.entry;
    let mut out = String::new();
    let say = |text: &str| escape(text.as_bytes());
    let _ = writeln!(out, "{} {}: {}", entry.id, entry.version, say(&entry.name));
    let _ = writeln!(out, "{}", say(&entry.summary));
    match &kept.from {
        From::Cluster { since, .. } => {
            let _ = writeln!(out, "in the cluster's library since {}", say(since));
        }
        From::Fx { why: Some(why) } => {
            let _ = writeln!(out, "as it came with this fx: {why}");
        }
        From::Fx { why: None } | From::File => {}
    }
    if let Some(ended) = kept.ended() {
        let _ = writeln!(out, "{ended}");
    }
    let category = entry.category.as_deref().unwrap_or("none");
    let _ = writeln!(out, "category {category}, licence {}", say(&entry.licence));
    let _ = writeln!(out, "needs felixd's record level {}", entry.level);
    if !published(entry) {
        out.push_str("can't be started yet: its module is not published\n");
    }
    for program in &entry.programs {
        // One is the entry itself. Several are told apart by their names.
        let whose = match entry.programs.len() {
            1 => String::new(),
            _ => format!("{} ", program.name),
        };
        let _ = writeln!(
            out,
            "\n{whose}reads (--in <name>=<stream>, or a new stream when left out)"
        );
        for name in &program.names {
            let from = match &name.read {
                Source::Asked => String::new(),
                Source::Program(other) => format!(", from {other}"),
            };
            let _ = writeln!(out, "  {}: {}{from}", name.name, say(&name.label));
        }
        let _ = writeln!(out, "\n{whose}settings (--set <id>=<value>)");
        for setting in &program.settings {
            let _ = writeln!(out, "  {}: {}", setting.id, say(&setting.label));
            if let Some(help) = &setting.help {
                let _ = writeln!(out, "    {}", say(help));
            }
            let _ = writeln!(
                out,
                "    takes {}; {}",
                takes(setting),
                say(&left_out(setting))
            );
        }
        for ids in &program.one_of {
            let _ = writeln!(out, "  at least one of {} is needed", ids.join(", "));
        }
        for [given, needed] in &program.then_needs {
            let _ = writeln!(out, "  {given} needs {needed} too");
        }
        for [low, high] in &program.ordered {
            let _ = writeln!(out, "  {high} is not less than {low}");
        }
    }
    if let Some(example) = &entry.example {
        let _ = writeln!(out, "\nfor example: {}", say(&example.say));
        if !example.set.is_empty() {
            let set = example.set.iter().map(|(id, v)| format!("{id}={}", say(v)));
            let _ = writeln!(out, "  with {}", set.collect::<Vec<_>>().join("  "));
        }
        let several = entry.programs.iter().any(|p| p.names.len() > 1);
        for step in &example.steps {
            let to = match several {
                true => format!("{} ", step.to),
                false => String::new(),
            };
            let _ = writeln!(out, "  {to}in:  {}", say(&step.record));
            for record in &step.out {
                let _ = writeln!(out, "    out: {}", say(record));
            }
            if let Some(why) = &step.rejected {
                let _ = writeln!(out, "    rejected: {}", say(why));
            }
            if step.out.is_empty() && step.rejected.is_none() {
                let _ = writeln!(out, "    nothing comes out");
            }
        }
    }
    out
}

/// What a setting takes.
fn takes(setting: &Setting) -> String {
    match &setting.kind {
        Kind::Text if !setting.choices.is_empty() => {
            format!("one of {}", setting.choices.join(", "))
        }
        Kind::Text => match setting.least {
            Some(least) => format!("text, {least} characters or more"),
            None => "text".to_owned(),
        },
        Kind::Number { min, max, whole } => {
            let what = if *whole { "a whole number" } else { "a number" };
            match (min, max) {
                (Some(min), Some(max)) => format!("{what} from {min} to {max}"),
                (Some(min), None) => format!("{what}, {min} or more"),
                (None, Some(max)) => format!("{what}, {max} or less"),
                (None, None) => what.to_owned(),
            }
        }
        Kind::Duration { min } => {
            let least = min.as_ref().map(|min| format!(", {min} or longer"));
            format!("a time such as 90s or 5m{}", least.unwrap_or_default())
        }
        Kind::Field => "a field of the record, such as /value".to_owned(),
        Kind::Fields => "fields of the record, such as /name,/people/*/email".to_owned(),
        Kind::Pairs => "pairs, such as error=errors,warn=warnings".to_owned(),
        Kind::Output => "an output's name, 1 to 64 of a-z, 0-9 and -".to_owned(),
        Kind::Json => "a JSON object".to_owned(),
    }
}

/// What happens when a setting is left out.
fn left_out(setting: &Setting) -> String {
    match &setting.default {
        _ if setting.required => "needed".to_owned(),
        Some(default) => format!("when left out: {default}"),
        None => "can be left out".to_owned(),
    }
}

/// [`show_text`] as the JSON every client of the library reads.
pub(crate) fn show_json(kept: &Kept) -> String {
    let mut value = whole(kept);
    if let Value::Object(map) = &mut value {
        map.insert("published".to_owned(), json!(published(&kept.entry)));
        map.insert("from".to_owned(), json!(kept.from.word()));
        map.insert("not-cluster".to_owned(), json!(kept.from.why()));
        map.insert("complete".to_owned(), json!(true));
    }
    escaped(value).to_string()
}

/// What was asked and how admission settled it, for people. Everything from
/// the log is escaped (I2).
pub(crate) fn started_text(ask: &StartAsk, kept: &Kept, s: &Started) -> String {
    let mut out = String::new();
    let from = kept.source();
    let version = kept.entry.version;
    let _ = writeln!(out, "app {} from {} {version}, {from}", ask.app, ask.id);
    let _ = writeln!(out, "workload {}", s.id);
    let _ = writeln!(out, "module {} ({} bytes)", s.module, s.module_bytes);
    let _ = writeln!(out, "request sys.intake:{}", s.request);
    match &s.settled {
        Settled::Accepted { decision, record } => {
            let _ = writeln!(
                out,
                "accepted by wl.admission.out:{decision}, recorded at sys.specs:{record}"
            );
            for read in &s.reads {
                let stream = escape(read.stream.as_bytes());
                let _ = if read.new {
                    writeln!(
                        out,
                        "reads {} from {stream}, a new and empty stream: send its records there. \
                         An operator has to grant whoever sends them publish on it",
                        read.name
                    )
                } else {
                    writeln!(out, "reads {} from {stream}", read.name)
                };
            }
            let _ = writeln!(out, "writes {}", s.output);
            let _ = writeln!(out, "copies {} of each stream", s.copies);
        }
        Settled::Rejected {
            decision,
            reason,
            detail,
        } => {
            let _ = writeln!(
                out,
                "rejected by wl.admission.out:{decision}: {}: {}",
                escape(reason.as_bytes()),
                escape(detail.as_bytes())
            );
        }
    }
    for unchecked in &s.unchecked {
        let _ = writeln!(out, "not checked: {}", escape(unchecked.as_bytes()));
    }
    out
}

/// [`started_text`] as one JSON object.
pub(crate) fn started_json(ask: &StartAsk, kept: &Kept, s: &Started) -> String {
    let settled = match &s.settled {
        Settled::Accepted { decision, record } => json!({
            "outcome": "accepted",
            "decision": decision,
            "record": record,
        }),
        Settled::Rejected {
            decision,
            reason,
            detail,
        } => json!({
            "outcome": "rejected",
            "decision": decision,
            "reason": reason,
            "detail": detail,
        }),
    };
    let reads: Vec<Value> = s
        .reads
        .iter()
        .map(|r| json!({"name": r.name, "stream": r.stream, "new": r.new}))
        .collect();
    let mut value = json!({
        "app": ask.app,
        "entry": ask.id,
        "version": kept.entry.version.to_string(),
        "from": kept.from.word(),
        "not-cluster": kept.from.why(),
        "workload": s.id,
        "module": s.module,
        "bytes": s.module_bytes,
        "reads": reads,
        "writes": s.output,
        "copies": s.copies,
        "request": s.request,
        "unchecked": s.unchecked,
        "complete": true,
    });
    if let (Value::Object(map), Value::Object(more)) = (&mut value, settled) {
        map.extend(more);
    }
    escaped(value).to_string()
}

/// What the cluster is not ready for, as one JSON object. `reason` is a word
/// for programs.
pub(crate) fn not_ready_json(reasons: &[Reason]) -> String {
    let said: Vec<String> = reasons.iter().map(ToString::to_string).collect();
    let listed: Vec<Value> = reasons
        .iter()
        .map(|r| json!({"reason": r.word(), "detail": r.to_string()}))
        .collect();
    escaped(json!({
        "stopped": said.join("; "),
        "reasons": listed,
        "request": null,
        "complete": false,
    }))
    .to_string()
}

#[cfg(test)]
mod examples;
#[cfg(test)]
mod tests;
