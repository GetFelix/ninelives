//! #505's computed paths that are built: `/vm` and `/node` here, `/vol` in
//! [`volumes`], `/net` in [`networks`], `/lib` in [`library`] and `/app` in
//! [`apps`] (names.md, "Computed paths").
//! They are computed from felixd's caches and streams, never bound, and need
//! no name service.
//!
//! A resource kind's paths come from its plugin's declaration: the
//! directory its resources appear in, the claim key they have in `observed`
//! and on the drivers' event stream, and the controller whose view holds
//! what is wanted ([`resources::Kind`]). Machines are felixd's own, from the
//! `nodes` cache. Each resource directory has the same few names where they
//! make sense:
//!
//! | Path | Points at |
//! |---|---|
//! | `/vm/<name>/state` | `observed`, key `vm-qemu.vm.<name>`: what vm-qemu's driver last saw |
//! | `/vm/<name>/spec` | `views`, key `vm-placement/desired/vm-qemu.vm.<name>`: what `vm-placement` wants, its latest `desired` output for that key |
//! | `/vm/<name>/log` | `obs.vm-qemu`, the events about that key, which every machine's vm-qemu driver writes to |
//! | `/vm/<name>` | `fx cat` shows `vm-placement`'s record of it, `out` key `vm/<name>` on `wl.vm-placement.out`: its machine, whose it is, and what its machine refuses |
//! | `/node/<id>/state` | `nodes`, key `<id>`, with its mark in `drains` |
//! | `/node/<id>/log` | `sys.facts`, the facts that node wrote |
//!
//! A VM is listed once `vm-placement` has written its `desired` entry, and
//! also before: a VM placed on a machine whose disk that machine refuses
//! has no entry until the disk is there, so `/vm` lists it from
//! `vm-placement`'s record of it, with the machine's reason
//! ([`ninelives_reader::placed`]). A listed VM whose machine refuses
//! something for it says so too.
//!
//! A kind's view, its controller's output stream and the drivers' event
//! stream are read in the kind's control namespace (`system`, 0019), through
//! a second reader the caller makes ([`Path::control`]); everything else in
//! the namespace connected to. None takes a command. The listings read the same records
//! mission control's machines and resources are read from, through
//! [`ninelives_reader::cluster::machines`] and [`resources::list`].

use std::collections::BTreeMap;
use std::fmt::Write as _;

use anyhow::{Result, anyhow, bail};
use felixd_core::names;
use felixd_core::output::{self, Record as OutRecord};
use felixd_core::schedule::NodeFact;
use serde_json::{Value, json};

use ninelives_reader::cluster::{self, Caches, Node};
use ninelives_reader::error::{failed, said};
use ninelives_reader::names::NODE;
use ninelives_reader::path::{At, StreamRef, parse_path};
use ninelives_reader::placed;
use ninelives_reader::resources::{self, DESIRED_OUTPUT, Kind, event_about, observed};
use ninelives_reader::walk::{self, Bytes, Log, Meta, ReadError, Rec};

use crate::at::{self as replay, Target};
use crate::cat::{self, Catted, Line, Through, What};
use crate::render::{TEXT_BYTES, appended, bytes_json, escape, escaped, preview, time};

/// Records `fx cat` reads back over for a resource's `log`, which holds
/// other resources' records too.
pub(crate) const LOG_SCAN: u64 = 4_096;

/// Records `fx at` and `fx why` read back over for the record that set a
/// resource's state.
pub(crate) const AT_SCAN: u64 = 65_536;

/// Pages read at a time, as the walk reads.
const PAGE: u64 = 256;

pub(crate) mod apps;
pub(crate) mod library;
pub(crate) mod networks;
pub(crate) mod volumes;
pub(crate) mod web;

/// A path under any built computed directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Asked {
    /// Under `/vm` or `/node`.
    Resource(Path),
    /// Under `/vol`.
    Vol(volumes::Path),
    /// Under `/net`.
    Net(networks::Path),
    /// Under `/lib`.
    Lib(library::Path),
    /// Under `/app`.
    App(apps::Path),
    /// Under `/web`.
    Web(web::Path),
}

impl Asked {
    /// The namespace its records are read in, when it is not the one
    /// connected to.
    pub(crate) fn control(&self) -> Option<&'static str> {
        match self {
            Asked::Resource(path) => path.control(),
            Asked::Vol(_) => Some(ninelives_reader::volumes::NAMESPACE),
            Asked::Net(_) => Some(ninelives_reader::networks::NAMESPACE),
            Asked::Lib(_) => Some(ninelives_reader::library::NAMESPACE),
            Asked::App(_) => Some(ninelives_reader::apps::NAMESPACE),
            Asked::Web(_) => Some(ninelives_reader::web::NAMESPACE),
        }
    }

    /// The path as given.
    pub(crate) fn text(&self) -> &str {
        match self {
            Asked::Resource(path) => &path.text,
            Asked::Vol(path) => &path.text,
            Asked::Net(path) => &path.text,
            Asked::Lib(path) => &path.text,
            Asked::App(path) => &path.text,
            Asked::Web(path) => &path.text,
        }
    }

    /// Its top-level directory.
    pub(crate) fn top(&self) -> &'static str {
        match self {
            Asked::Resource(path) => path.dir.top(),
            Asked::Vol(_) => volumes::TOP,
            Asked::Net(_) => networks::TOP,
            Asked::Lib(_) => library::TOP,
            Asked::App(_) => apps::TOP,
            Asked::Web(_) => web::TOP,
        }
    }
}

/// Parses `text` if it is under any built computed directory. `None` for any
/// other path.
pub(crate) fn asked(text: &str) -> Option<Result<Asked, String>> {
    if let Some(path) = parse(text) {
        return Some(path.map(Asked::Resource));
    }
    if let Some(path) = volumes::parse(text) {
        return Some(path.map(Asked::Vol));
    }
    if let Some(path) = networks::parse(text) {
        return Some(path.map(Asked::Net));
    }
    if let Some(path) = library::parse(text) {
        return Some(path.map(Asked::Lib));
    }
    if let Some(path) = apps::parse(text) {
        return Some(path.map(Asked::App));
    }
    web::parse(text).map(|path| path.map(Asked::Web))
}

/// `fx ls` on any computed path but an app's program, which is read in its
/// place ([`apps::followed`]). `control` reads [`Asked::control`]'s
/// namespace, `log` the one connected to.
pub(crate) async fn ls_any<L: Log + Caches, C: Log + Caches>(
    log: &L,
    control: &C,
    asked: &Asked,
) -> Result<Listing, String> {
    match asked {
        Asked::Resource(path) => ls(log, control, path).await,
        Asked::Vol(path) => volumes::ls(log, control, path).await,
        Asked::Net(path) => networks::ls(control, path).await,
        Asked::Lib(path) => library::ls(control, path).await,
        Asked::App(path) => apps::ls(control, path).await,
        Asked::Web(path) => web::ls(control, path).await,
    }
}

/// `fx cat` on any computed path but an app's program.
pub(crate) async fn cat_any<L: Log, C: Log>(
    log: &L,
    control: &C,
    asked: &Asked,
    last: u64,
) -> Result<Catted, String> {
    match asked {
        Asked::Resource(path) => cat(log, control, path, last).await,
        Asked::Vol(path) => volumes::cat(log, control, path, last).await,
        Asked::Net(path) => networks::cat(control, path).await,
        Asked::Lib(path) => library::cat(control, path).await,
        Asked::App(path) => apps::cat(control, path).await,
        Asked::Web(path) => web::cat(control, path).await,
    }
}

/// `fx at` on any computed path but an app's program.
pub(crate) async fn at_any<L: Log, C: Log>(
    log: &L,
    control: &C,
    asked: &Asked,
    target: Target,
) -> Result<Then> {
    match asked {
        Asked::Resource(path) => at(log, control, path, target).await,
        Asked::Vol(path) => volumes::at(control, path, target).await,
        Asked::Net(path) => networks::at(path),
        Asked::Lib(path) => library::at(control, path, target).await,
        Asked::App(path) => apps::at(control, path, target).await,
        Asked::Web(path) => web::at(control, path, target).await,
    }
}

/// `fx why` on any computed path but an app's program: the record to walk
/// back from, which is on a stream of `control`'s namespace.
pub(crate) async fn why_any<L: Log, C: Log>(
    log: &L,
    control: &C,
    asked: &Asked,
) -> Result<(String, At), String> {
    match asked {
        Asked::Resource(path) => why_from(log, control, path).await,
        Asked::Vol(path) => volumes::why_from(control, path).await,
        Asked::Net(path) => networks::why_from(control, path).await,
        Asked::Lib(path) => library::why_from(control, path).await,
        Asked::App(path) => apps::why_from(control, path).await,
        Asked::Web(path) => web::why_from(control, path).await,
    }
}

/// A computed directory of resources that is built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Dir {
    /// A plugin's resource kind.
    Kind(&'static Kind),
    /// felixd's machines.
    Node,
}

impl Dir {
    pub(crate) fn top(self) -> &'static str {
        match self {
            Dir::Kind(kind) => kind.dir,
            Dir::Node => NODE,
        }
    }

    /// The names in each of its resources' directories.
    fn files(self) -> &'static [File] {
        match self {
            Dir::Kind(_) => &[File::State, File::Spec, File::Log],
            Dir::Node => &[File::State, File::Log],
        }
    }

    /// What one resource is called in sentences.
    fn what(self) -> String {
        match self {
            Dir::Kind(kind) => format!("{} {}", kind.plugin, kind.noun),
            Dir::Node => "machine".to_owned(),
        }
    }
}

/// Whether `top` is a computed directory that is built.
pub(crate) fn built(top: &str) -> bool {
    top == NODE
        || top == volumes::TOP
        || top == networks::TOP
        || top == library::TOP
        || top == apps::TOP
        || top == web::TOP
        || resources::kind_in(top).is_some()
}

/// One of the names in a resource's directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum File {
    State,
    Spec,
    Log,
}

impl File {
    pub(crate) fn word(self) -> &'static str {
        match self {
            File::State => "state",
            File::Spec => "spec",
            File::Log => "log",
        }
    }
}

/// A path under a built computed directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Path {
    /// As given.
    pub(crate) text: String,
    pub(crate) dir: Dir,
    /// The resource, if the path names one.
    pub(crate) name: Option<String>,
    /// The name in its directory, if the path names one.
    pub(crate) file: Option<File>,
}

impl Path {
    /// The namespace its specs, their history and its drivers' events are
    /// read in, when it is not the one connected to: a kind's control
    /// namespace.
    pub(crate) fn control(&self) -> Option<&'static str> {
        match self.dir {
            Dir::Kind(kind) => Some(kind.control),
            Dir::Node => None,
        }
    }

    /// The resource's directory, `/vm/<name>/`.
    fn resource_dir(&self, name: &str) -> String {
        format!("/{}/{name}/", self.dir.top())
    }
}

/// Parses `text` if it is under a built computed directory: `/vm`, `/vm/`,
/// `/vm/<name>`, `/vm/<name>/` or `/vm/<name>/<state|spec|log>`, and the
/// same under `/node`. `None` for any other path.
pub(crate) fn parse(text: &str) -> Option<Result<Path, String>> {
    let rest = text.strip_prefix('/')?;
    let (top, below) = rest.split_once('/').unwrap_or((rest, ""));
    let dir = if top == NODE {
        Dir::Node
    } else {
        Dir::Kind(resources::kind_in(top)?)
    };
    Some(parse_below(text, dir, below))
}

fn parse_below(text: &str, dir: Dir, below: &str) -> Result<Path, String> {
    let path = |name: Option<&str>, file| Path {
        text: text.to_owned(),
        dir,
        name: name.map(str::to_owned),
        file,
    };
    if below.is_empty() {
        return Ok(path(None, None));
    }
    let (name, file) = below.split_once('/').unwrap_or((below, ""));
    let top = dir.top();
    if !segment(dir, name) {
        return Err(match dir {
            Dir::Kind(_) => format!(
                "/{top}/{}: a {} is named by its name, 1 to 64 characters of a-z, 0-9 and '-'",
                escape(name.as_bytes()),
                dir.what()
            ),
            Dir::Node => format!(
                "/{top}/{}: a machine's id is a path segment: 1 to 64 bytes of a-z, 0-9, '-', \
                 '_' and '.'",
                escape(name.as_bytes())
            ),
        });
    }
    if file.is_empty() {
        return Ok(path(Some(name), None));
    }
    match dir.files().iter().find(|f| f.word() == file) {
        Some(found) => Ok(path(Some(name), Some(*found))),
        None => Err(format!(
            "/{top}/{name}/ holds {}, not {}",
            words(dir.files()),
            escape(file.as_bytes())
        )),
    }
}

/// Whether `name` names a resource in `dir`: a VM by felixd's id rule, as
/// vm-qemu names it; a machine by the path segment rule.
fn segment(dir: Dir, name: &str) -> bool {
    match dir {
        Dir::Kind(_) => ninelives_reader::path::valid_id(name),
        Dir::Node => nl_names::check_name(&format!("/{NODE}/{name}")).is_ok(),
    }
}

fn words(files: &[File]) -> String {
    let words: Vec<&str> = files.iter().map(|f| f.word()).collect();
    match words.split_last() {
        Some((last, [])) => (*last).to_owned(),
        Some((last, rest)) => format!("{} and {last}", rest.join(", ")),
        None => String::new(),
    }
}

/// What a name in a resource's directory points at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Points {
    /// A cache entry, and whether it is there.
    Cache {
        cache: &'static str,
        key: String,
        there: bool,
        /// Who writes it, in a few words.
        by: String,
    },
    /// The records on a stream about one key or one machine. `None` for a
    /// stream not known yet. `namespace` is the stream's, when it is not
    /// the one connected to.
    Stream {
        stream: Option<String>,
        namespace: Option<&'static str>,
        about: String,
    },
    /// One record on a stream.
    Record {
        stream: String,
        offset: u64,
        /// What it is, in a few words.
        about: String,
    },
}

impl Points {
    fn text(&self) -> String {
        match self {
            Points::Cache {
                cache,
                key,
                there,
                by,
            } => {
                let missing = if *there { "" } else { ", not written yet" };
                format!(
                    "cache {cache} key {}  ({by}{missing})",
                    escape(key.as_bytes())
                )
            }
            Points::Stream {
                stream: Some(stream),
                namespace,
                about,
            } => format!(
                "stream {}{}  (the records about {about})",
                escape(stream.as_bytes()),
                namespace.map_or_else(String::new, |ns| format!(" in {ns}"))
            ),
            Points::Stream {
                stream: None,
                about,
                ..
            } => format!("no stream yet  (the records about {about})"),
            Points::Record {
                stream,
                offset,
                about,
            } => format!("record {}@{offset}  ({about})", escape(stream.as_bytes())),
        }
    }

    /// What it is, in a few words.
    fn about(&self) -> String {
        match self {
            Points::Cache { by, .. } => by.clone(),
            Points::Stream { about, .. } => {
                format!("the records about {}", escape(about.as_bytes()))
            }
            Points::Record {
                stream,
                offset,
                about,
            } => format!("{about}, {}@{offset}", escape(stream.as_bytes())),
        }
    }

    fn json(&self) -> Value {
        match self {
            Points::Cache {
                cache,
                key,
                there,
                by,
            } => json!({ "cache": cache, "key": key, "there": there, "by": by }),
            Points::Stream {
                stream,
                namespace,
                about,
            } => json!({ "stream": stream, "namespace": namespace, "about": about }),
            Points::Record {
                stream,
                offset,
                about,
            } => json!({ "stream": stream, "offset": offset, "about": about }),
        }
    }
}

/// One line of a listing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Item {
    /// A resource, and what its records say of it in a few words.
    Resource { name: String, says: String },
    /// A name in a resource's directory.
    File { file: File, points: Points },
    /// A name that is one thing, not a directory, such as a library entry,
    /// and what it says in a few words.
    Entry { name: String, says: String },
    /// A name that is another path, as an app's program is `/proc/<id>`.
    Link { name: String, to: String },
    /// A resource read from one record, what it says in a few words, and
    /// the record's fields for `--json`, as a volume is.
    Described {
        name: String,
        says: String,
        record: Value,
    },
}

/// What `fx ls` shows of a computed path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Listing {
    pub(crate) path: String,
    pub(crate) directory: bool,
    pub(crate) heading: String,
    pub(crate) items: Vec<Item>,
    /// Where it was read from, in a sentence.
    pub(crate) from: String,
}

/// What a desired entry wants, in a few words: a VM's power.
fn wants(desired: &[u8]) -> Option<String> {
    let power = resources::power(desired)?;
    Some(format!("wants {}", escape(power.as_bytes())))
}

/// A length in GiB when it is a whole number of them, else in bytes.
pub(crate) fn size(bytes: u64) -> String {
    const GIB: u64 = 1 << 30;
    match (bytes.checked_rem(GIB), bytes.checked_div(GIB)) {
        (Some(0), Some(gib)) if gib > 0 => format!("{gib} GiB"),
        _ => format!("{bytes} bytes"),
    }
}

/// A resource's line: what is wanted, and what its driver last saw.
fn says(resource: &resources::Resource) -> String {
    let wants =
        wants(&resource.desired).unwrap_or_else(|| "a desired entry fx does not read".to_owned());
    let seen = match resource.observed.as_deref().map(observed) {
        None => "not observed yet".to_owned(),
        Some(Err(why)) => format!("observed entry unreadable: {}", escape(why.as_bytes())),
        Some(Ok(o)) => {
            let state = o.state().unwrap_or("no state");
            let mut detail = Vec::new();
            if let Some(exit) = o.status.get("exit").and_then(serde_json::Value::as_str) {
                detail.push(escape(exit.as_bytes()));
            }
            if let Some(crashes) = o
                .status
                .get("crashes")
                .and_then(serde_json::Value::as_u64)
                .filter(|&n| n > 0)
            {
                detail.push(format!("crash #{crashes}"));
            }
            let why = if detail.is_empty() {
                String::new()
            } else {
                format!(" ({})", detail.join(", "))
            };
            let lost = if resource.silent {
                ", which is lost or off: this is what it said last"
            } else {
                ""
            };
            format!(
                "{}{why} on {} (acted on desired version {}){lost}",
                escape(state.as_bytes()),
                escape(o.host.as_bytes()),
                o.acted_on
            )
        }
    };
    format!("{wants}; {seen}")
}

fn node_says(node: &Node) -> String {
    let mut says = match &node.info {
        Ok(info) => format!(
            "felixd {}, holds {} of {}",
            escape(info.version.as_bytes()),
            info.held,
            info.max_workloads
        ),
        Err(why) => format!("entry unreadable: {}", escape(why.as_bytes())),
    };
    let plural = if node.leases == 1 { "" } else { "s" };
    let _ = write!(says, ", {} lease{plural}", node.leases);
    if node.draining {
        says.push_str(", draining");
    }
    says
}

/// The names in a resource's directory and what each points at, from its
/// entries.
fn files(dir: Dir, name: &str, there: (bool, bool)) -> Vec<Item> {
    let (state_there, spec_there) = there;
    dir.files()
        .iter()
        .map(|file| {
            let points = match (dir, file) {
                (Dir::Kind(kind), File::State) => Points::Cache {
                    cache: names::OBSERVED,
                    key: kind.key(name),
                    there: state_there,
                    by: format!("what {}'s driver last saw", kind.plugin),
                },
                (Dir::Kind(kind), File::Spec) => Points::Cache {
                    cache: names::VIEWS,
                    key: kind.view_key(name),
                    there: spec_there,
                    by: format!(
                        "what {} wants, from its {DESIRED_OUTPUT} outputs",
                        kind.desired_by
                    ),
                },
                (Dir::Kind(kind), File::Log) => Points::Stream {
                    stream: Some(kind.events()),
                    namespace: Some(kind.control),
                    about: kind.key(name),
                },
                (Dir::Node, File::State) => Points::Cache {
                    cache: names::NODES,
                    key: name.to_owned(),
                    there: state_there,
                    by: "what the machine's felixd says of itself; its drain mark from drains"
                        .to_owned(),
                },
                (Dir::Node, File::Spec) => Points::Stream {
                    stream: None,
                    namespace: None,
                    about: name.to_owned(),
                },
                (Dir::Node, File::Log) => Points::Stream {
                    stream: Some(names::FACTS.to_owned()),
                    namespace: None,
                    about: format!("node {name}, its facts"),
                },
            };
            Item::File {
                file: *file,
                points,
            }
        })
        .collect()
}

/// Whether `dir` holds `vm-placement`'s VMs, whose records it keeps
/// ([`placed`]).
fn placed_by_vm_placement(dir: Dir) -> bool {
    matches!(dir, Dir::Kind(kind) if kind.desired_by == ninelives_reader::volumes::WORKLOAD)
}

/// `vm-placement`'s latest record of VM `name`, read back in `control`, if
/// `dir` holds its VMs and it has one: `None` for none, and for a VM it
/// deleted.
async fn placed_of<C: Log>(
    control: &C,
    dir: Dir,
    name: &str,
) -> Result<Option<placed::Found>, String> {
    if !placed_by_vm_placement(dir) {
        return Ok(None);
    }
    match placed::one(control, name).await {
        Ok(placed::One::There(found)) => Ok(Some(found)),
        Ok(_) => Ok(None),
        Err(e) => Err(format!(
            "read {} in {}: {:#}",
            ninelives_reader::volumes::stream(),
            ninelives_reader::volumes::NAMESPACE,
            said(e)
        )),
    }
}

/// What its machine refuses to do for a VM, as its record says, after a
/// listed VM's line.
fn refuses(found: &placed::Found) -> String {
    match &found.vm {
        Ok(placed::Vm {
            refused: Some(why), ..
        }) => format!("; its machine refuses: {}", escape(why.as_bytes())),
        _ => String::new(),
    }
}

/// A VM's state by its record alone, while it has no `desired` entry:
/// `refused` while its machine refuses something for it, else `waiting`
/// for its disks.
fn placed_state(vm: &placed::Vm) -> &'static str {
    if vm.refused.is_some() {
        "refused"
    } else {
        "waiting"
    }
}

/// What `vm-placement`'s record says of a VM that has no `desired` entry
/// yet: placed, and why it isn't on its machine's list.
fn placed_says(found: &placed::Found) -> String {
    let vm = match &found.vm {
        Ok(vm) => vm,
        Err(why) => {
            return format!(
                "vm-placement's record unreadable: {} ({}@{})",
                escape(why.as_bytes()),
                ninelives_reader::volumes::stream(),
                found.at
            );
        }
    };
    let why = match &vm.refused {
        Some(why) => format!("its machine refuses: {}", escape(why.as_bytes())),
        None => "it waits for its disks to be there".to_owned(),
    };
    format!(
        "{}: placed on {}, of {}, made by decision {}, and not on its machine's list yet: {why}",
        placed_state(vm),
        escape(vm.host.as_bytes()),
        escape(vm.owner.as_bytes()),
        vm.made
    )
}

/// The record's fields, for `--json`, with where it is.
fn placed_record(found: &placed::Found) -> Value {
    let stream = ninelives_reader::volumes::stream();
    match &found.vm {
        Ok(vm) => json!({
            "state": placed_state(vm),
            "host": vm.host,
            "owner": vm.owner,
            "made": vm.made,
            "refused": vm.refused,
            "stream": stream,
            "offset": found.at,
        }),
        Err(why) => json!({"error": why, "stream": stream, "offset": found.at}),
    }
}

/// A resource that is not there.
fn missing(dir: Dir, name: &str) -> String {
    match dir {
        Dir::Kind(kind) => format!(
            "no {} {name}: {}'s view {DESIRED_OUTPUT} in {} has no value for {} (never made, \
             or deleted); fx at <time> /{}/{name} shows it as it was",
            dir.what(),
            kind.desired_by,
            kind.control,
            kind.key(name),
            kind.dir
        ),
        Dir::Node => format!(
            "no machine {name} in felixd's {} cache: a machine's entry goes away when it stops \
             renewing it",
            names::NODES
        ),
    }
}

/// Every VM `vm-placement` keeps a record of, if `dir` holds its VMs, and
/// where they were read from, after a listing's own sources. A record that
/// can't be read is said there and lists nothing: the view's VMs are listed
/// all the same.
async fn placed_all<C: Log>(control: &C, dir: Dir) -> (BTreeMap<String, placed::Found>, String) {
    if !placed_by_vm_placement(dir) {
        return Default::default();
    }
    let stream = ninelives_reader::volumes::stream();
    let namespace = ninelives_reader::volumes::NAMESPACE;
    match placed::Placed::read(control).await {
        Ok(read) => {
            let mut from = format!(
                ", and vm-placement's {}* records on {stream} in {namespace}, offsets {} to {}",
                placed::PREFIX,
                read.from,
                read.next
            );
            if !read.whole {
                let _ = write!(
                    from,
                    " (what is below {} is not read, so a VM placed there and on no list is \
                     not shown)",
                    read.from
                );
            }
            (read.vms, from)
        }
        Err(e) => (
            Default::default(),
            format!(
                "; vm-placement's records on {stream} in {namespace} were not read ({:#}), so a \
                 VM on no machine's list yet is not shown",
                said(e)
            ),
        ),
    }
}

/// `fx ls` on a computed path. `control` reads the kind's control
/// namespace ([`Path::control`]); `log` the namespace connected to.
pub(crate) async fn ls<L: Log + Caches, C: Log + Caches>(
    log: &L,
    control: &C,
    path: &Path,
) -> Result<Listing, String> {
    let top = path.dir.top();
    let Some(name) = &path.name else {
        return list_dir(log, control, path).await;
    };
    let mut heading = format!("computed: {} {name}", path.dir.what());
    let mut placed_from = String::new();
    let there = match path.dir {
        Dir::Kind(kind) => match resources::one(control, log, kind, name).await {
            Ok(Some(r)) => {
                // Best read: the VM is there whether or not its record reads.
                if let Ok(Some(found)) = placed_of(control, path.dir, name).await {
                    heading.push_str(&refuses(&found));
                }
                (r.observed.is_some(), true)
            }
            Ok(None) => match placed_of(control, path.dir, name).await? {
                Some(found) => {
                    let _ = write!(heading, ", {}", placed_says(&found));
                    placed_from = format!(
                        ", and vm-placement's {} output {} at {}@{}",
                        ninelives_reader::volumes::OUTPUT,
                        placed::key(name),
                        ninelives_reader::volumes::stream(),
                        found.at
                    );
                    (false, false)
                }
                None => return Err(missing(path.dir, name)),
            },
            Err(e) => return Err(read_error("views and observed", e)),
        },
        Dir::Node => match log.cache_get(names::NODES, name).await {
            Ok(Some(_)) => (true, false),
            Ok(None) => return Err(missing(path.dir, name)),
            Err(e) => return Err(read_error(names::NODES, e)),
        },
    };
    let mut items = files(path.dir, name, there);
    let directory = path.file.is_none();
    if let Some(file) = path.file {
        items.retain(|i| matches!(i, Item::File { file: f, .. } if *f == file));
    }
    Ok(Listing {
        path: if directory {
            path.resource_dir(name)
        } else {
            path.text.clone()
        },
        directory,
        heading,
        items,
        from: match path.dir {
            Dir::Kind(kind) => format!(
                "/{top}: computed from {}'s view {DESIRED_OUTPUT} in the {} cache in {} and the \
                 {} cache here{placed_from}",
                kind.desired_by,
                names::VIEWS,
                kind.control,
                names::OBSERVED
            ),
            Dir::Node => format!("/{top}: computed from the nodes cache"),
        },
    })
}

async fn list_dir<L: Caches, C: Log + Caches>(
    log: &L,
    control: &C,
    path: &Path,
) -> Result<Listing, String> {
    let top = path.dir.top();
    let (items, unnamed, heading, from) = match path.dir {
        Dir::Kind(kind) => {
            let listed = resources::list(control, log, kind)
                .await
                .map_err(|e| read_error("views and observed", e))?;
            let (placed, placed_from) = placed_all(control, path.dir).await;
            let mut by_name: BTreeMap<&str, Item> = listed
                .resources
                .iter()
                .map(|(name, r)| {
                    let refused = placed.get(name).map(refuses).unwrap_or_default();
                    let item = Item::Resource {
                        name: name.clone(),
                        says: says(r) + &refused,
                    };
                    (name.as_str(), item)
                })
                .collect();
            let listed_count = by_name.len();
            for (name, found) in &placed {
                by_name.entry(name).or_insert_with(|| Item::Described {
                    name: name.clone(),
                    says: placed_says(found),
                    record: placed_record(found),
                });
            }
            let waiting = by_name.len().saturating_sub(listed_count);
            let items: Vec<Item> = by_name.into_values().collect();
            let heading = format!("computed: {}'s {}s", kind.plugin, kind.noun);
            let from = format!(
                "{top}: {listed_count} from {} keys {}* in {}, each with its {} entry \
                 here{placed_from}",
                names::VIEWS,
                kind.view_key(""),
                kind.control,
                names::OBSERVED
            );
            let from = match waiting {
                0 => from,
                n => format!(
                    "{from}; {n} more placed by vm-placement and not on a machine's list yet, \
                     from its records"
                ),
            };
            (items, listed.unnamed, heading, from)
        }
        Dir::Node => {
            let nodes = cluster::machines(log)
                .await
                .map_err(|e| read_error("nodes, drains and leases", e))?;
            let mut unnamed: usize = 0;
            let mut items = Vec::new();
            for (id, node) in &nodes {
                if segment(Dir::Node, id) {
                    items.push(Item::Resource {
                        name: id.clone(),
                        says: node_says(node),
                    });
                } else {
                    unnamed = unnamed.saturating_add(1);
                }
            }
            let from = format!(
                "{top}: {} from felixd's {} cache, as mission control lists machines; a machine \
                 that stopped renewing its entry is not listed",
                items.len(),
                names::NODES
            );
            (
                items,
                unnamed,
                "computed: felixd's machines".to_owned(),
                from,
            )
        }
    };
    let from = if unnamed > 0 {
        format!("{from}; {unnamed} more whose names are no path segment, left out")
    } else {
        from
    };
    Ok(Listing {
        path: format!("/{top}/"),
        directory: true,
        heading,
        items,
        from,
    })
}

pub(crate) fn read_error(what: &str, error: ReadError) -> String {
    format!("read the {what} cache: {:#}", said(error))
}

/// The listing as text, every byte from the log escaped (I2).
pub(crate) fn text(listing: &Listing) -> String {
    let mut out = String::new();
    if listing.directory {
        let _ = writeln!(out, "{}  {}", listing.path, listing.heading);
    }
    for item in &listing.items {
        let line = match item {
            Item::Resource { name, says } | Item::Described { name, says, .. } => {
                format!("{}/  {says}", escape(name.as_bytes()))
            }
            Item::File { file, points } if listing.directory => {
                format!("{}  {}", file.word(), points.text())
            }
            Item::File { points, .. } => format!("{}  {}", listing.path, points.text()),
            Item::Entry { name, says } if listing.directory => {
                format!("{}  {says}", escape(name.as_bytes()))
            }
            Item::Entry { says, .. } => format!("{}  {says}", listing.path),
            Item::Link { name, to } if listing.directory => {
                format!("{}  -> {}", escape(name.as_bytes()), escape(to.as_bytes()))
            }
            Item::Link { to, .. } => format!("{}  -> {}", listing.path, escape(to.as_bytes())),
        };
        let _ = writeln!(out, "{line}");
    }
    let _ = writeln!(out, "{}", listing.from);
    out
}

/// The listing as one JSON object, in the shape of `fx ls`'s: `path`,
/// `directory` and `entries`, each with `name`, `path` and `kind`.
pub(crate) fn json(listing: &Listing) -> String {
    let child = |name: &str| {
        if listing.directory {
            format!("{}{name}", listing.path)
        } else {
            listing.path.clone()
        }
    };
    let entries: Vec<Value> = listing
        .items
        .iter()
        .map(|item| match item {
            Item::Resource { name, says } => json!({
                "name": name,
                "path": child(&format!("{name}/")),
                "kind": "resource",
                "says": says,
            }),
            Item::Described { name, says, record } => json!({
                "name": name,
                "path": child(&format!("{name}/")),
                "kind": "resource",
                "says": says,
                "record": record,
            }),
            Item::File { file, points } => json!({
                "name": file.word(),
                "path": child(file.word()),
                "kind": "computed",
                "points": points.json(),
            }),
            Item::Entry { name, says } => json!({
                "name": name,
                "path": child(name),
                "kind": "entry",
                "says": says,
            }),
            Item::Link { name, to } => json!({
                "name": name,
                "path": child(name),
                "kind": "link",
                "to": to,
            }),
        })
        .collect();
    escaped(json!({
        "path": listing.path,
        "directory": listing.directory,
        "computed": listing.heading,
        "from": listing.from,
        "entries": entries,
        "complete": true,
    }))
    .to_string()
}

/// `fx cat` on a computed path: a `state` or `spec` entry's value, or the
/// last `last` records of a `log` about the resource. A `spec` is read in
/// `control`, everything else in `log`.
pub(crate) async fn cat<L: Log, C: Log>(
    log: &L,
    control: &C,
    path: &Path,
    last: u64,
) -> Result<Catted, String> {
    if let (Some(name), None) = (&path.name, path.file)
        && let Some(found) = placed_of(control, path.dir, name).await?
    {
        return placed_record_shown(control, path, name, &found).await;
    }
    let (Some(name), Some(file)) = (&path.name, path.file) else {
        let dir = path
            .name
            .as_deref()
            .map_or_else(|| format!("/{}/", path.dir.top()), |n| path.resource_dir(n));
        return Err(format!(
            "{dir} is a directory; fx ls lists it, and fx cat shows {} under a resource",
            words(path.dir.files())
        ));
    };
    let (spec, there) = match path.dir {
        Dir::Kind(kind) => match resources::one(control, log, kind, name).await {
            Ok(Some(r)) => {
                let there = (r.observed.is_some(), true);
                (Some((r.desired, r.at)), there)
            }
            Ok(None) => match placed_of(control, path.dir, name).await? {
                // Placed, and not on its machine's list: no driver has its
                // entry, so it has no spec or state, and its record says why.
                Some(found) if file != File::Log => {
                    return Err(format!(
                        "{} {name} has no {} yet: {}; fx cat {} shows vm-placement's record of it",
                        path.dir.what(),
                        file.word(),
                        placed_says(&found),
                        path.resource_dir(name).trim_end_matches('/')
                    ));
                }
                Some(_) => (None, (false, false)),
                None => return Err(missing(path.dir, name)),
            },
            Err(e) => return Err(read_error("views and observed", e)),
        },
        Dir::Node => (None, (true, false)),
    };
    let points = files(path.dir, name, there)
        .into_iter()
        .find_map(|i| match i {
            Item::File { file: f, points } if f == file => Some(points),
            _ => None,
        })
        .ok_or_else(|| format!("/{}/{name}/ has no {}", path.dir.top(), file.word()))?;
    let mut through = Through::Computed {
        points: points.about(),
    };
    let shown = match (&points, path.dir) {
        (Points::Cache { cache, key, .. }, Dir::Kind(kind)) if file == File::Spec => {
            let (value, at) = spec.unwrap_or_default();
            let stream = kind.outputs();
            if value.is_empty() {
                return Err(too_large(&stream, at));
            }
            through = Through::Computed {
                points: format!("{}, folded from {}@{at}", points.about(), stream),
            };
            cat::Shown::Value {
                cache: (*cache).to_owned(),
                key: key.clone(),
                value: Bytes::of(&value),
            }
        }
        (Points::Cache { cache, key, .. }, _) => match log.cache_get(cache, key).await {
            Ok(Some(value)) => cat::Shown::Value {
                cache: (*cache).to_owned(),
                key: key.clone(),
                value: Bytes::of(&value),
            },
            Ok(None) if path.dir == Dir::Node => return Err(missing(path.dir, name)),
            Ok(None) => {
                return Err(format!(
                    "{} {name} has no {} yet: no driver has reported it",
                    path.dir.what(),
                    file.word()
                ));
            }
            Err(e) => return Err(read_error(cache, e)),
        },
        // Only `/app` and `/lib` point at one record, and they are read in
        // their own modules.
        (Points::Record { .. }, _) => {
            return Err(format!("{} is one record; fx why shows it", path.text));
        }
        (Points::Stream { stream: None, .. }, _) => {
            return Err(format!("{} {name} has no log", path.dir.what()));
        }
        (
            Points::Stream {
                stream: Some(stream),
                ..
            },
            Dir::Kind(kind),
        ) => {
            let key = kind.key(name);
            let stream = StreamRef::named(stream);
            matching(control, stream, last, |rec| event_about(&rec.payload, &key)).await?
        }
        (Points::Stream { .. }, Dir::Node) => {
            let stream = parse_path("/sys/facts").map_err(|e| e.to_string())?;
            if log
                .cache_get(names::NODES, name)
                .await
                .ok()
                .flatten()
                .is_none()
            {
                return Err(missing(path.dir, name));
            }
            matching(log, stream, last, |rec| fact_of(&rec.payload, name)).await?
        }
    };
    Ok(Catted {
        path: path.text.clone(),
        through,
        shown,
    })
}

/// `fx cat /vm/<name>`: `vm-placement`'s latest record of the VM, the one
/// output record, as `fx cat /vol/<name>` shows a volume's.
async fn placed_record_shown<C: Log>(
    control: &C,
    path: &Path,
    name: &str,
    found: &placed::Found,
) -> Result<Catted, String> {
    let says = match &found.vm {
        Ok(vm) if vm.refused.is_none() => format!(
            "on {}, of {}, made by decision {}; its machine refuses nothing for it now",
            escape(vm.host.as_bytes()),
            escape(vm.owner.as_bytes()),
            vm.made
        ),
        Ok(vm) => format!(
            "on {}, of {}, made by decision {}; its machine refuses: {}",
            escape(vm.host.as_bytes()),
            escape(vm.owner.as_bytes()),
            vm.made,
            escape(vm.refused.as_deref().unwrap_or_default().as_bytes())
        ),
        Err(why) => format!("unreadable: {}", escape(why.as_bytes())),
    };
    let points = format!(
        "vm-placement's {} output {} in {}, {}@{}: {says}",
        ninelives_reader::volumes::OUTPUT,
        placed::key(name),
        ninelives_reader::volumes::NAMESPACE,
        escape(ninelives_reader::volumes::stream().as_bytes()),
        found.at
    );
    volumes::one_record(control, &path.text, found.at, points).await
}

/// Why a spec can't be shown: its controller's output was too large for the
/// `views` cache, so the view names its record, and Felix no longer holds
/// that record.
fn too_large(stream: &str, at: u64) -> String {
    format!(
        "its spec was too large for the {} cache, so it is read from its record, {}@{at}, \
         which Felix no longer holds; fx at <time> on the path shows the last one held",
        names::VIEWS,
        escape(stream.as_bytes())
    )
}

/// Whether a record on `sys.facts` is a fact of node `id`.
fn fact_of(payload: &[u8], id: &str) -> bool {
    NodeFact::decode(payload).is_ok_and(|fact| fact.node == id)
}

/// The last `last` records of `stream` that `about` picks, among its last
/// [`LOG_SCAN`] records or those Felix still holds.
async fn matching<L: Log>(
    log: &L,
    stream: StreamRef,
    last: u64,
    about: impl Fn(&Rec) -> bool,
) -> Result<cat::Shown, String> {
    let tail = match log.tail(&stream).await {
        Ok(tail) => tail,
        Err(ReadError::NoStream | ReadError::Unassigned) => {
            return Err(format!(
                "Felix knows no stream {}: nothing has been written to it yet, or no broker \
                 serves it",
                escape(stream.name.as_bytes())
            ));
        }
        Err(e) => return Err(format!("{:#}", failed(&stream, e))),
    };
    let floor = tail.saturating_sub(LOG_SCAN);
    let wanted = usize::try_from(last).unwrap_or(usize::MAX);
    let mut hi = tail;
    let mut found: Vec<Rec> = Vec::new();
    let mut from = hi;
    while hi > floor && found.len() < wanted {
        let lo = hi.saturating_sub(PAGE).max(floor);
        let (records, trimmed) = held(log, &stream, lo, hi)
            .await
            .map_err(|e| format!("{e:#}"))?;
        from = trimmed.unwrap_or(lo);
        for rec in records.into_iter().rev() {
            if found.len() < wanted && about(&rec) {
                found.push(rec);
            }
        }
        if trimmed.is_some() {
            break;
        }
        hi = lo;
    }
    found.reverse();
    let records = found
        .into_iter()
        .map(|rec| Line {
            offset: rec.offset,
            meta: Meta {
                timestamp_micros: rec.timestamp_micros,
                publisher: rec.publisher.as_deref().map(|p| Bytes::of(p.as_bytes())),
            },
            what: What::Payload(Bytes::of(&rec.payload)),
        })
        .collect();
    Ok(cat::Shown::Records {
        stream,
        workload: None,
        from,
        tail,
        records,
    })
}

/// The records at `lo..hi`; when Felix has trimmed below `hi`, those it
/// still holds and where they start.
async fn held<L: Log>(
    log: &L,
    stream: &StreamRef,
    lo: u64,
    hi: u64,
) -> Result<(Vec<Rec>, Option<u64>)> {
    match walk::read(log, stream, lo, hi).await {
        Ok(records) => Ok((records, None)),
        Err(ReadError::Trimmed { oldest }) if oldest > lo => {
            if oldest >= hi {
                return Ok((Vec::new(), Some(oldest)));
            }
            let records = walk::read(log, stream, oldest, hi)
                .await
                .map_err(|e| failed(stream, e))?;
            Ok((records, Some(oldest)))
        }
        Err(e) => Err(failed(stream, e)),
    }
}

/// The record that set what a path shows, as of a point on the stream it is
/// read from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Then {
    pub(crate) path: String,
    /// The stream read, and the offset reading stopped below.
    pub(crate) stream: StreamRef,
    pub(crate) end: u64,
    /// The namespace `stream` is in, when it is not the one connected to.
    pub(crate) namespace: Option<&'static str>,
    /// What `stream` says it is, in a few words.
    pub(crate) what: String,
    pub(crate) found: Found,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Found {
    /// The record, and what it holds.
    Record {
        offset: u64,
        meta: Meta,
        /// The step and epoch of a workload's output.
        step: Option<(u64, u64)>,
        payload: Bytes,
        /// An empty desired output: the resource was deleted there.
        deleted: bool,
    },
    /// No such record from offset 0: it did not exist yet.
    Never,
}

/// Where `fx at` and `fx why` read a path's history from, or why they can't.
enum Source {
    /// A resource's spec: its controller's `desired` outputs keyed by it.
    Desired { kind: &'static Kind, key: String },
    /// A machine's facts on `sys.facts`.
    Facts { id: String },
}

fn source(path: &Path, command: &str) -> Result<Source, String> {
    let top = path.dir.top();
    let Some(name) = &path.name else {
        return Err(format!(
            "/{top}/ is a directory; fx {command} takes one {}, such as /{top}/<name>",
            path.dir.what()
        ));
    };
    match (path.dir, path.file) {
        (Dir::Kind(kind), None | Some(File::Spec)) => Ok(Source::Desired {
            kind,
            key: kind.key(name),
        }),
        (Dir::Kind(kind), Some(File::State)) => Err(format!(
            "/{top}/{name}/state is what {}'s driver last saw, kept in the {} cache, which keeps \
             no history and is written by a driver, not replayed; its events are on its drivers' \
             stream: fx cat /{top}/{name}/log. What is on the log is its spec: fx {command} \
             /{top}/{name}/spec",
            kind.plugin,
            names::OBSERVED
        )),
        (Dir::Kind(_), Some(File::Log)) => Err(format!(
            "/{top}/{name}/log is a stream; fx cat /{top}/{name}/log shows its records, and \
             fx why /stream/<its stream>@<offset> one of them"
        )),
        (Dir::Node, None | Some(File::Log)) if command == "at" => {
            Ok(Source::Facts { id: name.clone() })
        }
        (Dir::Node, Some(File::State)) => Err(format!(
            "/{top}/{name}/state is felixd's {} cache, which keeps no history and expires; \
             what the log holds of a machine is its facts: fx at <time> /{top}/{name}/log",
            names::NODES
        )),
        (Dir::Node, _) => Err(format!(
            "a machine's records are written by the machine itself, not by a workload, so there \
             is no step to walk back through; fx cat /{top}/{name}/log shows its facts"
        )),
    }
}

/// `fx at <position> <path>`: the record that set what `path` shows, as of
/// `target` on the stream it is read from: a resource's spec on its
/// controller's output stream, in `control`; a machine's latest fact on
/// `sys.facts`, in `log`.
pub(crate) async fn at<L: Log, C: Log>(
    log: &L,
    control: &C,
    path: &Path,
    target: Target,
) -> Result<Then> {
    match source(path, "at").map_err(|e| anyhow!(e))? {
        source @ Source::Desired { kind, .. } => {
            let mut then = at_in(control, path, source, target).await?;
            then.namespace = Some(kind.control);
            Ok(then)
        }
        source @ Source::Facts { .. } => at_in(log, path, source, target).await,
    }
}

async fn at_in<L: Log>(log: &L, path: &Path, source: Source, target: Target) -> Result<Then> {
    let (stream, what, pick): (StreamRef, String, Box<Pick<'static>>) = match source {
        Source::Desired { kind, key } => (
            StreamRef::named(&names::output_stream(kind.desired_by)),
            format!(
                "{}'s {DESIRED_OUTPUT} outputs for {key}, in {}",
                kind.desired_by, kind.control
            ),
            Box::new(move |rec: &Rec| desired_output(&rec.payload, &key)),
        ),
        Source::Facts { id } => (
            parse_path("/sys/facts").map_err(|e| anyhow!("{e}"))?,
            format!("the facts of node {id}"),
            Box::new(move |rec: &Rec| {
                fact_of(&rec.payload, &id).then(|| Picked {
                    step: None,
                    payload: rec.payload.clone(),
                })
            }),
        ),
    };
    let tail = replay::tail(log, &stream).await?;
    let end = replay::end_of(log, &stream, target, tail).await?;
    let found = last_picked(log, &stream, end, &pick).await?;
    Ok(Then {
        path: path.text.clone(),
        stream,
        end,
        namespace: None,
        what,
        found,
    })
}

/// Picks the record that set what a path shows, if a record is one.
type Pick<'a> = dyn Fn(&Rec) -> Option<Picked> + 'a;

/// What a picked record holds.
struct Picked {
    step: Option<(u64, u64)>,
    payload: Vec<u8>,
}

/// The `desired` output keyed `key` in an output record, if it is one.
fn desired_output(payload: &[u8], key: &str) -> Option<Picked> {
    keyed_output(payload, DESIRED_OUTPUT, key)
}

/// The output named `name` and keyed `key` in an output record, if it is one.
fn keyed_output(payload: &[u8], name: &str, key: &str) -> Option<Picked> {
    let record = output::decode(payload).ok()?;
    let epoch = record.epoch();
    let OutRecord::Output(written, addressed) = record else {
        return None;
    };
    (addressed.name == name && addressed.key == Some(key.as_bytes())).then(|| Picked {
        step: Some((written.header.input_offset, epoch)),
        payload: addressed.payload.to_vec(),
    })
}

/// The last record below `end` that `pick` picks, reading back at most
/// [`AT_SCAN`] records.
async fn last_picked<L: Log>(
    log: &L,
    stream: &StreamRef,
    end: u64,
    pick: &Pick<'_>,
) -> Result<Found> {
    let floor = end.saturating_sub(AT_SCAN);
    let mut hi = end;
    while hi > floor {
        let lo = hi.saturating_sub(PAGE).max(floor);
        let (records, trimmed) = held(log, stream, lo, hi).await?;
        for rec in records.iter().rev() {
            if let Some(picked) = pick(rec) {
                return Ok(Found::Record {
                    offset: rec.offset,
                    meta: Meta {
                        timestamp_micros: rec.timestamp_micros,
                        publisher: rec.publisher.as_deref().map(|p| Bytes::of(p.as_bytes())),
                    },
                    step: picked.step,
                    deleted: picked.payload.is_empty() && picked.step.is_some(),
                    payload: Bytes::of(&picked.payload),
                });
            }
        }
        if let Some(oldest) = trimmed {
            bail!(
                "{} no longer holds records below offset {oldest}, and none from there to {end} \
                 is one; what was before is trimmed",
                stream.name
            );
        }
        hi = lo;
    }
    if floor > 0 {
        bail!(
            "none of the {AT_SCAN} records of {} below {end} is one; fx reads back no further",
            stream.name
        );
    }
    Ok(Found::Never)
}

/// What `fx at` found, as text.
pub(crate) fn at_text(then: &Then) -> String {
    let mut out = String::new();
    let stream = escape(then.stream.name.as_bytes());
    let _ = writeln!(
        out,
        "{}  as of {stream} below offset {}  (computed: {})",
        escape(then.path.as_bytes()),
        then.end,
        escape(then.what.as_bytes())
    );
    match &then.found {
        Found::Never => {
            let _ = writeln!(
                out,
                "none: {stream} holds no such record below {}, so it did not exist yet",
                then.end
            );
        }
        Found::Record {
            offset,
            meta,
            step,
            payload,
            deleted,
        } => {
            let by = step.map_or_else(String::new, |(step, epoch)| {
                format!(" (step {step}, epoch {epoch})")
            });
            if *deleted {
                let _ = writeln!(out, "deleted at {stream}@{offset}{by}");
            } else {
                let _ = writeln!(
                    out,
                    "set at {stream}@{offset}{by}, {} bytes: {}",
                    payload.len,
                    preview(payload, TEXT_BYTES)
                );
            }
            let _ = writeln!(out, "  {}", appended(meta));
            let path = At {
                stream: then.stream.clone(),
                offset: *offset,
            }
            .path();
            let settings = then
                .namespace
                .map_or_else(String::new, |ns| format!(" --namespace {ns}"));
            let _ = writeln!(out, "fx why {path}{settings} says where it came from");
        }
    }
    out
}

/// What `fx at` found, as one JSON object.
pub(crate) fn at_json(then: &Then) -> String {
    let found = match &then.found {
        Found::Never => Value::Null,
        Found::Record {
            offset,
            meta,
            step,
            payload,
            deleted,
        } => json!({
            "offset": offset,
            "appended": time(meta.timestamp_micros),
            "timestamp_micros": meta.timestamp_micros,
            "publisher": meta.publisher.as_ref().map(|p| escape(&p.kept)),
            "step": step.map(|(s, _)| s),
            "epoch": step.map(|(_, e)| e),
            "deleted": deleted,
            "value": bytes_json(payload),
        }),
    };
    json!({
        "path": escape(then.path.as_bytes()),
        "stream": escape(then.stream.name.as_bytes()),
        "namespace": then.namespace,
        "end": then.end,
        "what": escape(then.what.as_bytes()),
        "found": found,
        "complete": true,
    })
    .to_string()
}

/// `fx why <path>` on a computed path: the record that set a resource's
/// spec now, to walk back from: the output its view entry was folded from.
/// A path with `@<offset>` is refused, since a computed path names the
/// latest entry. The record is on a stream of the control namespace, so the
/// walk from it reads `control` too.
pub(crate) async fn why_from<L: Log, C: Log>(
    log: &L,
    control: &C,
    path: &Path,
) -> Result<(String, At), String> {
    let Source::Desired { kind, .. } = source(path, "why")? else {
        return Err("fx why walks back from a workload's record".to_owned());
    };
    let name = path.name.as_deref().unwrap_or_default();
    let resource = match resources::one(control, log, kind, name).await {
        Ok(Some(r)) => r,
        Ok(None) => return Err(missing(path.dir, name)),
        Err(e) => return Err(read_error("views and observed", e)),
    };
    let at = At {
        stream: StreamRef::named(&kind.outputs()),
        offset: resource.at,
    };
    let lead = format!(
        "{}  its spec, {} key {} in {}, was last written by {}: {}",
        escape(path.text.as_bytes()),
        names::VIEWS,
        escape(kind.view_key(name).as_bytes()),
        kind.control,
        kind.desired_by,
        at.path()
    );
    Ok((lead, at))
}

#[cfg(test)]
mod tests;
