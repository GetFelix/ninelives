//! A manifest, read and checked.
//!
//! It is walked key by key. A key nobody took is a problem, so a field this
//! build does not know is never passed over, and every problem is reported,
//! not only the first.

use std::collections::{BTreeMap, BTreeSet};

use toml::{Table, Value};

use crate::Problem;
use crate::entry::{
    Alert, Audience, CLIENT, Cell, Chart, Column, ContainerProgram, ContainerSpec, Entry, Example,
    ExampleStep, FORMAT, Figure, GenerateSpec, HealthCheck, Id, Kind, Line, Name, Program,
    ProgramKind, Setting, Show, Source, Table as Rows, Version, VolumeSpec, Watch,
};
use crate::rule::{Healthy, When, limit};
use crate::text::{is_id, line_problem, seconds};

/// The longest manifest, in bytes.
pub const MAX_BYTES: usize = 64 << 10;
/// The most programs an entry has: all of them are in one of admission's
/// decisions (0025).
pub const MAX_PROGRAMS: usize = 32;
/// The felixd record level of a spec that holds names.
pub const NAMES_LEVEL: u32 = 14;
/// The most streams one felixd workload reads.
pub const MAX_READS: usize = 64;
/// The most settings felixd gives one workload.
pub const MAX_SETTINGS: usize = 64;
/// Container-in-VM bounds matching `nl-runner` and `vm-qemu` (app-runner.md).
const MAX_CONTAINERS: usize = 4;
const MAX_VM_DISKS: usize = 8;
const MAX_VOLUME_NAME: usize = 18;
const MAX_DISK_GIB: i64 = 65_536;
const MIN_MEMORY_MIB: u32 = 128;
const MAX_MEMORY_MIB: u32 = 1_048_576;
/// The most figures, columns and alerts a page shows of an entry's own.
pub const MAX_FIGURES: usize = 6;
pub const MAX_COLUMNS: usize = 8;
pub const MAX_ALERTS: usize = 8;
pub const MAX_CHARTS: usize = 2;
pub const MAX_LINES: usize = 4;
/// The most records an example shows, and the longest of them, in characters.
pub const MAX_STEPS: usize = 6;
pub const MAX_RECORD: usize = 400;

/// The entry in `bytes`, or everything wrong with it.
pub fn read(bytes: &[u8]) -> Result<Entry, Vec<Problem>> {
    let whole = |what: String| {
        vec![Problem {
            at: String::new(),
            what,
        }]
    };
    if bytes.len() > MAX_BYTES {
        return Err(whole(format!(
            "the manifest is {} bytes, over {MAX_BYTES}",
            bytes.len()
        )));
    }
    let text =
        std::str::from_utf8(bytes).map_err(|_| whole("the manifest is not UTF-8".to_owned()))?;
    let table: Table = text
        .parse()
        .map_err(|e: toml::de::Error| whole(format!("not TOML: {}", e.message())))?;
    // Another format may mean anything by the same words, so nothing else of
    // it is read.
    match table.get("format") {
        Some(Value::Integer(FORMAT)) => {}
        Some(Value::Integer(other)) => {
            return Err(whole(format!(
                "format {other} is not {FORMAT}, the one this build reads"
            )));
        }
        _ => return Err(whole(format!("format = {FORMAT} is missing"))),
    }
    let mut problems = Vec::new();
    let entry = entry(table, &mut problems);
    match entry {
        Some(entry) if problems.is_empty() => Ok(entry),
        _ => Err(problems),
    }
}

/// The 64 hex digits of `sha256:…`, if that is what `text` is.
pub(crate) fn hash(text: &str) -> Option<&str> {
    text.strip_prefix("sha256:").filter(|hash| {
        hash.len() == 64
            && hash
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// A table being read: what is left of it, and where it is.
struct Reader<'p> {
    left: Table,
    at: String,
    problems: &'p mut Vec<Problem>,
}

impl<'p> Reader<'p> {
    fn new(left: Table, at: &str, problems: &'p mut Vec<Problem>) -> Reader<'p> {
        Reader {
            left,
            at: at.to_owned(),
            problems,
        }
    }

    fn path(&self, key: &str) -> String {
        match (self.at.is_empty(), key.is_empty()) {
            (true, _) => key.to_owned(),
            (false, true) => self.at.clone(),
            (false, false) => format!("{}.{key}", self.at),
        }
    }

    fn problem(&mut self, key: &str, what: impl Into<String>) {
        let at = self.path(key);
        self.problems.push(Problem {
            at,
            what: what.into(),
        });
    }

    /// The text at `key`, if it is there.
    fn maybe(&mut self, key: &str) -> Option<String> {
        match self.left.remove(key)? {
            Value::String(text) => Some(text),
            _ => {
                self.problem(key, "is not text");
                None
            }
        }
    }

    fn text(&mut self, key: &str) -> Option<String> {
        if !self.left.contains_key(key) {
            self.problem(key, "is missing");
            return None;
        }
        self.maybe(key)
    }

    /// One line a person reads.
    fn line(&mut self, key: &str, most: usize) -> Option<String> {
        let text = self.text(key)?;
        self.shown(key, text, most)
    }

    fn maybe_line(&mut self, key: &str, most: usize) -> Option<String> {
        let text = self.maybe(key)?;
        self.shown(key, text, most)
    }

    fn shown(&mut self, key: &str, text: String, most: usize) -> Option<String> {
        if let Some(why) = line_problem(&text, most) {
            self.problem(key, why);
            return None;
        }
        Some(text)
    }

    /// An id of up to `most` characters.
    fn id(&mut self, key: &str, most: usize) -> Option<String> {
        let text = self.text(key)?;
        self.as_id(key, text, most)
    }

    fn maybe_id(&mut self, key: &str, most: usize) -> Option<String> {
        let text = self.maybe(key)?;
        self.as_id(key, text, most)
    }

    fn as_id(&mut self, key: &str, text: String, most: usize) -> Option<String> {
        if !is_id(&text, most) {
            self.problem(
                key,
                format!("{text:?} is not 1 to {most} of a-z, 0-9 and -"),
            );
            return None;
        }
        Some(text)
    }

    fn whole(&mut self, key: &str, from: i64, to: i64) -> Option<i64> {
        match self.left.remove(key) {
            None => {
                self.problem(key, "is missing");
                None
            }
            Some(Value::Integer(n)) if (from..=to).contains(&n) => Some(n),
            Some(_) => {
                self.problem(key, format!("is not a whole number from {from} to {to}"));
                None
            }
        }
    }

    fn maybe_number(&mut self, key: &str) -> Option<f64> {
        let found = match self.left.remove(key)? {
            // Digits, so what a form checks against is what is written here.
            Value::Integer(n) => crate::rule::number(&n.to_string()),
            Value::Float(n) if n.is_finite() => Some(n),
            _ => None,
        };
        if found.is_none() {
            self.problem(key, "is not a number");
        }
        found
    }

    fn yes(&mut self, key: &str) -> bool {
        match self.left.remove(key) {
            None => false,
            Some(Value::Boolean(yes)) => yes,
            Some(_) => {
                self.problem(key, "is not true or false");
                false
            }
        }
    }

    /// The list of text at `key`; an empty one if it is not there.
    fn texts(&mut self, key: &str) -> Vec<String> {
        let list = match self.left.remove(key) {
            None => return Vec::new(),
            Some(Value::Array(list)) => list,
            Some(_) => {
                self.problem(key, "is not a list");
                return Vec::new();
            }
        };
        let mut texts = Vec::new();
        for item in list {
            match item {
                Value::String(text) if !texts.contains(&text) => texts.push(text),
                Value::String(text) => self.problem(key, format!("lists {text:?} twice")),
                _ => self.problem(key, "lists something that is not text"),
            }
        }
        texts
    }

    fn table(&mut self, key: &str) -> Option<Table> {
        match self.left.remove(key)? {
            Value::Table(table) => Some(table),
            _ => {
                self.problem(key, "is not a table");
                None
            }
        }
    }

    /// The tables of `[[key]]`, at most `most`; none if it is not there.
    fn tables(&mut self, key: &str, most: usize) -> Vec<Table> {
        let list = match self.left.remove(key) {
            None => return Vec::new(),
            Some(Value::Array(list)) => list,
            Some(_) => {
                self.problem(key, format!("is not written as [[{key}]]"));
                return Vec::new();
            }
        };
        if list.len() > most {
            self.problem(key, format!("has {}, over {most}", list.len()));
            return Vec::new();
        }
        let mut tables = Vec::new();
        for item in list {
            match item {
                Value::Table(table) => tables.push(table),
                _ => self.problem(key, "holds something that is not a table"),
            }
        }
        tables
    }

    /// Reports what nobody took.
    fn end(mut self) {
        let left: Vec<String> = self.left.keys().cloned().collect();
        for key in left {
            self.problem(&key, "is not a field this build knows");
        }
    }
}

fn entry(table: Table, problems: &mut Vec<Problem>) -> Option<Entry> {
    let mut r = Reader::new(table, "", problems);
    r.left.remove("format");
    let id = id(&mut r);
    let version = version(&mut r);
    let name = r.line("name", 40);
    let summary = r.line("summary", 160);
    let licence = r.line("licence", 60);
    let category = r.maybe_id("category", 32);
    let audience = audience(&mut r);
    let needs_client = r.whole("needs-client", 1, CLIENT);
    let needs = r.table("needs").unwrap_or_default();
    let (level, interfaces) = {
        let mut n = Reader::new(needs, "needs", r.problems);
        let level = n
            .whole("level", 0, i64::from(u32::MAX))
            .and_then(|level| u32::try_from(level).ok());
        let interfaces = n.texts("interfaces");
        for name in &interfaces {
            if !is_interface(name) {
                n.problem(
                    "interfaces",
                    format!("{name:?} is not an interface such as ninelives:vm/driver@1"),
                );
            }
        }
        n.end();
        (level, interfaces)
    };
    let listed = r.tables("program", MAX_PROGRAMS);
    if listed.is_empty() {
        r.problem("program", "is missing: an entry has at least one");
    }
    let count = listed.len();
    let programs: Vec<Program> = listed
        .into_iter()
        .enumerate()
        .filter_map(|(n, table)| program(table, n, r.problems))
        .collect();
    let example = r
        .table("example")
        .and_then(|table| example(table, &programs, r.problems));
    let all_containers = !programs.is_empty() && programs.iter().all(Program::is_container);
    let watch = match r.table("watch") {
        Some(table) => watch(table, &programs, all_containers, r.problems),
        None if all_containers => Some(Watch {
            healthy: Healthy::default(),
            figures: Vec::new(),
            charts: Vec::new(),
            table: None,
            alerts: Vec::new(),
        }),
        None => {
            r.problem("watch", "is missing");
            None
        }
    };
    let newer = example.is_some() || watch.as_ref().is_some_and(newer);
    if newer && needs_client.is_some_and(|client| client < 2) {
        r.problem(
            "needs-client",
            "is at least 2 for an example, a chart or before",
        );
    }
    // Only of programs that read well, or each problem would be told twice.
    if programs.len() == count {
        between(&programs, r.problems);
    }
    if level.is_some_and(|level| level < NAMES_LEVEL) && programs.iter().any(|p| p.by_name) {
        r.problem(
            "needs.level",
            format!("is at least {NAMES_LEVEL} for a program on contract 0.6"),
        );
    }
    r.end();
    Some(Entry {
        id: id?,
        version: version?,
        name: name?,
        summary: summary?,
        licence: licence?,
        category,
        audience,
        needs_client: needs_client?,
        level: level?,
        interfaces,
        programs,
        example,
        watch: watch?,
    })
}

fn id(r: &mut Reader<'_>) -> Option<Id> {
    let text = r.text("id")?;
    let id = text
        .split_once('/')
        .and_then(|(publisher, name)| Id::new(publisher, name));
    if id.is_none() {
        r.problem(
            "id",
            match text.split_once('/') {
                Some(("index", _)) => "index is not a publisher's name".to_owned(),
                _ => format!("{text:?} is not publisher/name, each 1 to 63 of a-z, 0-9 and -"),
            },
        );
    }
    id
}

fn version(r: &mut Reader<'_>) -> Option<Version> {
    let text = r.text("version")?;
    let read = Version::read(&text);
    if read.is_none() {
        r.problem(
            "version",
            format!("{text:?} is not a version such as 1.0.0"),
        );
    }
    read
}

fn audience(r: &mut Reader<'_>) -> Vec<Audience> {
    let texts = r.texts("for");
    let mut audience = Vec::new();
    for text in &texts {
        match text.as_str() {
            "home" => audience.push(Audience::Home),
            "company" => audience.push(Audience::Company),
            _ => r.problem("for", format!("{text:?} is not home or company")),
        }
    }
    if texts.is_empty() {
        r.problem("for", "names nobody: home, company or both");
    }
    audience
}

fn is_interface(text: &str) -> bool {
    let read = || {
        let (path, version) = text.split_once('@')?;
        let (package, interface) = path.split_once('/')?;
        let (publisher, plugin) = package.split_once(':')?;
        let number: u32 = version.parse().ok()?;
        let named = [publisher, plugin, interface].iter().all(|p| is_id(p, 63));
        Some(named && number.to_string() == version)
    };
    read().unwrap_or(false)
}

fn program(table: Table, n: usize, problems: &mut Vec<Problem>) -> Option<Program> {
    let at = match table.get("name").and_then(Value::as_str) {
        Some(name) if is_id(name, 63) => format!("program.{name}"),
        _ => format!("program[{n}]"),
    };
    let before = problems.len();
    let mut r = Reader::new(table, &at, problems);
    let name = r.id("name", 63);
    let kind = match r.text("kind").as_deref() {
        Some("stream") => Some(ProgramKind::Stream),
        Some("container") => Some(ProgramKind::Container),
        Some("system") => {
            r.problem(
                "kind",
                "\"system\" cannot be started yet; only stream or container can",
            );
            None
        }
        Some(other) => {
            r.problem(
                "kind",
                format!("{other:?} is not stream, system or container"),
            );
            None
        }
        None => None,
    };
    let (module, container, by_name, view, names) = match kind {
        Some(ProgramKind::Container) => {
            let container = container_program(&mut r);
            (Some(String::new()), container, false, None, Vec::new())
        }
        _ => {
            let module = r.text("module").and_then(|text| {
                let hash = hash(&text);
                if hash.is_none() {
                    r.problem(
                        "module",
                        "is not sha256: and 64 hex digits; a name or a tag can come to mean something else",
                    );
                }
                hash.map(str::to_owned)
            });
            let by_name = match r.maybe("contract").as_deref() {
                None | Some("0.5") => false,
                Some("0.6") => true,
                Some(other) => {
                    r.problem("contract", format!("{other:?} is not 0.5 or 0.6"));
                    false
                }
            };
            let view = r.maybe_id("view", 64);
            let names = names(&mut r);
            (module, None, by_name, view, names)
        }
    };
    let settings: Vec<Setting> = r
        .tables("setting", MAX_SETTINGS)
        .into_iter()
        .enumerate()
        .filter_map(|(n, table)| setting(table, n, &at, r.problems))
        .collect();
    let mut ids = BTreeSet::new();
    for setting in &settings {
        if !ids.insert(setting.id.as_str()) {
            r.problem("setting", format!("{} is listed twice", setting.id));
        }
    }
    let one_of = one_of(&mut r, &ids);
    let ordered = pairs(&mut r, "ordered", &settings, true);
    let then_needs = pairs(&mut r, "then-needs", &settings, false);
    r.end();
    if problems.len() > before {
        return None;
    }
    let kind = kind?;
    Some(Program {
        name: name?,
        kind,
        module: module?,
        container,
        by_name,
        view,
        names,
        settings,
        one_of,
        ordered,
        then_needs,
    })
}

fn container_program(r: &mut Reader<'_>) -> Option<ContainerProgram> {
    let vcpus = r.whole("vcpus", 1, 64).and_then(|v| u16::try_from(v).ok());
    let memory_mib = r.text("memory").and_then(|text| {
        let mib = parse_memory_mib(&text);
        if mib.is_none() {
            r.problem(
                "memory",
                format!("{text:?} is not a memory size from 128MiB to 1024GiB (such as 2GiB)"),
            );
        }
        mib
    });
    let network = r.maybe_id("network", 63);
    let volumes = container_volumes(r);
    let volume_names: BTreeSet<&str> = volumes.iter().map(|v| v.name.as_str()).collect();
    let listed = r.tables("container", MAX_CONTAINERS);
    if listed.is_empty() {
        r.problem(
            "container",
            "is missing: a container program defines 1 to 4 [[program.container]] entries",
        );
    }
    let mut containers = Vec::new();
    let mut seen_names = BTreeSet::new();
    for (n, table) in listed.into_iter().enumerate() {
        if let Some(spec) = container_spec(table, n, &r.at, &volume_names, r.problems) {
            if !seen_names.insert(spec.name.clone()) {
                r.problem("container", format!("{} is listed twice", spec.name));
            }
            containers.push(spec);
        }
    }
    let disks = 2usize
        .saturating_add(containers.len())
        .saturating_add(volumes.len());
    if disks > MAX_VM_DISKS {
        r.problem(
            "volume",
            format!("runner, description, containers and volumes take {disks} disks, over {MAX_VM_DISKS}"),
        );
    }
    let generate = container_generate(r, &seen_names, !volumes.is_empty());
    Some(ContainerProgram {
        vcpus: vcpus?,
        memory_mib: memory_mib?,
        containers,
        volumes,
        generate,
        network,
    })
}

fn container_volumes(r: &mut Reader<'_>) -> Vec<VolumeSpec> {
    let Some(table) = r.table("volume") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (name, value) in table {
        let at = r.path(&format!("volume.{name}"));
        if !is_id(&name, MAX_VOLUME_NAME) {
            r.problem(
                "volume",
                format!("{name:?} is not 1 to {MAX_VOLUME_NAME} of a-z, 0-9 and -"),
            );
            continue;
        }
        let Value::Table(vol_table) = value else {
            r.problem(&format!("volume.{name}"), "is not a table");
            continue;
        };
        let mut vr = Reader::new(vol_table, &at, r.problems);
        let size_gib = vr.text("size").and_then(|text| {
            let gib = parse_size_gib(&text);
            if gib.is_none() {
                vr.problem(
                    "size",
                    format!("{text:?} is not a volume size from 1GiB to {MAX_DISK_GIB}GiB"),
                );
            }
            gib
        });
        vr.end();
        if let Some(size_gib) = size_gib {
            out.push(VolumeSpec { name, size_gib });
        }
    }
    out
}

fn container_spec(
    table: Table,
    n: usize,
    program_at: &str,
    volumes: &BTreeSet<&str>,
    problems: &mut Vec<Problem>,
) -> Option<ContainerSpec> {
    let at = match table.get("name").and_then(Value::as_str) {
        Some(name) if is_id(name, 63) => format!("{program_at}.container.{name}"),
        _ => format!("{program_at}.container[{n}]"),
    };
    let mut r = Reader::new(table, &at, problems);
    let name = r.id("name", 63);
    let image = r.text("image").and_then(|text| {
        if !is_pinned_image(&text) {
            r.problem(
                "image",
                "must be an OCI image pinned by digest (<registry>/<repo>@sha256:<64 hex>)",
            );
            return None;
        }
        Some(text)
    });
    let (disk_x86_64, disk_aarch64) = match r.table("disk") {
        None => (None, None),
        Some(disk_table) => {
            let mut dr = Reader::new(disk_table, &format!("{at}.disk"), r.problems);
            let x86 = dr.maybe("x86_64").and_then(|s| {
                let h = hash(&s).map(str::to_owned);
                if h.is_none() {
                    dr.problem("x86_64", "is not sha256: and 64 hex digits");
                }
                h
            });
            let arm = dr.maybe("aarch64").and_then(|s| {
                let h = hash(&s).map(str::to_owned);
                if h.is_none() {
                    dr.problem("aarch64", "is not sha256: and 64 hex digits");
                }
                h
            });
            dr.end();
            (x86, arm)
        }
    };
    let args = r.texts("args");
    let user = r.maybe_line("user", 64);
    let dir = r.maybe_line("dir", 256).and_then(|d| {
        if !d.starts_with('/') {
            r.problem("dir", "must be an absolute path starting with /");
            None
        } else {
            Some(d)
        }
    });
    let mut env = BTreeMap::new();
    if let Some(env_table) = r.table("env") {
        for (k, v) in env_table {
            let ok_key = !k.is_empty()
                && k.len() <= 128
                && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
            match v {
                Value::String(val)
                    if ok_key && val.len() <= 4096 && !val.chars().any(char::is_control) =>
                {
                    env.insert(k, val);
                }
                _ => r.problem("env", format!("{k:?} is not a valid environment variable")),
            }
        }
    }
    let mut mounts = BTreeMap::new();
    if let Some(vol_table) = r.table("volumes") {
        for (vol, mount) in vol_table {
            if !volumes.contains(vol.as_str()) {
                r.problem(
                    "volumes",
                    format!("{vol:?} is not a volume of this program"),
                );
                continue;
            }
            match mount {
                Value::String(path) if path.starts_with('/') && path.len() <= 256 => {
                    mounts.insert(vol, path);
                }
                _ => r.problem(
                    "volumes",
                    format!("{vol:?} must mount at an absolute path starting with /"),
                ),
            }
        }
    }
    let check = r.table("check").and_then(|chk_table| {
        let mut cr = Reader::new(chk_table, &format!("{at}.check"), r.problems);
        let http = cr
            .whole("http", 1, 65_535)
            .and_then(|p| u16::try_from(p).ok());
        let path = cr.line("path", 256).and_then(|p| {
            if !p.starts_with('/')
                || !p
                    .bytes()
                    .all(|b| b.is_ascii_graphic() && b != b'?' && b != b'#')
            {
                cr.problem(
                    "path",
                    "must start with / and hold printable ASCII with no space, ? or #",
                );
                None
            } else {
                Some(p)
            }
        });
        let every_s = match cr.left.contains_key("every_s") {
            true => cr
                .whole("every_s", 1, 3600)
                .and_then(|s| u32::try_from(s).ok()),
            false => Some(10),
        };
        cr.end();
        Some(HealthCheck {
            http: http?,
            path: path?,
            every_s: every_s?,
        })
    });
    r.end();
    Some(ContainerSpec {
        name: name?,
        image: image?,
        disk_x86_64,
        disk_aarch64,
        args,
        user,
        dir,
        env,
        volumes: mounts,
        check,
    })
}

fn container_generate(
    r: &mut Reader<'_>,
    containers: &BTreeSet<String>,
    has_volume: bool,
) -> Vec<GenerateSpec> {
    let Some(table) = r.table("generate") else {
        return Vec::new();
    };
    if !table.is_empty() && !has_volume {
        r.problem(
            "generate",
            "requires at least one [program.volume.<name>] to persist generated secrets",
        );
    }
    let mut out = Vec::new();
    for (name, value) in table {
        let at = r.path(&format!("generate.{name}"));
        if !is_id(&name, 63) {
            r.problem(
                "generate",
                format!("{name:?} is not 1 to 63 of a-z, 0-9 and -"),
            );
            continue;
        }
        let Value::Table(gen_table) = value else {
            r.problem(&format!("generate.{name}"), "is not a table");
            continue;
        };
        let mut gr = Reader::new(gen_table, &at, r.problems);
        let bytes = gr
            .whole("bytes", 16, 64)
            .and_then(|b| u32::try_from(b).ok());
        let file = gr.line("file", 256).and_then(|f| {
            if !f.starts_with('/') {
                gr.problem("file", "must be an absolute path starting with /");
                None
            } else {
                Some(f)
            }
        });
        let for_containers = gr.texts("for");
        if for_containers.is_empty() {
            gr.problem("for", "must list at least one container");
        }
        for c in &for_containers {
            if !containers.contains(c) {
                gr.problem("for", format!("{c:?} is not a container of this program"));
            }
        }
        gr.end();
        if let (Some(bytes), Some(file)) = (bytes, file) {
            out.push(GenerateSpec {
                name,
                bytes,
                file,
                for_containers,
            });
        }
    }
    out
}

fn is_pinned_image(text: &str) -> bool {
    let Some((repo, digest)) = text.split_once('@') else {
        return false;
    };
    !repo.is_empty()
        && repo.len() <= 255
        && repo.contains('/')
        && repo
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'/' | b':'))
        && hash(digest).is_some()
}

fn parse_memory_mib(text: &str) -> Option<u32> {
    let (digits, mult) = if let Some(n) = text.strip_suffix("GiB") {
        (n, 1024u32)
    } else if let Some(n) = text.strip_suffix("MiB") {
        (n, 1u32)
    } else if let Some(n) = text.strip_suffix('G') {
        (n, 1024u32)
    } else {
        (text.strip_suffix('M')?, 1u32)
    };
    let n: u32 = digits.parse().ok()?;
    let mib = n.checked_mul(mult)?;
    (MIN_MEMORY_MIB..=MAX_MEMORY_MIB)
        .contains(&mib)
        .then_some(mib)
}

fn parse_size_gib(text: &str) -> Option<u32> {
    let digits = text
        .strip_suffix("GiB")
        .or_else(|| text.strip_suffix('G'))?;
    let gib: u32 = digits.parse().ok()?;
    (1..=u32::try_from(MAX_DISK_GIB).ok()?)
        .contains(&gib)
        .then_some(gib)
}

fn names(r: &mut Reader<'_>) -> Vec<Name> {
    let table = r.table("names").unwrap_or_default();
    if table.is_empty() {
        r.problem("names", "is empty: a stream program reads at least one");
    }
    if table.len() > MAX_READS {
        r.problem("names", format!("has {}, over {MAX_READS}", table.len()));
        return Vec::new();
    }
    let mut names = Vec::new();
    for (name, value) in table {
        let at = r.path(&format!("names.{name}"));
        if !is_id(&name, 63) {
            r.problem(
                "names",
                format!("{name:?} is not 1 to 63 of a-z, 0-9 and -"),
            );
            continue;
        }
        let Value::Table(value) = value else {
            r.problem(&format!("names.{name}"), "is not { read = …, label = … }");
            continue;
        };
        let mut n = Reader::new(value, &at, r.problems);
        let label = n.line("label", 40);
        let read = n.text("read").and_then(|text| {
            let source = match text.strip_prefix("./") {
                Some(program) if is_id(program, 63) => Some(Source::Program(program.to_owned())),
                None if text == "?" => Some(Source::Asked),
                _ => None,
            };
            if source.is_none() {
                n.problem(
                    "read",
                    format!("{text:?} is not ? (asked at the start) or ./program"),
                );
            }
            source
        });
        n.end();
        if let (Some(label), Some(read)) = (label, read) {
            names.push(Name { name, label, read });
        }
    }
    names
}

fn setting(table: Table, n: usize, program: &str, problems: &mut Vec<Problem>) -> Option<Setting> {
    let at = match table.get("id").and_then(Value::as_str) {
        Some(id) if is_id(id, 64) => format!("{program}.setting.{id}"),
        _ => format!("{program}.setting[{n}]"),
    };
    let mut r = Reader::new(table, &at, problems);
    let id = r.id("id", 64);
    let label = r.line("label", 40);
    let help = r.maybe_line("help", 160);
    let required = r.yes("required");
    let default = r.maybe_line("default", 60);
    if required && default.is_some() {
        r.problem("default", "is of no use: the setting is required");
    }
    let kind = kind(&mut r);
    let (least, choices) = match kind {
        Some(Kind::Text) => text_is(&mut r),
        _ => (None, Vec::new()),
    };
    r.end();
    Some(Setting {
        id: id?,
        label: label?,
        help,
        kind: kind?,
        required,
        default,
        least,
        choices,
    })
}

/// What narrows a text: the fewest characters, or a list of all it can be.
fn text_is(r: &mut Reader<'_>) -> (Option<u32>, Vec<String>) {
    let least = match r.left.contains_key("min") {
        true => r.whole("min", 1, 1024).and_then(|n| u32::try_from(n).ok()),
        false => None,
    };
    let listed = match r.left.remove("choices") {
        None => return (least, Vec::new()),
        Some(Value::Array(listed)) => listed,
        Some(_) => Vec::new(),
    };
    let choices: Option<Vec<String>> = listed
        .iter()
        .map(|choice| choice.as_str().filter(|c| line_problem(c, 40).is_none()))
        .map(|choice| choice.map(str::to_owned))
        .collect();
    let choices = choices.unwrap_or_default();
    let all: BTreeSet<&String> = choices.iter().collect();
    if choices.len() < 2 || choices.len() > 32 || all.len() < choices.len() {
        r.problem("choices", "is not 2 to 32 different lines of text");
    }
    if least.is_some() {
        r.problem("min", "is of no use beside choices");
    }
    (least, choices)
}

fn kind(r: &mut Reader<'_>) -> Option<Kind> {
    let kind = r.text("type")?;
    match kind.as_str() {
        "text" => Some(Kind::Text),
        "field" => Some(Kind::Field),
        "fields" => Some(Kind::Fields),
        "pairs" => Some(Kind::Pairs),
        "output" => Some(Kind::Output),
        "json" => Some(Kind::Json),
        "number" => {
            let (min, max) = (r.maybe_number("min"), r.maybe_number("max"));
            if let (Some(min), Some(max)) = (min, max)
                && min > max
            {
                r.problem("min", "is over max");
            }
            Some(Kind::Number {
                min,
                max,
                whole: r.yes("whole"),
            })
        }
        "duration" => {
            let min = r.maybe("min");
            if min.as_deref().is_some_and(|min| seconds(min).is_none()) {
                r.problem("min", "is not a length of time such as 90s, 5m, 2h or 1d");
            }
            Some(Kind::Duration { min })
        }
        _ => {
            r.problem(
                "type",
                format!(
                    "{kind:?} is not text, number, duration, field, fields, pairs, output or json"
                ),
            );
            None
        }
    }
}

fn one_of(r: &mut Reader<'_>, ids: &BTreeSet<&str>) -> Vec<Vec<String>> {
    let sets = match r.left.remove("one-of") {
        None => return Vec::new(),
        Some(Value::Array(sets)) => sets,
        Some(_) => {
            r.problem("one-of", "is not a list of lists of settings");
            return Vec::new();
        }
    };
    let mut read = Vec::new();
    for set in sets {
        let names: Option<Vec<String>> = set.as_array().and_then(|set| {
            set.iter()
                .map(|name| name.as_str().map(str::to_owned))
                .collect()
        });
        let Some(names) = names.filter(|names| names.len() > 1) else {
            r.problem("one-of", "holds something that is not two or more settings");
            continue;
        };
        for name in names.iter().filter(|name| !ids.contains(name.as_str())) {
            r.problem(
                "one-of",
                format!("{name:?} is not a setting of this program"),
            );
        }
        read.push(names);
    }
    read
}

/// Pairs of settings under `key`, each of which may have to hold a number.
fn pairs(
    r: &mut Reader<'_>,
    key: &str,
    settings: &[Setting],
    of_numbers: bool,
) -> Vec<[String; 2]> {
    let pairs = match r.left.remove(key) {
        None => return Vec::new(),
        Some(Value::Array(pairs)) => pairs,
        Some(_) => {
            r.problem(key, "is not a list of pairs of settings");
            return Vec::new();
        }
    };
    let mut read = Vec::new();
    for pair in pairs {
        let names = match pair.as_array().map(Vec::as_slice) {
            Some([Value::String(one), Value::String(other)]) if one != other => {
                [one.clone(), other.clone()]
            }
            _ => {
                r.problem(key, "holds something that is not two settings");
                continue;
            }
        };
        for name in &names {
            let what = match settings.iter().find(|s| s.id == *name).map(|s| &s.kind) {
                Some(Kind::Number { .. }) => continue,
                Some(_) if !of_numbers => continue,
                Some(_) => "is not a number",
                None => "is not a setting of this program",
            };
            r.problem(key, format!("{name:?} {what}"));
        }
        read.push(names);
    }
    read
}

/// What only the programs together show.
fn between(programs: &[Program], problems: &mut Vec<Problem>) {
    let mut seen = BTreeSet::new();
    for program in programs {
        let mut problem = |what: String| {
            problems.push(Problem {
                at: format!("program.{}", program.name),
                what,
            });
        };
        if !seen.insert(program.name.as_str()) {
            problem("is listed twice".to_owned());
        }
        for name in &program.names {
            let Source::Program(from) = &name.read else {
                continue;
            };
            if *from == program.name {
                problem(format!("{} reads the program itself", name.name));
            } else if !programs.iter().any(|p| p.name == *from) {
                problem(format!("{} reads ./{from}, which is not here", name.name));
            }
        }
        let sources: Vec<&Source> = program
            .names
            .iter()
            .map(|name| &name.read)
            .filter(|read| **read != Source::Asked)
            .collect();
        let distinct = sources
            .iter()
            .enumerate()
            .all(|(n, read)| !sources.iter().take(n).any(|earlier| earlier == read));
        if !distinct {
            problem("two names read the same program".to_owned());
        }
    }
}

/// Whether a page uses what clients of `needs-client = 1` can't draw.
fn newer(watch: &Watch) -> bool {
    let columns = watch.table.iter().flat_map(|table| &table.columns);
    !watch.charts.is_empty()
        || watch.figures.iter().any(|figure| figure.before.is_some())
        || columns.into_iter().any(|column| column.before.is_some())
}

fn example(table: Table, programs: &[Program], problems: &mut Vec<Problem>) -> Option<Example> {
    let mut r = Reader::new(table, "example", problems);
    let say = r.line("say", 240);
    // Of the first program, as the records are.
    let program = programs.first();
    let mut set = Vec::new();
    for (id, value) in r.table("set").unwrap_or_default() {
        match value {
            Value::String(value) if line_problem(&value, MAX_RECORD).is_none() => {
                set.push((id, value));
            }
            _ => r.problem("set", format!("{id} is not one line of text")),
        }
    }
    if let Some(program) = program {
        let given = set.iter().cloned().collect();
        for problem in crate::settings::problems(program, &given) {
            r.problem("set", problem.to_string());
        }
    }
    let mut steps = Vec::new();
    for (n, table) in r.tables("step", MAX_STEPS).into_iter().enumerate() {
        let mut s = Reader::new(table, &format!("example.step[{n}]"), r.problems);
        let to = match (s.maybe_id("to", 63), program.map(|p| p.names.as_slice())) {
            (Some(to), Some(names)) if names.iter().any(|name| name.name == to) => Some(to),
            (Some(to), _) => {
                s.problem("to", format!("{to:?} is not a name the program reads"));
                None
            }
            (None, Some([only])) => Some(only.name.clone()),
            (None, _) => {
                s.problem("to", "is missing: the program reads several streams");
                None
            }
        };
        let record = s.line("in", MAX_RECORD);
        let out = s.texts("out");
        for json in record.iter().chain(&out) {
            if let Some(why) = line_problem(json, MAX_RECORD) {
                s.problem("out", why);
            } else if serde_json::from_str::<serde_json::Value>(json).is_err() {
                s.problem("", format!("{json:?} is not JSON"));
            }
        }
        let rejected = s.maybe_line("rejected", 160);
        if rejected.is_some() && !out.is_empty() {
            s.problem(
                "rejected",
                "is of no use beside out: a rejected record writes nothing",
            );
        }
        s.end();
        if let (Some(to), Some(record)) = (to, record) {
            steps.push(ExampleStep {
                to,
                record,
                out,
                rejected,
            });
        }
    }
    if steps.is_empty() {
        r.problem("step", "is missing: an example shows at least one record");
    }
    r.end();
    Some(Example {
        say: say?,
        set,
        steps,
    })
}

fn watch(
    table: Table,
    programs: &[Program],
    container_only: bool,
    problems: &mut Vec<Problem>,
) -> Option<Watch> {
    let mut r = Reader::new(table, "watch", problems);
    let healthy = r.text("healthy").and_then(|text| {
        if container_only && text == "check" {
            return Some(Healthy::default());
        }
        let healthy = Healthy::read(&text);
        if healthy.is_none() {
            r.problem(
                "healthy",
                format!("{text:?} is not a rule such as behind < 100 and last-input < 5m"),
            );
        }
        healthy
    });
    let figures: Vec<Figure> = r
        .tables("figure", MAX_FIGURES)
        .into_iter()
        .enumerate()
        .filter_map(|(n, table)| figure(table, n, programs, r.problems))
        .collect();
    let mut ids = BTreeSet::new();
    for figure in &figures {
        if !ids.insert(figure.id.as_str()) {
            r.problem("figure", format!("{} is listed twice", figure.id));
        }
    }
    let charts = r
        .tables("chart", MAX_CHARTS)
        .into_iter()
        .enumerate()
        .filter_map(|(n, table)| chart(table, n, programs, r.problems))
        .collect();
    let rows = r
        .table("table")
        .and_then(|table| rows(table, programs, r.problems));
    let alerts = r
        .tables("alert", MAX_ALERTS)
        .into_iter()
        .enumerate()
        .filter_map(|(n, table)| alert(table, n, &ids, r.problems))
        .collect();
    r.end();
    Some(Watch {
        healthy: healthy?,
        figures,
        charts,
        table: rows,
        alerts,
    })
}

/// The program whose view something on the page reads: the one it names, or
/// the only one.
fn viewed(r: &mut Reader<'_>, programs: &[Program]) -> Option<String> {
    let named = r.maybe_id("program", 63);
    let program = match (&named, programs) {
        (Some(name), _) => programs.iter().find(|p| p.name == *name),
        (None, [only]) => Some(only),
        (None, []) => return None,
        (None, _) => {
            r.problem("program", "is missing: the entry has several");
            return None;
        }
    };
    match program {
        Some(program) if program.view.is_some() => Some(program.name.clone()),
        Some(program) => {
            r.problem("program", format!("{} keeps no view", program.name));
            None
        }
        None => {
            r.problem(
                "program",
                format!("{} is not here", named.unwrap_or_default()),
            );
            None
        }
    }
}

fn figure(
    table: Table,
    n: usize,
    programs: &[Program],
    problems: &mut Vec<Problem>,
) -> Option<Figure> {
    let at = match table.get("id").and_then(Value::as_str) {
        Some(id) if is_id(id, 63) => format!("watch.figure.{id}"),
        _ => format!("watch.figure[{n}]"),
    };
    let mut r = Reader::new(table, &at, problems);
    let id = r.id("id", 63);
    let label = r.line("label", 40);
    let program = viewed(&mut r, programs);
    let show = r.text("show").and_then(|text| {
        let show = match text.as_str() {
            "count" => Some(Show::Count),
            "sum" => Some(Show::Sum),
            "min" => Some(Show::Min),
            "max" => Some(Show::Max),
            _ => None,
        };
        if show.is_none() {
            r.problem("show", format!("{text:?} is not count, sum, min or max"));
        }
        show
    });
    let of = r.maybe_line("of", 63);
    let is = r.maybe_line("is", 63);
    if of.is_none() && (is.is_some() || show.is_some_and(|show| show != Show::Count)) {
        r.problem("of", "is missing: the field to read");
    }
    let bad = r.maybe("bad").and_then(|text| {
        let bad = limit(&text);
        if bad.is_none() {
            r.problem("bad", format!("{text:?} is not a comparison such as > 0"));
        }
        bad
    });
    let before = before(&mut r);
    r.end();
    Some(Figure {
        id: id?,
        label: label?,
        program: program?,
        show: show?,
        of,
        is,
        before,
        bad,
    })
}

/// What stands before a number: a currency's sign or its letters.
fn before(r: &mut Reader<'_>) -> Option<String> {
    r.maybe_line("before", 4)
}

fn chart(
    table: Table,
    n: usize,
    programs: &[Program],
    problems: &mut Vec<Problem>,
) -> Option<Chart> {
    let mut r = Reader::new(table, &format!("watch.chart[{n}]"), problems);
    let label = r.line("label", 40);
    let program = viewed(&mut r, programs);
    let by = r.line("by", 63);
    let mut lines = Vec::new();
    for (k, table) in r.tables("line", MAX_LINES).into_iter().enumerate() {
        let mut l = Reader::new(table, &format!("watch.chart[{n}].line[{k}]"), r.problems);
        let (field, label) = (l.line("field", 63), l.line("label", 40));
        l.end();
        if let (Some(field), Some(label)) = (field, label) {
            lines.push(Line { field, label });
        }
    }
    if lines.is_empty() {
        r.problem("line", "is missing: a chart has at least one");
    }
    r.end();
    Some(Chart {
        label: label?,
        program: program?,
        by: by?,
        lines,
    })
}

fn rows(table: Table, programs: &[Program], problems: &mut Vec<Problem>) -> Option<Rows> {
    let mut r = Reader::new(table, "watch.table", problems);
    let program = viewed(&mut r, programs);
    let mut columns = Vec::new();
    for (n, table) in r.tables("column", MAX_COLUMNS).into_iter().enumerate() {
        let mut c = Reader::new(table, &format!("watch.table.column[{n}]"), r.problems);
        let field = c.line("field", 63);
        let label = c.line("label", 40);
        let show = c.text("type").and_then(|text| {
            let show = match text.as_str() {
                "text" => Some(Cell::Text),
                "number" => Some(Cell::Number),
                "time" => Some(Cell::Time),
                "state" => Some(Cell::State),
                _ => None,
            };
            if show.is_none() {
                c.problem(
                    "type",
                    format!("{text:?} is not text, number, time or state"),
                );
            }
            show
        });
        let before = before(&mut c);
        if before.is_some() && show.is_some_and(|show| show != Cell::Number) {
            c.problem("before", "stands before a number only");
        }
        c.end();
        if let (Some(field), Some(label), Some(show)) = (field, label, show) {
            columns.push(Column {
                field,
                label,
                show,
                before,
            });
        }
    }
    if columns.is_empty() {
        r.problem("column", "is missing: a table has at least one");
    }
    let first = r.table("first").and_then(|table| {
        let mut f = Reader::new(table, "watch.table.first", r.problems);
        let (field, is) = (f.line("field", 63), f.line("is", 63));
        f.end();
        Some((field?, is?))
    });
    r.end();
    Some(Rows {
        program: program?,
        columns,
        first,
    })
}

fn alert(
    table: Table,
    n: usize,
    figures: &BTreeSet<&str>,
    problems: &mut Vec<Problem>,
) -> Option<Alert> {
    let mut r = Reader::new(table, &format!("watch.alert[{n}]"), problems);
    let when = r.text("when").and_then(|text| {
        let when = When::read(&text);
        match &when {
            None => r.problem(
                "when",
                format!("{text:?} is not a figure compared, such as over > 0"),
            ),
            Some(when) if !figures.contains(when.figure.as_str()) => {
                r.problem(
                    "when",
                    format!("{} is not a figure of this page", when.figure),
                );
            }
            Some(_) => {}
        }
        when
    });
    let lasts = r.maybe("for");
    if lasts.as_deref().is_some_and(|text| seconds(text).is_none()) {
        r.problem("for", "is not a length of time such as 90s, 5m, 2h or 1d");
    }
    let say = r.line("say", 120);
    if let Some(say) = &say {
        let rest = say.replace("{key}", "");
        if rest.contains('{') || rest.contains('}') {
            r.problem("say", "fills in {key} and nothing else");
        }
    }
    r.end();
    Some(Alert {
        when: when?,
        lasts,
        say: say?,
    })
}
