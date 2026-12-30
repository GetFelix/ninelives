//! From an entry and what a person filled in to the request that starts it.
//!
//! The client makes the whole of it: admission has no copy of the library, so
//! it decides exactly the workloads the person was shown (#504). `fx` and
//! Mission control both build it here, so one entry starts the same thing from
//! either.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};

use crate::entry::{Entry, Name, Program, Source};
use crate::request::MAX_APP;
use crate::text::is_id;
use crate::{Problem, links, manifest, settings};

/// The longest id of a workload, and name of an output, that felixd takes.
const MAX_ID: usize = 64;

/// The longest name a stream a person picks may have.
const MAX_STREAM: usize = 256;

/// felixd's bounds for a workload that asks for none of its own, which a spec
/// states and does not leave out.
const FUEL_PER_CALL: u64 = 50_000_000;
const MEMORY_BYTES: u64 = 64 << 20;

/// The felixd record level that brought settings and a workload's own input
/// stream (felixd #459). An older felixd takes a spec with either, and then
/// drops the settings and makes no stream, so no entry can ask for less.
pub const SETTINGS_LEVEL: u32 = 12;

/// Where the records of a stream the entry asks for come from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stream {
    /// One made with the program and empty at first, `wl.<id>.in`.
    New,
    /// One that is there already.
    Named(String),
    /// What program `id` writes under the name `output`
    /// (docs/components/connecting.md).
    Output { id: String, output: String },
}

/// The output that felixd gives a reader when its spec names none.
pub const USUAL_OUTPUT: &str = "out";

/// The felixd record level that brought reading an output of another name. An
/// older felixd drops the name and gives the reader what is called `out`.
pub const OUTPUT_LEVEL: u32 = 21;

impl Stream {
    /// What a person names: a program's output by its path,
    /// `/proc/<id>/<output>` or `/proc/<id>` for its `out`, and a stream by its
    /// name. What is neither stays a name, and [`body`] says what is wrong with it.
    pub fn of(text: &str) -> Stream {
        let path = text.strip_prefix("/proc/");
        let (id, output) = match path.map(|p| p.split_once('/').unwrap_or((p, USUAL_OUTPUT))) {
            Some((id, output)) if is_id(id, MAX_ID) && is_id(output, MAX_ID) => (id, output),
            _ => return Stream::Named(text.to_owned()),
        };
        Stream::Output {
            id: id.to_owned(),
            output: output.to_owned(),
        }
    }

    /// The stream's own name, when program `reader` reads it.
    pub fn name(&self, reader: &str) -> String {
        match self {
            Stream::New => new_stream(reader),
            Stream::Named(stream) => stream.clone(),
            Stream::Output { id, .. } => output(id),
        }
    }

    /// The program that writes it, if one does.
    pub fn writer(&self) -> Option<&str> {
        match self {
            Stream::New => None,
            Stream::Named(stream) => links::writer(stream),
            Stream::Output { id, .. } => Some(id),
        }
    }

    /// As [`Stream::of`] reads it, and as `--in` takes it.
    pub fn shown(&self, reader: &str) -> String {
        match self {
            Stream::Output { id, output } if output == USUAL_OUTPUT => format!("/proc/{id}"),
            Stream::Output { id, output } => format!("/proc/{id}/{output}"),
            stream => stream.name(reader),
        }
    }

    /// The output's name, where the spec has to say it.
    fn unusual(&self) -> Option<&str> {
        match self {
            Stream::Output { output, .. } if output != USUAL_OUTPUT => Some(output),
            _ => None,
        }
    }
}

/// What a person filled in for one program, and what the client looked up.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Given {
    /// By the setting's id. An empty value counts as left out.
    pub settings: BTreeMap<String, String>,
    /// By the program's own name for the stream.
    pub streams: BTreeMap<String, Stream>,
    /// The module's length, from the cluster's `modules` cache. A cluster that
    /// does not have the module cannot start the entry.
    pub module_bytes: u64,
}

/// The id of `program` in the app `app`, which felixd and every list show.
pub fn id(app: &str, program: &str) -> String {
    format!("{app}-{program}")
}

/// The felixd record level it takes to start `entry` with `given`: the entry's
/// own, or more for what was filled in.
pub fn level(entry: &Entry, given: &Given) -> u32 {
    let set = given.settings.values().any(|value| !value.is_empty());
    let new = given.streams.values().any(|s| *s == Stream::New);
    let named = given.streams.values().any(|s| s.unusual().is_some());
    let mut level = entry.level;
    if set || new {
        level = level.max(SETTINGS_LEVEL);
    }
    if named {
        level = level.max(OUTPUT_LEVEL);
    }
    level
}

/// The stream a client writes to when it sends records to a program whose
/// stream is [`Stream::New`].
pub fn new_stream(id: &str) -> String {
    format!("wl.{id}.in")
}

/// The body of the `app/start@1` request that starts `entry` as `app`, or
/// everything that is wrong with what was filled in, by its place in the entry.
/// `app/update@1` takes the same body.
///
/// `manifest` is the sha256 the library's view gives for the entry. `given` is
/// by the program's name, and `copies` is how many machines keep each stream.
pub fn body(
    entry: &Entry,
    manifest: &str,
    app: &str,
    given: &BTreeMap<String, Given>,
    copies: u32,
) -> Result<Value, Vec<Problem>> {
    let mut problems = Vec::new();
    let mut problem = |at: String, what: String| problems.push(Problem { at, what });
    if !is_id(app, MAX_APP) {
        problem(
            "app".to_owned(),
            format!("is 1 to {MAX_APP} of a-z, 0-9 and -"),
        );
    }
    if manifest::hash(&format!("sha256:{manifest}")).is_none() {
        problem("manifest".to_owned(), "is not 64 hex digits".to_owned());
    }
    if copies == 0 {
        problem("copies".to_owned(), "is at least 1".to_owned());
    }
    for name in given.keys() {
        if !entry.programs.iter().any(|program| program.name == *name) {
            problem(
                format!("program.{name}"),
                "is not a program of this entry".to_owned(),
            );
        }
    }
    let nothing = Given::default();
    let mut items = Vec::with_capacity(entry.programs.len());
    for program in &entry.programs {
        let at = format!("program.{}", program.name);
        let id = id(app, &program.name);
        if !is_id(&id, MAX_ID) {
            problem(
                at.clone(),
                format!("would be {id}, and a workload's id has at most 64 characters"),
            );
        }
        let given = given.get(&program.name).unwrap_or(&nothing);
        if !program.is_container() && given.module_bytes == 0 {
            problem(
                format!("{at}.module"),
                "is not in this cluster, so sync the library first".to_owned(),
            );
        }
        for found in settings::problems(program, &given.settings) {
            let place = match found.at.as_str() {
                "" => at.clone(),
                setting => format!("{at}.setting.{setting}"),
            };
            problem(place, found.what);
        }
        if let Some(container) = &program.container {
            for name in given.streams.keys() {
                problem(
                    format!("{at}.names.{name}"),
                    "is not a stream this program asks for".to_owned(),
                );
            }
            let vm_body = vm_create_body(&id, program, container, &given.settings);
            items.push(json!({
                "type": "ninelives:vm/create@1",
                "key": id,
                "body": vm_body,
            }));
            continue;
        }
        let inputs = inputs(app, &id, program, given, |name, what| {
            problem(format!("{at}.names.{name}"), what);
        });
        items.push(json!({"workload": {
            "format": 1,
            "id": id,
            "spec": spec(entry, program, given, &id, &inputs),
            "module_bytes": given.module_bytes,
            "replication_factor": copies,
        }}));
    }
    if !problems.is_empty() {
        return Err(problems);
    }
    Ok(json!({
        "entry": entry.id.to_string(),
        "version": entry.version.to_string(),
        "manifest": format!("sha256:{manifest}"),
        "items": items,
    }))
}

/// Builds the `ninelives:vm/create@1` body for a `kind = "container"` program
/// matching `nl_vm_placement::body::VmAsk`.
fn vm_create_body(
    vm_id: &str,
    program: &Program,
    container: &crate::entry::ContainerProgram,
    given_settings: &BTreeMap<String, String>,
) -> Value {
    let setting = |id: &str| -> Option<&str> {
        given_settings
            .get(id)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                program
                    .settings
                    .iter()
                    .find(|s| s.id == id)
                    .and_then(|s| s.default.as_deref())
            })
    };
    let vcpus = setting("vcpus")
        .and_then(|v| v.parse::<u16>().ok())
        .filter(|&v| (1..=64).contains(&v))
        .unwrap_or(container.vcpus);
    let memory_mib = setting("memory-mib")
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|&m| (128..=1_048_576).contains(&m))
        .unwrap_or(container.memory_mib);

    // Read-only shared runner boot disk (`runner`), read-only flattened container
    // EROFS disks (`c0`..`c3`), plus one persistent volume per `[program.volume.<name>]`.
    let mut disks = Vec::with_capacity(
        container
            .volumes
            .len()
            .saturating_add(container.containers.len())
            .saturating_add(1),
    );
    disks.push(json!({
        "image": "system/nl-runner",
        "serial": "runner",
        "boot": true,
        "read_only": true,
    }));
    for (idx, c) in container.containers.iter().enumerate() {
        disks.push(json!({
            "image": format!("system/app-{}", c.name),
            "serial": format!("c{idx}"),
            "read_only": true,
        }));
    }
    for vol in &container.volumes {
        let override_key = format!("{}-gib", vol.name);
        let size_gib = setting(&override_key)
            .and_then(|v| v.parse::<u32>().ok())
            .filter(|&g| (1..=65_536).contains(&g))
            .unwrap_or(vol.size_gib);
        let mut vol_name = format!("{vm_id}-{}", vol.name);
        if vol_name.len() > MAX_ID {
            vol_name.truncate(MAX_ID);
        }
        disks.push(json!({
            "size_gib": size_gib,
            "name": vol_name,
            "serial": format!("v-{}", vol.name),
        }));
    }

    let network = setting("network").or(container.network.as_deref());
    let nics: Vec<Value> = network
        .filter(|n| is_id(n, 63))
        .map(|n| vec![json!({"network": n})])
        .unwrap_or_default();

    let mut body = json!({
        "vcpus": vcpus,
        "memory_mib": memory_mib,
        "disks": disks,
        "nics": nics,
    });
    if let (Some(app), Some(map)) = (
        app_description(program, given_settings),
        body.as_object_mut(),
    ) {
        map.insert("app".to_owned(), app);
    }
    body
}

/// Canonical `nl-runner` guest description (format 1, `docs/components/app-runner.md`)
/// for a `kind = "container"` program, substituting `${<setting>}` placeholders in
/// container arguments and environment values with user-supplied or default settings.
pub fn app_description(
    program: &Program,
    given_settings: &BTreeMap<String, String>,
) -> Option<Value> {
    let container = program.container.as_ref()?;
    let resolved: BTreeMap<&str, &str> = program
        .settings
        .iter()
        .filter_map(|s| {
            let val = given_settings
                .get(&s.id)
                .map(|v| v.trim())
                .filter(|v| !v.is_empty())
                .or(s.default.as_deref())?;
            Some((s.id.as_str(), val))
        })
        .collect();
    let expand = |template: &str| -> String {
        let mut out = template.to_owned();
        for (k, v) in &resolved {
            let needle = format!("${{{k}}}");
            if out.contains(&needle) {
                out = out.replace(&needle, v);
            }
        }
        out
    };
    let containers: Vec<Value> = container
        .containers
        .iter()
        .enumerate()
        .map(|(idx, c)| {
            let args: Vec<String> = c.args.iter().map(|a| expand(a)).collect();
            let env: BTreeMap<String, String> =
                c.env.iter().map(|(k, v)| (k.clone(), expand(v))).collect();
            let mut obj = Map::new();
            obj.insert("name".to_owned(), json!(c.name));
            obj.insert("disk".to_owned(), json!(format!("c{idx}")));
            obj.insert("args".to_owned(), json!(args));
            obj.insert("env".to_owned(), json!(env));
            if let Some(user) = &c.user {
                obj.insert("user".to_owned(), json!(user));
            }
            if let Some(dir) = &c.dir {
                obj.insert("dir".to_owned(), json!(dir));
            }
            if !c.volumes.is_empty() {
                obj.insert("volumes".to_owned(), json!(c.volumes));
            }
            if let Some(check) = &c.check {
                obj.insert(
                    "check".to_owned(),
                    json!({
                        "http": check.http,
                        "path": check.path,
                        "every_s": check.every_s,
                    }),
                );
            }
            Value::Object(obj)
        })
        .collect();
    let volumes: Vec<&str> = container.volumes.iter().map(|v| v.name.as_str()).collect();
    let generate: Vec<Value> = container
        .generate
        .iter()
        .map(|g| {
            json!({
                "name": g.name,
                "bytes": g.bytes,
                "file": g.file,
                "for": g.for_containers,
            })
        })
        .collect();
    Some(json!({
        "format": 1,
        "containers": containers,
        "volumes": volumes,
        "generate": generate,
        "answers": [],
    }))
}

/// The streams `program` reads, in the order of its names.
fn inputs(
    app: &str,
    id: &str,
    program: &Program,
    given: &Given,
    mut problem: impl FnMut(&str, String),
) -> Vec<String> {
    for name in given.streams.keys() {
        let asked = |n: &Name| n.name == *name && n.read == Source::Asked;
        if !program.names.iter().any(asked) {
            problem(name, "is not a stream this program asks for".to_owned());
        }
    }
    let output = output(id);
    let mut read = BTreeSet::new();
    let mut inputs = Vec::with_capacity(program.names.len());
    for Name {
        name, read: from, ..
    } in &program.names
    {
        let stream = match from {
            Source::Program(other) => self::output(&self::id(app, other)),
            Source::Asked => match given.streams.get(name) {
                None => {
                    problem(name, "is needed".to_owned());
                    continue;
                }
                Some(Stream::New) => new_stream(id),
                Some(stream) => {
                    let stream = stream.name(id);
                    if let Some(why) = stream_problem(&stream, &output) {
                        problem(name, why.to_owned());
                    }
                    stream
                }
            },
        };
        // felixd merges a program's inputs, and one it reads twice has no order.
        if !read.insert(stream.clone()) {
            // Only one can be made with the program, as it is named after it.
            problem(
                name,
                if stream == new_stream(id) {
                    "needs a stream there is: only one can be made with the program".to_owned()
                } else {
                    format!("is {stream}, which another name reads")
                },
            );
        }
        inputs.push(stream);
    }
    inputs
}

fn output(id: &str) -> String {
    format!("wl.{id}.out")
}

/// Why a program whose output is `output` cannot read `stream`.
fn stream_problem(stream: &str, output: &str) -> Option<&'static str> {
    let plain = |b: u8| b.is_ascii_graphic() && !matches!(b, b'*' | b'/' | b'\\');
    if stream.is_empty() || stream.len() > MAX_STREAM || !stream.bytes().all(plain) {
        Some("is not the name of a stream")
    } else if stream.starts_with("sys.") || stream.starts_with("wl.admission.") {
        Some("is one of the system's own streams")
    } else if stream == output {
        Some("is what this program writes, so it would feed itself")
    } else {
        None
    }
}

/// The program's spec, as felixd reads it. What felixd leaves out when it is
/// empty is left out here.
fn spec(entry: &Entry, program: &Program, given: &Given, id: &str, inputs: &[String]) -> Value {
    let mut spec = Map::new();
    let mut set = |key: &str, value: Value| spec.insert(key.to_owned(), value);
    set("module", json!(program.module));
    match inputs {
        [input] => set("input", json!(input)),
        inputs => set("inputs", json!(inputs)),
    };
    if program.by_name {
        // `inputs` is in the order of the names, so each has its stream.
        let read = |(name, input): (&Name, &String)| (name.name.clone(), json!({"read": input}));
        let names: Map<String, Value> = program.names.iter().zip(inputs).map(read).collect();
        set("names", Value::Object(names));
    }
    let outputs: BTreeMap<String, &str> = given
        .streams
        .values()
        .filter_map(|stream| Some((stream.name(id), stream.unusual()?)))
        .collect();
    if !outputs.is_empty() {
        set("reads_output", json!(outputs));
    }
    set("output", json!(output(id)));
    let settings: BTreeMap<&String, &String> = given
        .settings
        .iter()
        .filter(|(_, v)| !v.is_empty())
        .collect();
    if !settings.is_empty() {
        set("settings", json!(settings));
    }
    set("state", json!("running"));
    set(
        "limits",
        json!({"fuel_per_call": FUEL_PER_CALL, "max_memory_bytes": MEMORY_BYTES}),
    );
    // What the run's page finds the entry by. An id's `/` cannot be in a label's
    // value, so it is two.
    set(
        "labels",
        json!({
            "library.publisher": entry.id.publisher,
            "library.entry": entry.id.name,
            "library.version": entry.version.to_string(),
            "library.program": program.name,
        }),
    );
    // A node that reads a lower level leaves the workload, and does not run it
    // without what it doesn't know.
    set("reads", json!(level(entry, given)));
    if let Some(view) = &program.view {
        set("view", json!(view));
    }
    Value::Object(spec)
}
