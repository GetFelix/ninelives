//! Starts an entry of the workload library under a new name.
//!
//! Admission does not read an app's own request yet (#504), so the start of an
//! entry is the one workload in it, as `felixd run` would ask for it. An entry
//! with more programs waits for that: started one by one, it could stop
//! halfway.
//!
//! felixd-core reads past the fields of a newer felixd than the one linked
//! here. So the request is sent, and the accepted spec compared, as JSON.

use std::time::Duration;

use anyhow::{Error, Result, anyhow, bail};
use felixd_core::module::KEYED_READS;
use felixd_core::names;
use felixd_core::spec::WorkloadSpec;
use ninelives_reader::cluster::Caches;
use ninelives_reader::copies::USUAL;
use ninelives_reader::walk::{Live, Log};
use nl_library::entry::Source;
use nl_library::start::{Given, Stream, body, id};
use nl_library::{Entry, Problem};
use serde_json::Value;

use crate::ask::{Accepted, Module, Settled, Stopped, ask};
use crate::ready::{Chunks, Reason, look, never};
use crate::typed::{self, Request as TypedRequest};
use crate::writes::{Intake, Requests};

/// Typed request kind that starts a library app (including container apps).
const APP_START: &str = "ninelives:app/start@1";

/// What to start, as a person filled it in.
#[derive(Clone, Copy, Debug)]
pub struct Start<'a> {
    pub entry: &'a Entry,
    /// The sha256 of the entry's manifest.
    pub manifest: &'a str,
    /// The new app's name, which its workload's id begins with.
    pub app: &'a str,
    /// The settings and streams of the entry's program. `module_bytes` is not
    /// read: the cluster or the module says that.
    pub given: &'a Given,
    /// How many machines keep each of its streams. As many as the cluster has
    /// room for, up to three, when `None`.
    pub copies: Option<u32>,
}

impl Start<'_> {
    /// Everything wrong with what was filled in, by its place in the entry.
    pub fn problems(&self) -> Vec<Problem> {
        self.request(1, false, self.shown_copies())
            .err()
            .unwrap_or_default()
    }

    /// What keeps the entry from starting on any cluster, such as a module
    /// that is not published. [`ready()`](crate::ready()) says these too.
    pub fn never(&self, module: Option<&Module>) -> Vec<Reason> {
        never(self.entry, module)
    }

    /// The spec it asks for, for a caller that can run the module on its
    /// settings and limits before asking.
    pub fn spec(&self) -> Result<WorkloadSpec, Vec<Problem>> {
        let request = self.request(1, false, self.shown_copies())?;
        let spec = request.get("spec").cloned();
        serde_json::from_value(spec.unwrap_or_default()).map_err(|why| {
            let at = "program".to_owned();
            let what = format!("makes a spec felixd does not read: {why}");
            vec![Problem { at, what }]
        })
    }

    /// The copies where it is not known yet what the cluster has room for.
    fn shown_copies(&self) -> u32 {
        self.copies.unwrap_or(USUAL)
    }

    /// The full `ninelives:app/start@1` body for `self`.
    fn app_body(&self, module_bytes: u64, copies: u32) -> Result<Value, Vec<Problem>> {
        // With several programs what was filled in has no one place, and
        // `never` refuses the entry.
        let given = self.entry.programs.first().map(|program| {
            let given = Given {
                module_bytes,
                ..self.given.clone()
            };
            (program.name.clone(), given)
        });
        let given = given.into_iter().collect();
        body(self.entry, self.manifest, self.app, &given, copies)
    }

    /// The request, for a module of `module_bytes` bytes, whose chunks are
    /// under keyed addresses when `keyed`, and `copies` of its streams: what
    /// felixd's admission reads on `sys.intake`.
    fn request(&self, module_bytes: u64, keyed: bool, copies: u32) -> Result<Value, Vec<Problem>> {
        let mut body = self.app_body(module_bytes, copies)?;
        let workload = body.pointer_mut("/items/0/workload").map(Value::take);
        let mut workload = workload.unwrap_or_default();
        // A machine below this level would take the workload and fail on its
        // module, so felixd's own submit asks for it too.
        if keyed && let Some(reads) = workload.pointer_mut("/spec/reads") {
            let level = reads.as_u64().unwrap_or(0).max(u64::from(KEYED_READS));
            *reads = level.into();
        }
        Ok(workload)
    }
}

/// A stream the new workload reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Read {
    /// The program's own name for it.
    pub name: String,
    pub stream: String,
    /// It was made with the workload and is empty. Whoever sends records to
    /// it needs a grant to publish on it, which an operator gives.
    pub new: bool,
}

/// A start that admission answered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Started {
    /// The workload's id.
    pub id: String,
    pub module: String,
    pub module_bytes: u64,
    pub reads: Vec<Read>,
    /// The stream it writes.
    pub output: String,
    /// How many machines keep each of its streams.
    pub copies: u32,
    /// The request's offset on `sys.intake`.
    pub request: u64,
    pub settled: Settled,
    /// What could not be checked before asking.
    pub unchecked: Vec<String>,
}

/// A container app start (`ninelives:app/start@1`) that admission answered in
/// namespace `system`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContainerStarted {
    /// The app's name (`key` of `ninelives:app/start@1`).
    pub app: String,
    /// The VM id created for the container program (`<app>-<program>`).
    pub vm_id: String,
    /// The request's offset on `sys.intake` in `system`.
    pub request: u64,
    pub settled: typed::Settled,
    /// What could not be checked before asking.
    pub unchecked: Vec<String>,
}

/// Why nothing was started, or it is not known.
#[derive(Debug)]
pub enum NotStarted {
    /// What was filled in is wrong. Nothing was written.
    Form(Vec<Problem>),
    /// The cluster or the entry is not ready. Nothing was written.
    NotReady(Vec<Reason>),
    Stopped(Stopped),
}

/// Starts a container-only library entry as `start.app` by submitting a typed
/// `ninelives:app/start@1` request to `system` (`control`).
pub async fn start_container_app<L: Log + Caches + Live, R: Requests>(
    control: &L,
    intake: &R,
    start: &Start<'_>,
    wait: Duration,
) -> Result<ContainerStarted, NotStarted> {
    let unasked = |why: Error| NotStarted::Stopped(Stopped::Unasked(why));
    let reasons = start.never(None);
    if !reasons.is_empty() {
        return Err(NotStarted::NotReady(reasons));
    }
    let Some(program) = start.entry.programs.first().filter(|p| p.is_container()) else {
        return Err(unasked(anyhow!(
            "entry is not a single-program container app"
        )));
    };
    let body = start
        .app_body(0, start.shown_copies())
        .map_err(NotStarted::Form)?;
    let (found, _) = look(control, start, None, Chunks::Last)
        .await
        .map_err(unasked)?;
    if !found.reasons.is_empty() {
        return Err(NotStarted::NotReady(found.reasons));
    }
    let request = TypedRequest {
        kind: APP_START.to_owned(),
        key: start.app.to_owned(),
        seen: None,
        body,
    };
    let (request_offset, settled) = typed::decide(control, intake, &request, wait)
        .await
        .map_err(NotStarted::Stopped)?;
    Ok(ContainerStarted {
        app: start.app.to_owned(),
        vm_id: id(start.app, &program.name),
        request: request_offset,
        settled,
        unchecked: found.unchecked,
    })
}

/// Starts `start.entry` as `start.app`, and waits up to `wait` for admission's
/// decision and the spec record. `module` is uploaded first when the cluster
/// does not have all of it; the caller has made sure that it compiles and
/// takes the settings of [`Start::spec`].
///
/// It checks the form and all that [`ready()`](crate::ready()) does itself, and
/// every chunk of the module, and writes nothing when either says no.
pub async fn start<L: Log + Caches, I: Intake>(
    log: &L,
    intake: &I,
    start: &Start<'_>,
    module: Option<&Module>,
    wait: Duration,
) -> Result<Started, NotStarted> {
    start_checked(log, intake, start, module, wait, |_| Ok(())).await
}

/// As [`start()`], for a caller with a Wasm engine. Without `module`, `takes`
/// is given the cluster's copy of it before anything is written, to run on the
/// settings of [`Start::spec`]. A module that refuses them would be accepted
/// and then fail on every machine.
pub async fn start_checked<L: Log + Caches, I: Intake>(
    log: &L,
    intake: &I,
    start: &Start<'_>,
    module: Option<&Module>,
    wait: Duration,
    takes: impl FnOnce(&Module) -> Result<()>,
) -> Result<Started, NotStarted> {
    let unasked = |why: Error| NotStarted::Stopped(Stopped::Unasked(why));
    let reasons = start.never(module);
    if !reasons.is_empty() {
        return Err(NotStarted::NotReady(reasons));
    }
    let problems = start.problems();
    if !problems.is_empty() {
        return Err(NotStarted::Form(problems));
    }
    let (found, held) = look(log, start, module, Chunks::All)
        .await
        .map_err(unasked)?;
    if !found.reasons.is_empty() {
        return Err(NotStarted::NotReady(found.reasons));
    }
    if let Some(held) = held {
        takes(&held).map_err(unasked)?;
    }
    let upload = module.filter(|_| found.module_bytes.is_none());
    let (Some(bytes), Some(program)) = (
        found.module_bytes.or(upload.map(Module::len)),
        start.entry.programs.first(),
    ) else {
        return Err(unasked(anyhow!("the entry's module was not found")));
    };
    let request = start
        .request(bytes, found.keyed, found.copies)
        .map_err(NotStarted::Form)?;
    let sent = request.get("spec").cloned().unwrap_or_default();
    let id = id(start.app, &program.name);
    let payload = serde_json::to_vec(&request).map_err(|e| unasked(e.into()))?;
    let (offset, settled) = ask(log, intake, upload, payload, wait, |accepted| {
        as_sent(&id, &sent, accepted)
    })
    .await
    .map_err(NotStarted::Stopped)?;
    let asked = program.names.iter().filter(|n| n.read == Source::Asked);
    let reads = asked.filter_map(|name| {
        let stream = start.given.streams.get(&name.name)?;
        Some(Read {
            name: name.name.clone(),
            stream: stream.name(&id),
            new: *stream == Stream::New,
        })
    });
    Ok(Started {
        module: program.module.clone(),
        module_bytes: bytes,
        reads: reads.collect(),
        output: names::output_stream(&id),
        copies: found.copies,
        request: offset,
        settled,
        unchecked: found.unchecked,
        id,
    })
}

/// Refuses an accepted spec that leaves out or changes anything in `sent`. An
/// admission module, or a machine, from before settings drops them and goes
/// on, and the workload would run on its defaults with nobody told.
fn as_sent(id: &str, sent: &Value, accepted: Accepted<'_>) -> Result<()> {
    let differs = differs(sent, accepted.json);
    if differs.is_empty() {
        return Ok(());
    }
    let what = match sent.get("settings").and_then(Value::as_object) {
        Some(settings) if accepted.json.get("settings").is_none() => {
            let ids: Vec<&str> = settings.keys().map(String::as_str).collect();
            format!("without its settings ({})", ids.join(", "))
        }
        _ if differs == ["reads"] => {
            let level = |spec: &Value| spec.get("reads").and_then(Value::as_u64).unwrap_or(0);
            format!(
                "at record level {}, and it needs {}",
                level(accepted.json),
                level(sent)
            )
        }
        _ => format!("with another {}", differs.join(", ")),
    };
    let at = accepted.at;
    if accepted.recorded {
        bail!(
            "admission accepted the request, and the machine it runs on recorded it at {at} \
             {what}. Its felixd is older than the entry needs. No machine should run {id} from \
             that record; check it with felixd ps, and update that machine's felixd"
        );
    }
    bail!(
        "admission accepted the request at {at} {what}, because its module is older than the \
         entry needs. {id} runs like that until an operator stops it. Update admission's module, \
         then start the entry under another name"
    )
}

/// The fields of `sent` that `got` does not hold as they were sent. Admission
/// adds the owner, may raise the record level, and writes felixd's defaults
/// for what was left out, so more than was sent is no difference.
pub(crate) fn differs(sent: &Value, got: &Value) -> Vec<String> {
    let same = |key: &str, value: &Value| {
        let found = got.get(key);
        match (key, value) {
            ("reads", _) => found.and_then(Value::as_u64) >= value.as_u64(),
            ("limits", Value::Object(limits)) => limits
                .iter()
                .all(|(key, limit)| found.and_then(|f| f.get(key)) == Some(limit)),
            _ => found == Some(value),
        }
    };
    let fields = sent.as_object().into_iter().flatten();
    fields
        .filter(|(key, value)| !same(key, value))
        .map(|(key, _)| key.clone())
        .collect()
}

#[cfg(test)]
pub(crate) mod tests;
