//! `fx undo`: puts a VM, a network or a volume back as it was at a moment,
//! or shows what that would change and what it can't with `--dry-run`
//! (copies-and-undo.md, "Putting back").
//!
//! Both descriptions come from the controller that decided them, as the design
//! asks: `vm-placement` or the address controller (`ipam`), each a workload in
//! `system`, rebuilt by felixd's own replay (`fx at`'s) up to the moment and
//! up to its latest step, and its state taken as its module's snapshot holds
//! it. The comparison is the controller's own function, `nl_vm_placement::undo`
//! or `nl_ipam::alloc::undo::undo`, which also tries the request on a copy of
//! the state of now and says whether the controller would refuse it.
//!
//! Without `--dry-run`, `fx undo` sends the exact request shown by `--dry-run`
//! with `if` set to the latest granted decision that was compared and
//! `undo: {"to": <request>}` (or `{"time": "<rfc3339>"}`) in the body.

use std::fmt::Write as _;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use felixd_core::{merge, module, names, output};
use serde_json::{Map, Value, json};

use ninelives_reader::conn::Conn;
use ninelives_reader::path::{StreamRef, rfc3339_micros, valid_id};
use ninelives_reader::settings::Setting as Connection;
use ninelives_reader::walk::{self, Log, ReadError};
use ninelives_start::Stopped;
use ninelives_start::typed::{self as sent, Request, Sent, Settled};
use ninelives_start::writes::Requests;

use nl_ipam::alloc::undo::Undo as NetUndo;
use nl_ipam::alloc::{Ipam, NetworkAsk, NetworkRequest};
use nl_ipam::controller::Controller as IpamController;
use nl_vm_placement::Placement;
use nl_vm_placement::controller::Controller as VmController;

use crate::at::{self, Options, Target};
use crate::config::{Command, MAX_INPUTS, WAIT_SECS, conn};
use crate::render::{escape, escaped};

/// The workloads that decide VMs and volumes, and networks, in `system`.
pub(crate) const VM_PLACEMENT: &str = "vm-placement";
pub(crate) const IPAM: &str = "ipam";

/// The layouts of their snapshots that this build reads: the ones their
/// modules declare (system/controllers/*/src/sys.rs).
pub(crate) const VM_PLACEMENT_LAYOUT: &str = "ninelives.vm-placement/4";
const IPAM_LAYOUT: &str = "ninelives.ipam/1";

/// Admission's decisions read back, at most, looking for one.
const SCAN: u64 = 65_536;

/// Records read at a time.
const PAGE: u64 = 256;

/// What is put back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum What {
    Vm(String),
    Network(String),
    Volume(String),
}

impl What {
    fn path(&self) -> String {
        match self {
            What::Vm(name) => format!("/vm/{name}"),
            What::Network(name) => format!("/net/{name}"),
            What::Volume(name) => format!("/vol/{name}"),
        }
    }

    /// The controller that decides it.
    fn controller(&self) -> &'static str {
        match self {
            What::Network(_) => IPAM,
            What::Vm(_) | What::Volume(_) => VM_PLACEMENT,
        }
    }

    /// Its requests' resource, as in `ninelives:<resource>/<verb>@1`.
    fn resource(&self) -> &'static str {
        match self {
            What::Vm(_) => "vm",
            What::Network(_) => "network",
            What::Volume(_) => "volume",
        }
    }

    fn name(&self) -> &str {
        match self {
            What::Vm(name) | What::Network(name) | What::Volume(name) => name,
        }
    }
}

/// The moment it is put back to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum To {
    /// As it was at this time, in microseconds since the Unix epoch.
    Time(u64),
    /// As it was once this request on `sys.intake` was decided.
    Request(u64),
    /// As it was before its latest granted change.
    Last,
}

/// `fx undo`, as given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Given {
    pub(crate) what: What,
    pub(crate) to: To,
    pub(crate) dry_run: bool,
    pub(crate) wait: Duration,
    pub(crate) max_inputs: u64,
    pub(crate) json: bool,
    pub(crate) conn: Box<Conn>,
}

/// `fx undo`'s words and flags, after the word itself.
pub(crate) fn parse(
    args: &[String],
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Command, String> {
    let mut args = args.iter();
    let mut words: Vec<&str> = Vec::new();
    let mut json = false;
    let mut dry_run = false;
    let mut to = None;
    let mut max_inputs = None;
    let mut wait = None;
    let mut given: Vec<(&str, String)> = Vec::new();
    while let Some(arg) = args.next() {
        let mut value = || {
            args.next()
                .cloned()
                .ok_or_else(|| format!("{arg} needs a value"))
        };
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--json" => json = true,
            "--dry-run" => dry_run = true,
            "--to" if to.is_some() => return Err("--to given twice".to_owned()),
            "--to" => to = Some(value()?),
            "--max-inputs" if max_inputs.is_some() => {
                return Err("--max-inputs given twice".to_owned());
            }
            "--max-inputs" => {
                let n = value()?
                    .parse::<u64>()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or("--max-inputs is a number of inputs, 1 or more")?;
                max_inputs = Some(n);
            }
            "--wait-secs" if wait.is_some() => return Err("--wait-secs given twice".to_owned()),
            "--wait-secs" => {
                let n = value()?
                    .parse::<u64>()
                    .ok()
                    .filter(|n| (1..=3600).contains(n))
                    .ok_or("--wait-secs is 1 to 3600")?;
                wait = Some(n);
            }
            flag if flag.starts_with('-') => {
                let known = Connection::ALL.iter().map(|s| s.flag());
                let Some(flag) = known.into_iter().find(|f| *f == flag) else {
                    return Err(format!(
                        "unknown flag {:?} for fx undo",
                        escape(arg.as_bytes())
                    ));
                };
                if given.iter().any(|(f, _)| *f == flag) {
                    return Err(format!("{flag} given twice"));
                }
                given.push((flag, value()?));
            }
            word => words.push(word),
        }
    }
    let [path] = words.as_slice() else {
        return Err(
            "give fx undo /vm/<name>|/net/<name>|/vol/<name> --to <time|request|last> \
             [--dry-run]"
                .to_owned(),
        );
    };
    if dry_run && wait.is_some() {
        return Err("--wait-secs is not for --dry-run, which sends nothing".to_owned());
    }
    let what = what(path)?;
    let to = to_of(&to.ok_or(
        "say to when with --to: a time such as 2026-12-26T14:00:00Z, a request's number on \
         sys.intake, or last for before its latest change",
    )?)?;
    Ok(Command::Undo(Box::new(Given {
        what,
        to,
        dry_run,
        wait: Duration::from_secs(wait.unwrap_or(WAIT_SECS)),
        max_inputs: max_inputs.unwrap_or(MAX_INPUTS),
        json,
        conn: conn(&given, env)?,
    })))
}

fn what(path: &str) -> Result<What, String> {
    let bad = || {
        format!(
            "{} is not /vm/<name>, /net/<name> or /vol/<name>",
            escape(path.as_bytes())
        )
    };
    let (kind, name) = path
        .strip_prefix('/')
        .and_then(|p| p.split_once('/'))
        .ok_or_else(bad)?;
    if !valid_id(name) {
        return Err(format!(
            "{} is not a name: 1 to 64 of a-z, 0-9 and '-'",
            escape(name.as_bytes())
        ));
    }
    let name = name.to_owned();
    Ok(match kind {
        "vm" => What::Vm(name),
        "net" => What::Network(name),
        "vol" => What::Volume(name),
        _ => return Err(bad()),
    })
}

fn to_of(text: &str) -> Result<To, String> {
    if text == "last" {
        return Ok(To::Last);
    }
    if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) {
        return text
            .parse::<u64>()
            .map(To::Request)
            .map_err(|_| "--to: the request's number is too large".to_owned());
    }
    rfc3339_micros(text).map(To::Time).ok_or_else(|| {
        format!(
            "--to {} is not a time such as 2026-12-26T14:00:00Z, a request's number or last",
            escape(text.as_bytes())
        )
    })
}

/// Where the controller is rebuilt to for the moment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Moment {
    /// Before its first step: its state as it starts.
    Before,
    At(Target),
}

/// The moment, said for people and in JSON.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Said {
    /// `--to` as given, read.
    pub(crate) to: To,
    /// The decision on `wl.admission.out` that `--to` named, if it named one.
    pub(crate) decision: Option<u64>,
    /// The request offset that `undo.to` records in the sent request body.
    pub(crate) prior_request: Option<u64>,
    /// The step of the controller's feed the state is after, if not a time.
    pub(crate) step: Option<u64>,
}

/// What `fx undo` found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Shown {
    pub(crate) path: String,
    pub(crate) controller: &'static str,
    pub(crate) moment: Said,
    /// The step of the controller's feed that "now" is after.
    pub(crate) now: u64,
    /// What the request would change, from now to then.
    pub(crate) changes: Vec<String>,
    /// What isn't put back.
    pub(crate) left: Vec<String>,
    /// The request that would put it back: type, key and body.
    pub(crate) request: Option<(String, String, Value)>,
    /// The latest granted request about it, which the request would name as
    /// `if`.
    pub(crate) seen: Option<u64>,
    /// Why the controller would refuse it now: word and reason.
    pub(crate) refused: Option<(String, String)>,
    /// Why there is nothing to compare, when there is nothing.
    pub(crate) nothing: Option<String>,
}

/// What putting `what` back would do, read from `control`, the namespace
/// admission and the controllers run in.
pub(crate) async fn dry_run<L: Log>(control: &L, given: &Given) -> Result<Shown> {
    let id = given.what.controller();
    let spec = at::open(control, id)
        .await
        .with_context(|| format!("the controller {id} in {}", crate::typed::CONTROL))?;
    let feed = feed_of(id, &spec);
    let tail = at::tail(control, &feed.0).await?;
    let Some(now) = tail.checked_sub(1) else {
        bail!("{id} has taken no step yet, so there is nothing to put back");
    };
    let (moment, said) = moment(control, &given.what, given.to, &feed).await?;
    let options = |target| Options {
        target,
        from_start: false,
        max_inputs: given.max_inputs,
    };
    let layout = layout_of(&given.what);
    let then_bytes = match moment {
        Moment::Before => None,
        Moment::At(target) => Some(state(control, id, options(target), layout).await?),
    };
    let now_bytes = state(control, id, options(Target::Offset(now)), layout).await?;
    let seen = seen(control, given.what.resource(), given.what.name()).await?;
    let mut shown = match &given.what {
        What::Vm(name) => {
            let then = placement_state(then_bytes.as_deref())?;
            let now = placement_state(Some(&now_bytes))?;
            vm(then.placement(), now.placement(), name)
        }
        What::Volume(name) => {
            let then = placement_state(then_bytes.as_deref())?;
            let now = placement_state(Some(&now_bytes))?;
            volume(then.placement(), now.placement(), name)
        }
        What::Network(name) => {
            let then = ipam_state(then_bytes.as_deref())?;
            let now = ipam_state(Some(&now_bytes))?;
            network(then.ipam(), now.ipam(), name)
        }
    };
    shown.path = given.what.path();
    shown.controller = id;
    shown.moment = said;
    shown.now = now;
    shown.seen = seen;
    attach_undo(&mut shown);
    Ok(shown)
}

/// Inserts the `undo` metadata field into `shown.request`'s body so that
/// `--dry-run` shows the exact request live `fx undo` sends (invariant K5).
pub(crate) fn attach_undo(shown: &mut Shown) {
    let Some((_, _, body)) = &mut shown.request else {
        return;
    };
    let Some(obj) = body.as_object_mut() else {
        return;
    };
    let meta = match shown.moment.to {
        To::Request(request) => json!({"to": request}),
        To::Time(micros) => json!({"time": time(micros)}),
        To::Last => match shown.moment.prior_request.or(shown.moment.decision) {
            Some(target) => json!({"to": target}),
            None => json!({"to": 0}),
        },
    };
    obj.insert("undo".to_owned(), meta);
}

/// Sends the undo request produced by [`dry_run`] with `if` set to `shown.seen`.
/// Refuses locally without sending when there is nothing to send or the
/// controller comparison already knows it would be refused.
pub(crate) async fn send<L: Log, W: Requests>(
    control: &L,
    intake: &W,
    shown: &Shown,
    wait: Duration,
) -> Result<Sent, Stopped> {
    if let Some((word, reason)) = &shown.refused {
        return Err(Stopped::Unasked(anyhow!(
            "{} would refuse it now: {word}: {reason}",
            shown.controller
        )));
    }
    let Some((kind, key, body)) = &shown.request else {
        let why = shown
            .nothing
            .clone()
            .unwrap_or_else(|| "nothing to put back".to_owned());
        return Err(Stopped::Unasked(anyhow!(why)));
    };
    let request = Request {
        kind: kind.clone(),
        key: key.clone(),
        seen: shown.seen,
        body: body.clone(),
    };
    sent::send(control, intake, &request, wait).await
}

/// Whether admission granted and the controller accepted the sent undo request.
pub(crate) fn ok(sent: &Sent) -> bool {
    match &sent.settled {
        Settled::Granted { answer: None, .. } => true,
        Settled::Granted {
            answer: Some(answer),
            ..
        } => answer.outcome != "refused",
        Settled::Refused { .. } => false,
    }
}

/// The layout of the controller's snapshots that this build reads.
fn layout_of(what: &What) -> &'static str {
    match what {
        What::Network(_) => IPAM_LAYOUT,
        What::Vm(_) | What::Volume(_) => VM_PLACEMENT_LAYOUT,
    }
}

/// The controller's feed, and the place of admission's decisions among its
/// inputs when the feed is a merge log.
pub(crate) fn feed_of(
    id: &str,
    spec: &felixd_core::spec::WorkloadSpec,
) -> (StreamRef, Option<u16>) {
    let decisions = names::output_stream(names::ADMISSION);
    if !spec.merged() {
        let input = spec.inputs.first().map_or("", String::as_str);
        return (StreamRef::named(input), None);
    }
    let place = spec
        .sources()
        .iter()
        .position(|s| *s == decisions)
        .and_then(|p| u16::try_from(p).ok());
    (StreamRef::named(&names::merge_stream(id)), place)
}

/// Where the controller is rebuilt to for `to`, and how that is said.
async fn moment<L: Log>(
    control: &L,
    what: &What,
    to: To,
    feed: &(StreamRef, Option<u16>),
) -> Result<(Moment, Said)> {
    let (decision, prior_request) = match to {
        To::Time(micros) => {
            let said = Said {
                to,
                decision: None,
                prior_request: None,
                step: None,
            };
            return Ok((Moment::At(Target::Time(micros)), said));
        }
        To::Request(request) => {
            let offset = decision(control, |d| (d.request == request).then_some(()))
                .await?
                .map(|(offset, ())| offset)
                .with_context(|| {
                    format!(
                        "no decision about request {request} in admission's last {SCAN} records in {}",
                        crate::typed::CONTROL
                    )
                })?;
            (offset, Some(request))
        }
        To::Last => {
            let (resource, key) = (what.resource(), what.name());
            let (latest_offset, latest_req) =
                decision(control, |d| d.about(resource, key).then_some(d.request))
                    .await?
                    .with_context(|| {
                        format!(
                            "admission granted nothing about {} in its last {SCAN} records in {}",
                            what.path(),
                            crate::typed::CONTROL
                        )
                    })?;
            // Look for the granted request before the latest one so `undo.to`
            // names the state we are restoring to when possible.
            let prior = decision(control, |d| {
                (d.about(resource, key) && d.request < latest_req).then_some(d.request)
            })
            .await?
            .map(|(_, req)| req);
            (latest_offset, prior.or(Some(latest_req)))
        }
    };
    let step = step_of(control, feed, decision).await?;
    let moment = match to {
        // After it.
        To::Request(_) => Moment::At(Target::Offset(step)),
        // Before it.
        _ => match step.checked_sub(1) {
            Some(before) => Moment::At(Target::Offset(before)),
            None => Moment::Before,
        },
    };
    let said = Said {
        to,
        decision: Some(decision),
        prior_request,
        step: match moment {
            Moment::At(Target::Offset(step)) => Some(step),
            _ => None,
        },
    };
    Ok((moment, said))
}

/// One of admission's decisions, read.
struct Decision {
    request: u64,
    granted: bool,
    kind: String,
    key: String,
}

impl Decision {
    /// Whether it is a granted request about `key` of `resource`.
    fn about(&self, resource: &str, key: &str) -> bool {
        let of = self
            .kind
            .strip_prefix("ninelives:")
            .and_then(|k| k.split_once('/'))
            .map(|(of, _)| of);
        self.granted && of == Some(resource) && self.key == key
    }
}

fn decision_of(payload: &[u8]) -> Option<Decision> {
    let output::Record::Output(_, addressed) = output::decode(payload).ok()? else {
        return None;
    };
    if addressed.name != "out" {
        return None;
    }
    let value: Value = serde_json::from_slice(addressed.payload).ok()?;
    if value.get("format")?.as_u64()? != 1 {
        return None;
    }
    let text = |f: &str| {
        value
            .get(f)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned()
    };
    Some(Decision {
        request: value.get("request")?.as_u64()?,
        granted: value.get("outcome")?.as_str()? == "granted",
        kind: text("type"),
        key: text("key"),
    })
}

/// The latest decision that `hit` takes, read back over admission's last
/// [`SCAN`] records, with its offset.
async fn decision<L: Log, T>(
    control: &L,
    hit: impl Fn(&Decision) -> Option<T>,
) -> Result<Option<(u64, T)>> {
    let stream = StreamRef::named(&names::output_stream(names::ADMISSION));
    let Some(tail) = walk::known_tail(control, &stream)
        .await
        .map_err(|e| read(&stream, e))?
    else {
        return Ok(None);
    };
    let floor = tail.saturating_sub(SCAN);
    let mut hi = tail;
    while hi > floor {
        let lo = hi.saturating_sub(PAGE).max(floor);
        let records = match walk::read(control, &stream, lo, hi).await {
            Ok(records) => records,
            Err(ReadError::Trimmed { oldest }) if oldest < hi => {
                walk::read(control, &stream, oldest, hi)
                    .await
                    .map_err(|e| read(&stream, e))?
            }
            Err(ReadError::Trimmed { .. }) => return Ok(None),
            Err(e) => return Err(read(&stream, e)),
        };
        let first = records.first().map_or(lo, |r| r.offset);
        for record in records.iter().rev() {
            let found = decision_of(&record.payload).and_then(|d| hit(&d));
            if let Some(found) = found {
                return Ok(Some((record.offset, found)));
            }
        }
        if first > lo {
            return Ok(None);
        }
        hi = lo;
    }
    Ok(None)
}

/// The latest granted request about `key` of `resource`: what a request
/// that puts it back would name as `if`.
async fn seen<L: Log>(control: &L, resource: &str, key: &str) -> Result<Option<u64>> {
    Ok(
        decision(control, |d| d.about(resource, key).then_some(d.request))
            .await?
            .map(|(_, request)| request),
    )
}

/// The step of the controller's feed that is admission's decision at
/// `decision`: on a merge log, the entry that names it.
async fn step_of<L: Log>(
    control: &L,
    (feed, place): &(StreamRef, Option<u16>),
    decision: u64,
) -> Result<u64> {
    let Some(place) = place else {
        if feed.name == names::output_stream(names::ADMISSION) {
            return Ok(decision);
        }
        bail!("{} doesn't read admission's decisions", feed.name);
    };
    let tail = at::tail(control, feed).await?;
    let floor = tail.saturating_sub(SCAN.saturating_mul(16));
    let mut hi = tail;
    while hi > floor {
        let lo = hi.saturating_sub(PAGE).max(floor);
        for record in at::read_range(control, feed, lo, hi).await?.iter().rev() {
            let Ok(merge::Record::Entry { entry, .. }) = merge::decode(&record.payload) else {
                continue;
            };
            if entry.input != *place {
                continue;
            }
            if entry.offset == decision {
                return Ok(record.offset);
            }
            // Entries name each input's records in order.
            if entry.offset < decision {
                bail!(
                    "{} has not stepped wl.admission.out:{decision} yet",
                    feed.name
                );
            }
        }
        hi = lo;
    }
    bail!(
        "no step of {} from {floor} on is wl.admission.out:{decision}",
        feed.name
    )
}

/// The controller's state after `options`' target, as its snapshot holds it,
/// once its module says it lays it out as `layout`.
pub(crate) async fn state<L: Log>(
    control: &L,
    id: &str,
    options: Options,
    layout: &str,
) -> Result<Vec<u8>> {
    let (replayed, bytes) = at::held(control, id, options).await?;
    let hash = replayed
        .modules
        .last()
        .map(|(_, hash)| hash.clone())
        .with_context(|| format!("the replay of {id} ran no module"))?;
    let component = at::module_bytes(control, &hash).await?;
    let declared = module::layouts(&component)
        .map_err(|e| anyhow!("module {hash} of {id}: {e}"))?
        .map(|l| l.format);
    if declared.as_deref() != Some(layout) {
        bail!(
            "module {hash} of {id} lays its state out as {}, and this fx reads {layout}",
            declared.map_or_else(
                || "nothing it declares".to_owned(),
                |d| escape(d.as_bytes())
            )
        );
    }
    Ok(bytes)
}

/// A controller's state from its snapshot's bytes, or as it starts. serde
/// is not fx's to name, so each controller's state has its own.
pub(crate) fn placement_state(bytes: Option<&[u8]>) -> Result<VmController> {
    match bytes {
        None => Ok(VmController::default()),
        Some(bytes) => whole(postcard::take_from_bytes::<VmController>(bytes)),
    }
}

pub(crate) fn ipam_state(bytes: Option<&[u8]>) -> Result<IpamController> {
    match bytes {
        None => Ok(IpamController::default()),
        Some(bytes) => whole(postcard::take_from_bytes::<IpamController>(bytes)),
    }
}

/// A decode that read every byte.
fn whole<T>(decoded: postcard::Result<(T, &[u8])>) -> Result<T> {
    match decoded {
        Ok((state, [])) => Ok(state),
        Ok(_) => bail!("the controller's state has more in it than this fx reads"),
        Err(e) => bail!("the controller's state doesn't read: {e}"),
    }
}

fn read(stream: &StreamRef, e: ReadError) -> anyhow::Error {
    anyhow!(
        "read {}: {:#}",
        stream.name,
        ninelives_reader::error::said(e)
    )
}

impl Shown {
    fn of(changes: Vec<String>, left: Vec<String>) -> Shown {
        Shown {
            path: String::new(),
            controller: "",
            moment: Said {
                to: To::Last,
                decision: None,
                prior_request: None,
                step: None,
            },
            now: 0,
            changes,
            left,
            request: None,
            seen: None,
            refused: None,
            nothing: None,
        }
    }

    fn nothing(why: &str) -> Shown {
        let mut shown = Shown::of(Vec::new(), Vec::new());
        shown.nothing = Some(why.to_owned());
        shown
    }
}

/// VM `name` from `now` back to `then`, by `vm-placement`'s own comparison.
pub(crate) fn vm(then: &Placement, now: &Placement, name: &str) -> Shown {
    let undo = nl_vm_placement::undo(then, now, name);
    let mut shown = Shown::of(
        undo.changes.iter().map(ToString::to_string).collect(),
        undo.left.iter().map(ToString::to_string).collect(),
    );
    shown.request = undo.request.map(|r| {
        // As a request has it, without what isn't asked for.
        (r.kind.to_owned(), r.key, r.body.write())
    });
    shown.refused = undo.refused.map(|r| (r.word().to_owned(), r.to_string()));
    if shown.request.is_none() && shown.changes.is_empty() && shown.left.is_empty() {
        shown.nothing = Some("it is as it was".to_owned());
    }
    shown
}

/// Volume `name`: whether it is there as it was. A deleted one can't come
/// back from the log, and what is on a disk is its snapshots' and backups'.
pub(crate) fn volume(then: &Placement, now: &Placement, name: &str) -> Shown {
    let (Some(was), is) = (then.volume(name), now.volume(name)) else {
        return Shown::nothing("there was no such volume then");
    };
    let gone = "what was on it is in a backup or gone; what is on a disk is put back from its \
                snapshots and backups, not from the log";
    let left = match is {
        None => format!("{name} was deleted since, and can't come back from the log: {gone}"),
        Some(is) if is.id != was.id => format!(
            "{name} was deleted since, and another volume has its name ({}): {gone}",
            is.id
        ),
        Some(is) if is.bytes != was.bytes => format!(
            "{name} was grown from {} to {} GiB, and a volume can't shrink",
            was.bytes >> 30,
            is.bytes >> 30
        ),
        Some(_) => {
            return Shown::nothing(
                "it is there as it was; what is on it is its snapshots' and backups' business",
            );
        }
    };
    Shown::of(Vec::new(), vec![left])
}

/// Network `name` from `now` back to `then`, by the address controller's own
/// comparison.
pub(crate) fn network(then: &Ipam, now: &Ipam, name: &str) -> Shown {
    match nl_ipam::alloc::undo::undo(then, now, name) {
        NetUndo::NotThere => Shown::nothing("there was no such network then"),
        NetUndo::Same => Shown::nothing("it is as it was"),
        NetUndo::OfCopy => Shown::of(
            Vec::new(),
            vec!["it is an app's copy's network, which ends and isn't put back".to_owned()],
        ),
        NetUndo::OtherKind(kind) => Shown::of(
            Vec::new(),
            vec![format!(
                "it was deleted, and a network of kind {} has its name; a change can't change \
                 the kind",
                kind_name(kind)
            )],
        ),
        NetUndo::Ask {
            request,
            changes,
            refused,
        } => {
            let mut shown = Shown::of(
                changes.iter().map(ToString::to_string).collect(),
                Vec::new(),
            );
            shown.request = net_request(name, &request);
            shown.refused = refused.map(|r| (r.word().to_owned(), r.to_string()));
            shown
        }
    }
}

fn kind_name(kind: nl_ipam::Kind) -> &'static str {
    match kind {
        nl_ipam::Kind::Private => "private",
        nl_ipam::Kind::Lan => "lan",
    }
}

/// The request, as its body reads (nl_ipam::body).
fn net_request(name: &str, request: &NetworkRequest) -> Option<(String, String, Value)> {
    let body = |kind: Option<nl_ipam::Kind>, ask: &NetworkAsk| {
        let mut body = Map::new();
        if let Some(kind) = kind {
            body.insert("kind".to_owned(), kind_name(kind).into());
        }
        body.insert(
            "subnet".to_owned(),
            format!("{}/{}", ask.subnet, ask.prefix).into(),
        );
        body.insert(
            "pool".to_owned(),
            json!([ask.pool.0.to_string(), ask.pool.1.to_string()]),
        );
        if let Some(gateway) = ask.gateway {
            body.insert("gateway".to_owned(), gateway.to_string().into());
        }
        if !ask.dns.is_empty() {
            let dns: Vec<Value> = ask.dns.iter().map(|a| a.to_string().into()).collect();
            body.insert("dns".to_owned(), Value::Array(dns));
        }
        if let Some(vlan) = ask.vlan {
            body.insert("vlan".to_owned(), vlan.into());
        }
        Value::Object(body)
    };
    let (kind, body) = match request {
        NetworkRequest::Create(kind, ask) => ("network/create", body(Some(*kind), ask)),
        NetworkRequest::Change(ask) => ("network/change", body(None, ask)),
        NetworkRequest::Copy { .. } | NetworkRequest::Delete => return None,
    };
    Some((format!("ninelives:{kind}@1"), name.to_owned(), body))
}

/// How the moment reads for people.
fn moment_text(said: &Said) -> String {
    let step = said
        .step
        .map(|s| format!(", step {s} of the controller"))
        .unwrap_or_default();
    match (said.to, said.decision) {
        (To::Time(micros), _) => format!("as of {}", time(micros)),
        (To::Request(request), Some(d)) => {
            format!("after request {request} (wl.admission.out:{d}{step})")
        }
        (To::Last, Some(d)) => {
            format!("before its latest change (wl.admission.out:{d}{step})")
        }
        (To::Request(request), None) => format!("after request {request}"),
        (To::Last, None) => "before its latest change".to_owned(),
    }
}

fn time(micros: u64) -> String {
    crate::render::time(micros)
}

fn summary_text(shown: &Shown) -> String {
    let e = |t: &str| escape(t.as_bytes());
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} now (step {} of {}), against {}",
        e(&shown.path),
        shown.now,
        shown.controller,
        moment_text(&shown.moment)
    );
    if let Some(why) = &shown.nothing {
        let _ = writeln!(out, "nothing to put back: {}", e(why));
    }
    for change in &shown.changes {
        let _ = writeln!(out, "  {}", e(change));
    }
    if !shown.left.is_empty() {
        out.push_str("Not put back:\n");
        for left in &shown.left {
            let _ = writeln!(out, "  {}", e(left));
        }
    }
    if let Some((kind, key, body)) = &shown.request {
        let seen = shown.seen.map(|s| format!(", if {s}")).unwrap_or_default();
        let _ = writeln!(out, "1 request: {} {}{seen}", e(kind), e(key));
        let _ = writeln!(out, "  body {}", escaped(body.clone()));
        if kind.as_str() == ninelives_reader::vms::RECONFIGURE {
            let _ = writeln!(out, "  It takes effect when {} restarts.", e(key));
        }
    }
    if let Some((word, reason)) = &shown.refused {
        let _ = writeln!(
            out,
            "{} would refuse it now: {}: {}",
            shown.controller,
            e(word),
            e(reason)
        );
    }
    out
}

/// What `fx undo --dry-run` prints for people. Everything from the log is
/// escaped.
pub(crate) fn text(shown: &Shown) -> String {
    let mut out = summary_text(shown);
    out.push_str("Nothing was sent (--dry-run).\n");
    out
}

/// What live `fx undo` prints for people after sending the request.
pub(crate) fn sent_text(shown: &Shown, sent: &Sent, wait: Duration) -> String {
    let e = |t: &str| escape(t.as_bytes());
    let mut out = summary_text(shown);
    match &sent.settled {
        Settled::Refused {
            decision,
            reason,
            word,
            detail,
        } => {
            let why = word.as_deref().unwrap_or(reason.as_str());
            let _ = writeln!(
                out,
                "admission refused request {} (decision {decision}): {}: {}",
                sent.request,
                e(why),
                e(detail)
            );
        }
        Settled::Granted {
            decision,
            answer: None,
        } => {
            let _ = writeln!(
                out,
                "sent request {} (granted at decision {decision}); {} did not answer within {}s",
                sent.request,
                sent.controller,
                wait.as_secs()
            );
        }
        Settled::Granted {
            decision,
            answer: Some(answer),
        } => {
            if answer.outcome == "refused" {
                let word = answer.word.as_deref().unwrap_or("refused");
                let reason = answer.reason.as_deref().unwrap_or("");
                let _ = writeln!(
                    out,
                    "{} refused request {} (decision {decision}): {}: {}",
                    sent.controller,
                    sent.request,
                    e(word),
                    e(reason)
                );
            } else {
                let _ = writeln!(
                    out,
                    "sent request {} (decision {decision}): {} answered {}",
                    sent.request,
                    sent.controller,
                    e(&answer.outcome)
                );
            }
        }
    }
    out
}

fn json_value(shown: &Shown, sent: Option<&Sent>) -> Value {
    let to = match shown.moment.to {
        To::Time(micros) => json!({"time": time(micros)}),
        To::Request(request) => json!({"request": request}),
        To::Last => json!("last"),
    };
    let request = shown.request.as_ref().map(|(kind, key, body)| {
        let mut r = json!({"type": kind, "key": key, "body": body});
        if let (Some(seen), Some(fields)) = (shown.seen, r.as_object_mut()) {
            fields.insert("if".to_owned(), seen.into());
        }
        r
    });
    let mut value = json!({
        "path": shown.path,
        "controller": shown.controller,
        "namespace": crate::typed::CONTROL,
        "to": to,
        "decision": shown.moment.decision,
        "step": shown.moment.step,
        "now": shown.now,
        "nothing": shown.nothing,
        "changes": shown.changes,
        "left": shown.left,
        "request": request,
        "refused": shown.refused.as_ref().map(|(word, reason)| json!({"word": word, "reason": reason})),
        "sent": sent.is_some(),
    });
    if let (Some(sent), Some(map)) = (sent, value.as_object_mut()) {
        map.insert("sent_request".to_owned(), sent.request.into());
        match &sent.settled {
            Settled::Refused {
                decision,
                reason,
                word,
                detail,
            } => {
                map.insert("sent_decision".to_owned(), (*decision).into());
                map.insert("outcome".to_owned(), "refused".into());
                map.insert(
                    "admission_refusal".to_owned(),
                    json!({"reason": reason, "word": word, "detail": detail}),
                );
            }
            Settled::Granted { decision, answer } => {
                map.insert("sent_decision".to_owned(), (*decision).into());
                map.insert(
                    "outcome".to_owned(),
                    answer
                        .as_ref()
                        .map_or("waiting", |a| a.outcome.as_str())
                        .into(),
                );
                if let Some(answer) = answer {
                    map.insert("answer".to_owned(), answer.json.clone());
                }
            }
        }
    }
    value
}

/// [`text`] as one JSON object.
pub(crate) fn json(shown: &Shown) -> String {
    escaped(json_value(shown, None)).to_string() + "\n"
}

/// [`sent_text`] as one JSON object.
pub(crate) fn sent_json(shown: &Shown, sent: &Sent) -> String {
    escaped(json_value(shown, Some(sent))).to_string() + "\n"
}

#[cfg(test)]
mod tests;
