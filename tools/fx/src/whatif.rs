//! `fx what-if`: which decisions another module would have made over a
//! workload's recorded inputs, as `felixd replay --what-if` finds them, by
//! reading only (I1, I11, I12).
//!
//! The steps are felixd-agent's `what_if`, ported to read through [`Log`] as
//! `fx at` ports its replay: the spec the output stream was written under and
//! the limits each input ran under, the nearest snapshot on the snapshot stream
//! or the archive when the module can read it,
//! then every input from there with responses admitted only where the module
//! asked the same request. The comparison, the record-only answering of
//! effect requests and the report are felixd-core's ([`felixd_core::whatif`]),
//! so fx and felixd find the same changes.

use std::collections::HashMap;

use anyhow::{Context, Result, anyhow, bail};
use felixd_core::check::{self, Produced};
use felixd_core::guest_names::Given as Told;
use felixd_core::guest_settings::{Change, GuestSettings};
use felixd_core::module::{self, ModuleInfo};
use felixd_core::output;
use felixd_core::replay::{self, Initial, Start};
use felixd_core::spec::{RunsUnder, WorkloadSpec};
use felixd_core::whatif::{Decisions, Tracker, WhatIf};
use felixd_runtime::{Emit, Runtime, Stepped};

use crate::at::{self, Fed, Feed, Target};
use crate::instance::Instance;
use ninelives_reader::by_call::{self, ByCall, Given, Keys};
use ninelives_reader::error::Trimmed;
use ninelives_reader::path::StreamRef;
use ninelives_reader::walk::{Log, Rec};

/// The module a what-if runs: its hash and its bytes.
pub(crate) struct Candidate {
    pub(crate) hash: String,
    pub(crate) bytes: Vec<u8>,
    /// Settings it runs every input under, in place of the workload's own of
    /// the same names.
    pub(crate) set: GuestSettings,
}

impl Candidate {
    /// What it is given from input `at` on: what the workload was given there,
    /// or, with settings that change, the workload's latest ones with them.
    /// A person asks what a changed setting would do from now on, over the
    /// inputs there were.
    fn given_at(&self, spec: &WorkloadSpec, at: u64) -> Result<Told> {
        let mut given = spec.given_at(at);
        if !self.set.is_empty() {
            let change = Change {
                set: self.set.clone(),
                unset: Vec::new(),
            };
            given.settings = spec
                .settings_at(u64::MAX)
                .changed(&change)
                .map_err(|e| anyhow!("--set: {e}"))?;
        }
        Ok(given)
    }
}

/// How a what-if runs.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Options {
    /// The first input compared.
    pub(crate) from: Target,
    /// Where comparing stops; the last input with a recorded decision when
    /// `None`.
    pub(crate) to: Option<Target>,
    /// Inputs a what-if may run, at most (I11).
    pub(crate) max_inputs: u64,
    /// Put the inputs together into calls too.
    pub(crate) calls: bool,
}

/// What a what-if found and how it got there.
#[derive(Debug)]
pub(crate) struct Compared {
    pub(crate) id: String,
    /// The hash of the module that ran.
    pub(crate) module: String,
    /// The stream whose offsets number the inputs: the one input, or the
    /// merge log.
    pub(crate) feed: String,
    /// Where the module's state began.
    pub(crate) start: Start,
    /// Inputs run, from the start to the end of the comparison.
    pub(crate) steps: u64,
    /// Where `--to` asked comparing to stop, when no decision is recorded
    /// that far and the comparison stopped at the last one instead.
    pub(crate) asked_end: Option<u64>,
    pub(crate) report: WhatIf,
    /// The same by call, when that was asked for.
    pub(crate) calls: Option<ByCall>,
    /// The settings it ran under that are not the workload's own.
    pub(crate) set: GuestSettings,
    /// The only output told of ([`only`]).
    pub(crate) output: Option<String>,
}

/// Runs `candidate` over workload `id`'s recorded inputs as `options` say
/// and compares each decision with the one recorded.
pub(crate) async fn what_if<L: Log>(
    log: &L,
    id: &str,
    candidate: Candidate,
    options: Options,
) -> Result<Compared> {
    let spec = at::open(log, id).await?;
    let mut feed = Feed::new(id, &spec);
    let from = first_of(log, &feed.stream, options.from).await?;
    // The output stream first, so every input a recorded decision came from
    // is on the input stream when its tail is read.
    let out = StreamRef::named(&spec.output);
    let output_tail = at::tail(log, &out).await?;
    let held = held(log, &out, output_tail).await?;
    let from = match held.trimmed {
        Some(oldest) => {
            let kept = held
                .records
                .iter()
                .rev()
                .find_map(|r| output::decode(&r.payload).ok()?.trim());
            let kept = kept.ok_or_else(|| {
                anyhow!(
                    "{} no longer holds records below offset {oldest}, and no trim record says \
                     which inputs its decisions start at",
                    out.name
                )
            })?;
            from.max(kept.step.saturating_add(1))
        }
        None => from,
    };
    let input_tail = at::tail(log, &feed.stream).await?;
    let end = match options.to {
        None => input_tail,
        Some(to) => at::end_of(log, &feed.stream, to, input_tail).await?,
    };
    let payloads: Vec<&[u8]> = held.records.iter().map(|r| r.payload.as_slice()).collect();
    let (judged, limits) = judged(log, id, &spec, &payloads, held.trimmed.is_some()).await?;
    let runtime = Runtime::new().map_err(|e| anyhow!("start the Wasm host: {e}"))?;
    let (mut workload, start) = start(log, &runtime, id, &judged, &candidate, from).await?;
    let mut changes = Changes::after(&runtime, &judged, &candidate, &start)?;
    let first = replay::first_input(start.snapshot());
    // Every decision from the restored state on: requests asked before
    // `from` decide which responses after it the module steps.
    let recorded = Decisions::read(
        held.records
            .iter()
            .map(|r| (r.offset, r.payload.as_slice())),
        first..end,
    )
    .map_err(|e| anyhow!("{} holds a record that does not decode: {e}", out.name))?;
    let range_end = end;
    let asked_end = options.to.is_some().then_some(end);
    let end = end.min(recorded.end());
    let asked_end = asked_end.filter(|asked| *asked > end);
    if end <= from {
        bail!(
            "{}",
            nothing_to_compare(from, range_end, options.to.is_some(), recorded.end())
        );
    }
    at::check_cap(end.saturating_sub(first), &start, options.max_inputs)?;
    let mut tracker = Tracker::new(&recorded, from, first);
    // What was missing before `from` counts for the calls after it.
    let mut watched = options.calls.then(|| Watched {
        tracker: Tracker::new(&recorded, first, first),
        inputs: Vec::new(),
    });
    let steps = run(
        log,
        &mut feed,
        (&mut workload, &mut changes),
        &judged,
        &limits,
        first..end,
        (&mut tracker, watched.as_mut()),
    )
    .await
    .map_err(|e| explained(e, &start))?;
    let report = tracker.finish(end);
    let calls = watched.map(|watched| {
        let report = watched.tracker.finish(end);
        // No module says yet that it keeps keys apart (GetFelix/felixd#458).
        let keys = Keys::Together;
        by_call::gather(id, &watched.inputs, &recorded, &report, from, keys)
    });
    if report.inputs == 0 {
        bail!(
            "{}",
            nothing_to_compare(from, range_end, options.to.is_some(), recorded.end())
        );
    }
    Ok(Compared {
        id: id.to_owned(),
        module: candidate.hash,
        set: candidate.set,
        output: None,
        feed: feed.stream.name.clone(),
        start,
        steps,
        asked_end,
        report,
        calls,
    })
}

/// Leaves only the changed decisions of the output `name`. A program that keeps
/// totals writes others of them after every changed decision, and a person who
/// asks about the decisions wants those alone.
pub(crate) fn only(compared: &mut Compared, name: &str) {
    let is = |decision: &Option<Produced>| matches!(decision, Some(Produced::Output { name: of, .. }) if of == name);
    let report = &mut compared.report;
    for input in &mut report.changed {
        input
            .changes
            .retain(|change| is(&change.recorded) || is(&change.candidate));
    }
    report.changed.retain(|input| !input.changes.is_empty());
    report.tally.retain(|label, _| label == name);
    compared.output = Some(name.to_owned());
}

/// Why a what-if from `from` compared no input. `range_end` is where the
/// input stream or `--to` (`to_given`) ended the range; recorded decisions
/// were found only below `recorded_end`.
fn nothing_to_compare(from: u64, range_end: u64, to_given: bool, recorded_end: u64) -> String {
    if range_end <= from && to_given {
        format!("--to ends the comparison at or before --from {from}; nothing to compare")
    } else if range_end <= from {
        format!("the input stream has no input at or after --from {from}; nothing to compare")
    } else if recorded_end == 0 {
        "no decision is recorded for these inputs; nothing to compare".to_owned()
    } else {
        format!(
            "the last recorded decision is for input {}, below --from {from}; nothing to compare",
            recorded_end.saturating_sub(1)
        )
    }
}

/// The first step a comparison from `from` takes on `feed`: an offset as
/// given, or the first step appended at or after a time. As felixd's
/// `first_of`.
async fn first_of<L: Log>(log: &L, feed: &StreamRef, from: Target) -> Result<u64> {
    match from {
        Target::Offset(offset) => Ok(offset),
        Target::Time(micros) => {
            let tail = at::tail(log, feed).await?;
            let first = at::served(feed, || log.offset_for_time(feed, micros)).await?;
            Ok(replay::end_for_time(first, tail))
        }
    }
}

/// The records of a stream Felix holds.
struct Held {
    records: Vec<Rec>,
    /// The offset Felix holds the stream from, when it has trimmed its head.
    trimmed: Option<u64>,
}

/// Every record of `stream` below `tail` that Felix holds.
async fn held<L: Log>(log: &L, stream: &StreamRef, tail: u64) -> Result<Held> {
    match at::read_range(log, stream, 0, tail).await {
        Ok(records) => Ok(Held {
            records,
            trimmed: None,
        }),
        Err(error) => match error.downcast_ref::<Trimmed>().map(|t| t.oldest) {
            Some(oldest) if oldest > 0 => {
                let records = if oldest >= tail {
                    Vec::new()
                } else {
                    at::read_range(log, stream, oldest, tail).await?
                };
                Ok(Held {
                    records,
                    trimmed: Some(oldest),
                })
            }
            _ => Err(error),
        },
    }
}

/// The spec workload `id`'s output stream was written under and the limits
/// each input ran under, from the spec records its claims name, as felixd's
/// `judged`. `cut` says `records` start after a head Felix deleted.
async fn judged<L: Log>(
    log: &L,
    id: &str,
    spec: &WorkloadSpec,
    records: &[&[u8]],
    cut: bool,
) -> Result<(WorkloadSpec, Vec<(u64, RunsUnder)>)> {
    let lineage = check::lineage_of(records.iter().copied(), cut);
    let mut named = check::specs_claimed(records.iter().copied());
    named.extend(lineage.filter(|spec| !named.contains(spec)));
    let mut claimed = HashMap::new();
    for offset in named {
        claimed.insert(offset, at::read_spec(log, id, offset).await?);
    }
    Ok(check::judged_from(
        spec,
        &claimed,
        lineage,
        records.iter().copied(),
    ))
}

/// A fresh instance of `candidate` under the spec's limits and effects, with
/// the nearest snapshot of an input below `before` restored when the
/// candidate declares it can read it ([`module::can_restore`]), or the
/// initial state. As felixd's `start` with another module: the candidate runs
/// every input, under the settings and names recorded for it, so of the
/// spec's upgrades only those apply ([`Changes`]).
async fn start<L: Log>(
    log: &L,
    runtime: &Runtime,
    id: &str,
    spec: &WorkloadSpec,
    candidate: &Candidate,
    before: u64,
) -> Result<(Instance, Start)> {
    let load = |at: u64| -> Result<Instance> {
        let given = candidate.given_at(spec, at)?;
        let Candidate { hash, bytes, .. } = candidate;
        let mut workload = Instance::new(runtime, hash, bytes, spec.limits, &given)?;
        workload.set_effects(spec.effects.clone());
        Ok(workload)
    };
    let found = at::snapshots(log, id, spec).await?;
    let headers = found.iter().map(|(_, s)| s.taken().header);
    let Some((stream, chosen)) =
        replay::nearest_snapshot(headers, before).and_then(|index| found.get(index))
    else {
        return Ok((load(0)?, Start::Initial(Initial::NoSnapshot)));
    };
    let header = chosen.taken().header;
    let taken = header.input_offset;
    let recorded = spec.module_at(taken);
    if recorded != candidate.hash
        && let Some(why) = unreadable(log, recorded, &candidate.bytes).await?
    {
        return Ok((load(0)?, Start::Initial(Initial::Unreadable(why))));
    }
    let mut workload = load(taken)?;
    let state = at::chunks(log, stream, chosen).await?;
    let state: Vec<&[u8]> = state.iter().map(Vec::as_slice).collect();
    workload
        .restore(&state, header.outstanding, header.alarm)
        .map_err(|e| {
            anyhow!("snapshot not readable by the new module: restoring the snapshot of input {taken} failed: {e}")
        })?;
    Ok((workload, Start::Snapshot(header)))
}

/// Why `candidate` cannot restore what module `recorded` snapshotted, or
/// `None` when it can.
async fn unreadable<L: Log>(
    log: &L,
    recorded: &str,
    candidate: &[u8],
) -> Result<Option<module::Unreadable>> {
    let bytes = at::module_bytes(log, recorded).await?;
    let recorded =
        ModuleInfo::of(&bytes).map_err(|e| anyhow!("the workload's module {recorded}: {e}"))?;
    let candidate = ModuleInfo::of(candidate).map_err(|e| anyhow!("the module: {e}"))?;
    Ok(module::can_restore(&recorded, &candidate).err())
}

/// The changes of settings and names a what-if has yet to reach. Those of an
/// input are not the candidate's doing, so it is compared under the ones the
/// workload ran under there, handed its own state at each change.
struct Changes<'a> {
    runtime: &'a Runtime,
    candidate: &'a Candidate,
    /// All the settings and names in force from each input on, the next last.
    pending: Vec<(u64, Told)>,
}

impl<'a> Changes<'a> {
    fn after(
        runtime: &'a Runtime,
        spec: &WorkloadSpec,
        candidate: &'a Candidate,
        start: &Start,
    ) -> Result<Changes<'a>> {
        let taken = start.snapshot().map(|h| h.input_offset);
        let changed = spec.upgrades_after(taken).into_iter().rev();
        let pending = changed
            .filter(|u| u.settings.is_some() || u.names.is_some())
            .map(|u| Ok((u.at, candidate.given_at(spec, u.at)?)))
            .collect::<Result<_>>()?;
        Ok(Changes {
            runtime,
            candidate,
            pending,
        })
    }

    /// Moves `workload` to the settings and names of each change at or below
    /// input `at` it has not reached yet, in order.
    fn reach(&mut self, workload: &mut Instance, at: u64) -> Result<()> {
        while let Some((from, given)) = self.pending.pop_if(|(from, _)| *from <= at) {
            let Candidate { hash, bytes, .. } = self.candidate;
            let limits = workload.limits();
            let mut next = Instance::new(self.runtime, hash, bytes, limits, &given)?;
            next.set_effects(workload.effects().clone());
            workload.hand_over(&mut next, from)?;
            *workload = next;
        }
        Ok(())
    }
}

/// What a comparison by call needs beside the report.
struct Watched<'a> {
    tracker: Tracker<'a>,
    inputs: Vec<Given>,
}

/// Runs the feed's steps at `steps` through `workload`, as felixd's
/// `run_admitted` does: a skipped input is left unread, each input runs
/// under the limits and settings its spec set, and a response is stepped only
/// when the tracker admits it. Each step's decisions go to the tracker.
/// Returns the inputs run.
async fn run<L: Log>(
    log: &L,
    feed: &mut Feed,
    (workload, changes): (&mut Instance, &mut Changes<'_>),
    spec: &WorkloadSpec,
    limits: &[(u64, RunsUnder)],
    steps: std::ops::Range<u64>,
    (tracker, mut watched): (&mut Tracker<'_>, Option<&mut Watched<'_>>),
) -> Result<u64> {
    let mut limits = limits.iter().peekable();
    let mut ran = 0u64;
    let mut next = steps.start;
    while next < steps.end {
        let page_end = steps.end.min(next.saturating_add(at::PAGE));
        let records = at::read_range(log, &feed.stream, next, page_end).await?;
        for record in &records {
            let at = record.offset;
            // As a node does: unread (#98).
            if spec.skips(at) {
                continue;
            }
            while let Some((_, applied)) = limits.next_if(|(from, _)| *from <= at) {
                workload.run_under(applied);
            }
            let input = match feed.input(log, record).await? {
                Fed::NoStep => continue,
                Fed::Passed => None,
                Fed::Input(input) => Some(input),
            };
            changes.reach(workload, at)?;
            let Some(input) = input else {
                continue;
            };
            if let Some(watched) = &mut watched {
                watched.inputs.push(input.given(at));
                if let Some(response) = &input.response {
                    watched.tracker.admit(at, response);
                }
            }
            if let Some(response) = &input.response
                && !tracker.admit(at, response)
            {
                continue;
            }
            let stepped = workload
                .step(at, &input)
                .map_err(|e| anyhow!("input {at} fails the module: {e}"))?;
            let decided = produced(stepped);
            tracker.stepped(at, &decided);
            if let Some(watched) = &mut watched {
                watched.tracker.stepped(at, &decided);
            }
            ran = ran.saturating_add(1);
        }
        next = page_end;
    }
    Ok(ran)
}

/// A step's decisions, as the output stream records them.
fn produced(stepped: Stepped) -> Vec<Produced> {
    match stepped {
        Stepped::Outputs(outputs) => outputs
            .into_iter()
            .map(|emit| match emit {
                Emit::Record(o) => Produced::Output {
                    name: o.name,
                    key: o.key,
                    payload: o.payload,
                },
                Emit::Request(r) => Produced::Request {
                    kind: r.kind,
                    credential: r.credential,
                    target: r.target,
                    key: r.key,
                    body: r.body,
                    held: r.held,
                },
            })
            .collect(),
        Stepped::Rejected { code, detail } => vec![Produced::Rejection {
            code,
            detail: detail.into_bytes(),
        }],
    }
}

/// `error` from running inputs, explained when history was trimmed.
fn explained(error: anyhow::Error, start: &Start) -> anyhow::Error {
    let Some(trimmed) = error.downcast_ref::<Trimmed>() else {
        return error;
    };
    match start {
        Start::Initial(_) => anyhow!(
            "{trimmed}, and {start} needs every input before it; pass --from at or after the \
             oldest snapshot's input, or a module that can read the workload's snapshots"
        ),
        Start::Snapshot(_) => error,
    }
}

/// The module named by `which`: the sha256 of one in the `modules` cache, or
/// the path of a component file, which changes nothing on Felix.
pub(crate) async fn candidate<L: Log>(log: &L, id: &str, which: Option<&str>) -> Result<Candidate> {
    let own = match which {
        Some(_) => None,
        None => Some(at::open(log, id).await?.module_at(u64::MAX).to_owned()),
    };
    let which = which.or(own.as_deref()).unwrap_or_default();
    if is_hash(which) {
        let bytes = at::module_bytes(log, which).await?;
        return Ok(Candidate {
            hash: which.to_owned(),
            bytes,
            set: GuestSettings::default(),
        });
    }
    read_file(which)
}

/// The component file at `path`, read whole, at most [`module::MAX_MODULE_BYTES`].
pub(crate) fn read_file(path: &str) -> Result<Candidate> {
    let len = std::fs::metadata(path)
        .with_context(|| format!("read {path}; give the sha256 of a module in the modules cache or the path of a component"))?
        .len();
    if len > module::MAX_MODULE_BYTES {
        bail!(
            "{path} is {len} bytes, more than the {} a module may be",
            module::MAX_MODULE_BYTES
        );
    }
    let bytes = std::fs::read(path).with_context(|| format!("read {path}"))?;
    Ok(Candidate {
        hash: module::hash(&bytes),
        bytes,
        set: GuestSettings::default(),
    })
}

/// Whether `which` is a module's sha256 rather than a path.
pub(crate) fn is_hash(which: &str) -> bool {
    which.len() == 64
        && which
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests;
