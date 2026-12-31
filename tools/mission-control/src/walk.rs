//! Why, on a cluster: the reader's walk, in the words the page shows. In the
//! desktop build only.

use std::time::Duration;

use ninelives_reader::path::parse_at;
use ninelives_reader::records::{Detail, Listed, Recent, SnapshotInfo, read_detail};
use ninelives_reader::walk::{
    self, Bytes, Claim, End, Limits, Meta, Said, SpecFrom, Step, StepResult, Via, What,
};
use ninelives_reader::walk_back::walk_back;

use crate::connect::Form;
use crate::data::{hex, thousands};
use crate::feed::stamp;
use crate::follow::{clean, hides};
use crate::trail::{EffectRow, Held, History, Hop, Move, Row, SnapshotSummary, Trail, row};

/// Less than `fx why` reads, as a person waits for the page. A claim further
/// back than this is said not to be found.
const LIMITS: Limits = Limits {
    hops: 32,
    claim_search: 8_192,
    page: 256,
};
/// For the whole walk.
const WITHIN: Duration = Duration::from_secs(60);
/// The most bytes of a record's payload the page shows.
const BODY: usize = 2_048;

/// Connects as the form says, and follows `from` back.
pub(crate) async fn walk(form: &Form, from: &str) -> Result<Trail, String> {
    let start = parse_at(from).map_err(|e| format!("This is not a record's place: {e}."))?;
    // The form passed its check, so its settings are good.
    let conn =
        crate::live::conn(form).map_err(|_| "The connection's settings changed.".to_string())?;
    let walked = walk_back(&conn, start, LIMITS, WITHIN).await;
    walked
        .map(|w| trail(&w))
        .map_err(|why| format!("Reading it failed: {}.", clean(&why)))
}

/// Records read for a workload's page: one read, as Felix takes it.
const LAST: u64 = 256;
/// The most of them the page lists.
const LISTED: usize = 50;

/// Connects as the form says, and reads what `workload` wrote last, plus its
/// recent effect calls/responses and latest state snapshot.
pub(crate) async fn history(form: &Form, workload: &str) -> Result<History, String> {
    let conn =
        crate::live::conn(form).map_err(|_| "The connection's settings changed.".to_string())?;
    read_detail(&conn, workload, LAST, WITHIN)
        .await
        .map(|d| listed_detail(&d))
        .map_err(|why| format!("Its records can't be read: {}.", clean(&why)))
}

fn listed(recent: &Recent) -> History {
    let newest = || recent.records.iter().rev();
    let moves = newest().filter_map(|r| {
        let (epoch, node) = r.claim()?;
        Some(Move {
            at: r.at.path(),
            time: stamp(r.meta.timestamp_micros / 1000),
            node: line(node),
            epoch,
            publisher: publisher(&r.meta),
        })
    });
    let read = match (recent.tail, recent.end.checked_sub(1)) {
        (0, _) => "It has written nothing yet.".to_string(),
        (tail, _) if recent.from == recent.end && recent.trimmed => format!(
            "Felix no longer holds the records before @{}, and there are none after.",
            thousands(tail)
        ),
        (_, last) => {
            let mut read = format!(
                "Read from @{} to @{}.",
                thousands(recent.from),
                thousands(last.unwrap_or_default())
            );
            if recent.trimmed {
                read.push_str(" Felix no longer holds the ones before.");
            }
            if recent.end < recent.tail {
                read.push_str(" What comes after is not committed yet.");
            }
            read
        }
    };
    let timestamps_ms = recent
        .records
        .iter()
        .map(|r| r.meta.timestamp_micros / 1000)
        .collect();
    History {
        rows: newest().take(LISTED).map(said_of).collect(),
        moves: moves.collect(),
        read,
        timestamps_ms,
        tail: recent.tail,
        effects: Vec::new(),
        calls_total: 0,
        responses_total: 0,
        snapshot: None,
        snapshots_total: 0,
    }
}

fn effect_row(direction: &'static str, record: &Listed) -> EffectRow {
    let r = said_of(record);
    EffectRow {
        direction,
        at: r.at,
        time: r.time,
        kind: r.kind,
        detail: r.body,
    }
}

fn snapshot_summary(info: &SnapshotInfo) -> SnapshotSummary {
    let size_label = if info.chunks > 0 {
        format!("{} chunks", info.chunks)
    } else if info.bytes >= 1024 * 1024 {
        format!("{:.1} MiB", info.bytes as f64 / (1024.0 * 1024.0))
    } else if info.bytes >= 1024 {
        format!("{:.1} KiB", info.bytes as f64 / 1024.0)
    } else {
        format!("{} B", info.bytes)
    };
    let (is_rendering, preview) = if let Some(text) = &info.rendering {
        let trimmed: String = text.chars().take(4_000).collect();
        (true, trimmed)
    } else if info.raw_preview.is_empty() {
        (
            false,
            if info.chunks > 0 {
                format!(
                    "Chunked snapshot across {} chunks (no text rendering emitted by this module).",
                    info.chunks
                )
            } else {
                "Empty state snapshot (0 bytes).".to_string()
            },
        )
    } else if let Ok(text) = std::str::from_utf8(&info.raw_preview) {
        if !text.chars().any(hides) {
            (false, text.chars().take(4_000).collect())
        } else {
            let head = info.raw_preview.get(..512).unwrap_or(&info.raw_preview);
            (false, hex(head))
        }
    } else {
        let head = info.raw_preview.get(..512).unwrap_or(&info.raw_preview);
        (false, hex(head))
    };
    SnapshotSummary {
        offset: info.offset,
        time: stamp(info.timestamp_micros / 1000),
        epoch: info.epoch,
        input_offset: info.input_offset,
        output_tail: info.output_tail,
        size_label,
        is_rendering,
        preview,
    }
}

fn listed_detail(detail: &Detail) -> History {
    let mut h = listed(&detail.recent);
    let mut combined: Vec<(u64, EffectRow)> = Vec::new();
    for rec in &detail.calls {
        combined.push((rec.meta.timestamp_micros, effect_row("call", rec)));
    }
    for rec in &detail.responses {
        combined.push((rec.meta.timestamp_micros, effect_row("response", rec)));
    }
    combined.sort_by_key(|a| std::cmp::Reverse(a.0));
    h.effects = combined
        .into_iter()
        .take(LISTED)
        .map(|(_, row)| row)
        .collect();
    h.calls_total = detail.calls_tail;
    h.responses_total = detail.responses_tail;
    h.snapshot = detail.snapshot.as_ref().map(snapshot_summary);
    h.snapshots_total = detail.snap_tail;
    h
}

fn said_of(record: &Listed) -> Row {
    let what = match &record.what {
        Ok(what) => what.clone(),
        Err(why) => {
            return Row {
                at: record.at.path(),
                time: stamp(record.meta.timestamp_micros / 1000),
                kind: format!("not read: {}", clean(&why.to_string())),
                body: String::new(),
            };
        }
    };
    let found = walk::Hop {
        at: record.at.clone(),
        meta: record.meta.clone(),
        what,
    };
    let mut hop = hop(&found, 0);
    // A claim has no payload, so its node stands in for one.
    if let Some((epoch, node)) = record.claim() {
        hop.body = format!("{}, epoch {epoch}", line(node));
    }
    row(hop)
}

fn trail(walk: &walk::Walk) -> Trail {
    let start = walk.start.path();
    let foot = match &walk.end {
        End::Source => "It ends at a record no program wrote.".to_string(),
        End::Marker => {
            "It ends at a kind of record felixd writes itself, which no input causes.".to_string()
        }
        End::Response => {
            "It ends at an effect's answer, which comes from outside the log.".to_string()
        }
        End::Stopped { at, why } => {
            let at = at
                .as_ref()
                .map_or(String::new(), |at| format!(" at {}", at.path()));
            format!("It stopped{at}: {}.", clean(&why.to_string()))
        }
    };
    Trail {
        label: start.clone(),
        start,
        hops: walk
            .hops
            .iter()
            .enumerate()
            .map(|(i, h)| hop(h, u8::try_from(i).unwrap_or(u8::MAX)))
            .collect(),
        foot,
        complete: walk.end.complete(),
    }
}

fn hop(found: &walk::Hop, depth: u8) -> Hop {
    let mut hop = Hop {
        at: found.at.path(),
        kind: String::new(),
        by: String::new(),
        time: stamp(found.meta.timestamp_micros / 1000),
        depth,
        publisher: publisher(&found.meta),
        holder: "none".to_string(),
        held: Held::Unchecked("no program wrote it".to_string()),
        more: Vec::new(),
        body: String::new(),
        workload: None,
    };
    match &found.what {
        What::Source { payload } => {
            hop.kind = "a record no program wrote".to_string();
            hop.by = hop.publisher.clone();
            hop.body = body(payload);
        }
        What::Marker {
            workload,
            epoch,
            kind,
            says,
            body: text,
        } => {
            hop.kind = clean(kind);
            hop.by = format!("it says felixd, for {}, epoch {epoch}", clean(workload));
            hop.holder = "not looked up".to_string();
            hop.held = Held::Unchecked("it is not a step's record".to_string());
            hop.more = says
                .iter()
                .map(|(name, value)| (crate::ui::capitalize(name), said(value)))
                .collect();
            hop.body = body(text);
            hop.workload = Some(clean(workload));
        }
        What::Response {
            workload,
            epoch,
            request: (step, index, request_epoch),
            outcome,
            code,
            body: text,
        } => {
            let code = code.map_or(String::new(), |c| format!(" {c}"));
            hop.kind = format!("an effect's answer: {}{code}", clean(outcome));
            hop.by = format!(
                "it says felixd's executor, for {}, epoch {epoch}",
                clean(workload)
            );
            hop.holder = "not looked up".to_string();
            hop.held = Held::Unchecked("it is not a step's record".to_string());
            hop.more = vec![(
                "Answers".to_string(),
                format!(
                    "the request of step {}, output {index}, epoch {request_epoch}, of /proc/{}",
                    thousands(*step),
                    clean(workload)
                ),
            )];
            hop.body = body(text);
            hop.workload = Some(clean(workload));
        }
        What::Step(step) => stepped(&mut hop, &found.meta, step),
    }
    hop
}

/// What a workload's step wrote.
fn stepped(hop: &mut Hop, meta: &Meta, step: &Step) {
    let mut more = Vec::new();
    let mut add = |name: &str, value: String| more.push((name.to_string(), value));
    match &step.result {
        StepResult::Output {
            index,
            name,
            key,
            payload,
        } => {
            hop.kind = format!("output {index}, {}", clean(name));
            if let Some(key) = key {
                add("Key", line(key));
            }
            hop.body = body(payload);
        }
        StepResult::Rejection { code, detail } => {
            hop.kind = format!("a rejection, code {code}");
            hop.body = body(detail);
        }
        StepResult::Request {
            index,
            kind,
            credential,
            target,
            key,
            held,
            body: text,
        } => {
            hop.kind = format!("effect request {index}, {}", clean(kind));
            for (name, value) in [("Credential", credential), ("Target", target), ("Key", key)] {
                if let Some(value) = value {
                    add(name, clean(value));
                }
            }
            if *held {
                add("Held", "at the bound on outstanding requests".to_string());
            }
            hop.body = body(text);
        }
    }
    hop.by = format!("{}, epoch {}", clean(&step.workload), step.epoch);
    (hop.holder, hop.held) = match &step.claim {
        Some(claim) => (
            format!(
                "{}, epoch {}, claimed at @{}",
                line(&claim.node),
                step.epoch,
                thousands(claim.offset)
            ),
            holds(meta, claim),
        ),
        None => (
            format!("not known: the claim of epoch {} was not found", step.epoch),
            Held::Unchecked("its claim was not found".to_string()),
        ),
    };
    match &step.via {
        Some(Via::Single { input }) => add("Read", input.path()),
        Some(Via::Merge { entry, input, .. }) => {
            add(
                "Read",
                format!("{}, by its merge log at {}", input.path(), entry.path()),
            );
        }
        None => {}
    }
    if let Some(spec) = &step.spec {
        add("Module", clean(&spec.module));
        add(
            "Spec",
            match spec.from {
                SpecFrom::Record(at) => format!("/sys/specs@{at}"),
                SpecFrom::Cache => "the current one, which may not be the one that ran".to_string(),
            },
        );
    }
    hop.more = more;
    hop.workload = Some(clean(&step.workload));
}

/// Whether whoever published the record also published the claim it was
/// written under. Both are as the broker recorded them.
fn holds(meta: &Meta, claim: &Claim) -> Held {
    match (&meta.publisher, &claim.meta.publisher) {
        (Some(a), Some(b)) if a == b => Held::Yes,
        (Some(_), Some(_)) => Held::No,
        _ => Held::Unchecked("the broker recorded no publisher".to_string()),
    }
}

fn publisher(meta: &Meta) -> String {
    meta.publisher
        .as_ref()
        .map_or_else(|| "not recorded".to_string(), line)
}

fn said(value: &Said) -> String {
    match value {
        Said::Word(word) => clean(word),
        Said::Text(text) => line(text),
    }
}

/// Bytes that are nearly always a short name, in one line.
fn line(bytes: &Bytes) -> String {
    clean(&String::from_utf8_lossy(&bytes.kept))
}

/// A payload: as text when it is text, and in hex when it is not.
fn body(bytes: &Bytes) -> String {
    let shown = bytes.kept.get(..BODY).unwrap_or(&bytes.kept);
    let text = match std::str::from_utf8(shown) {
        Ok(text) => Some(text),
        // Cut in the middle of a character.
        Err(e) if e.error_len().is_none() && shown.len() < bytes.len => shown
            .get(..e.valid_up_to())
            .and_then(|s| std::str::from_utf8(s).ok()),
        Err(_) => None,
    };
    let breaks = |c: char| matches!(c, '\n' | '\t');
    let text = text.map(|t| t.replace("\r\n", "\n"));
    let readable = |t: &String| !t.chars().any(|c| c.is_control() && !breaks(c));
    let mut out = match text.filter(readable) {
        Some(text) => text
            .chars()
            .map(|c| {
                if hides(c) && !breaks(c) {
                    '\u{fffd}'
                } else {
                    c
                }
            })
            .collect(),
        None => hex(shown),
    };
    if bytes.len > shown.len() {
        let more = bytes.len.saturating_sub(shown.len());
        out.push_str(&format!(
            "\n… and {} bytes more",
            thousands(u64::try_from(more).unwrap_or(u64::MAX))
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use ninelives_reader::testing::{effects_pipeline, pipeline, run};

    use super::*;

    fn walked(log: &ninelives_reader::testing::MemLog, from: &str) -> Trail {
        trail(&run(walk::why(log, parse_at(from).unwrap(), LIMITS)))
    }

    #[test]
    fn an_output_leads_back_to_the_record_it_came_from() {
        let t = walked(&pipeline(), "/proc/alerts@1");
        let at: Vec<&str> = t.hops.iter().map(|h| h.at.as_str()).collect();
        assert_eq!(
            at,
            ["/proc/alerts@1", "/proc/stats@1", "/stream/sensors.temp@7"]
        );
        assert!(t.complete);
        let first = &t.hops[0];
        assert_eq!(first.workload.as_deref(), Some("alerts"));
        assert!(
            first.holder.starts_with("node-b, epoch 2"),
            "{}",
            first.holder
        );
        // The same publisher wrote every record of a stream in this log.
        assert_eq!(first.held, Held::Yes);
        // The record tries to colour a terminal.
        assert!(first.body.starts_with("1b 5b 33 31"), "{}", first.body);
        assert_eq!(t.hops[2].body, "21.5");
        assert_eq!(t.hops[2].workload, None);
    }

    #[test]
    fn a_workloads_last_records_are_listed_newest_first() {
        let read = |n| run(ninelives_reader::records::recent(&pipeline(), "stats", n)).unwrap();
        let all = listed(&read(LAST));
        let offsets: Vec<_> = all
            .rows
            .iter()
            .map(|r| crate::trail::offset(&r.at))
            .collect();
        assert!(offsets.is_sorted_by(|a, b| a > b) && !offsets.is_empty());
        assert!(all.read.starts_with("Read from @0 to @"), "{}", all.read);
        let first = all.moves.last().unwrap();
        assert_eq!(first.at, "/proc/stats@0");
        assert!(first.node.starts_with("node-"), "{first:?}");
        assert!(all.rows.last().unwrap().body.starts_with(&first.node));
        let one = listed(&read(1));
        assert_eq!(one.rows.len(), 1);
        let mut log = pipeline();
        log.floors.insert("wl.stats.out".to_string(), 1);
        let kept = listed(&run(ninelives_reader::records::recent(&log, "stats", LAST)).unwrap());
        assert!(kept.read.contains("no longer holds"), "{}", kept.read);
        log.floors.clear();
        log.commits.insert("wl.stats.out".to_string(), 1);
        let some = listed(&run(ninelives_reader::records::recent(&log, "stats", LAST)).unwrap());
        assert!(some.read.contains("not committed"), "{}", some.read);
    }

    #[test]
    fn a_record_someone_else_published_is_marked() {
        let mut log = pipeline();
        let out = log.streams.get_mut("wl.stats.out").unwrap();
        out[1].publisher = Some("intruder".to_string());
        assert_eq!(walked(&log, "/proc/stats@1").hops[0].held, Held::No);
    }

    #[test]
    fn a_walk_that_stops_says_where_and_keeps_what_it_read() {
        let mut log = pipeline();
        log.streams.remove("sensors.temp");
        let t = walked(&log, "/proc/stats@1");
        assert_eq!((t.hops.len(), t.complete), (1, false));
        assert!(t.foot.contains("/stream/sensors.temp@7"), "{}", t.foot);
        assert!(walked(&log, "/proc/nobody@1").hops.is_empty());
    }

    #[test]
    fn every_place_the_sample_shows_is_one_fx_takes() {
        for trail in crate::trail::sample() {
            for at in trail.hops.iter().map(|h| &h.at).chain([&trail.start]) {
                let read = parse_at(at).unwrap_or_else(|e| panic!("{at}: {e}"));
                assert_eq!(read.path(), *at);
            }
        }
    }

    #[test]
    fn an_effects_answer_ends_it() {
        let t = walked(&effects_pipeline(), "/proc/weather@2");
        assert!(t.complete && t.foot.contains("effect's answer"), "{t:?}");
        assert!(t.hops[1].kind.starts_with("an effect's answer: ok"));
    }

    #[test]
    fn a_long_payload_is_cut_between_characters() {
        let b = Bytes::of("é".repeat(3_000).as_bytes());
        let shown = body(&b);
        assert!(shown.starts_with("éé"), "{}", shown.get(..20).unwrap_or(""));
        assert!(shown.ends_with("… and 3,952 bytes more"), "{shown}");
        assert_eq!(body(&Bytes::of(b"a\r\nb\tc")), "a\nb\tc");
        assert_eq!(body(&Bytes::of("a\u{61c}b".as_bytes())), "a\u{fffd}b");
    }
}
