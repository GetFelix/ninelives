//! A record followed back to what caused it: what Why shows.

use crate::connect::Form;

/// The walk from one record.
#[derive(Clone, PartialEq, Debug)]
pub(crate) struct Trail {
    /// What a person calls the record it starts from.
    pub(crate) label: String,
    /// Where it starts, as `fx why` takes it.
    pub(crate) start: String,
    /// The start first, each caused by the next or by the ones under it.
    pub(crate) hops: Vec<Hop>,
    /// How it ended.
    pub(crate) foot: String,
    /// It got to where the record came from.
    pub(crate) complete: bool,
}

/// One record on the way.
#[derive(Clone, PartialEq, Debug)]
pub(crate) struct Hop {
    pub(crate) at: String,
    pub(crate) kind: String,
    pub(crate) by: String,
    pub(crate) time: String,
    pub(crate) depth: u8,
    pub(crate) publisher: String,
    pub(crate) holder: String,
    pub(crate) held: Held,
    /// What else is known of it: a name and a value each.
    pub(crate) more: Vec<(String, String)>,
    pub(crate) body: String,
    /// The workload that wrote it.
    pub(crate) workload: Option<String>,
}

/// Whether the machine that held the lease published a record.
#[derive(Clone, PartialEq, Debug)]
pub(crate) enum Held {
    Yes,
    #[cfg_attr(not(all(feature = "desktop", unix)), allow(dead_code))]
    No,
    /// Not checked, and why.
    Unchecked(String),
}

/// Follows `start` back on the cluster `on` names, or on the sample.
pub(crate) async fn follow(on: Option<Form>, start: String) -> Result<Trail, String> {
    match on {
        #[cfg(all(feature = "desktop", unix))]
        Some(form) => crate::walk::walk(&form, &start).await,
        _ => sample()
            .into_iter()
            .find(|t| t.start == start)
            .ok_or_else(|| "The sample has no such record.".to_string()),
    }
}

/// What a workload wrote last, plus its recent effect calls/responses and
/// latest state snapshot.
#[derive(Clone, PartialEq, Debug)]
pub(crate) struct History {
    /// Newest first.
    pub(crate) rows: Vec<Row>,
    /// Each claim among the records read, newest first.
    pub(crate) moves: Vec<Move>,
    /// What was read of the stream, in a sentence or two.
    pub(crate) read: String,
    /// Timestamps (ms since Unix epoch) of all records read on the output stream,
    /// oldest first, for throughput/activity charting.
    pub(crate) timestamps_ms: Vec<u64>,
    /// Total records ever appended on the output stream (next offset).
    pub(crate) tail: u64,
    /// Recent effect calls (`wl.<id>.calls`) and responses (`wl.<id>.resp`),
    /// newest first.
    pub(crate) effects: Vec<EffectRow>,
    pub(crate) calls_total: u64,
    pub(crate) responses_total: u64,
    /// Latest decoded snapshot from `wl.<id>.snap`, if any.
    pub(crate) snapshot: Option<SnapshotSummary>,
    pub(crate) snapshots_total: u64,
}

#[derive(Clone, PartialEq, Debug)]
pub(crate) struct EffectRow {
    pub(crate) direction: &'static str,
    pub(crate) at: String,
    pub(crate) time: String,
    pub(crate) kind: String,
    pub(crate) detail: String,
}

#[derive(Clone, PartialEq, Debug)]
pub(crate) struct SnapshotSummary {
    pub(crate) offset: u64,
    pub(crate) time: String,
    pub(crate) epoch: u64,
    pub(crate) input_offset: u64,
    pub(crate) output_tail: u64,
    pub(crate) size_label: String,
    pub(crate) is_rendering: bool,
    pub(crate) preview: String,
}

#[derive(Clone, PartialEq, Debug)]
pub(crate) struct Row {
    /// As `fx why` takes it.
    pub(crate) at: String,
    pub(crate) time: String,
    pub(crate) kind: String,
    /// The start of its payload, in one line.
    pub(crate) body: String,
}

/// A claim: a machine took the workload, to start it or from another.
#[derive(Clone, PartialEq, Debug)]
pub(crate) struct Move {
    pub(crate) at: String,
    pub(crate) time: String,
    /// As the claim says it.
    pub(crate) node: String,
    pub(crate) epoch: u64,
    /// As the broker recorded it.
    pub(crate) publisher: String,
}

/// The last records of `workload`, on the cluster `on` names or on the sample.
pub(crate) async fn history(on: Option<Form>, workload: String) -> Result<History, String> {
    match on {
        #[cfg(all(feature = "desktop", unix))]
        Some(form) => crate::walk::history(&form, &workload).await,
        _ => sample_history(&workload),
    }
}

fn sample_history(workload: &str) -> Result<History, String> {
    let of = format!("/proc/{workload}@");
    let mut hops: Vec<Hop> = Vec::new();
    for hop in sample().into_iter().flat_map(|t| t.hops) {
        if hop.at.starts_with(&of) && !hops.iter().any(|h| h.at == hop.at) {
            hops.push(hop);
        }
    }
    if hops.is_empty() {
        return Err(format!("The sample has no records of {workload}."));
    }
    hops.sort_by_key(|h| std::cmp::Reverse(offset(&h.at)));
    let tail = hops
        .first()
        .and_then(|h| offset(&h.at))
        .map(|o| o.saturating_add(1))
        .unwrap_or(0);
    Ok(History {
        moves: hops
            .iter()
            .filter(|h| h.kind.contains("claim"))
            .map(|h| Move {
                at: h.at.clone(),
                time: h.time.clone(),
                node: h.publisher.clone(),
                epoch: 2,
                publisher: h.publisher.clone(),
            })
            .collect(),
        read: "These are the ones the sample has.".to_string(),
        timestamps_ms: Vec::new(),
        tail,
        effects: Vec::new(),
        calls_total: 0,
        responses_total: 0,
        snapshot: None,
        snapshots_total: 0,
        rows: hops.into_iter().map(row).collect(),
    })
}

/// The offset in a record's place.
pub(crate) fn offset(at: &str) -> Option<u64> {
    at.rsplit_once('@')?.1.replace(',', "").parse().ok()
}

pub(crate) fn row(hop: Hop) -> Row {
    /// Enough to tell records apart; the record's page has the rest.
    const LONG: usize = 80;
    let line = hop.body.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut body: String = line.chars().take(LONG).collect();
    if body.len() < line.len() {
        body.push('…');
    }
    Row {
        at: hop.at,
        time: hop.time,
        kind: hop.kind,
        body,
    }
}

/// `text` as a record's place, `/proc/<workload>@<offset>` or the like, if it
/// has only the characters one can have.
pub(crate) fn place(text: &str) -> Option<String> {
    let text: String = text.trim().replace(',', "");
    let (path, offset) = text.split_once('@')?;
    let named = |c: char| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-');
    let good = path.starts_with('/')
        && path.chars().all(named)
        && !offset.is_empty()
        && offset.chars().all(|c| c.is_ascii_digit());
    good.then_some(text)
}

pub(crate) fn sample() -> Vec<Trail> {
    CHAINS
        .iter()
        .map(|c| Trail {
            label: c.label.to_string(),
            start: c.start.to_string(),
            hops: c.hops.iter().map(hop).collect(),
            foot: c.foot.to_string(),
            complete: true,
        })
        .collect()
}

/// The chain and the step in it that show the record `from`: a chain that
/// starts there, or else the first that passes it.
pub(crate) fn find(all: &[Trail], from: &str) -> Option<(usize, usize)> {
    let starts = all.iter().position(|t| t.start == from).map(|c| (c, 0));
    starts.or_else(|| {
        all.iter()
            .enumerate()
            .find_map(|(c, t)| Some((c, t.hops.iter().position(|h| h.at == from)?)))
    })
}

/// The module the sample's workload runs, by its SHA-256.
pub(crate) const MODULE: &str = "3f0c9a1e7b52d8464be1c07f95a2386dd40b7ce9182fa6530e97b4c1d86a25f3";

fn hop(s: &Said) -> Hop {
    Hop {
        at: s.r#ref.to_string(),
        kind: s.kind.to_string(),
        by: s.by.to_string(),
        time: s.time.to_string(),
        depth: s.depth,
        publisher: s.publisher.to_string(),
        holder: s.holder.to_string(),
        held: if s.leased {
            Held::Yes
        } else {
            Held::Unchecked("no lease on a device stream".to_string())
        },
        more: if s.kind == "output" {
            vec![("Module".to_string(), MODULE.to_string())]
        } else {
            Vec::new()
        },
        body: s.body.to_string(),
        workload: Some("temp-alerts".to_string()),
    }
}

struct Said {
    r#ref: &'static str,
    kind: &'static str,
    by: &'static str,
    time: &'static str,
    depth: u8,
    publisher: &'static str,
    holder: &'static str,
    /// Its stream has a lease, and the publisher held it.
    leased: bool,
    body: &'static str,
}

struct Chain {
    label: &'static str,
    start: &'static str,
    foot: &'static str,
    hops: &'static [Said],
}

const CHAINS: [Chain; 3] = [
    Chain {
        label: "/proc/temp-alerts@9412 · the alert",
        start: "/proc/temp-alerts@9412",
        foot: "2 steps. The output depends on one input record and one effect response.",
        hops: &[
            Said {
                r#ref: "/proc/temp-alerts@9412",
                kind: "output",
                by: "worker-3, epoch 2",
                time: "14:04:58",
                depth: 0,
                publisher: "worker-3",
                holder: "worker-3, epoch 2",
                leased: true,
                body: "{\n  \"zone\": \"line-4/zone-2\",\n  \"temp_c\": 74.1,\n  \"level\": \"warn\",\n  \"vision_check\": \"ok\"\n}",
            },
            Said {
                r#ref: "/proc/temp-stats@20511",
                kind: "input that ran it",
                by: "worker-3, epoch 5",
                time: "14:04:58",
                depth: 1,
                publisher: "worker-3",
                holder: "worker-3, epoch 5",
                leased: true,
                body: "{\n  \"zone\": \"line-4/zone-2\",\n  \"mean_c\": 74.1,\n  \"window_s\": 60\n}",
            },
            Said {
                r#ref: "/stream/wl.temp-alerts.resp@77",
                kind: "effect response it read",
                by: "gpu-1",
                time: "14:04:57",
                depth: 1,
                publisher: "gpu-1",
                holder: "gpu-1, executor",
                leased: true,
                body: "{\n  \"request\": 9409,\n  \"status\": \"ok\",\n  \"ms\": 340,\n  \"label\": \"no-smoke\"\n}",
            },
        ],
    },
    Chain {
        label: "/proc/temp-alerts@9409 · the inference request",
        start: "/proc/temp-alerts@9409",
        foot: "3 steps, ending at a device outside the cluster.",
        hops: &[
            Said {
                r#ref: "/proc/temp-alerts@9409",
                kind: "effect request",
                by: "worker-3, epoch 2",
                time: "14:04:56",
                depth: 0,
                publisher: "worker-3",
                holder: "worker-3, epoch 2",
                leased: true,
                body: "{\n  \"effect\": \"ninelives:inference/run@0.1.0\",\n  \"model\": \"smoke-v3\",\n  \"input\": \"frame line-4-cam-2 #88213\"\n}",
            },
            Said {
                r#ref: "/proc/temp-stats@20509",
                kind: "input",
                by: "worker-3, epoch 5",
                time: "14:04:55",
                depth: 1,
                publisher: "worker-3",
                holder: "worker-3, epoch 5",
                leased: true,
                body: "{\n  \"zone\": \"line-4/zone-2\",\n  \"mean_c\": 73.8,\n  \"window_s\": 60\n}",
            },
            Said {
                r#ref: "/stream/sensors.temp@771040",
                kind: "input to temp-stats",
                by: "device:line-4-gw",
                time: "14:04:55",
                depth: 2,
                publisher: "device:line-4-gw",
                holder: "no lease: device stream",
                leased: false,
                body: "{\n  \"sensor\": \"line-4/zone-2/t1\",\n  \"temp_c\": 73.9\n}",
            },
        ],
    },
    Chain {
        label: "/proc/temp-alerts@8120 · a claim",
        start: "/proc/temp-alerts@8120",
        foot: "1 step. A claim has no input; it follows the lease record before it.",
        hops: &[Said {
            r#ref: "/proc/temp-alerts@8120",
            kind: "claim, epoch 2",
            by: "worker-3",
            time: "13:21:44",
            depth: 0,
            publisher: "worker-3",
            holder: "worker-3 from this record; worker-1 drained 13:21:40",
            leased: true,
            body: "{\n  \"claim\": \"temp-alerts\",\n  \"epoch\": 2,\n  \"node\": \"worker-3\",\n  \"after\": \"worker-1 drained\"\n}",
        }],
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_record_is_asked_for_as_fx_takes_it() {
        for good in [
            "/proc/stats@41",
            " /stream/sensors.temp@0 ",
            "/sys/specs@1,040",
        ] {
            assert!(place(good).is_some(), "{good}");
        }
        assert_eq!(
            place("/sys/specs@1,040").as_deref(),
            Some("/sys/specs@1040")
        );
        for bad in [
            "stats",
            "stats@4",
            "/proc/stats",
            "/proc/stats@",
            "/proc/a b@1",
            "/proc/a?x=1@2",
            "/proc/a@-1",
        ] {
            assert_eq!(place(bad), None, "{bad}");
        }
        for t in sample() {
            assert_eq!(place(&t.start), Some(t.start.clone()));
        }
    }

    #[test]
    fn the_sample_opens_at_the_record_asked_for() {
        let all = sample();
        for (c, t) in all.iter().enumerate() {
            assert_eq!(find(&all, &t.start), Some((c, 0)));
            for h in &t.hops {
                let (c, i) = find(&all, &h.at).expect(&h.at);
                assert_eq!(all[c].hops[i].at, h.at);
            }
        }
        assert_eq!(find(&all, "/proc/no-such@1"), None);
    }

    #[test]
    fn an_address_keeps_the_record_it_names() {
        let to = crate::Route::Why {
            from: "/proc/temp-alerts@9412".to_string(),
        };
        assert_eq!(to.to_string().parse::<crate::Route>().ok(), Some(to));
    }
}
