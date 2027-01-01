//! The sample cluster every page reads.
//!
//! One fixed sample: nine machines, ten workloads, 25 minutes of history from
//! 13:40:00 to 14:05:00. Everything here is made up, and the shell says so on
//! every page. `follow.rs` fills the same types from a cluster.

use crate::feed::{Host, Report, Says};
use crate::inputs::{self, Input};
use crate::links::{Read, Ties};
use crate::teams::NOW_MS;

/// Seconds of history the timeline covers, from 13:40:00.
pub(crate) const SPAN_S: u32 = 1500;
/// worker-2's last report; its lease on temp-stats runs out 5 s later.
pub(crate) const LOST_S: u32 = 727;
/// worker-3 claims temp-stats at epoch 5.
pub(crate) const MOVED_S: u32 = 739;
/// Admission accepts line-4-vision.
pub(crate) const ADMIT_S: u32 = 1290;

/// `13:40:00` plus `s` seconds, as `HH:MM:SS`.
pub(crate) fn clock(s: u32) -> String {
    let x = 13 * 3600 + 40 * 60 + u64::from(s);
    format!("{:02}:{:02}:{:02}", (x / 3600) % 24, (x / 60) % 60, x % 60)
}

/// `HH:MM:SS` as seconds from 13:40:00, if it falls on the timeline.
pub(crate) fn on_timeline(hms: &str) -> Option<u32> {
    let mut parts = hms.split(':').map(|p| p.parse::<u32>().ok());
    let (h, m, s) = (parts.next()??, parts.next()??, parts.next()??);
    let secs = h
        .checked_mul(3600)?
        .checked_add(m.checked_mul(60)?)?
        .checked_add(s)?;
    let from = secs.checked_sub(13 * 3600 + 40 * 60)?;
    (from <= SPAN_S).then_some(from)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Role {
    Core,
    Storage,
    Worker,
    Executor,
}

impl Role {
    pub(crate) const ALL: [Role; 4] = [Role::Core, Role::Storage, Role::Worker, Role::Executor];

    /// The role a join token names (join.md: core, storage or worker). An
    /// effect executor joins as a worker and advertises its effect kinds.
    pub(crate) fn join_role(self) -> &'static str {
        match self {
            Role::Core => "core",
            Role::Storage => "storage",
            Role::Worker | Role::Executor => "worker",
        }
    }

    pub(crate) fn group(self) -> &'static str {
        match self {
            Role::Core => "Core",
            Role::Storage => "Storage",
            Role::Worker => "Workers",
            Role::Executor => "Effect executors",
        }
    }
}

/// One machine as its last report described it. `None` figures are a machine
/// that stopped reporting.
#[derive(Clone, PartialEq, Debug)]
pub(crate) struct Machine {
    pub(crate) id: &'static str,
    pub(crate) role: Role,
    pub(crate) role_text: &'static str,
    pub(crate) cores: u32,
    pub(crate) mem_gib: u32,
    /// Lease slots; an effect executor has none.
    pub(crate) slots: Option<u32>,
    pub(crate) slots_used: u32,
    pub(crate) cpu_pct: Option<u32>,
    pub(crate) mem_pct: Option<u32>,
    pub(crate) mem_text: &'static str,
    pub(crate) disk_pct: Option<u32>,
    pub(crate) net_in: Option<f64>,
    pub(crate) net_out: Option<f64>,
    pub(crate) last_report: &'static str,
}

impl Machine {
    pub(crate) fn lost(&self) -> bool {
        self.cpu_pct.is_none()
    }
}

#[allow(clippy::too_many_arguments)]
const fn m(
    id: &'static str,
    role: Role,
    role_text: &'static str,
    cores: u32,
    mem_gib: u32,
    slots: Option<u32>,
    slots_used: u32,
    cpu_pct: Option<u32>,
    mem_pct: Option<u32>,
    mem_text: &'static str,
    disk_pct: Option<u32>,
    net: Option<(f64, f64)>,
    last_report: &'static str,
) -> Machine {
    let (net_in, net_out) = match net {
        Some((i, o)) => (Some(i), Some(o)),
        None => (None, None),
    };
    Machine {
        id,
        role,
        role_text,
        cores,
        mem_gib,
        slots,
        slots_used,
        cpu_pct,
        mem_pct,
        mem_text,
        disk_pct,
        net_in,
        net_out,
        last_report,
    }
}

/// What a machine's node page shows beyond the Machines table: what it
/// runs, since when, and whether it is drained.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct NodeFacts {
    /// The image release and its build, as the init reports it.
    pub(crate) image: &'static str,
    pub(crate) kernel: &'static str,
    /// The boot id the init reports; a `sys.nodeops` request names it.
    pub(crate) boot_id: &'static str,
    pub(crate) booted: &'static str,
    pub(crate) cpu: &'static str,
    pub(crate) disk: &'static str,
    /// Whether `drains` holds a mark for it.
    pub(crate) drained: bool,
    /// The serial of its current node certificate.
    pub(crate) serial: &'static str,
}

/// The sample's facts for machine `id`. Every machine runs the same image
/// but gpu-1, which an update has not reached yet.
pub(crate) fn facts(id: &str) -> NodeFacts {
    let (boot_id, booted, serial) = match id {
        "core-1" => ("b7f3c1e0", "Dec 19, 09:12", "4e1a"),
        "core-2" => ("2c91a4d8", "Dec 19, 09:14", "4e1b"),
        "core-3" => ("90d2e6f1", "Dec 19, 09:16", "4e1c"),
        "storage-1" => ("5ab0e372", "Dec 19, 09:20", "4e20"),
        "storage-2" => ("e14c8b09", "Dec 19, 09:22", "4e21"),
        "worker-1" => ("7d3f0a5c", "Dec 21, 16:40", "4e33"),
        "worker-2" => ("c06b9e21", "Dec 21, 16:44", "4e34"),
        "worker-3" => ("1f8e7d42", "Dec 21, 16:48", "4e35"),
        _ => ("a9c4b2e7", "Dec 12, 11:03", "4d02"),
    };
    let role = machines().iter().find(|m| m.id == id).map(|m| m.role);
    let (cpu, disk) = match role {
        Some(Role::Core) => ("AMD EPYC 4344P, 8 cores", "480 GB NVMe"),
        Some(Role::Storage) => ("AMD EPYC 4464P, 16 cores", "2 × 3.84 TB NVMe"),
        Some(Role::Executor) => ("AMD EPYC 9254, 24 cores, 1 × L40S", "960 GB NVMe"),
        _ => ("AMD EPYC 9354, 32 cores", "960 GB NVMe"),
    };
    let (image, kernel) = if id == "gpu-1" {
        ("0.2.0 (build 5e0c1a7)", "6.18.61")
    } else {
        ("0.3.0 (build 81d4f2b)", "6.18.64")
    };
    NodeFacts {
        image,
        kernel,
        boot_id,
        booted,
        cpu,
        disk,
        // Drained before it stopped reporting, so it holds nothing.
        drained: id == "worker-2",
        serial,
    }
}

/// A machine request on the log, as the node page lists it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct NodeRequest {
    pub(crate) at: &'static str,
    pub(crate) who: &'static str,
    pub(crate) what: &'static str,
    pub(crate) answer: &'static str,
}

/// The sample's machine requests for `id`: worker-2 was drained shortly
/// before it stopped reporting, and a reboot of it since was refused.
pub(crate) fn node_requests(id: &str) -> Vec<NodeRequest> {
    if id != "worker-2" {
        return Vec::new();
    }
    vec![
        NodeRequest {
            at: "13:58:40",
            who: "gabriel@getfelix.dev",
            what: "sys.nodeops reboot worker-2, boot c06b9e21",
            answer: "refused: not reporting, so nl-ops on it cannot act",
        },
        NodeRequest {
            at: "13:51:30",
            who: "gabriel@getfelix.dev",
            what: "put drains/worker-2",
            answer: "written; no acknowledgement before it stopped reporting",
        },
    ]
}

pub(crate) fn machines() -> Vec<Machine> {
    use Role::*;
    vec![
        m(
            "core-1",
            Core,
            "raft voter, leader",
            8,
            16,
            Some(2),
            1,
            Some(22),
            Some(31),
            "5.0 / 16 GiB",
            Some(12),
            Some((4.1, 3.8)),
            "1 s ago",
        ),
        m(
            "core-2",
            Core,
            "raft voter",
            8,
            16,
            Some(2),
            1,
            Some(18),
            Some(28),
            "4.5 / 16 GiB",
            Some(11),
            Some((2.2, 2.0)),
            "1 s ago",
        ),
        m(
            "core-3",
            Core,
            "raft voter",
            8,
            16,
            Some(2),
            0,
            Some(9),
            Some(24),
            "3.8 / 16 GiB",
            Some(10),
            Some((1.9, 1.7)),
            "2 s ago",
        ),
        m(
            "storage-1",
            Storage,
            "log storage",
            16,
            64,
            Some(8),
            2,
            Some(41),
            Some(58),
            "37 / 64 GiB",
            Some(61),
            Some((38.0, 22.0)),
            "1 s ago",
        ),
        m(
            "storage-2",
            Storage,
            "log storage",
            16,
            64,
            Some(8),
            1,
            Some(37),
            Some(52),
            "33 / 64 GiB",
            Some(57),
            Some((31.0, 19.0)),
            "1 s ago",
        ),
        m(
            "worker-1",
            Worker,
            "worker",
            32,
            128,
            Some(8),
            2,
            Some(63),
            Some(47),
            "60 / 128 GiB",
            Some(18),
            Some((12.0, 9.0)),
            "1 s ago",
        ),
        m(
            "worker-2",
            Worker,
            "worker",
            32,
            128,
            Some(8),
            0,
            None,
            None,
            "none",
            None,
            None,
            "13:52:02, 13 min ago",
        ),
        m(
            "worker-3",
            Worker,
            "worker",
            32,
            128,
            Some(8),
            2,
            Some(71),
            Some(55),
            "70 / 128 GiB",
            Some(20),
            Some((14.0, 11.0)),
            "1 s ago",
        ),
        m(
            "gpu-1",
            Executor,
            "effect executor",
            24,
            192,
            None,
            0,
            Some(34),
            Some(81),
            "156 / 192 GiB",
            Some(9),
            Some((6.0, 2.0)),
            "1 s ago",
        ),
    ]
}

/// worker-2's figures from before it stopped reporting, for the Cluster
/// timeline when it is moved back past 13:52:07.
pub(crate) const WORKER_2_BEFORE: (u32, u32) = (29, 21);

/// What a machine held at second `s` of the timeline: (workload, epoch).
/// `None` is a machine that was not reporting.
pub(crate) fn held(id: &str, s: u32) -> Option<Vec<(&'static str, u32)>> {
    Some(match id {
        "core-1" => vec![("admission", 3)],
        "core-2" => vec![("scheduler", 2)],
        "storage-1" => vec![("counter", 1), ("ingest-sensors", 3)],
        "storage-2" => vec![("orders-fold", 2)],
        "worker-1" if s >= ADMIT_S => vec![("billing-fold", 7), ("line-4-vision", 1)],
        "worker-1" => vec![("billing-fold", 7)],
        "worker-2" if s < LOST_S => vec![("temp-stats", 4)],
        "worker-2" => return None,
        "worker-3" if s >= MOVED_S => vec![("temp-alerts", 2), ("temp-stats", 5)],
        "worker-3" => vec![("temp-alerts", 2)],
        _ => Vec::new(),
    })
}

/// A marked moment on the timeline.
pub(crate) struct Event {
    pub(crate) at: u32,
    pub(crate) short: &'static str,
    pub(crate) label: &'static str,
}

pub(crate) const EVENTS: [Event; 3] = [
    Event {
        at: LOST_S,
        short: "worker-2 lost",
        label: "13:52:07 worker-2 stops reporting; its lease on temp-stats runs out",
    },
    Event {
        at: MOVED_S,
        short: "",
        label: "13:52:19 worker-3 claims temp-stats at epoch 5",
    },
    Event {
        at: ADMIT_S,
        short: "line-4-vision admitted",
        label: "14:01:30 admission accepts line-4-vision",
    },
];

/// A record in the log tail: (second, where, kind, written by).
pub(crate) const TAIL: [(u32, &str, &str, &str); 13] = [
    (600, "/proc/temp-alerts@9398", "output", "worker-3"),
    (690, "/proc/temp-stats@20488", "output", "worker-2"),
    (722, "/sys/facts@5118", "node facts", "worker-2"),
    (739, "/proc/temp-stats@20489", "claim, epoch 5", "worker-3"),
    (760, "/proc/temp-alerts@9404", "output", "worker-3"),
    (1100, "/proc/temp-alerts@9409", "effect request", "worker-3"),
    (
        1102,
        "/stream/wl.temp-alerts.resp@77",
        "effect response, ok",
        "gpu-1",
    ),
    (
        1285,
        "/sys/intake@1043",
        "request line-4-vision",
        "gabriel@getfelix",
    ),
    (
        1290,
        "/proc/admission@412",
        "accepted",
        "admission on core-1",
    ),
    (1291, "/sys/specs@318", "spec line-4-vision", "projector"),
    (1296, "/proc/line-4-vision@0", "claim, epoch 1", "worker-1"),
    (1420, "/proc/line-4-vision@57", "effect request", "worker-1"),
    (1490, "/proc/temp-alerts@9412", "output", "worker-3"),
];

/// How many input records a workload has not read. A cluster gives a range: a
/// workload that writes nothing for a record leaves no mark of having read it
/// until its next snapshot.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Lag {
    pub(crate) at_least: u64,
    pub(crate) at_most: u64,
}

impl Lag {
    pub(crate) fn exact(n: u64) -> Lag {
        Lag {
            at_least: n,
            at_most: n,
        }
    }

    fn unit(self) -> &'static str {
        match (self.at_least == self.at_most, self.at_most) {
            (true, 1) => "record",
            (true, _) => "records",
            (false, 1) => "record at most",
            (false, _) => "records at most",
        }
    }
}

impl std::fmt::Display for Lag {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.at_least != self.at_most {
            f.write_str("up to ")?;
        }
        f.write_str(&thousands(self.at_most))
    }
}

/// One workload as the log stands at 14:05:00.
#[derive(Clone, PartialEq, Debug)]
pub(crate) struct Workload {
    pub(crate) name: String,
    pub(crate) holder: String,
    pub(crate) epoch: String,
    pub(crate) stand: Stand,
    /// `stand` in words, with the reason when there is one.
    pub(crate) state: String,
    pub(crate) lag: String,
    /// The input records it has not read yet, once it has started.
    pub(crate) behind: Option<Lag>,
    pub(crate) last: String,
    /// Its last output as a path, for Why. `last` can be a claim.
    pub(crate) written: Option<String>,
    /// What its spec says, named, in the order to show it.
    pub(crate) spec: Vec<(&'static str, String)>,
    /// The streams it reads, as far as they are known.
    pub(crate) inputs: Vec<Input>,
    /// What feeds it, from its spec.
    pub(crate) ties: Ties,
    pub(crate) system: bool,
    /// Why it doesn't run, when that is known and nobody stopped it.
    pub(crate) trouble: Option<Trouble>,
}

/// Why a program doesn't run, as two pieces of text for a person.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Trouble {
    pub(crate) why: String,
    /// What to do about it, or what it waits for.
    pub(crate) next: String,
}

/// How a workload stands, for counting and colour.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Stand {
    Runs,
    /// It should run and no machine runs it yet.
    #[cfg_attr(not(all(feature = "desktop", unix)), allow(dead_code))]
    Waits,
    /// Someone stopped it.
    #[cfg_attr(not(all(feature = "desktop", unix)), allow(dead_code))]
    Stopped,
    /// Nothing runs it until a person acts.
    NeedsYou,
    /// Its records could not be read.
    #[cfg_attr(not(all(feature = "desktop", unix)), allow(dead_code))]
    Unknown,
}

impl Workload {
    pub(crate) fn needs_operator(&self) -> bool {
        self.stand == Stand::NeedsYou
    }

    /// Data should have come on one of its inputs, and did not.
    pub(crate) fn misses_data(&self) -> bool {
        self.inputs.iter().any(Input::late)
    }

    /// It runs and does not keep up with its input.
    pub(crate) fn falls_behind(&self) -> bool {
        self.stand == Stand::Runs && self.behind.is_some_and(|n| n.at_least > KEEPS_UP)
    }

    /// It runs, and its records do not say whether it keeps up.
    pub(crate) fn may_be_behind(&self) -> bool {
        self.stand == Stand::Runs
            && !self.falls_behind()
            && self.behind.is_none_or(|n| n.at_most > KEEPS_UP)
    }
}

fn w(name: &str, holder: &str, epoch: u64, state: &str, lag: &str, last: &str) -> Workload {
    Workload {
        name: name.to_string(),
        holder: holder.to_string(),
        epoch: epoch.to_string(),
        stand: Stand::Runs,
        state: state.to_string(),
        lag: lag.to_string(),
        behind: lag
            .split(' ')
            .next()
            .and_then(|n| n.parse().ok())
            .map(Lag::exact),
        last: last.to_string(),
        written: last
            .strip_prefix('@')
            .map(|at| format!("/proc/{name}@{}", at.replace(',', ""))),
        // The one whose records the sample has.
        spec: if name == "temp-alerts" {
            vec![
                ("Reads", "/proc/temp-stats".to_string()),
                ("Module", crate::trail::MODULE.to_string()),
                ("Owner", "jo@acme.example".to_string()),
                ("May ask for", "ninelives:inference/run@0.1.0".to_string()),
                (
                    "Limits",
                    "64 MiB of memory, 50,000,000 fuel a call".to_string(),
                ),
            ]
        } else {
            Vec::new()
        },
        inputs: inputs::sample(name),
        ties: ties(name),
        system: false,
        trouble: None,
    }
}

/// What feeds each program of the sample, and what it was started from.
fn ties(name: &str) -> Ties {
    let (stream, output, entry, settings): (_, _, _, &[(&str, &str)]) = match name {
        "temp-stats" => ("sensors.temp", None, None, &[]),
        "temp-alerts" => ("wl.temp-stats.out", None, None, &[]),
        "cam-dedupe" | "line-4-vision" => ("cameras.line-4", None, None, &[]),
        "ingest-sensors" => ("plant.gateways", None, None, &[]),
        "orders-fold" => (
            "shop.orders",
            None,
            Some("getfelix/rolling-summary"),
            &[("value", "/total"), ("key", "/shop"), ("every", "5m")],
        ),
        "billing-fold" => (
            "wl.orders-fold.out",
            Some("summary"),
            Some("getfelix/latest-value"),
            &[("key", "/key")],
        ),
        "counter" => ("shop.clicks", None, None, &[]),
        _ => return Ties::default(),
    };
    let settings = settings.iter();
    Ties {
        reads: vec![Read::of(stream, output)],
        entry: entry.map(str::to_string),
        settings: settings
            .map(|(id, value)| ((*id).to_string(), (*value).to_string()))
            .collect(),
    }
}

/// More records behind than this, and a workload counts as behind.
pub(crate) const KEEPS_UP: u64 = 10;

/// How a cluster's workloads stand, counted.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub(crate) struct Tally {
    pub(crate) all: u32,
    pub(crate) need_operator: u32,
    pub(crate) running: u32,
    /// Of those that run.
    pub(crate) behind: u32,
    /// Of those that run, where it is not known.
    pub(crate) unsure: u32,
    /// Stopped, or waiting for a machine.
    pub(crate) idle: u32,
    pub(crate) unknown: u32,
    /// The one furthest behind, and by how many records.
    pub(crate) most_behind: Option<(String, Lag)>,
    /// Those whose lag is not known at all.
    unmeasured: u32,
}

impl Tally {
    pub(crate) fn of(workloads: &[Workload]) -> Tally {
        let count = |f: &dyn Fn(&Workload) -> bool| {
            u32::try_from(workloads.iter().filter(|w| f(w)).count()).unwrap_or(u32::MAX)
        };
        Tally {
            all: count(&|_| true),
            need_operator: count(&Workload::needs_operator),
            running: count(&|w| w.stand == Stand::Runs),
            behind: count(&Workload::falls_behind),
            unsure: count(&Workload::may_be_behind),
            idle: count(&|w| matches!(w.stand, Stand::Waits | Stand::Stopped)),
            unknown: count(&|w| w.stand == Stand::Unknown),
            most_behind: workloads
                .iter()
                .filter(|w| w.stand != Stand::Stopped)
                .filter_map(|w| Some((w.name.clone(), w.behind.filter(|n| n.at_most > 0)?)))
                .max_by_key(|(_, n)| (n.at_most, n.at_least)),
            unmeasured: count(&|w| w.stand != Stand::Stopped && w.behind.is_none()),
        }
    }

    /// How many need `whom`: "1 needs you", "2 need you".
    pub(crate) fn needing(&self, whom: &str) -> String {
        let verb = if self.need_operator == 1 {
            "needs"
        } else {
            "need"
        };
        format!("{} {verb} {whom}", self.need_operator)
    }

    pub(crate) fn keeping_up(&self) -> u32 {
        self.running
            .saturating_sub(self.behind)
            .saturating_sub(self.unsure)
    }

    /// The workload furthest behind, in one line.
    pub(crate) fn furthest(&self) -> String {
        match &self.most_behind {
            Some((name, lag)) => format!("{name}, {lag}"),
            None if self.unmeasured > 0 => "not known".to_string(),
            None => "none".to_string(),
        }
    }

    /// The most records any workload is behind, their unit, and which it is.
    pub(crate) fn most(&self) -> (String, &'static str, String) {
        match &self.most_behind {
            Some((name, lag)) => (thousands(lag.at_most), lag.unit(), name.clone()),
            None if self.unmeasured > 0 => (
                "–".to_string(),
                "",
                format!("not known for {}", self.unmeasured),
            ),
            None => (
                "0".to_string(),
                "records",
                "every program keeps up".to_string(),
            ),
        }
    }
}

/// The machines as a list shows them.
pub(crate) fn hosts() -> Vec<Host> {
    machines()
        .into_iter()
        .map(|m| Host {
            id: m.id.to_string(),
            group: m.role.group().to_string(),
            lost: m.lost(),
            word: m
                .cpu_pct
                .map_or_else(|| "lost".to_string(), |p| format!("{p}%")),
            draining: facts(m.id).drained,
            holds: usize::try_from(m.slots_used).unwrap_or(0),
            report: report(&m),
        })
        .collect()
}

/// A sample machine's entry, for the pages as a cluster fills them.
fn report(m: &Machine) -> Report {
    if m.lost() {
        let seen = Some(NOW_MS.saturating_sub(30_000));
        return Report::Gone { seen };
    }
    let facts = facts(m.id);
    let mut labels = vec![
        "arch=x86_64".to_string(),
        format!("role={}", m.role.join_role()),
        format!(
            "pool={}",
            match m.role {
                Role::Core => "core",
                Role::Storage => "storage",
                Role::Worker => "workers",
                Role::Executor => "gpu",
            }
        ),
    ];
    if m.role == Role::Executor {
        labels.push("gpu=l40s".to_string());
    }
    Report::Read(Box::new(Says {
        version: "0.2.0".to_string(),
        max: m.slots.and_then(|n| usize::try_from(n).ok()).unwrap_or(0),
        held: usize::try_from(m.slots_used).unwrap_or(0),
        blocked: false,
        acked_drain: facts.drained,
        claims: "all",
        labels,
        serves: Vec::new(),
        abi: None,
        reads: 14,
        cores: Some(m.cores),
        memory_bytes: Some(u64::from(m.mem_gib).saturating_mul(1_073_741_824)),
        boot: Some(facts.boot_id.to_string()),
    }))
}

/// Needs-you first, then as the mockup orders them.
pub(crate) fn workloads() -> Vec<Workload> {
    let mut cam = w(
        "cam-dedupe",
        "none",
        0,
        "needs operator: module_missing",
        "not started",
        "none",
    );
    cam.stand = Stand::NeedsYou;
    let mut admission = w("admission", "core-1", 3, "running", "0", "@412");
    admission.system = true;
    let mut scheduler = w("scheduler", "core-2", 2, "running", "0", "@2,290");
    scheduler.system = true;
    vec![
        cam,
        w("temp-stats", "worker-3", 5, "running", "0", "@20,511"),
        w(
            "line-4-vision",
            "worker-1",
            1,
            "running, waiting on inference",
            "41 frames",
            "@57",
        ),
        w("temp-alerts", "worker-3", 2, "running", "2", "@9,412"),
        w(
            "ingest-sensors",
            "storage-1",
            3,
            "running",
            "14",
            "@771,040",
        ),
        w("billing-fold", "worker-1", 7, "running", "0", "@3,311"),
        w("orders-fold", "storage-2", 2, "running", "3", "@18,200"),
        w("counter", "storage-1", 1, "running", "0", "@5,021"),
        admission,
        scheduler,
    ]
}

/// One record of wl.temp-alerts.out, the workload the sample has records for.
pub(crate) struct Record {
    pub(crate) off: u32,
    pub(crate) time: &'static str,
    pub(crate) kind: &'static str,
    pub(crate) sum: &'static str,
    pub(crate) body: &'static str,
    pub(crate) note: &'static str,
    pub(crate) meta: &'static str,
}

impl Record {
    pub(crate) fn undecodable(&self) -> bool {
        self.kind == "undecodable"
    }
}

pub(crate) const RECORDS: [Record; 10] = [
    Record {
        off: 9412,
        time: "14:04:58",
        kind: "output",
        sum: "alert line-4 zone-2: 74.1 °C over 70 for 3 min",
        body: "{\n  \"zone\": \"line-4/zone-2\",\n  \"temp_c\": 74.1,\n  \"over_limit_s\": 184,\n  \"level\": \"warn\",\n  \"vision_check\": \"ok\"\n}",
        note: "",
        meta: "written by worker-3 · epoch 2 · input /proc/temp-stats@20511",
    },
    Record {
        off: 9411,
        time: "14:04:57",
        kind: "effect response",
        sum: "inference ok in 340 ms",
        body: "{\n  \"request\": 9409,\n  \"status\": \"ok\",\n  \"ms\": 340,\n  \"label\": \"no-smoke\"\n}",
        note: "",
        meta: "read from /stream/wl.temp-alerts.resp@77, written by gpu-1",
    },
    Record {
        off: 9410,
        time: "14:04:56",
        kind: "output",
        sum: "no alert: zone-1 58.0 °C",
        body: "{\n  \"zone\": \"line-4/zone-1\",\n  \"temp_c\": 58.0,\n  \"level\": \"none\"\n}",
        note: "",
        meta: "written by worker-3 · epoch 2",
    },
    Record {
        off: 9409,
        time: "14:04:56",
        kind: "effect request",
        sum: "inference/run, camera line-4-cam-2",
        body: "{\n  \"effect\": \"ninelives:inference/run@0.1.0\",\n  \"model\": \"smoke-v3\",\n  \"input\": \"frame line-4-cam-2 #88213\"\n}",
        note: "",
        meta: "written by worker-3 · epoch 2 · input /proc/temp-stats@20509",
    },
    Record {
        off: 9408,
        time: "14:04:52",
        kind: "output",
        sum: "operator note on zone-2",
        body: "{\n  \"zone\": \"line-4/zone-2\",\n  \"note\": \"sensor says \\x22recalibrated\\x22 at 13:50\"\n}",
        note: "Quote marks from the sensor are shown escaped, as \\x22, so text in a record cannot pass for part of this page.",
        meta: "written by worker-3 · epoch 2",
    },
    Record {
        off: 9407,
        time: "14:04:50",
        kind: "undecodable",
        sum: "shown as hex: no schema for version 3",
        body: "",
        note: "No decoder for record version 3. Showing the raw bytes.",
        meta: "written by worker-3 · epoch 2 · 18 bytes",
    },
    Record {
        off: 9406,
        time: "14:04:47",
        kind: "output",
        sum: "no alert: zone-3 61.2 °C",
        body: "{\n  \"zone\": \"line-4/zone-3\",\n  \"temp_c\": 61.2,\n  \"level\": \"none\"\n}",
        note: "",
        meta: "written by worker-3 · epoch 2",
    },
    Record {
        off: 9405,
        time: "14:04:44",
        kind: "output",
        sum: "no alert: zone-2 69.4 °C",
        body: "{\n  \"zone\": \"line-4/zone-2\",\n  \"temp_c\": 69.4,\n  \"level\": \"none\"\n}",
        note: "",
        meta: "written by worker-3 · epoch 2",
    },
    Record {
        off: 9404,
        time: "14:04:40",
        kind: "output",
        sum: "no alert: zone-1 57.6 °C",
        body: "{\n  \"zone\": \"line-4/zone-1\",\n  \"temp_c\": 57.6,\n  \"level\": \"none\"\n}",
        note: "",
        meta: "written by worker-3 · epoch 2",
    },
    Record {
        off: 9403,
        time: "14:04:37",
        kind: "effect response",
        sum: "timed out after 3 s",
        body: "{\n  \"request\": 9401,\n  \"status\": \"timeout\",\n  \"ms\": 3000\n}",
        note: "",
        meta: "read from /stream/wl.temp-alerts.resp@76, written by gpu-1",
    },
];

/// The bytes of the undecodable record 9407 (18 bytes, a version 3 header).
pub(crate) const RAW_9407: [u8; 18] = [
    0x76, 0x33, 0x3a, 0x01, 0x02, 0x7a, 0x6f, 0x6e, 0x65, 0x32, 0x00, 0x07, 0xff, 0x10, 0x6f, 0x6b,
    0x0a, 0x00,
];

/// Bytes as hex, 16 to a line.
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes
        .chunks(16)
        .map(|line| {
            line.iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// An effect request on temp-alerts: (offset, waiting s, running s, outcome).
pub(crate) const EFFECTS: [(u32, f64, f64, &str); 8] = [
    (9409, 0.05, 0.34, "ok, 340 ms"),
    (9401, 0.1, 3.0, "timeout, attempt 1 of 1"),
    (9396, 0.02, 0.31, "ok, 310 ms"),
    (9390, 0.6, 0.42, "ok, 420 ms"),
    (9384, 0.03, 0.29, "ok, 290 ms"),
    (9377, 0.04, 1.4, "error: model busy, attempt 1"),
    (9377, 0.02, 0.33, "ok, 330 ms, attempt 2"),
    (9371, 0.02, 0.36, "ok, 360 ms"),
];

/// temp-alerts' state after record `at` (9400 to 9412), rebuilt from the
/// snapshot at @9,000.
pub(crate) fn temp_alerts_state(at: u32) -> String {
    let n = at.saturating_sub(9400);
    let zone1 = if n >= 10 { "58.0" } else { "57.6" };
    let zone2 = if n >= 12 { "74.1" } else { "69.4" };
    let since = if n >= 9 { "\"14:01:54\"" } else { "null" };
    let pending = if n == 9 || n == 10 {
        "[\n    9409\n  ]"
    } else {
        "[]"
    };
    format!(
        "{{\n  \"alerts_open\": {},\n  \"last_temp_c\": {{\n    \"zone-1\": {zone1},\n    \"zone-2\": {zone2},\n    \"zone-3\": 61.2\n  }},\n  \"over_limit_since\": {since},\n  \"pending_inference\": {pending},\n  \"records_seen\": {}\n}}",
        u32::from(n >= 12),
        1_031_220_u32.saturating_add(n),
    )
}

/// `1234567` as `1,234,567`.
pub(crate) fn thousands(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len().saturating_add(digits.len() / 3));
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len().saturating_sub(i)) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clock_counts_from_13_40() {
        assert_eq!(clock(0), "13:40:00");
        assert_eq!(clock(LOST_S), "13:52:07");
        assert_eq!(clock(SPAN_S), "14:05:00");
    }

    #[test]
    fn a_tally_counts_each_workload_once() {
        let t = Tally::of(&workloads());
        assert_eq!((t.all, t.running, t.need_operator), (10, 9, 1));
        assert_eq!((t.keeping_up(), t.behind), (7, 2));
        assert_eq!(
            t.most(),
            ("41".to_string(), "records", "line-4-vision".to_string())
        );
        assert_eq!(t.keeping_up() + t.behind + t.need_operator, t.all);
        assert_eq!(Tally::of(&[]), Tally::default());
        assert_eq!(t.needing("you"), "1 needs you");
        assert_eq!(Tally::default().needing("you"), "0 need you");
    }

    #[test]
    fn a_workloads_last_record_has_a_path() {
        let row = |last| w("a", "node-1", 1, "running", "0", last);
        assert_eq!(row("@1,234").written.as_deref(), Some("/proc/a@1234"));
        assert_eq!(row("none").written, None);
    }

    #[test]
    fn what_is_not_known_is_not_counted_as_keeping_up() {
        let mut row = w("a", "node-1", 1, "running", "0", "@1");
        let tally = |row: &Workload| Tally::of(std::slice::from_ref(row));
        assert_eq!(tally(&row).keeping_up(), 1);
        row.behind = None;
        let t = tally(&row);
        assert_eq!((t.keeping_up(), t.behind, t.unsure), (0, 0, 1));
        assert_eq!(t.most().2, "not known for 1");
        assert_eq!(t.furthest(), "not known");
        // Beside one that is known it is left out, and is not a 0.
        let mut other = w("b", "node-1", 1, "running", "3", "@1");
        let both = Tally::of(&[row.clone(), other.clone()]);
        assert_eq!(both.furthest(), "b, 3");
        assert_eq!((both.keeping_up(), both.unsure), (1, 1));
        other.behind = Some(Lag::exact(0));
        let both = Tally::of(&[row.clone(), other]);
        assert_eq!(both.most().2, "not known for 1");
        row.stand = Stand::Waits;
        assert_eq!(tally(&row).most().2, "not known for 1");
        row.stand = Stand::Runs;
        row.behind = Some(Lag {
            at_least: 0,
            at_most: 1_500,
        });
        let t = tally(&row);
        assert_eq!((t.keeping_up(), t.behind, t.unsure), (0, 0, 1));
        assert_eq!(t.most(), ("1,500".into(), "records at most", "a".into()));
        assert_eq!(row.behind.unwrap().to_string(), "up to 1,500");
        row.behind = Some(Lag {
            at_least: 11,
            at_most: 1_011,
        });
        assert_eq!((tally(&row).behind, tally(&row).unsure), (1, 0));
    }

    #[test]
    fn on_timeline_reads_clock_times() {
        assert_eq!(on_timeline("13:40:00"), Some(0));
        assert_eq!(on_timeline("14:04:58"), Some(1498));
        assert_eq!(on_timeline("13:21:44"), None);
        assert_eq!(on_timeline("14:05:01"), None);
        assert_eq!(on_timeline("nonsense"), None);
    }

    #[test]
    fn worker_2_is_lost_after_its_last_report() {
        assert!(held("worker-2", LOST_S - 1).is_some());
        assert!(held("worker-2", LOST_S).is_none());
    }

    #[test]
    fn temp_stats_has_one_holder_or_none_at_every_second() {
        for s in 0..=SPAN_S {
            let holders = ["worker-2", "worker-3"]
                .iter()
                .filter(|id| {
                    held(id, s)
                        .unwrap_or_default()
                        .iter()
                        .any(|(w, _)| *w == "temp-stats")
                })
                .count();
            assert!(holders <= 1, "two holders at {s}");
        }
    }

    #[test]
    fn needs_operator_comes_first() {
        let ws = workloads();
        assert!(ws.first().is_some_and(|w| w.needs_operator()));
        assert_eq!(ws.iter().filter(|w| w.needs_operator()).count(), 1);
    }

    #[test]
    fn thousands_groups_digits() {
        assert_eq!(thousands(0), "0");
        assert_eq!(thousands(999), "999");
        assert_eq!(thousands(1_043), "1,043");
        assert_eq!(thousands(771_040), "771,040");
    }

    #[test]
    fn hex_breaks_lines_at_16_bytes() {
        let h = hex(&RAW_9407);
        assert_eq!(h.lines().count(), 2);
        assert!(h.starts_with("76 33 3a"));
    }
}
