//! Virtual machines as a cluster's records tell of them
//! (docs/components/vm-placement.md, "Outputs"). `vm-placement` keeps where
//! each is and what it should be, and the driver on its machine what it does.
//! Those are two reads with a grant each, so either can be missing. The whole
//! sample's are in `plugins.rs`.

use std::collections::BTreeMap;

use crate::data::thousands;
use crate::feed::Hollow;
use crate::names::Thing;

// The same from a cluster, through the reader.
#[cfg(all(feature = "desktop", unix))]
pub(crate) mod read;

/// What a person needs to read where they are, as for the volumes: the
/// records are on one stream.
pub(crate) const PLACED_GRANT: &str = crate::volumes::kept::GRANT;

/// What a person needs to read how they run.
pub(crate) const RUNS_GRANT: &str = "cache.read on views and observed";

/// Where every VM is, and how much of the records was read.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub(crate) struct Placed {
    /// By name: what the record says, or why this build cannot read it.
    pub(crate) vms: Vec<(String, Result<Record, String>)>,
    /// Older records were not read, and reading began at this one.
    pub(crate) from: Option<u64>,
}

/// What `vm-placement`'s record of a VM says.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Record {
    pub(crate) host: String,
    pub(crate) owner: String,
    /// The offset of the decision that made it.
    pub(crate) made: u64,
    /// What its machine does not do for it, in the machine's own words.
    pub(crate) refused: Option<String>,
}

/// How every VM runs, by name.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub(crate) struct Runs {
    pub(crate) vms: Vec<(String, Run)>,
    /// How many were left out because no path can have their names.
    pub(crate) unnamed: usize,
}

/// What is wanted of a VM, and what its machine last said of it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Run {
    /// The version of what is wanted: its offset on `vm-placement`'s stream.
    pub(crate) at: u64,
    pub(crate) wants: Result<Wants, String>,
    /// `None` until its machine says something of it.
    pub(crate) seen: Option<Result<Seen, String>>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Wants {
    pub(crate) on: bool,
    pub(crate) vcpus: u64,
    pub(crate) memory_mib: u64,
    pub(crate) disks: Vec<Disk>,
    /// The MAC of each network card.
    pub(crate) cards: Vec<String>,
}

/// A disk, by its volume's id or shared image's digest.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Disk {
    pub(crate) id: String,
    pub(crate) serial: Option<String>,
    pub(crate) boot: bool,
    pub(crate) read_only: bool,
    pub(crate) image: bool,
}

/// What the driver on its machine says.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Seen {
    pub(crate) state: String,
    pub(crate) host: String,
    /// The version it was started with, while it runs.
    pub(crate) runs: Option<u64>,
    /// Why its guest is held still, if it is.
    pub(crate) paused: Option<String>,
    /// Its guest powered it off.
    pub(crate) by_guest: bool,
    /// Last unexpected exit code/signal from the VM driver, when crashed.
    pub(crate) exit: Option<String>,
    /// Consecutive crash count from the VM driver, when crashed.
    pub(crate) crashes: Option<u64>,
}

impl Hollow for Placed {
    fn hollow(&self) -> bool {
        self.vms.is_empty() && self.from.is_none()
    }
}

impl Hollow for Runs {
    fn hollow(&self) -> bool {
        self.vms.is_empty() && self.unnamed == 0
    }
}

/// What was read of the VMs is not all there is, a sentence for each reason.
pub(crate) fn left_out(placed: Option<&Placed>, runs: Option<&Runs>) -> Vec<String> {
    let mut out = Vec::new();
    match placed.and_then(|p| p.from) {
        None => {}
        Some(0) => out.push(
            "Some records were gone before they could be read. The machine, the owner or the problem of a virtual machine may be missing here."
                .to_string(),
        ),
        Some(from) => out.push(format!(
            "Records before @{} were not read. A virtual machine that was last placed or had its last problem before then shows no owner here.",
            thousands(from)
        )),
    }
    match runs.map_or(0, |r| r.unnamed) {
        0 => {}
        1 => {
            out.push("1 virtual machine is left out because its name cannot be shown.".to_string())
        }
        n => out.push(format!(
            "{} virtual machines are left out because their names cannot be shown.",
            thousands(u64::try_from(n).unwrap_or(u64::MAX))
        )),
    }
    out
}

/// One virtual machine, with what is known of it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Vm {
    pub(crate) name: String,
    pub(crate) record: Option<Result<Record, String>>,
    pub(crate) run: Option<Run>,
}

/// Every VM that either read tells of, by name.
pub(crate) fn joined(placed: Option<&Placed>, runs: Option<&Runs>) -> Vec<Vm> {
    let mut all: BTreeMap<&str, Vm> = BTreeMap::new();
    let vm = |name: &str| Vm {
        name: name.to_string(),
        record: None,
        run: None,
    };
    for (name, record) in placed.into_iter().flat_map(|p| &p.vms) {
        all.entry(name).or_insert_with(|| vm(name)).record = Some(record.clone());
    }
    for (name, run) in runs.into_iter().flat_map(|r| &r.vms) {
        all.entry(name).or_insert_with(|| vm(name)).run = Some(run.clone());
    }
    all.into_values().collect()
}

/// How a VM stands.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Stand {
    /// The lowest needs a person most.
    pub(crate) rank: u8,
    pub(crate) dot: &'static str,
    pub(crate) word: String,
    /// What it means for the person.
    pub(crate) means: String,
}

fn stand(dot: &'static str, word: &str, means: &str) -> Stand {
    Stand {
        rank: if dot == "bad" { 1 } else { 3 },
        dot,
        word: word.to_string(),
        means: means.to_string(),
    }
}

impl Run {
    pub(crate) fn seen(&self) -> Option<&Seen> {
        self.seen.as_ref()?.as_ref().ok()
    }

    pub(crate) fn wants(&self) -> Option<&Wants> {
        self.wants.as_ref().ok()
    }

    /// It was changed after it started, and runs as it was before.
    pub(crate) fn changed(&self) -> bool {
        let runs = self.seen().and_then(|s| s.runs);
        runs.is_some_and(|version| version < self.at) && self.wants().is_some_and(|w| w.on)
    }

    fn stand(&self) -> Stand {
        let wants = match &self.wants {
            Ok(wants) => wants,
            Err(why) => return unreadable(why),
        };
        let seen = match &self.seen {
            None if wants.on => {
                return stand(
                    "warn",
                    "waiting to start",
                    "Its machine has not said anything of it yet.",
                );
            }
            None => {
                return stand(
                    "dim",
                    "stopped",
                    "It is not to run, and its machine has not said anything of it yet.",
                );
            }
            Some(Err(why)) => return unreadable(why),
            Some(Ok(seen)) => seen,
        };
        match seen.paused.as_deref() {
            None => {}
            Some("disk-full") => {
                return stand(
                    "bad",
                    "paused",
                    "A write failed because its machine's disk is full. It goes on by itself once there is room.",
                );
            }
            Some(_) => {
                return stand(
                    "warn",
                    "paused",
                    "It is held still until its machine has room for it.",
                );
            }
        }
        match (seen.state.as_str(), wants.on) {
            ("running", true) => stand("ok", "running", ""),
            ("running" | "starting" | "stopping", false) => stand(
                "warn",
                "stopping",
                "It was asked to stop, and its machine powers it down.",
            ),
            ("starting", true) => stand("warn", "starting", ""),
            ("stopping", true) => stand(
                "warn",
                "stopping",
                "It goes off first. Then its machine starts it again.",
            ),
            ("stopped", _) if seen.by_guest => stand(
                "dim",
                "stopped",
                "Its guest powered it off. It stays off until somebody starts it.",
            ),
            ("stopped", false) => stand(
                "dim",
                "stopped",
                "It is off, and keeps its disks and its addresses.",
            ),
            ("stopped", true) => stand(
                "warn",
                "waiting to start",
                "It is wanted on, and its machine has not started it yet.",
            ),
            ("crashed", true) => {
                let mut detail = Vec::new();
                if let Some(exit) = &seen.exit {
                    detail.push(exit.clone());
                }
                if let Some(n) = seen.crashes.filter(|&n| n > 0) {
                    detail.push(format!("crash #{n}"));
                }
                let means = if detail.is_empty() {
                    "It ended without being asked to. Its machine starts it again.".to_string()
                } else {
                    format!(
                        "It ended without being asked to ({}). Its machine starts it again.",
                        detail.join(", ")
                    )
                };
                stand("bad", "crashed", &means)
            }
            ("crashed", false) => stand(
                "dim",
                "stopped",
                "It ended without being asked to, and it is not wanted on.",
            ),
            ("fenced", _) => stand(
                "bad",
                "fenced",
                "Its machine lost the right to run it and cut it off from its disks.",
            ),
            (other, _) => stand("warn", other, ""),
        }
    }
}

fn unreadable(why: &str) -> Stand {
    let means = format!("This build cannot read what the cluster keeps of it: {why}");
    Stand {
        rank: 2,
        ..stand("bad", "not readable", &means)
    }
}

impl Vm {
    pub(crate) fn record(&self) -> Option<&Record> {
        self.record.as_ref()?.as_ref().ok()
    }

    /// The machine it is on.
    pub(crate) fn host(&self) -> Option<&str> {
        let seen = || Some(self.run.as_ref()?.seen()?.host.as_str());
        self.record().map(|r| r.host.as_str()).or_else(seen)
    }

    /// What its machine refuses to do for it.
    pub(crate) fn refused(&self) -> Option<&str> {
        self.record()?.refused.as_deref()
    }

    /// How it stands when the machines in `down` do not report. `runs` says
    /// whether how VMs run was read at all.
    pub(crate) fn stand(&self, runs: bool, down: &[String]) -> Stand {
        let host = self.host().filter(|h| down.iter().any(|d| d == h));
        let mut stands = match (&self.run, &self.record, host) {
            (_, _, Some(host)) => stand(
                "bad",
                "machine down",
                &format!(
                    "{host} does not report. If its disks are all kept on two machines, it is started \
                     on the other one. If not, it is out of reach until {host} is back."
                ),
            ),
            (Some(run), ..) => run.stand(),
            (None, Some(Err(why)), _) => unreadable(why),
            (None, _, _) if runs => stand(
                "warn",
                "being made",
                "Its disks are made ready on its machine. Then it starts.",
            ),
            _ => stand("dim", "not known", "How it runs was not read."),
        };
        if self.refused().is_some() {
            stands.rank = 0;
            stands.dot = "bad";
        }
        stands
    }
}

/// What the pages show of virtual machines with `?state=`: other names than
/// the whole sample's, so the page check can tell when those get in.
pub(crate) fn sample() -> (Placed, Runs) {
    let record = |host: &str, made: u64, refused: Option<&str>| {
        Ok(Record {
            host: host.to_string(),
            owner: "sam@getfelix.dev".to_string(),
            made,
            refused: refused.map(str::to_string),
        })
    };
    let run =
        |at: u64, on: bool, disks: &[&str], cards: &[u8], seen: Option<(&str, &str, u64)>| Run {
            at,
            wants: Ok(Wants {
                on,
                vcpus: 4,
                memory_mib: 8192,
                disks: (0u8..)
                    .zip(disks)
                    .map(|(n, id)| Disk {
                        id: id.to_string(),
                        serial: Some(format!("disk{n}")),
                        boot: n == 0,
                        read_only: false,
                        image: false,
                    })
                    .collect(),
                cards: cards
                    .iter()
                    .map(|n| format!("02:4e:00:00:00:{n:02x}"))
                    .collect(),
            }),
            seen: seen.map(|(state, host, version)| {
                Ok(Seen {
                    state: state.to_string(),
                    host: host.to_string(),
                    runs: (state == "running").then_some(version),
                    paused: None,
                    by_guest: false,
                    exit: None,
                    crashes: None,
                })
            }),
        };
    let named = |name: &str| name.to_string();
    let placed = Placed {
        vms: vec![
            (named("batch"), record("worker-1", 171, None)),
            (named("ci"), record("worker-2", 247, None)),
            (named("db"), record("worker-3", 230, None)),
            (
                named("files"),
                record(
                    "worker-1",
                    263,
                    Some("its disk photos: too little room: 120 GiB asked for, 64 GiB free"),
                ),
            ),
            (
                named("legacy"),
                Err("format 2, not 1, the VM records this build reads".to_string()),
            ),
            (named("web"), record("worker-3", 301, None)),
        ],
        from: None,
    };
    let runs = Runs {
        vms: vec![
            (
                named("batch"),
                run(
                    410,
                    false,
                    &["vab"],
                    &[4],
                    Some(("stopped", "worker-1", 410)),
                ),
            ),
            (
                named("ci"),
                run(
                    402,
                    true,
                    &["vf7"],
                    &[1],
                    Some(("running", "worker-2", 402)),
                ),
            ),
            // Changed since it was started.
            (
                named("db"),
                run(
                    433,
                    true,
                    &["ve6"],
                    &[2, 5],
                    Some(("running", "worker-3", 398)),
                ),
            ),
            (
                named("web"),
                run(
                    415,
                    true,
                    &["v12d-d0"],
                    &[3],
                    Some(("running", "worker-3", 415)),
                ),
            ),
        ],
        unnamed: 0,
    };
    (placed, runs)
}

/// The same as the tree of names lists them.
pub(crate) fn sample_things() -> Vec<Thing> {
    let (placed, runs) = sample();
    joined(Some(&placed), Some(&runs))
        .into_iter()
        .filter_map(|vm| {
            let stand = vm.run.as_ref()?.stand();
            let host = vm.host()?.to_string();
            Some(Thing {
                says: format!("{} on {host}", stand.word),
                dot: stand.dot,
                host: Some(host),
                id: vm.name,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests;
