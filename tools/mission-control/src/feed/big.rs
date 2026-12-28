//! The sample at the size mission control is checked for: 500 machines and
//! 5,000 programs, each made from its number so every load is the same.

use std::collections::BTreeMap;

use super::{Host, Report, Says};
use crate::data::{Lag, Stand, Trouble, Workload, thousands};
use crate::links::{Read, Ties};
use crate::teams::NOW_MS;

const MACHINES: usize = 500;
const PROGRAMS: usize = 5_000;
/// A hundred machines each.
const HALLS: [&str; 5] = ["ashford", "birch", "cedar", "dover", "elm"];
const JOBS: [&str; 10] = [
    "temp-alerts",
    "billing-fold",
    "orders-fold",
    "ingest-sensors",
    "vision-check",
    "vibration-watch",
    "energy-meter",
    "door-events",
    "batch-report",
    "stock-count",
];
const SITES: [&str; 10] = [
    "line", "cell", "dock", "press", "oven", "pack", "paint", "mill", "yard", "lab",
];

fn hall(i: usize) -> &'static str {
    HALLS.get(i / 100).copied().unwrap_or("annex")
}

fn machine(i: usize) -> String {
    format!("{}-{:03}", hall(i), (i % 100).saturating_add(1))
}

fn name(i: usize) -> String {
    match i {
        100 => "admission".to_string(),
        2_600 => "scheduler".to_string(),
        4_100 => "projector".to_string(),
        _ => {
            // The three parts are the number's digits, so no two are alike.
            let job = JOBS.get(i % 10).copied().unwrap_or("job");
            let site = SITES.get((i / 10) % 10).copied().unwrap_or("site");
            format!("{job}-{site}-{}", (i / 100).saturating_add(1))
        }
    }
}

/// Of ten programs in a row, the second reads the first and so on for four of
/// them. The rest read a sensor each.
fn ties(i: usize) -> Ties {
    let read = match i % 10 {
        1..=3 => Read::of(&format!("wl.{}.out", name(i.saturating_sub(1))), None),
        _ => Read::of(&format!("plant.sensor-{}", i / 10), None),
    };
    Ties {
        reads: vec![read],
        ..Ties::default()
    }
}

fn program(i: usize) -> Workload {
    let name = name(i);
    let n = u64::try_from(i).unwrap_or(0);
    // A dozen need an operator, and fifty are behind.
    let stuck = i % 417 == 5;
    let behind = (!stuck).then(|| {
        Lag::exact(if i % 100 == 42 {
            (n / 10).saturating_add(11)
        } else {
            n % 5
        })
    });
    let offset = n.saturating_mul(13).saturating_add(100);
    Workload {
        holder: if stuck {
            "none".to_string()
        } else {
            machine(i % MACHINES)
        },
        epoch: (n % 7).saturating_add(1).to_string(),
        stand: if stuck { Stand::NeedsYou } else { Stand::Runs },
        state: if stuck {
            "needs operator: module_missing".to_string()
        } else {
            "running".to_string()
        },
        lag: behind.map_or_else(|| "not started".to_string(), |lag| lag.to_string()),
        behind,
        last: if stuck {
            "none".to_string()
        } else {
            format!("@{}", thousands(offset))
        },
        written: (!stuck).then(|| format!("/proc/{name}@{offset}")),
        spec: Vec::new(),
        inputs: Vec::new(),
        ties: ties(i),
        system: matches!(i, 100 | 2_600 | 4_100),
        trouble: stuck.then(|| Trouble {
            why: "Every machine passes over it: Module missing.".to_string(),
            next: "Run the same module again under its name, which stores it anew.".to_string(),
        }),
        name,
    }
}

/// In the order a cluster's are listed: those that need someone first, felixd's
/// own last.
pub(super) fn workloads() -> Vec<Workload> {
    let mut all: Vec<Workload> = (0..PROGRAMS).map(program).collect();
    all.sort_by(|a, b| {
        let key = |w: &Workload| (!w.needs_operator(), w.system);
        key(a).cmp(&key(b)).then_with(|| a.name.cmp(&b.name))
    });
    all
}

fn host(i: usize, holds: usize) -> Host {
    let lost = i % 125 == 7;
    let draining = i % 100 == 13;
    let report = if lost {
        Report::Gone {
            seen: Some(NOW_MS.saturating_sub(30_000)),
        }
    } else if i % 200 == 21 {
        Report::Unreadable("its entry is in a newer format".to_string())
    } else {
        Report::Read(Box::new(Says {
            version: "0.3.0".to_string(),
            max: 16,
            held: holds,
            blocked: false,
            acked_drain: draining,
            claims: "all",
            labels: vec!["arch=x86_64".to_string(), format!("hall={}", hall(i))],
            serves: Vec::new(),
            abi: None,
            reads: 14,
            cores: Some(32),
            memory_bytes: Some(137_438_953_472),
            boot: Some(format!("{i:08x}")),
        }))
    };
    Host {
        id: machine(i),
        group: "Machines".to_string(),
        lost,
        word: if lost {
            "lost".to_string()
        } else {
            format!("{}%", (i % 50).saturating_add(20))
        },
        draining,
        holds,
        report,
    }
}

/// By id, as a cluster's are.
pub(super) fn hosts() -> Vec<Host> {
    let mut held: BTreeMap<String, usize> = BTreeMap::new();
    for w in workloads() {
        let n = held.entry(w.holder).or_default();
        *n = n.saturating_add(1);
    }
    (0..MACHINES)
        .map(|i| host(i, held.get(&machine(i)).copied().unwrap_or(0)))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::data::Tally;

    #[test]
    fn it_has_the_size_it_says() {
        let (machines, programs) = (hosts(), workloads());
        assert_eq!((machines.len(), programs.len()), (500, 5_000));
        let t = Tally::of(&programs);
        assert_eq!((t.need_operator, t.behind), (12, 50));
        assert_eq!(programs.iter().filter(|w| w.system).count(), 3);
        assert_eq!(machines.iter().filter(|m| m.lost).count(), 4);
        assert_eq!(machines.iter().filter(|m| m.draining).count(), 5);
        let unreadable = |m: &&Host| matches!(m.report, Report::Unreadable(_));
        assert_eq!(machines.iter().filter(unreadable).count(), 3);
        assert!(programs.iter().take(12).all(Workload::needs_operator));
    }

    #[test]
    fn names_are_unique() {
        let programs: BTreeSet<String> = workloads().into_iter().map(|w| w.name).collect();
        assert_eq!(programs.len(), 5_000);
        let machines: BTreeSet<String> = hosts().into_iter().map(|m| m.id).collect();
        assert_eq!(machines.len(), 500);
    }

    #[test]
    fn every_holder_is_a_machine_and_holds_are_spread() {
        let machines = hosts();
        let ids: BTreeSet<&str> = machines.iter().map(|m| m.id.as_str()).collect();
        for w in workloads() {
            if w.needs_operator() {
                assert_eq!(w.holder, "none");
            } else {
                assert!(ids.contains(w.holder.as_str()), "{}", w.holder);
            }
        }
        assert_eq!(machines.iter().map(|m| m.holds).sum::<usize>(), 4_988);
        assert!(machines.iter().all(|m| (9..=10).contains(&m.holds)));
    }
}
