//! Which two machines keep a new volume's copies.
//!
//! Only facts on the log and what this controller already promised count.
//! A machine fits when it carries the plugin, every label the volume asks
//! for, and room for the full length beside what is promised on it already
//! (0021 promises no more than there is). The first copy goes to the
//! machine with the most room left after it, then the first by name. The
//! second goes to the best of the rest on another site, else on another
//! rack, where the machines carry `site=` and `rack=` labels, and else to
//! the best of the rest.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

/// The plugin a machine must carry to keep a copy.
pub const PLUGIN: &str = "storage-replicated";

/// A machine's facts, as its service reports them.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Machine {
    /// Bytes of the plugin's quota on the data partition.
    pub room_bytes: u64,
    pub labels: BTreeSet<String>,
    /// The plugins whose host part it runs.
    pub plugins: BTreeSet<String>,
}

impl Machine {
    fn label(&self, key: &str) -> Option<&str> {
        self.labels
            .iter()
            .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
    }
}

/// Label prefixes that dedicate a machine exclusively to volumes carrying the
/// same label (#348).
pub const EXCLUSIVE_PREFIXES: [&str; 3] = ["tenant=", "trust=", "dedicated="];

/// Whether `label` is an exclusive isolation label (taint).
#[must_use]
pub fn is_exclusive_label(label: &str) -> bool {
    EXCLUSIVE_PREFIXES.iter().any(|p| label.starts_with(p))
}

/// Why a machine was passed over.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Reason {
    NoPlugin,
    Label(String),
    Dedicated(String),
    Room { left: u64 },
}

/// The two machines, or why each one was passed over when fewer than two fit.
/// The machines that fit, best first, and why the others were passed over.
fn fitting<'m>(
    machines: &'m BTreeMap<String, Machine>,
    promised: &BTreeMap<String, u64>,
    length: u64,
    labels: &BTreeSet<String>,
) -> (Vec<(&'m String, &'m Machine)>, BTreeMap<String, Reason>) {
    let mut passed = BTreeMap::new();
    let mut fit: Vec<(u64, &String, &Machine)> = Vec::new();
    for (name, machine) in machines {
        let left = machine
            .room_bytes
            .saturating_sub(promised.get(name).copied().unwrap_or(0));
        if !machine.plugins.contains(PLUGIN) {
            passed.insert(name.clone(), Reason::NoPlugin);
        } else if let Some(missing) = labels.iter().find(|l| !machine.labels.contains(*l)) {
            passed.insert(name.clone(), Reason::Label(missing.clone()));
        } else if let Some(taint) = machine
            .labels
            .iter()
            .find(|l| is_exclusive_label(l) && !labels.contains(*l))
        {
            passed.insert(name.clone(), Reason::Dedicated(taint.clone()));
        } else if left < length {
            passed.insert(name.clone(), Reason::Room { left });
        } else {
            fit.push((left.saturating_sub(length), name, machine));
        }
    }
    // Most room left first; names break ties, and the map gave them in order.
    fit.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(b.1)));
    (fit.into_iter().map(|(_, n, m)| (n, m)).collect(), passed)
}

/// Of `candidates`, in their order, the first on another site from `other`,
/// else on another rack, else the first.
fn apart_from<'m>(
    other: &Machine,
    candidates: impl Iterator<Item = (&'m String, &'m Machine)>,
) -> Option<&'m String> {
    let differs = |m: &Machine, key: &str| matches!((other.label(key), m.label(key)), (Some(a), Some(b)) if a != b);
    let score = |m: &Machine| {
        u8::from(differs(m, "site"))
            .saturating_mul(2)
            .saturating_add(u8::from(differs(m, "rack")))
    };
    let mut best: Option<(u8, &String)> = None;
    for (name, m) in candidates {
        let s = score(m);
        if best.is_none_or(|(b, _)| s > b) {
            best = Some((s, name));
        }
    }
    best.map(|(_, name)| name)
}

pub fn choose(
    machines: &BTreeMap<String, Machine>,
    promised: &BTreeMap<String, u64>,
    length: u64,
    labels: &BTreeSet<String>,
) -> Result<[String; 2], BTreeMap<String, Reason>> {
    let (fit, passed) = fitting(machines, promised, length, labels);
    let mut fit = fit.into_iter();
    let Some((first, first_machine)) = fit.next() else {
        return Err(passed);
    };
    match apart_from(first_machine, fit) {
        Some(second) => Ok([first.clone(), second.clone()]),
        None => Err(passed),
    }
}

/// A machine for a copy made again: one that fits and keeps none of the
/// volume's copies yet, apart from `keep`, the copy that stays, as the
/// second copy of a new volume is.
pub fn choose_one(
    machines: &BTreeMap<String, Machine>,
    promised: &BTreeMap<String, u64>,
    length: u64,
    labels: &BTreeSet<String>,
    placed: &BTreeSet<String>,
    keep: &str,
) -> Option<String> {
    let (fit, _) = fitting(machines, promised, length, labels);
    let keep = machines.get(keep).cloned().unwrap_or_default();
    apart_from(&keep, fit.into_iter().filter(|(n, _)| !placed.contains(*n))).cloned()
}

#[cfg(test)]
mod tests;
