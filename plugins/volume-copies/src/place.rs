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

/// The plugin a machine must carry to keep a copy.
pub const PLUGIN: &str = "storage-replicated";

/// A machine's facts, as its service reports them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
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

/// Why a machine was passed over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reason {
    NoPlugin,
    Label(String),
    Room { left: u64 },
}

/// The two machines, or why each one was passed over when fewer than two fit.
pub fn choose(
    machines: &BTreeMap<String, Machine>,
    promised: &BTreeMap<String, u64>,
    length: u64,
    labels: &BTreeSet<String>,
) -> Result<[String; 2], BTreeMap<String, Reason>> {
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
        } else if left < length {
            passed.insert(name.clone(), Reason::Room { left });
        } else {
            fit.push((left.saturating_sub(length), name, machine));
        }
    }
    // Most room left first; names break ties, and the map gave them in order.
    fit.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(b.1)));
    let mut fit = fit.into_iter();
    let Some((_, first, first_machine)) = fit.next() else {
        return Err(passed);
    };
    let differs = |m: &Machine, key: &str| matches!((first_machine.label(key), m.label(key)), (Some(a), Some(b)) if a != b);
    // Another site is best, then another rack; among equals, the order above.
    let apart = |m: &Machine| {
        u8::from(differs(m, "site"))
            .saturating_mul(2)
            .saturating_add(u8::from(differs(m, "rack")))
    };
    let mut second: Option<(u8, &String)> = None;
    for (_, name, m) in fit {
        let score = apart(m);
        if second.is_none_or(|(best, _)| score > best) {
            second = Some((score, name));
        }
    }
    let second = second.map(|(_, name)| name.clone());
    match second {
        Some(second) => Ok([first.clone(), second]),
        None => Err(passed),
    }
}

#[cfg(test)]
mod tests;
