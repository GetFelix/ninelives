//! Figures of machines and VMs (docs/components/figures.md), the parts that
//! do no I/O:
//!
//! - [`read`]: a machine's own counters, from the text the kernel and the
//!   services give, and the difference of two readings.
//! - [`report`]: what `nl-figures` writes to `inputs.figures` every 10 seconds,
//!   written and read back.
//! - [`fold`]: the history that graphs are drawn from, in minutes, hours and
//!   days, folded from reports.
//! - [`history`]: the `figures` workload, around those folds, with
//!   [`kept`] for when a view is deleted.
//! - [`rules`]: when an alert starts and ends. The page for a new rule runs it
//!   over minutes.
//! - [`watch`]: the `alerts` workload, which runs the rules over reports.
//! - [`place`] and [`state`]: what both workloads read of `vm-placement`, and
//!   how they write a snapshot.
//!
//! All of it is in whole numbers and takes the time from its caller, so that
//! a replay of the log finds the same averages and the same alerts (F5). What
//! couldn't be read is [`None`] everywhere, and never 0 (F3).

#![deny(unsafe_code)]

use serde::{Deserialize, Serialize};

pub mod fold;
pub mod history;
pub mod kept;
pub mod notify;
pub mod place;
pub mod read;
pub mod report;
pub mod rules;
pub mod state;
pub mod watch;

/// The figures that a machine or a VM can have. The list is fixed: a new one is
/// a change of this code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Figure {
    /// Processor time in thousandths, of the whole machine or of a VM's vCPUs.
    Cpu,
    /// Memory in use, in thousandths.
    Mem,
    /// A machine's memory, or what a VM takes of it, in KiB.
    MemKib,
    /// How full the data partition is, in thousandths.
    Data,
    /// Bytes read from disks each second.
    Rd,
    /// Bytes written to disks each second.
    Wr,
    /// Bytes that came in from the network each second.
    Rx,
    /// Bytes that went out to the network each second.
    Tx,
}

impl Figure {
    pub const ALL: [Figure; 8] = [
        Figure::Cpu,
        Figure::Mem,
        Figure::MemKib,
        Figure::Data,
        Figure::Rd,
        Figure::Wr,
        Figure::Rx,
        Figure::Tx,
    ];

    /// Its name in a report, a view and a rule.
    pub fn name(self) -> &'static str {
        match self {
            Figure::Cpu => "cpu",
            Figure::Mem => "mem",
            Figure::MemKib => "mem_kib",
            Figure::Data => "data",
            Figure::Rd => "rd",
            Figure::Wr => "wr",
            Figure::Rx => "rx",
            Figure::Tx => "tx",
        }
    }

    pub fn named(name: &str) -> Option<Figure> {
        Figure::ALL.into_iter().find(|f| f.name() == name)
    }

    /// The largest value it can have. A share ends at 1000. For the rest it is
    /// what no machine reaches (an exbibyte), so that sums over years fit.
    pub fn max(self) -> u64 {
        match self {
            Figure::Cpu | Figure::Mem | Figure::Data => 1000,
            Figure::MemKib | Figure::Rd | Figure::Wr | Figure::Rx | Figure::Tx => 1 << 60,
        }
    }
}

/// One value for each figure that could be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Figures([Option<u64>; Figure::ALL.len()]);

impl Figures {
    pub fn get(&self, figure: Figure) -> Option<u64> {
        self.0.get(figure as usize).copied().flatten()
    }

    /// Sets a figure, or takes it away. A value over [`Figure::max`] is that.
    pub fn set(&mut self, figure: Figure, value: Option<u64>) {
        if let Some(place) = self.0.get_mut(figure as usize) {
            *place = value.map(|v| v.min(figure.max()));
        }
    }

    pub fn is_empty(&self) -> bool {
        self.0.iter().all(Option::is_none)
    }

    /// The figures there are, in the order of [`Figure::ALL`].
    pub fn iter(&self) -> impl Iterator<Item = (Figure, u64)> + '_ {
        Figure::ALL
            .into_iter()
            .filter_map(|f| Some((f, self.get(f)?)))
    }
}

/// `part` of `whole` in thousandths, or nothing of nothing.
pub fn share(part: u64, whole: u64) -> Option<u64> {
    let share = u128::from(part)
        .saturating_mul(1000)
        .checked_div(u128::from(whole))?;
    Some(u64::try_from(share).unwrap_or(u64::MAX).min(1000))
}

/// A name of a machine, a VM, a rule or a target.
pub fn is_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

#[cfg(test)]
mod tests;
