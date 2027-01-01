//! The `figures` workload: reports in, and the values of the cache out.
//!
//! It keeps no clock. Time is that of the records it reads, and only a report
//! makes it go on, so what the last machine said before all were quiet is
//! written when the next report comes.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::fold::{self, Fold};
use crate::kept::{self, Kept};
use crate::place::{self, Unreadable, Vms};
use crate::report::{Flood, Refused, Repeats, Report};

/// How many views and how many deletes one step writes at most. A view is up
/// to 8 KiB, and the machines' reports, 6 a minute from each, share the work.
const MOST: usize = 64;
/// A machine that said nothing for as long is no longer counted.
const FORGET_MS: u64 = 24 * 3_600_000;

/// A record of the output, and of the cache. Without a value the key goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Out {
    pub key: String,
    pub value: Option<String>,
}

impl Out {
    fn put(key: String, value: String) -> Out {
        let value = Some(value);
        Out { key, value }
    }

    fn delete(key: String) -> Out {
        Out { key, value: None }
    }
}

/// What is known of a principal that reports.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
struct Reporter {
    flood: Flood,
    repeats: Repeats,
    last_ms: u64,
}

/// Who reported, so that nobody is counted for too much.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Reporters(BTreeMap<String, Reporter>);

impl Reporters {
    /// Reads a report that `publisher` appended at `at_ms`. `Ok(None)` for one
    /// too many, or one that was sent before.
    pub fn take(
        &mut self,
        raw: &[u8],
        issuer: &str,
        publisher: &str,
        at_ms: u64,
        placed: impl Fn(&str, &str) -> bool,
    ) -> Result<Option<Report>, Refused> {
        // Before it is read, so that a flood costs little.
        if let Some(reporter) = self.0.get_mut(publisher)
            && !reporter.flood.admits(at_ms)
        {
            return Ok(None);
        }
        let report = Report::take(raw, issuer, publisher, placed)?;
        if !self.0.contains_key(publisher) {
            // A new one is rare, and a good time to look at the others.
            let since = at_ms.saturating_sub(FORGET_MS);
            self.0.retain(|_, reporter| reporter.last_ms >= since);
            let mut new = Reporter::default();
            new.flood.admits(at_ms);
            self.0.insert(publisher.to_owned(), new);
        }
        let admitted = self.0.get_mut(publisher).is_some_and(|reporter| {
            reporter.last_ms = reporter.last_ms.max(at_ms);
            reporter.repeats.admits(&report)
        });
        Ok(admitted.then_some(report))
    }
}

/// The state of the workload.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct History {
    vms: Vms,
    reporters: Reporters,
    fold: Fold,
    kept: Kept,
}

impl History {
    /// A record of `vm-placement`'s output.
    pub fn placed(&mut self, key: &[u8], value: &[u8]) -> Result<Vec<Out>, Unreadable> {
        let gone = match self.vms.take(key, value)? {
            Some(place::Changed::Gone { name, vm }) => Some((name, vm)),
            Some(place::Changed::Made { name, before }) => before.map(|vm| (name, vm)),
            Some(place::Changed::Moved { .. }) | None => None,
        };
        // Its history stays for as long as any is kept.
        let key = gone.and_then(|(name, vm)| self.kept.gone(&vm.of(&name)));
        Ok(key.map(Out::delete).into_iter().collect())
    }

    /// A record of `inputs.figures` that `publisher` appended at `at_ms`, where
    /// `issuer` names the machines.
    pub fn reported(
        &mut self,
        raw: &[u8],
        issuer: &str,
        publisher: &str,
        at_ms: u64,
    ) -> Result<Vec<Out>, Refused> {
        let vms = &self.vms;
        let placed = |machine: &str, vm: &str| vms.on(machine, vm);
        let Some(report) = self.reporters.take(raw, issuer, publisher, at_ms, placed)? else {
            return Ok(Vec::new());
        };
        let ended = report.ended(at_ms);
        let mut out = Vec::new();
        let node = place::node(&report.machine);
        self.fold
            .add(&node, &report.node, report.span_ms, ended, at_ms);
        self.kept.now(&node, at_ms);
        out.push(Out::put(
            kept::now_key(&node),
            fold::now_node(&report.node, &report.services, ended),
        ));
        for (name, figures) in &report.vms {
            let Some(vm) = self.vms.get(name) else {
                continue;
            };
            let of = vm.of(name);
            self.fold.add(&of, figures, report.span_ms, ended, at_ms);
            self.kept.now(&of, at_ms);
            out.push(Out::put(kept::now_key(&of), fold::now(figures, ended)));
        }
        for written in self.fold.pass(at_ms, MOST) {
            self.kept.view(&written);
            out.push(Out::put(written.key(), written.value));
        }
        out.extend(self.kept.pass(at_ms, MOST).into_iter().map(Out::delete));
        Ok(out)
    }

    /// The state for a person: the VMs it knows, and how much it holds.
    pub fn inspect(&self) -> Value {
        json!({"format": 1, "vms": self.vms.inspect(), "reporters": self.reporters.0.len(),
            "open": self.fold.len(), "kept": self.kept.len()})
    }
}
