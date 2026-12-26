//! Two readings, and the report of the time between them.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Instant;

use nl_figures::read::{Node, Vm, metric_by};
use nl_figures::report::Report;

use crate::machine::Places;
use crate::port;
use crate::services::Service;

/// The most VMs in a report: a pool has no more slots (0017). A VM's figures
/// are about 130 bytes, so a report with all of them is well under its limit.
const MAX_VMS: usize = 256;

/// The names at the VM driver's port, each with a label `vm`.
pub mod driver {
    /// The slot that the VM runs in.
    pub const SLOT: &str = "nl_vm_slot";
    pub const VCPUS: &str = "nl_vm_vcpus";
    pub const READ: &str = "nl_vm_disk_read_bytes_total";
    pub const WRITTEN: &str = "nl_vm_disk_written_bytes_total";
    pub const IN: &str = "nl_vm_network_in_bytes_total";
    pub const OUT: &str = "nl_vm_network_out_bytes_total";
}

/// What was read at one moment.
#[derive(Debug, Clone, Default)]
pub struct Reading {
    pub up_ms: u64,
    pub node: Node,
    pub vms: BTreeMap<String, Slot>,
    pub services: BTreeMap<Service, BTreeMap<String, u64>>,
}

/// A VM in its slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Slot {
    pub slot: u64,
    pub vcpus: u32,
    pub vm: Vm,
}

pub struct Reader {
    machine: String,
    incarnation: String,
    boot: String,
    places: Places,
    ports: BTreeMap<Service, SocketAddr>,
    last: Option<(Instant, Reading)>,
}

impl Reader {
    /// `None` when the kernel's boot id can't be read, without which there is
    /// no report.
    pub fn new(
        machine: String,
        incarnation: String,
        places: Places,
        ports: BTreeMap<Service, SocketAddr>,
    ) -> Option<Reader> {
        Some(Reader {
            machine,
            incarnation,
            boot: places.boot()?,
            places,
            ports,
            last: None,
        })
    }

    /// Reads everything, and gives the report of the time since the last call
    /// with the moment at which that time ended. The first call gives none, nor
    /// does one that can't say how long the machine is up.
    pub async fn report(&mut self) -> Option<(Instant, Report)> {
        // The ports first: they may take a while, and the files don't.
        let mut answers = Vec::new();
        for (service, addr) in &self.ports {
            answers.push((*service, tokio::spawn(port::text(*addr))));
        }
        let mut texts = BTreeMap::new();
        for (service, answer) in answers {
            texts.insert(service, answer.await.ok().flatten());
        }
        let at = Instant::now();
        let now = Reading {
            up_ms: self.places.uptime()?,
            node: self.places.node(),
            vms: match texts.get(&Service::VmDriver) {
                Some(Some(text)) => vms(text, |slot| self.places.slot(slot)),
                _ => BTreeMap::new(),
            },
            services: texts
                .iter()
                .map(|(service, text)| (*service, service.says(text.as_deref())))
                .collect(),
        };
        let (before_at, before) = self.last.replace((at, now.clone()))?;
        let span = at.saturating_duration_since(before_at).as_millis();
        let span_ms = u64::try_from(span).ok().filter(|ms| *ms > 0)?;
        Some((at, self.between(&before, now, span_ms)))
    }

    fn between(&self, before: &Reading, now: Reading, span_ms: u64) -> Report {
        let vm = |name: &String, now: &Slot| {
            // In another slot, or with another number of processors, the
            // counters are another VM's.
            let before = before.vms.get(name);
            let before = before.filter(|b| (b.slot, b.vcpus) == (now.slot, now.vcpus));
            let before = before.map(|b| b.vm).unwrap_or_default();
            now.vm.since(&before, span_ms, now.vcpus)
        };
        let vms = now
            .vms
            .iter()
            .map(|(name, now)| (name.clone(), vm(name, now)));
        Report {
            machine: self.machine.clone(),
            incarnation: self.incarnation.clone(),
            boot: self.boot.clone(),
            up_ms: now.up_ms,
            span_ms,
            ago_ms: 0,
            node: now.node.since(&before.node, span_ms),
            vms: vms.filter(|(_, figures)| !figures.is_empty()).collect(),
            services: now
                .services
                .into_iter()
                .map(|(service, says)| (service.name().to_owned(), says))
                .collect(),
        }
    }
}

/// The VMs that the driver says run here, with what their slots' groups say.
fn vms(port: &str, group: impl Fn(u64) -> Vm) -> BTreeMap<String, Slot> {
    let of = |name: &str| metric_by(port, name, "vm");
    let (vcpus, read, written) = (of(driver::VCPUS), of(driver::READ), of(driver::WRITTEN));
    let (incoming, outgoing) = (of(driver::IN), of(driver::OUT));
    let both = |a: &BTreeMap<String, u64>, b: &BTreeMap<String, u64>, vm: &str| {
        a.get(vm).copied().zip(b.get(vm).copied())
    };
    let slot = |(name, slot): (String, u64)| {
        let vm = Vm {
            disk: both(&read, &written, &name),
            net: both(&incoming, &outgoing, &name),
            ..group(slot)
        };
        let vcpus = vcpus.get(&name).and_then(|n| u32::try_from(*n).ok());
        let vcpus = vcpus.unwrap_or(0);
        (name, Slot { slot, vcpus, vm })
    };
    let named = of(driver::SLOT)
        .into_iter()
        .filter(|(name, _)| is_name(name));
    named.take(MAX_VMS).map(slot).collect()
}

/// A VM's name. The driver may have been broken into, so what isn't one goes no
/// further.
fn is_name(name: &str) -> bool {
    (1..=63).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

#[cfg(test)]
mod tests;
