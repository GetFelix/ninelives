//! `/run/ninelives/init/state.json` (init.md, "State reports"): a snapshot
//! of the machine's state and each service's, with the longest main loop
//! iteration so far (I14), replaced with write-and-rename whenever any of
//! them changes. What it holds and when it changes live here, so they are
//! tested; `runtime::linux` writes it.

use std::time::Duration;

use crate::record::{FORMAT_VERSION, MachineState, Out, Record, millis, put_str, put_u64};

/// The step a failed write is recorded with.
pub(crate) const STEP: &str = "state file";

/// What the file says, and whether it says it yet.
#[derive(Debug)]
pub(crate) struct Snapshot {
    machine: MachineState,
    /// Each service's latest state, in the order the records named them.
    services: Vec<(&'static str, &'static str)>,
    longest: Duration,
    /// Something changed since the file was last written.
    dirty: bool,
}

impl Snapshot {
    /// Nothing written yet, so the first iteration writes it.
    pub(crate) fn new(machine: MachineState) -> Snapshot {
        Snapshot {
            machine,
            services: Vec::new(),
            longest: Duration::ZERO,
            dirty: true,
        }
    }

    /// Takes in a record the init wrote: the machine's state, and the
    /// service's, if it names both.
    pub(crate) fn record(&mut self, record: &Record) {
        if record.machine != self.machine {
            self.machine = record.machine;
            self.dirty = true;
        }
        if let (Some(service), Some(state)) = (record.service, record.state) {
            match self.services.iter_mut().find(|(name, _)| *name == service) {
                Some((_, old)) if *old == state => {}
                Some((_, old)) => {
                    *old = state;
                    self.dirty = true;
                }
                None => {
                    self.services.push((service, state));
                    self.dirty = true;
                }
            }
        }
    }

    /// One iteration of the loop took this long. A longer one changes the
    /// file once it is longer by a whole millisecond, so a loop that runs
    /// a little slower each time does not rewrite it every iteration.
    pub(crate) fn iteration(&mut self, took: Duration) {
        if took > self.longest {
            if took.as_millis() > self.longest.as_millis() {
                self.dirty = true;
            }
            self.longest = took;
        }
    }

    /// The file's bytes, if it changed since the last `take`.
    pub(crate) fn take(
        &mut self,
        boot: Option<&str>,
        mono: Duration,
        wall: Option<Duration>,
    ) -> Option<Vec<u8>> {
        if !self.dirty {
            return None;
        }
        self.dirty = false;
        let mut out = Vec::with_capacity(256);
        self.encode(&mut out, boot, mono, wall);
        Some(out)
    }

    /// A write that failed: the next iteration tries again.
    pub(crate) fn unwritten(&mut self) {
        self.dirty = true;
    }

    /// Whether the current snapshot satisfies the A/B boot-confirmation health
    /// gate (`machine == Up` and no service failed/crash-looping/stuck, #8).
    #[allow(dead_code)]
    pub(crate) fn is_healthy_for_boot_confirm(&self) -> bool {
        matches!(
            crate::boot_slot::evaluate_health(self.machine, &self.services),
            crate::boot_slot::HealthVerdict::Healthy
        )
    }

    fn encode(
        &self,
        out: &mut impl Out,
        boot: Option<&str>,
        mono: Duration,
        wall: Option<Duration>,
    ) {
        out.put(b"{\"v\":");
        put_u64(out, FORMAT_VERSION);
        out.put(b",\"boot\":");
        match boot {
            Some(id) => put_str(out, id.as_bytes()),
            None => out.put(b"null"),
        }
        out.put(b",\"mono_ms\":");
        put_u64(out, millis(mono));
        out.put(b",\"wall_ms\":");
        match wall {
            Some(wall) => put_u64(out, millis(wall)),
            None => out.put(b"null"),
        }
        out.put(b",\"machine\":");
        put_str(out, self.machine.as_str().as_bytes());
        out.put(b",\"longest_iteration_us\":");
        put_u64(
            out,
            u64::try_from(self.longest.as_micros()).unwrap_or(u64::MAX),
        );
        out.put(b",\"services\":{");
        for (i, (name, state)) in self.services.iter().enumerate() {
            if i > 0 {
                out.put(b",");
            }
            put_str(out, name.as_bytes());
            out.put(b":");
            put_str(out, state.as_bytes());
        }
        out.put(b"}}\n");
    }
}

#[cfg(test)]
mod tests;
