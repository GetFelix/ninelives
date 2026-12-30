//! A workload's instance with its alarm (felixd's `felixd:time/alarm`), as
//! felixd's agent keeps one: the runtime steps the module, and the alarm in
//! force is folded from what the steps asked for. Without it a replay would
//! step a firing that the workload never saw, and rebuild another state.

use anyhow::{Result, anyhow, bail};
use felixd_core::alarm::{self, Alarm};
use felixd_core::guest_names::Given;
use felixd_core::spec::{Effects, Limits, RunsUnder};
use felixd_runtime::{Runtime, Stepped, Workload};

use crate::at::StepInput;

/// See the module's words.
pub(crate) struct Instance {
    workload: Workload,
    alarm: Option<Alarm>,
    /// Whether a name it was given binds the alarm. Its effects may bind it
    /// too, and those a spec change can change while the names stay.
    named: bool,
}

impl Instance {
    /// A fresh instance of module `hash` under `limits`, given its settings
    /// and names. They decide what a module makes of an input as its code
    /// does, so every instance is made with those of the input it runs from.
    pub(crate) fn new(
        runtime: &Runtime,
        hash: &str,
        bytes: &[u8],
        limits: Limits,
        given: &Given,
    ) -> Result<Instance> {
        let workload = runtime
            .load_with(bytes, limits, given)
            .map_err(|e| anyhow!("load module {hash}: {e}"))?;
        if let Some(failure) = workload.failure() {
            bail!(
                "module {hash} fails on what it is given: {}",
                failure.message
            );
        }
        Ok(Instance {
            workload,
            alarm: None,
            named: given.names.kinds().contains(alarm::KIND),
        })
    }

    /// Whether it may ask for the alarm. One that may not keeps none, by
    /// felixd's rule.
    fn binds_alarm(&self) -> bool {
        self.named || self.workload.effects().kinds.contains(alarm::KIND)
    }

    /// Steps the input at step `at`. A firing of an alarm no longer in force
    /// is passed over, with no outputs: the workload was never given it.
    pub(crate) fn step(&mut self, at: u64, input: &StepInput) -> Result<Stepped> {
        let response = input.response.as_ref();
        if alarm::passes_over(self.alarm.as_ref(), response) {
            return Ok(Stepped::Outputs(Vec::new()));
        }
        let stepped = self.workload.step(input.as_input(at))?;
        self.alarm = alarm::after(self.alarm, at, response, &stepped);
        Ok(stepped)
    }

    /// Restores a snapshot into this instance, which must be fresh, with the
    /// effect requests outstanding (a request asked at the bound is held)
    /// and the alarm in force when it was taken.
    pub(crate) fn restore(
        &mut self,
        state: &[&[u8]],
        outstanding: u64,
        alarm: Option<Alarm>,
    ) -> Result<()> {
        self.workload.restore(state)?;
        self.workload.set_outstanding(outstanding);
        self.alarm = alarm.filter(|_| self.binds_alarm());
        Ok(())
    }

    /// Hands its state, its count of outstanding requests and its alarm to
    /// `next`, which takes over at input `at`.
    pub(crate) fn hand_over(&mut self, next: &mut Instance, at: u64) -> Result<()> {
        let state = self
            .workload
            .snapshot()
            .map_err(|e| anyhow!("snapshot the state to hand to the module of input {at}: {e}"))?;
        let state: Vec<&[u8]> = state.iter().map(Vec::as_slice).collect();
        next.restore(&state, self.workload.outstanding(), self.alarm)
            .map_err(|e| anyhow!("the module of input {at} could not restore the state: {e}"))
    }

    /// Runs later steps under `under`. Effects that no longer bind the alarm,
    /// where no name does either, clear it.
    pub(crate) fn run_under(&mut self, under: &RunsUnder) {
        self.workload.run_under(under);
        if !self.binds_alarm() {
            self.alarm = None;
        }
    }

    /// The effects a fresh instance runs with, set before its state.
    pub(crate) fn set_effects(&mut self, effects: Effects) {
        self.workload.set_effects(effects);
    }

    pub(crate) fn effects(&self) -> &Effects {
        self.workload.effects()
    }

    pub(crate) fn limits(&self) -> Limits {
        self.workload.limits()
    }

    /// The state whole, as the module lays out its snapshots.
    pub(crate) fn snapshot(&mut self) -> Result<Vec<u8>> {
        let chunks = self
            .workload
            .snapshot()
            .map_err(|e| anyhow!("snapshot: {e}"))?;
        Ok(chunks.concat())
    }

    /// The state as JSON.
    pub(crate) fn inspect(&mut self) -> Result<String> {
        self.workload.inspect().map_err(|e| anyhow!("inspect: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::at::tests::FAULTY;

    #[test]
    fn an_upgrade_carries_the_outstanding_requests_and_the_alarm() {
        let runtime = Runtime::new().unwrap();
        let fresh = || {
            let limits = Limits::default();
            Instance::new(&runtime, "m", FAULTY, limits, &Given::default()).unwrap()
        };
        let alarm = Alarm {
            request: felixd_core::output::OutputHeader {
                input_offset: 4,
                index: 0,
            },
            due: 9,
        };
        let mut binds = Effects::default();
        binds.kinds.insert(alarm::KIND.to_owned());
        let mut before = fresh();
        before.set_effects(binds.clone());
        before.restore(&[], 3, Some(alarm)).unwrap();
        let mut next = fresh();
        next.set_effects(binds);
        before.hand_over(&mut next, 7).unwrap();
        assert_eq!((next.workload.outstanding(), next.alarm), (3, Some(alarm)));
        // One that may no longer ask for the alarm keeps none.
        next.run_under(&RunsUnder {
            limits: next.limits(),
            effects: Effects::default(),
        });
        assert_eq!(next.alarm, None);
        let mut unbound = fresh();
        unbound.restore(&[], 0, Some(alarm)).unwrap();
        assert_eq!(unbound.alarm, None);
    }
}
