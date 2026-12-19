//! A bulk action on machines, planned the way admission would plan it
//! (decision 0016, item 6, on top of 0014's rules).
//!
//! A bulk action is one request per machine, each with its own verdict, and
//! the requests share a set id so admission also judges them together: four
//! drains that are each safe alone are refused when together they would take
//! the control plane below a majority or take out more machines than the
//! cluster can lose. This module is the preview mission control shows before
//! anything is sent; admission makes the same checks on the log.

use crate::data::{Machine, Role};

/// Machines the sample cluster can have out at once, lost ones included.
/// With three core machines and room on the workers for one more loss
/// (Capacity's simulator), two is the most it survives.
pub(crate) const LOSS_BUDGET: usize = 2;

/// A machine operation (0014).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Op {
    Drain,
    Reboot,
    PowerOff,
}

impl Op {
    pub(crate) const ALL: [Op; 3] = [Op::Drain, Op::Reboot, Op::PowerOff];

    pub(crate) fn name(self) -> &'static str {
        match self {
            Op::Drain => "Drain",
            Op::Reboot => "Reboot",
            Op::PowerOff => "Power off",
        }
    }

    /// The request each row sends: a drain mark, or a `sys.nodeops` kind.
    pub(crate) fn request(self) -> &'static str {
        match self {
            Op::Drain => "drains mark",
            Op::Reboot => "sys.nodeops reboot",
            Op::PowerOff => "sys.nodeops poweroff",
        }
    }
}

/// One row's verdict.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum Verdict {
    Ok,
    Refused(String),
}

/// The preview of a bulk action.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Plan {
    pub(crate) op: Op,
    /// The id every request in the set carries.
    pub(crate) set_id: String,
    pub(crate) rows: Vec<(String, Verdict)>,
    /// Why the set as a whole is refused, if it is.
    pub(crate) set_refusal: Option<String>,
}

impl Plan {
    /// Whether anything would be sent. A refused set sends nothing, even its
    /// rows that pass alone.
    pub(crate) fn sendable(&self) -> usize {
        if self.set_refusal.is_some() {
            return 0;
        }
        self.rows.iter().filter(|(_, v)| *v == Verdict::Ok).count()
    }
}

/// Plan `op` on the machines named in `selected`, against the cluster as
/// `machines` describes it. `set_id` is chosen by the caller so a preview
/// and the requests it sends agree.
pub(crate) fn plan(op: Op, selected: &[String], machines: &[Machine], set_id: &str) -> Plan {
    let picked: Vec<&Machine> = machines
        .iter()
        .filter(|m| selected.iter().any(|s| s == m.id))
        .collect();

    let rows = picked
        .iter()
        .map(|m| {
            let verdict = if m.lost() && op != Op::Drain {
                // nl-ops on a machine that stopped reporting cannot act; power
                // it from the BMC, which is 0014's power request, not this one.
                Verdict::Refused("not reporting, so nl-ops on it cannot act".to_string())
            } else {
                Verdict::Ok
            };
            (m.id.to_string(), verdict)
        })
        .collect();

    let cores = machines.iter().filter(|m| m.role == Role::Core).count();
    let majority = (cores / 2).saturating_add(1);
    let cores_left = machines
        .iter()
        .filter(|m| m.role == Role::Core && !m.lost() && !picked.iter().any(|p| p.id == m.id))
        .count();
    let out = machines
        .iter()
        .filter(|m| m.lost() || picked.iter().any(|p| p.id == m.id))
        .count();

    let set_refusal = if cores_left < majority {
        Some(format!(
            "would leave {cores_left} of {cores} core machines; the control plane needs {majority}"
        ))
    } else if out > LOSS_BUDGET {
        Some(format!(
            "would have {out} machines out at once, counting lost ones; the cluster can lose {LOSS_BUDGET}"
        ))
    } else {
        None
    };

    Plan {
        op,
        set_id: set_id.to_string(),
        rows,
        set_refusal,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data;

    fn ids(names: &[&str]) -> Vec<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    /// I10: one request per machine, one set id.
    #[test]
    fn one_request_per_machine() {
        let p = plan(Op::Drain, &ids(&["worker-1"]), &data::machines(), "set-1");
        assert_eq!(p.rows.len(), 1);
        assert_eq!(p.set_id, "set-1");
        assert_eq!(p.set_refusal, None);
        assert_eq!(p.sendable(), 1);
        // Names not in the cluster plan nothing.
        let p = plan(Op::Drain, &ids(&["nope"]), &data::machines(), "set-2");
        assert!(p.rows.is_empty());
    }

    #[test]
    fn each_core_is_fine_alone_but_two_are_not() {
        let ms = data::machines();
        for core in ["core-1", "core-2", "core-3"] {
            assert_eq!(plan(Op::Reboot, &ids(&[core]), &ms, "s").set_refusal, None);
        }
        let p = plan(Op::Reboot, &ids(&["core-1", "core-3"]), &ms, "s");
        assert_eq!(
            p.set_refusal.as_deref(),
            Some("would leave 1 of 3 core machines; the control plane needs 2")
        );
        assert!(p.rows.iter().all(|(_, v)| *v == Verdict::Ok));
        assert_eq!(p.sendable(), 0);
    }

    #[test]
    fn the_lost_machine_counts_against_the_budget() {
        let ms = data::machines();
        // worker-2 is already lost: one more is fine, two more is not.
        assert_eq!(
            plan(Op::Drain, &ids(&["worker-1"]), &ms, "s").set_refusal,
            None
        );
        let p = plan(Op::Drain, &ids(&["worker-1", "worker-3"]), &ms, "s");
        assert!(p.set_refusal.unwrap().contains("3 machines out at once"));
        // Draining the lost machine itself takes nothing more out.
        assert_eq!(
            plan(Op::Drain, &ids(&["worker-2"]), &ms, "s").set_refusal,
            None
        );
    }

    #[test]
    fn a_lost_machine_cannot_be_rebooted_through_nl_ops() {
        let p = plan(Op::Reboot, &ids(&["worker-2"]), &data::machines(), "s");
        assert!(matches!(p.rows[0].1, Verdict::Refused(_)));
        assert_eq!(p.sendable(), 0);
    }
}
