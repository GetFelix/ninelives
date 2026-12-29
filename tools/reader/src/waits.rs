//! Why no machine has taken a workload that should run, from what the machines
//! say of themselves. A machine decides by the same rules when it looks for
//! work ([`NodeInfo::takes`]).

use std::collections::BTreeMap;

use felixd_core::labels;
use felixd_core::node::{Needs, NodeInfo};
use felixd_core::spec::WorkloadSpec;

use crate::cluster::Node;

/// What a workload without a machine waits for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum For {
    /// Some machine would take it now, so it should run in a moment.
    AMoment,
    /// No machine is up.
    AnyMachine,
    /// Its spec needs record level `needs`, and the newest felixd reads up to
    /// `reads`.
    ANewerFelixd { needs: u32, reads: u32 },
    /// No machine has the labels it asks for, or none that has them is there
    /// for programs like it.
    AMachineLike(Vec<String>),
    /// No machine offers all that it binds or is pinned to.
    AnAbility,
    /// Each machine that could run it is full or being drained.
    Room,
}

/// What workload `id` waits for, whose spec is `spec`, when `nodes` are the
/// machines that are up.
pub fn waits_for(id: &str, spec: &WorkloadSpec, nodes: &BTreeMap<String, Node>) -> For {
    if nodes.is_empty() {
        return For::AnyMachine;
    }
    let mut left: Vec<(&NodeInfo, bool)> = Vec::with_capacity(nodes.len());
    for node in nodes.values() {
        match &node.info {
            Ok(info) => left.push((info, node.draining)),
            // One in a newer format is of a newer felixd, and may take it.
            Err(_) => return For::AMoment,
        }
    }
    let reads = left.iter().map(|(info, _)| info.reads).max().unwrap_or(0);
    left.retain(|(info, _)| info.reads >= spec.reads);
    if left.is_empty() {
        let needs = spec.reads;
        return For::ANewerFelixd { needs, reads };
    }
    left.retain(|(info, _)| {
        labels::matches(&info.labels, &spec.on)
            && info.claims.takes(id, Some(&spec.on), &info.labels)
    });
    if left.is_empty() {
        let on = spec.on.iter().map(|(key, value)| format!("{key}={value}"));
        return For::AMachineLike(on.collect());
    }
    let free = |info: &NodeInfo| NodeInfo {
        held: 0,
        draining: None,
        blocked: false,
        max_workloads: info.max_workloads.max(1),
        ..info.clone()
    };
    let needs = Needs::of(id, spec);
    left.retain(|(info, _)| free(info).takes(needs));
    if left.is_empty() {
        return For::AnAbility;
    }
    if left
        .iter()
        .any(|(info, draining)| !draining && info.takes_work())
    {
        For::AMoment
    } else {
        For::Room
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::formats::workloads_value;

    fn spec(more: &str) -> WorkloadSpec {
        let module = "a".repeat(64);
        let text = format!(
            r#"{{"module":"{module}","input":"in","output":"wl.w.out","state":"running"{more}}}"#
        );
        workloads_value(text.as_bytes()).unwrap()
    }

    /// One machine, as it writes itself in `nodes`.
    fn node(more: &str, draining: bool) -> Node {
        let text = format!(r#"{{"version":"0.2.0","held":0,"max_workloads":2,"reads":12{more}}}"#);
        Node {
            info: NodeInfo::decode(text.as_bytes()).map_err(|e| e.to_string()),
            draining,
            leases: 0,
        }
    }

    fn with(spec: &WorkloadSpec, nodes: Vec<Node>) -> For {
        let nodes = nodes.into_iter().enumerate();
        let nodes = nodes.map(|(n, node)| (format!("node-{n}"), node));
        waits_for("w", spec, &nodes.collect())
    }

    #[test]
    fn each_reason_is_the_first_that_leaves_no_machine() {
        let plain = spec("");
        assert_eq!(with(&plain, vec![]), For::AnyMachine);
        assert_eq!(with(&plain, vec![node("", false)]), For::AMoment);
        let newer = For::ANewerFelixd {
            needs: 13,
            reads: 12,
        };
        assert_eq!(with(&spec(r#","reads":13"#), vec![node("", false)]), newer);
        let gpu = spec(r#","on":{"gpu":"yes"}"#);
        let like = For::AMachineLike(vec!["gpu=yes".to_owned()]);
        assert_eq!(with(&gpu, vec![node("", false)]), like);
        let has = node(r#","labels":{"gpu":"yes"}"#, false);
        assert_eq!(with(&gpu, vec![has]), For::AMoment);
        // There for the cluster's own programs only.
        let system = node(r#","claims":"system""#, false);
        assert_eq!(with(&plain, vec![system]), For::AMachineLike(vec![]));
        let asks = spec(r#","effects":{"kinds":["felixd:http/fetch@0.1.0"]}"#);
        assert_eq!(with(&asks, vec![node("", false)]), For::AnAbility);
    }

    #[test]
    fn full_and_drained_machines_leave_no_room() {
        let plain = spec("");
        let full = || node("", false);
        let mut one = full();
        if let Ok(info) = &mut one.info {
            info.held = 2;
        }
        assert_eq!(with(&plain, vec![one.clone(), node("", true)]), For::Room);
        assert_eq!(with(&plain, vec![one, full()]), For::AMoment);
    }

    #[test]
    fn a_machine_this_build_cannot_read_is_not_ruled_out() {
        let mut odd = node("", false);
        odd.info = Err("a newer format".to_owned());
        assert_eq!(with(&spec(""), vec![odd]), For::AMoment);
    }
}
