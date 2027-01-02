#![allow(clippy::arithmetic_side_effects)]

mod fold;
mod history;
mod notify;
mod read;
mod report;
mod rules;
mod watch;

use std::collections::BTreeMap;

use serde_json::json;

use crate::report::principal;
use crate::*;

pub(crate) fn figures(set: &[(Figure, u64)]) -> Figures {
    let mut out = Figures::default();
    for (figure, value) in set {
        out.set(*figure, Some(*value));
    }
    out
}

pub(crate) const INC: &str = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";
pub(crate) const ISSUER: &str = "https://issuer.example";
/// 2026-12-24 21:00 UTC.
pub(crate) const T: u64 = 1_798_146_000_000;

/// What the machines of a small cluster say.
#[derive(Default)]
pub(crate) struct Machines(BTreeMap<String, u64>);

impl Machines {
    pub(crate) fn publisher(machine: &str) -> String {
        principal(ISSUER, machine, INC).unwrap()
    }

    /// A report whose span of 10 seconds ends at `at`, and its publisher.
    pub(crate) fn report(
        &mut self,
        machine: &str,
        at: u64,
        node: &[(Figure, u64)],
        vms: &[(&str, u64)],
    ) -> (Vec<u8>, String) {
        let up = self.0.entry(machine.to_owned()).or_default();
        *up = (at - (T - 1000 * 3_600_000)).max(*up);
        let vm = |(name, cpu): &(&str, u64)| ((*name).to_owned(), figures(&[(Figure::Cpu, *cpu)]));
        let report = crate::report::Report {
            machine: machine.to_owned(),
            incarnation: INC.to_owned(),
            boot: "b".to_owned(),
            up_ms: *up,
            span_ms: 10_000,
            ago_ms: 0,
            node: figures(node),
            vms: vms.iter().map(vm).collect(),
            services: BTreeMap::new(),
        };
        (report.write().unwrap(), Machines::publisher(machine))
    }
}

/// The value of `vm-placement`'s record of a VM.
pub(crate) fn placed(host: &str, owner: &str, made: u64) -> Vec<u8> {
    json!({"format": 1, "host": host, "owner": owner, "made": made})
        .to_string()
        .into_bytes()
}

#[test]
fn a_share_is_in_thousandths_and_never_of_nothing() {
    assert_eq!(share(1, 3), Some(333));
    assert_eq!(share(5, 3), Some(1000));
    assert_eq!(share(u64::MAX, u64::MAX), Some(1000));
    assert_eq!(share(0, 0), None);
}

#[test]
fn names_go_both_ways() {
    for figure in Figure::ALL {
        assert_eq!(Figure::named(figure.name()), Some(figure));
    }
    assert_eq!(Figure::named("quiet"), None);
    let f = figures(&[(Figure::Cpu, 2000), (Figure::Tx, u64::MAX)]);
    assert_eq!(
        f.iter().collect::<Vec<_>>(),
        [(Figure::Cpu, 1000), (Figure::Tx, 1 << 60)]
    );
}
