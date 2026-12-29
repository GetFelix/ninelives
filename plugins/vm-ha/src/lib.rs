//! `vm-ha`'s step (#333, docs/components/vm-ha.md): once a machine has been
//! without its lease for a VM's grace period, its VMs start again on another
//! machine, but only those whose every disk is fenced by its provider, so the
//! old copy can change nothing even if it still runs. A pure step, so it runs
//! as a felixd workload in the `system` namespace (0019) and `fx why` can say
//! why each VM moved, waited or stayed lost.

#![deny(unsafe_code)]

pub mod simulate;
pub mod step;
pub mod workload;

pub use simulate::{ClusterReadiness, LossReport, SimulatedOutcome, VmOutcome};
pub use step::{Input, Machine, Need, Output, Priority, Report, Step};
