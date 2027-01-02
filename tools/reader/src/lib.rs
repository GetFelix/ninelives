//! Reads a NineLives cluster's log, as the person asking.
//!
//! fx and mission control both read through this crate, so they show the same
//! thing for the same record. It reads and does not write
//! (I1 of docs/components/fx.md): [`walk::Log`] has no method that does, and
//! tests read the source for calls that would. The `write` feature hands out
//! the client underneath, which can; `ninelives-start` and `fx bind` use it.
//!
//! - [`conn`]: which brokers, as whom, and the checks on the files that say so.
//! - [`settings`]: the settings a connection takes, for fx and mission control.
//! - [`felix`]: the connection to the brokers.
//! - [`error`]: a read that failed, in words.
//! - [`check`]: which setting to look at when a connection does not work.
//! - [`cluster`]: every workload and node, as `felixd ps` shows them.
//! - [`expect`]: how often data should reach a workload's inputs, and whether it does.
//! - [`follow`]: a cluster looked at again and again, for a page that is live.
//! - [`resources`]: plugins' resources, from the `desired` and `observed` caches.
//! - [`library`]: the workload library's entries, from the `library` program's view.
//! - [`volumes`]: volumes, folded from `vm-placement`'s records of them.
//! - [`vms`]: a VM's description as admission last granted it, and its disks
//!   by volume, for attaching and detaching.
//! - [`apps`]: apps, folded from admission's decisions about them.
//! - [`backups`]: VMs' backups, schedules and the steps under way, from the
//!   backup controller's records.
//! - [`by_call`]: a what-if over a workload, put together call by call.
//! - [`names`]: the name service's tree, and what a path names in it.
//! - [`credentials`]: stored passwords and keys, as the core machines tell of
//!   them. No value is read.
//! - [`networks`]: networks and their leases, from the address controller's
//!   records.
//! - [`requests`]: the latest requests, and what admission answered.
//! - [`path`]: the paths people type, and the streams they name.
//! - [`formats`]: felixd's records, through felixd's own decoders.
//! - [`walk`]: the walk from a record back to its source.
//! - [`records`]: the last records a workload wrote.
//!
//! Records come from workloads and nodes that may be hostile. What this crate
//! returns is checked against felixd's formats and not made safe to print: a
//! program escapes what it shows.

#![deny(unsafe_code)]

pub mod access;
pub mod alerts;
pub mod app_runtime;
pub mod approvals;
pub mod apps;
pub mod backups;
pub mod by_call;
pub mod check;
pub mod cluster;
pub mod collector;
pub mod conn;
pub mod copies;
pub mod credentials;
pub mod error;
pub mod expect;
pub mod felix;
pub mod figures;
pub mod follow;
pub mod formats;
mod http;
pub mod images;
pub mod labels;
pub mod library;
pub mod names;
pub mod networks;
pub mod oidc;
mod once;
pub mod path;
pub mod placed;
pub mod quotas;
pub mod records;
pub mod requests;
pub mod resources;
pub mod security;
pub mod settings;
pub mod storage;
#[cfg(any(test, feature = "testing"))]
pub mod testing;
pub mod vm_history;
pub mod vms;
pub mod volumes;
pub mod waits;
pub mod walk;
pub mod walk_back;
pub mod web;

/// felixd's own types in what [`cluster`] returns.
pub mod status {
    pub use felixd_core::class::{ErrorClass, Failure};
    pub use felixd_core::lease::Lease;
    pub use felixd_core::node::NodeInfo;
    pub use felixd_core::spec::{WorkloadSpec, WorkloadState};
    pub use felixd_core::status::{Degraded, Parked, State};
}
