//! `ninelives:vm-qemu`'s driver (#264): runs on each compute machine, takes
//! the VMs placed there from desired state, and acts on each through
//! felixd's driver runtime (`felixd-driver`: claims, the action log,
//! observed entries). What to do next for one VM is `nl_vm_qemu::next`;
//! this crate reads what that needs and records what it does.
//!
//! - [`wire`]: the desired entries it reads (a host's VMs, each VM's spec
//!   and power) and the status it reports.
//! - [`plugin`]: the VM rules as a plugin of felixd-driver's reconcile
//!   loop, which holds the claims, settles steps a stopped driver left
//!   open, reports observed entries and takes the steps.
//! - [`copy`]: this machine's part of copying an app's VMs, as another kind of
//!   resource in that loop.
//! - [`machine`]: what the machine has for VMs, which the driver says first.
//! - [`host`]: the host loop: the host claim, the action log, the host's
//!   list of VMs, and a claimed, held loop per VM.

#![deny(unsafe_code)]

pub mod copy;
pub mod host;
pub mod machine;
pub mod metrics;
pub mod migrate_transport;
pub mod migration;
pub mod plugin;
pub mod pool;
pub mod qemu;
pub mod service;
pub mod taps;
pub mod volumes;
pub mod wire;
