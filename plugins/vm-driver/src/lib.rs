//! `ninelives:vm-qemu`'s driver (#264): runs on each compute machine, takes
//! the VMs placed there from desired state, and acts on each through
//! felixd's driver runtime (`felixd-driver`: claims, the action log,
//! observed entries). What to do next for one VM is `nl_vm_qemu::next`;
//! this crate reads what that needs and records what it does.
//!
//! - [`wire`]: the desired entries it reads (a host's VMs, each VM's spec
//!   and power) and the status it reports.
//! - [`act`]: one step through the action log, and settling the steps a
//!   driver that stopped left open.

#![deny(unsafe_code)]

pub mod act;
pub mod wire;
