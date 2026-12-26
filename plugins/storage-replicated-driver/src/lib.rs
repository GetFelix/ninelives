//! `nl-storage-replicated`, `ninelives:storage-replicated`'s service on a
//! machine (0022, storage-replicated.md): it keeps this machine's copies of
//! the volumes that volume-copies places here, through felixd-driver's
//! reconcile loop, and asks the record for what it needs.
//!
//! This build makes and deletes copies and tells the record of each one it
//! makes (`made`). The sessions between machines, the opens for a VM's start
//! and the disk the VM driver attaches come next.

#![deny(unsafe_code)]

pub mod host;
pub mod plugin;
pub mod service;
pub mod wire;
