//! `ninelives:storage-local`'s driver (storage-local.md, #327): a machine's
//! volumes from the placement controller's desired state, through
//! felixd-driver's reconcile loop, with each step taken by the volume store.
//!
//! - [`wire`]: the desired entries it reads and the status it reports.
//! - [`plugin`]: the volume plugin: what a volume is, what to report and
//!   what to do next, and the store's side of each step.

#![deny(unsafe_code)]

pub mod plugin;
pub mod wire;
