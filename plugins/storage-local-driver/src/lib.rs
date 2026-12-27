//! `ninelives:storage-local`'s driver (storage-local.md, #327): a machine's
//! volumes from the placement controller's desired state, through
//! felixd-driver's reconcile loop, with each step taken by the volume store.
//!
//! - [`wire`]: the desired entries it reads and the status it reports.
//! - [`fetch`]: an image onto this machine, for a volume made from it.
//! - [`source`]: where its record, its link and its bytes come from.
//! - [`host`]: its side of the shared host loop.
//! - [`plugin`]: the volume plugin: what a volume is, what to report and
//!   what to do next, and the store's side of each step.
//! - [`backup`]: the backup steps the `vm-backup` controller asks of this
//!   machine, through `nl-backup`'s socket.
//! - [`passes`]: what such a step asks its signed links for, passed on to
//!   `nl-links`.

#![deny(unsafe_code)]

pub mod backup;
pub mod fetch;
pub mod host;
pub mod passes;
pub mod plugin;
pub mod restore;
pub mod service;
pub mod source;
pub mod wire;
