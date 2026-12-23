//! VM backups (#336): the parts of the backup plugin that decide, as
//! opposed to the parts that copy. plugins.md makes backups a plugin of
//! their own with a backup-target interface; its controller is
//! deterministic, so what it decides is a pure function of what is on the
//! log. This crate holds those functions, starting with retention.

#![deny(unsafe_code)]

mod retention;

pub use retention::{Backup, MAX_TIME, Plan, Policy, PolicyError, Reason, plan};
