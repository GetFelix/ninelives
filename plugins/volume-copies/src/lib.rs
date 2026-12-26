//! `volume-copies`, storage-replicated's controller (0022,
//! docs/components/storage-replicated.md): where each volume's two copies
//! live, which of them count, and who holds the volume at which epoch.
//! Machines' services ask on their own streams (open, drop, add, close,
//! made), placement and vm-ha say which start of a VM is the newest, and an
//! operator can accept a copy that is behind. A pure step, so it runs as a
//! felixd workload in the `system` namespace (0019), takes racing requests
//! in log order with one winner, and replays to the same records.

#![deny(unsafe_code)]

pub mod controller;
pub mod place;
pub mod record;
pub mod workload;

pub use controller::{Controller, Input, Output};
pub use place::{Machine, PLUGIN};
pub use record::{Ask, Record, Refusal, Start};
