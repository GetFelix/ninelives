//! `vm-placement`, ninelives:vm-qemu's placement controller (#506,
//! docs/components/vm-placement.md): admitted VM requests, machines' facts
//! and what the drivers observed in; desired state for storage-local and
//! vm-qemu, the NICs IPAM leases addresses for, and an answer to each
//! request out. A pure step, so it runs as a felixd workload in the
//! `system` namespace (0019) and replays to the same placements.

#![deny(unsafe_code)]

pub mod body;
pub mod controller;
pub mod pick;
pub mod placement;
mod rare;
pub mod read;
mod sorted;

pub use body::{BodyError, VmAsk};
pub use pick::{Machine, Reason};
pub use placement::undo::{Change, Left, Request, Undo, undo};
pub use placement::{
    Action, Answer, Cause, Image, Input, MigrationSaid, NicOut, Of, Outcome, Output, Placement,
    Refusal, VolumeOut, VolumeView, Whereabouts, migrate_key, where_key,
};

/// The firmware's variable store: one volume per VM, of `OVMF_VARS_4M.fd`'s
/// size (storage-local.md). On an Arm machine it is [`Board::vars_bytes`],
/// some 64 MiB more.
///
/// [`Board::vars_bytes`]: nl_vm_qemu::Board::vars_bytes
pub const VARS_BYTES: u64 = 540_672;
