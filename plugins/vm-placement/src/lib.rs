//! `vm-placement`, ninelives:vm-qemu's placement controller (#506,
//! docs/components/vm-placement.md): admitted VM requests, machines' facts
//! and what the drivers observed in; desired state for storage-local and
//! vm-qemu, the NICs IPAM leases addresses for, and an answer to each
//! request out. A pure step, so it runs as a felixd workload in the
//! `system` namespace (0019) and replays to the same placements.

#![deny(unsafe_code)]

pub mod body;
pub mod pick;
pub mod placement;

pub use body::{BodyError, VmAsk};
pub use pick::{Machine, Reason};
pub use placement::{Action, Answer, Cause, Input, NicOut, Outcome, Output, Placement, Refusal};

/// The firmware's variable store: one 4 MiB volume per VM, as OVMF's 4M
/// build has.
pub const VARS_BYTES: u64 = 4 << 20;
