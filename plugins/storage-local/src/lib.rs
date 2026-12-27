//! `ninelives:storage-local`'s volume store (decision 0021): a VM's disks
//! are sparse raw files under the plugin's state directory on the data
//! partition, made with no capability and handed to QEMU as open files.
//!
//! The store is the target of the plugin's driver steps (0013): each step
//! carries the volume's fence epoch and an idempotency key, and the store
//! checks the epoch, acts and records the step with nothing in between,
//! because one process holds the state directory's lock and runs steps one
//! at a time.
//!
//! Layout under the state directory:
//!
//! - `volumes/<id>.raw`: the volume, a sparse file whose length is the
//!   guest's disk size.
//! - `state/<id>`: the volume's record (epoch, length, deleted, recent keys),
//!   replaced whole by rename, so a crash leaves the old record or the new.
//! - `images/`: the machine's image cache ([`images`]).

#![deny(unsafe_code)]

#[cfg(target_os = "linux")]
pub mod attach;
mod id;
#[cfg(target_os = "linux")]
pub mod images;
mod state;
#[cfg(target_os = "linux")]
mod store;
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod sys;
pub mod tries;

pub use id::{IdError, Key, VolumeId};
pub use state::{MAX_KEYS, MAX_SNAPSHOTS, OfTry, Record, RecordError};
#[cfg(target_os = "linux")]
pub use store::{
    ALIGN, Action, Beside, DEFAULT_IMAGE_LIMIT, Facts, MAX_CLONES, MAX_LIVE_PIECES, Observed,
    Outcome, Part, RATE, Snaps, Step, StepError, Store,
};
