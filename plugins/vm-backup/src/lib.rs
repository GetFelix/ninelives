//! VM backups (#336): the parts of the backup plugin that decide, as
//! opposed to the parts that copy, and with the `host` feature, the
//! repository format `nl-backup` writes ([vm-backup.md]).
//!
//! [vm-backup.md]: ../../docs/components/vm-backup.md

#![deny(unsafe_code)]

mod retention;

#[cfg(all(feature = "host", target_os = "linux"))]
mod chunks;
#[cfg(all(feature = "host", target_os = "linux"))]
mod format;

pub use retention::{Backup, MAX_TIME, Plan, Policy, PolicyError, Reason, plan};

#[cfg(all(feature = "host", target_os = "linux"))]
pub use chunks::{stored_chunks, write_chunk};
#[cfg(all(feature = "host", target_os = "linux"))]
pub use format::{
    CHUNK, ChunkId, FormatError, MAX_DISKS, MAX_SPEC, Manifest, ManifestDisk, RepoKey, config_text,
};
