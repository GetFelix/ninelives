//! VM backups (#336): the parts of the backup plugin that decide, as
//! opposed to the parts that copy, and with the `host` feature, the
//! repository format `nl-backup` writes and the S3 requests that carry it
//! ([vm-backup.md]).
//!
//! [vm-backup.md]: ../../docs/components/vm-backup.md

#![deny(unsafe_code)]

pub mod body;
pub mod controller;
mod retention;
pub mod workload;

#[cfg(all(feature = "call", target_os = "linux"))]
pub mod asks;
#[cfg(all(feature = "call", target_os = "linux"))]
pub mod call;
#[cfg(all(feature = "host", target_os = "linux"))]
mod chunks;
#[cfg(all(feature = "host", target_os = "linux"))]
mod format;
#[cfg(all(feature = "upload", unix))]
pub mod http;
#[cfg(all(feature = "upload", unix))]
pub mod https;
#[cfg(all(feature = "upload", unix))]
pub mod image;
#[cfg(all(feature = "host", target_os = "linux"))]
pub mod linked;
#[cfg(all(feature = "upload", unix))]
pub mod links;
#[cfg(all(feature = "host", target_os = "linux"))]
pub mod repo;
#[cfg(all(feature = "host", target_os = "linux"))]
pub mod run;
#[cfg(all(feature = "upload", unix))]
pub mod s3;
#[cfg(all(feature = "host", target_os = "linux"))]
pub mod serve;
#[cfg(all(feature = "host", target_os = "linux"))]
pub mod service;
#[cfg(all(feature = "share", target_os = "linux"))]
pub mod share;
#[cfg(all(feature = "standin", target_os = "linux"))]
pub mod standin;
#[allow(unsafe_code)]
#[cfg(all(feature = "host", target_os = "linux"))]
pub mod sys;
#[cfg(all(feature = "upload", unix))]
pub mod upload;

pub use retention::{Backup, MAX_TIME, Plan, Policy, PolicyError, Reason, plan};

#[cfg(all(feature = "host", target_os = "linux"))]
pub use chunks::{stored_chunks, write_chunk};
#[cfg(all(feature = "host", target_os = "linux"))]
pub use format::{
    CHUNK, ChunkId, FormatError, MAX_DISKS, MAX_SPEC, Manifest, ManifestDisk, RepoKey, config_text,
};
