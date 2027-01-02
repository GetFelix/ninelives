//! `ninelives:storage-box`'s service on a machine (storage-box.md): it makes,
//! grows and deletes the volumes that vm-placement puts on a storage box and
//! names this machine for, and offers each to its VM.

#![deny(unsafe_code)]

pub mod book;
pub mod boxes;
pub mod ceph;
pub mod disks;
pub mod host;
pub mod plugin;
pub mod service;
pub mod stored;
pub mod wire;
