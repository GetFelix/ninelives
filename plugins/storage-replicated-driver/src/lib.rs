//! `nl-storage-replicated`, `ninelives:storage-replicated`'s service on a
//! machine (0022, storage-replicated.md): it keeps this machine's copies of
//! the volumes that volume-copies places here, through felixd-driver's
//! reconcile loop, and asks the record for what it needs.
//!
//! This build makes and deletes copies, tells the record of each one it
//! makes (`made`), keeps sessions from each volume's holder on the other
//! machine, and opens a volume for a VM's start here and offers its disk to
//! the VM's QEMU. Catching up, `add` and `close` come next.

#![deny(unsafe_code)]

pub mod book;
pub mod disks;
pub mod front;
pub mod host;
pub mod keeper;
pub mod plugin;
pub mod room;
pub mod service;
pub mod tls;
pub mod wire;
