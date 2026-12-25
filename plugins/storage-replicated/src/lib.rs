//! `nl-storage-replicated`, one service per machine for
//! `ninelives:storage-replicated` (0022, docs/components/storage-replicated.md):
//! keeps each volume as a raw file on two machines and writes both before it
//! answers the guest. This build has the parts every write passes through:
//! the frames between the two machines, the gate that fences a copy by epoch
//! and session (V3, V4, V11), and the copy's state file.

#![deny(unsafe_code)]

pub mod frame;
pub mod gate;
pub mod state;
