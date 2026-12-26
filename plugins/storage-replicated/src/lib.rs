//! `nl-storage-replicated`, one service per machine for
//! `ninelives:storage-replicated` (0022, docs/components/storage-replicated.md):
//! keeps each volume as a raw file on two machines and writes both before it
//! answers the guest. This build has the parts every write passes through:
//! the frames between the two machines, the gate that fences a copy by epoch
//! and session (V3, V4, V11), the copy's file and state file, the map of
//! regions written (V7), and the keeper's side of a session.

#![deny(unsafe_code)]

pub mod copy;
pub mod disk;
pub mod frame;
pub mod gate;
pub mod holder;
pub mod keeper;
pub mod link;
pub mod nbd;
pub mod peer;
pub mod region;
pub mod relay;
pub mod socket;
pub mod state;
pub mod store;
pub mod volume;
