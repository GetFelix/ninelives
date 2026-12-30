//! `nl-runner`, the app runner's process 1 in the guest (app-runner.md,
//! #508). What is here decides and holds no state of the guest's own:
//!
//! - [`description`]: the description the VM's entry holds, read and
//!   checked, every field bounded.
//! - [`restart`]: when a container that ended starts again, and when it is
//!   `failed`.
//! - [`blank`]: whether a volume may be given a file system (R3).
//! - [`plan`]: the mounts and each container's launch, decided before
//!   anything is touched.
//! - [`passwd`]: a container's user against its image's own files.

#![deny(unsafe_code)]

pub mod blank;
pub mod channel;
pub mod description;
pub mod dhcp;
pub mod http;
pub mod passwd;
pub mod plan;
pub mod restart;
