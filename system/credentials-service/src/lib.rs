//! `nl-credentials` (docs/components/credentials.md, 0034): one on each core
//! machine. Each keeps a book of which value stands for which credential, and
//! gives a value to the one service that needs it.
//!
//! - [`desk::Desk`]: what is done with each record that comes in. No I/O.
//! - [`rules::Rules`]: who may do what, and which machines are core, by the
//!   control plane on this machine.
//! - [`control`]: reads them there.
//! - [`files::Files`]: the book, the sealing key and the certificate, on the
//!   disk.
//! - [`felix`]: the streams and the cache.
//! - [`work`]: what a machine's work uses, by the records there are.
//! - [`keeper`]: all of these together.
//! - [`config`]: what the service is started with.

#![deny(unsafe_code)]

pub mod config;
pub mod control;
pub mod desk;
pub mod felix;
pub mod files;
pub mod keeper;
pub mod rules;
pub mod secret_file;
pub mod work;

/// What goes wrong is said there.
pub const LOG: nl_machine_felix::log::Log = nl_machine_felix::log::Log("nl-credentials");

#[cfg(test)]
use nl_credentials::cert;
