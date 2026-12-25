//! Reads a NineLives cluster's log, as the person asking.
//!
//! fx and mission control both read through this crate, so they show the same
//! thing for the same record. It has no way to write (I1 of
//! docs/components/fx.md): [`walk::Log`] has no method that does, and a test
//! reads [`felix`]'s source for calls that would.
//!
//! - [`conn`]: which brokers, as whom, and the checks on the files that say so.
//! - [`felix`]: the connection to the brokers.
//! - [`path`]: the paths people type, and the streams they name.
//! - [`formats`]: felixd's records, through felixd's own decoders.
//! - [`walk`]: the walk from a record back to its source.
//!
//! Records come from workloads and nodes that may be hostile. What this crate
//! returns is checked against felixd's formats and not made safe to print: a
//! program escapes what it shows.

#![deny(unsafe_code)]

pub mod conn;
pub mod felix;
pub mod formats;
pub mod path;
#[cfg(any(test, feature = "testing"))]
pub mod testing;
pub mod walk;
