//! Starts and stops workloads on a NineLives cluster, for `fx` and mission control.
//!
//! - [`start()`]: starts an entry of the workload library under a new name.
//! - [`ready()`]: whether it could, and what is missing. It writes nothing.
//! - [`reads()`]: the part of it that is about the age of the cluster's felixd,
//!   for a workload that is no entry.
//! - [`stop()`](stop::stop): stops a workload.
//! - [`expect`]: says how often data should reach a workload's inputs.
//! - [`run`](mod@run): runs a module of one's own, as `fx run`.
//! - [`contract`]: what such a module says of itself, read without compiling it.
//! - [`library`]: the entries of the cluster's own library.
//! - [`ask()`]: one request on `sys.intake`, and what admission answered.
//! - [`typed`]: one typed request about a volume, a network or a VM, what
//!   admission decided and what the controller answered; or about an app,
//!   which admission's decision settles.
//! - [`credential`]: a stored password or key set, ended or deleted, sealed and
//!   signed on the person's device.
//! - [`stored()`]: how long a module in the `modules` cache is, for a start
//!   of an app's programs.
//! - [`vm`]: attaching and detaching, as a VM's description changed by one
//!   disk or card.
//! - [`writes`]: the four things this crate can write, and nothing else (I13
//!   of docs/components/fx.md).
//!
//! It reads through [`ninelives_reader`], so everything here also runs on that
//! crate's log in memory. Text that came from the log is not made safe to
//! print: a program escapes what it shows.

#![deny(unsafe_code)]

mod ask;
pub mod backup;
pub mod console;
pub mod contract;
pub mod credential;
pub mod drain;
pub mod expect;
pub mod library;
mod ready;
pub mod run;
mod start;
pub mod stop;
pub mod typed;
pub mod vm;
pub mod writes;

pub use ask::{
    Accepted, Module, Settled, Stopped, Unpublished, ask, decisions_stream, publish_at_tail,
    put_module, wait_for,
};
pub use ready::{Copies, Ready, Reason, Stored, copies, reads, ready, stored};
pub use start::{
    ContainerStarted, NotStarted, Read, Start, Started, start, start_checked, start_container_app,
};
pub use writes::connect;

// The tests make certificates as the credentials' library does.
#[cfg(test)]
use nl_credentials::cert;
