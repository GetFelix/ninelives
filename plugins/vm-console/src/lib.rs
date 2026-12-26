//! NineLives' VM console proxy (docs/components/vm-console.md, #332): a
//! person reaches a VM's serial console or screen over Felix, with no port
//! of its own, and each session is recorded before a byte flows.
//!
//! - [`wire`]: the VM driver's console socket.
//! - [`driver`]: both ends of it: [`driver::ask`] for the proxy,
//!   [`driver::serve_one`] for the driver.
//! - [`session`]: the messages on a VM's `in` and `out` streams and the
//!   session records.
//! - [`proxy`]: the sessions as a state machine with no I/O.
//! - [`service`]: the proxy with its I/O, over a [`service::Bus`] (Felix)
//!   and [`service::Consoles`] (the driver's socket); with the `felix`
//!   feature, `felix::FelixBus` is the bus over a Felix connection, which has
//!   the control plane make each VM's streams.
//! - [`program`]: the `nl-vm-console` program's flags, environment and
//!   start, which the binary (`main.rs`, `felix` feature) runs.
//!
//! `driver`, `service` and `program` are the `host` feature's, on by
//! default. Without it the crate is [`wire`], [`session`] and [`proxy`],
//! plain Rust with no dependency, which `fx vm console` builds on any
//! computer.

#![deny(unsafe_code)]

#[cfg(feature = "host")]
pub mod driver;
#[cfg(feature = "felix")]
pub mod felix;
#[cfg(feature = "host")]
pub mod program;
pub mod proxy;
#[cfg(feature = "host")]
pub mod service;
pub mod session;
#[cfg(feature = "felix")]
mod streams;
pub mod wire;
