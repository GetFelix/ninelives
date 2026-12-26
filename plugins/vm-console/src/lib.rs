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
//!   feature, `felix::FelixBus` is the bus over a Felix connection.
//! - [`program`]: the `nl-vm-console` program's flags, environment and
//!   start, which the binary (`main.rs`, `felix` feature) runs.

#![deny(unsafe_code)]

pub mod driver;
#[cfg(feature = "felix")]
pub mod felix;
pub mod program;
pub mod proxy;
pub mod service;
pub mod session;
pub mod wire;
