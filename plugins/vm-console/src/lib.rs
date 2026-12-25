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
//!
//! The service around [`proxy::Proxy`], which reads and writes the Felix
//! streams, comes with felixd's workload runtime on compute machines.

#![deny(unsafe_code)]

pub mod driver;
pub mod proxy;
pub mod session;
pub mod wire;
