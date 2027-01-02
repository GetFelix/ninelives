//! `nl-figures`: the service on every machine that says how busy the machine
//! and its VMs are (docs/components/figures.md).
//!
//! Every 10 seconds it reads the kernel's counters ([`machine`]), the control
//! groups of the VMs' slots and the metrics ports of the services on loopback
//! ([`port`], [`services`]), makes a report of what they say of the time since
//! ([`reader`]), and appends it to `inputs.figures` ([`felix`]). A report that
//! can't be sent waits, with the five after it ([`waiting`]).
//!
//! It writes nothing on the machine and decides nothing (F6). What couldn't be
//! read is left out of the report, and never 0 (F3).

#![deny(unsafe_code)]

pub mod config;
pub mod dispatch;
pub mod felix;
pub mod machine;
pub mod port;
pub mod reader;
pub mod serve;
pub mod services;
pub mod waiting;
