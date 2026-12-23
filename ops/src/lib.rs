//! `nl-ops` (decision 0014, docs/components/nl-ops.md): turns an admitted
//! reboot or power-off request on `sys.nodeops` into a byte on the init's
//! request FIFO, at most once per boot.
//!
//! This crate is the part that runs on the machine once a record and
//! admission's answer for it are in hand: the request's text, the checks,
//! the journal and the FIFO. Reading the log comes with admission's answers
//! for `sys.nodeops` (nl-ops.md, "Open questions").

#![deny(unsafe_code)]

pub mod check;
pub mod request;

#[cfg(target_os = "linux")]
pub mod act;
#[cfg(target_os = "linux")]
pub mod fifo;
#[cfg(target_os = "linux")]
pub mod journal;

#[cfg(test)]
mod testutil;
