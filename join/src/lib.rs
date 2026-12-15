//! `nl-join`, a NineLives machine's first-boot join (docs/components/join.md).
//!
//! So far: the config partition's format ([`config`]), reading and zeroing
//! it through the descriptor the init hands over ([`partition`], and
//! [`sys`] for fd 3 itself), the clock rules ([`clock`]), and the run's
//! files under `$DATA` with the steps around the exchange ([`state`], and
//! [`data`] for the real directory), the exchange's frames and messages up to
//! the Proof ([`wire`], on the record encoding in [`records`] that the config
//! shares), and the machine's keys and proofs ([`keys`]). The connection, the
//! Issued answer and the credential writes come in later slices.
#![deny(unsafe_code)]

pub mod clock;
pub mod config;
pub mod keys;
pub mod partition;
pub mod records;
pub mod state;
pub mod wire;

#[cfg(target_os = "linux")]
pub mod data;

#[allow(unsafe_code)]
#[cfg(target_os = "linux")]
pub mod sys;
