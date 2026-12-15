//! `nl-join`, a NineLives machine's first-boot join (docs/components/join.md).
//!
//! So far: the config partition's format ([`config`]), reading and zeroing
//! it through the descriptor the init hands over ([`partition`], and
//! [`sys`] for fd 3 itself), the clock rules ([`clock`]), and the run's
//! files under `$DATA` with the steps around the exchange ([`state`], and
//! [`data`] for the real directory). The exchange with the issuer, the key
//! generation and the credential writes come in later slices.
#![deny(unsafe_code)]

pub mod clock;
pub mod config;
pub mod partition;
pub mod state;

#[cfg(target_os = "linux")]
pub mod data;

#[allow(unsafe_code)]
#[cfg(target_os = "linux")]
pub mod sys;
