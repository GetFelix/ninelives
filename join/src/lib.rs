//! `nl-join`, a NineLives machine's first-boot join (docs/components/join.md).
//!
//! So far: the config partition's format ([`config`]), reading and zeroing
//! it through the descriptor the init hands over ([`partition`], and
//! [`sys`] for fd 3 itself), and the clock rules ([`clock`]). The exchange
//! with the issuer, the key generation and the writes come in later slices.
#![deny(unsafe_code)]

pub mod clock;
pub mod config;
pub mod partition;

#[allow(unsafe_code)]
#[cfg(target_os = "linux")]
pub mod sys;
