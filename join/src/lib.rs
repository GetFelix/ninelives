//! `nl-join`, a NineLives machine's first-boot join (docs/components/join.md).
//!
//! So far: the config partition's format ([`config`]), reading and zeroing
//! it through the descriptor the init hands over ([`partition`], and
//! [`sys`] for fd 3 itself), the clock rules ([`clock`]), and the run's
//! files under `$DATA` with the steps around the exchange ([`state`], and
//! [`data`] for the real directory), the exchange's frames and messages
//! ([`wire`], on the record encoding in [`records`] that the config
//! shares), the machine's keys and proofs ([`keys`]), and step 8's checks on
//! the issuer's answer ([`answer`], with [`der`] for the certificate fields
//! it reads), and the TLS connection to the issuer ([`tls`]). The order of
//! the exchange and the credential writes come in later slices.
#![deny(unsafe_code)]

pub mod answer;
pub mod clock;
pub mod config;
pub mod der;
pub mod keys;
pub mod partition;
pub mod records;
pub mod state;
pub mod tls;
pub mod wire;

#[cfg(target_os = "linux")]
pub mod data;

#[cfg(test)]
mod testcert;

#[allow(unsafe_code)]
#[cfg(target_os = "linux")]
pub mod sys;
