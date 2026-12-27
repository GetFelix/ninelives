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
//! it reads), the TLS connection to the issuer ([`tls`]), the order of the
//! exchange's messages ([`exchange`]), and the credential writes
//! ([`install`], with [`pem`] for the files' form), and the run that does
//! the steps in order ([`run`]), which the `nl-join` binary calls. Beside
//! the join, the trust root set the join writes as generation 1 and the
//! checks a later set must pass ([`trustset`]), which `nl-trust` will run.
#![deny(unsafe_code)]

pub mod answer;
pub mod attest;
pub mod brokers;
pub mod clock;
pub mod config;
pub mod der;
pub mod exchange;
pub mod felixtoken;
pub mod formation;
pub mod install;
pub mod keys;
pub mod leasekeys;
pub mod partition;
pub mod pem;
pub mod records;
pub mod renewal;
pub mod run;
pub mod state;
pub mod tls;
pub mod tpm;
pub mod tpmsign;
pub mod trustdir;
pub mod trustset;
pub mod wire;

#[cfg(target_os = "linux")]
pub mod data;
#[cfg(target_os = "linux")]
pub mod restart;

#[cfg(test)]
mod testcert;
#[cfg(test)]
mod testissuer;

#[allow(unsafe_code)]
#[cfg(target_os = "linux")]
pub mod sys;
