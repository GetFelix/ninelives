//! `nl-trust`: signed, single-purpose trust root updater
//! (`docs/components/trust-updater.md`, #107).
//!
//! Combines:
//! - [`bundle`]: M-of-N Ed25519 signed trust-set bundle format, canonical
//!   payload encoding, validity windows, strict CA PEM/DER and CRL validation,
//!   anti-rollback generation checks, and signer key rotation.
//! - [`staging`]: atomic `gen-<N>` directory staging (`0755`/`0644`), `fsync`
//!   before swap, atomic `current` symlink replacement via `renameat`,
//!   previous-generation retention, and `nl-join` generation-0 bootstrapping.
//! - [`inbox`]: bridge to `ninelives_join::trustset` and
//!   `ninelives_join::trustdir` for `$DATA/trust/g<N>` and `$DATA/trust-inbox/`.
//! - [`sandbox`]: Landlock filesystem/network confinement and zero-network
//!   seccomp-BPF filter builder and pure BPF verifier.
//! - [`cli`]: single-purpose `nl-trust` command-line interface with zero
//!   network listeners.
#![deny(unsafe_code)]

pub mod bundle;
#[cfg(target_os = "linux")]
pub mod cli;
#[cfg(target_os = "linux")]
pub mod inbox;
pub mod sandbox;
#[cfg(target_os = "linux")]
pub mod staging;

#[allow(unsafe_code)]
#[cfg(target_os = "linux")]
pub mod sys;
