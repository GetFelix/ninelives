//! `nl-issuer`, a NineLives cluster's machine certificate issuer
//! (docs/components/issuer.md).
//!
//! So far: the registry. Its entries ([`entry`]) are written to an
//! append-only, hash-chained log ([`log`]), folded into the state the
//! issuer answers from ([`state`]), and kept on disk, every write synced
//! before anything acts on it ([`registry`]). [`service`] says which
//! certificate kinds renew together.
//!
//! [`cert`] signs the certificates, one fixed profile, and reads each back
//! and checks it before it leaves (I5).
#![deny(unsafe_code)]

pub mod cert;
mod der;
pub mod entry;
pub mod log;
pub mod registry;
pub mod service;
pub mod state;

#[cfg(test)]
mod testutil;
