//! `nl-issuer`, a NineLives cluster's machine certificate issuer
//! (docs/components/issuer.md).
//!
//! So far: the registry. Its entries ([`entry`]) are written to an
//! append-only, hash-chained log ([`log`]), folded into the state the
//! issuer answers from ([`state`]), and kept on disk, every write synced
//! before anything acts on it ([`registry`]). [`service`] says which
//! certificate kinds renew together. [`mirror`] turns each entry into its
//! signed, redacted record for the security log.
//!
//! [`cert`] signs the certificates, one fixed profile, and reads each back
//! and checks it before it leaves (I5). [`join`] answers a joining
//! machine's Join and Proof over the registry, without the network, with
//! a founding core member's bootstrap seed ([`seed`]), [`renew`] a
//! service's Renew, [`assertion`] its Assert, and [`admin`] an operator's
//! Admin, over the operator list ([`operators`]). [`fetch`] refuses the
//! retired Fetch. [`serve`] is the port: TLS, checks 1 to 3,
//! the rate and time limits, and one request per connection.
//!
//! [`people`] is `nl-people`, the People CA's service on the same machine
//! at its own uid: its provisioning, its copy of the operator list, the
//! one certificate profile it signs, Certify for operators and Person's
//! checks of an ID token (sign-in.md).
//!
//! With the `test-ceremony` feature only, `ceremony` is a throwaway
//! ceremony for tests; no image build turns it on.
#![deny(unsafe_code)]

pub mod admin;
pub mod assertion;
pub mod break_glass;
#[cfg(feature = "test-ceremony")]
pub mod ceremony;
pub mod cert;
pub mod credential;
mod der;
pub mod ekca;
pub mod entry;
pub mod fetch;
pub mod install;
pub mod join;
pub mod log;
pub mod mirror;
pub mod operators;
pub mod people;
pub mod provision;
pub mod registry;
pub mod renew;
pub mod rotation;
pub mod seed;
pub mod serve;
pub mod service;
pub mod state;

#[cfg(test)]
mod testutil;
