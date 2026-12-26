//! Credentials (docs/components/credentials.md,
//! docs/decisions/0034-credentials-are-sealed-to-the-core-machines.md), the
//! parts that do no I/O:
//!
//! - [`sealed`]: a value, encrypted on the device of the person who sets it,
//!   and its data key, sealed to each core machine.
//! - [`request`]: what the person asks for, with their signature.
//! - [`book`]: the rules by which each core machine takes a version in or ends
//!   it, and which version is in use by the books of all.
//! - [`says`]: what a core machine states: its sealing key, its book, a value
//!   that it drew.
//! - [`machine`]: one core machine, with its book, what it heard of the
//!   others' and what it answers them. A cluster's first books begin here too.
//! - [`ask`]: a service's question for a value, the rules for giving it, and
//!   the answer.
//! - [`cert`], [`name`], [`target`]: what these are made of.
//!
//! Times come from the caller, in seconds since 1970. Randomness comes from
//! the crypto library, for keys and for ECDSA.

#![deny(unsafe_code)]

pub mod ask;
pub mod book;
pub mod cert;
mod codec;
pub mod machine;
pub mod name;
pub mod request;
pub mod says;
pub mod sealed;
pub mod target;

pub use codec::Unreadable;

#[cfg(test)]
mod tests;
