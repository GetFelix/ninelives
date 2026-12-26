//! `nl-web-certs`: a certificate for each open address, from an authority that
//! speaks ACME (RFC 8555), over HTTP-01, or DNS-01 for a host the internet
//! can't reach.
//!
//! - [`key`]: the keys, which never leave the machine, and what is signed with
//!   them.
//! - [`authority`]: one request to the authority over HTTPS.
//! - [`order`]: from a host name to a certificate.
//! - [`chain`]: what the authority sent, checked before anything uses it.
//! - [`dns`]: DNS-01's record, and which records the DNS provider's workload
//!   may set.
//! - [`kept`]: keys and certificates on the machine's disk.
//! - [`plan`]: which name is due, and when to try again.
//! - [`port80`]: what port 80 answers.

pub mod authority;
pub mod chain;
pub mod dns;
pub mod kept;
pub mod key;
pub mod order;
pub mod plan;
pub mod port80;

use std::fmt;

/// Why there is no certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The authority couldn't be reached, or not in time.
    Unreachable(String),
    /// It said no, in its own words: the kind of problem, and what it says
    /// about it.
    Refused { kind: String, detail: String },
    /// It wants to be asked later, this many seconds from now if it said.
    Later(Option<u64>),
    /// It has terms that nobody has agreed to, and where they are.
    Terms(String),
    /// It answered with something that makes no sense here.
    Answer(&'static str),
    /// The certificate isn't one for this name and key.
    Certificate(&'static str),
    /// Something on this machine: its disk, or its source of randomness.
    Machine(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Unreachable(why) => write!(f, "the authority can't be reached: {why}"),
            Error::Refused { kind, detail } => {
                write!(f, "the authority refused: {detail} ({kind})")
            }
            Error::Later(Some(seconds)) => {
                write!(f, "the authority wants to be asked again in {seconds} s")
            }
            Error::Later(None) => write!(f, "the authority wants to be asked again later"),
            Error::Terms(url) => {
                write!(
                    f,
                    "the authority has terms that nobody has agreed to: {url}"
                )
            }
            Error::Answer(what) => write!(f, "the authority's answer makes no sense: {what}"),
            Error::Certificate(what) => write!(f, "the certificate can't be used: {what}"),
            Error::Machine(what) => write!(f, "{what}"),
        }
    }
}

impl std::error::Error for Error {}

/// Text from the authority as it may be shown: one line, no control
/// characters, not long.
fn shown(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(300)
        .collect()
}
