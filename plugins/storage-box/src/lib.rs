//! Volumes on a storage box
//! (docs/components/volumes-and-networks.md, "Storage on another box"): the
//! two protocols such boxes speak, as clients that reach one address and
//! nothing else, and a VM's disk on top of either that waits for a box that
//! is away and loses no write it answered.
//!
//! What a box sends is hostile input: every length is checked before
//! anything is read into memory, and nothing here is unsafe code.

#![deny(unsafe_code)]

pub mod held;
pub mod iscsi;
pub mod md5;
pub mod nfs;
pub mod rpc;
pub mod wire;

use std::fmt;

/// Why a box didn't do what it was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fail {
    /// The connection is gone, or the box says it can't now: connect again
    /// and ask again.
    Away(String),
    /// The box restarted and may have lost writes that it answered and that
    /// weren't flushed yet.
    Forgot,
    /// There is no room on the box.
    Full,
    /// The box refuses the user or the password, or there is no password.
    SignIn(String),
    /// It says no, and asking again won't help.
    Refused(String),
}

impl fmt::Display for Fail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Away(why) => write!(f, "the box is away: {why}"),
            Self::Forgot => f.write_str("the box restarted"),
            Self::Full => f.write_str("the box is full"),
            Self::SignIn(why) => write!(f, "signing in to the box: {why}"),
            Self::Refused(why) => write!(f, "the box refuses it: {why}"),
        }
    }
}

impl std::error::Error for Fail {}

impl From<std::io::Error> for Fail {
    fn from(e: std::io::Error) -> Self {
        Self::Away(e.to_string())
    }
}

/// A volume on a box, over one connection. The offsets and lengths asked for
/// are inside the volume.
pub trait Remote: Send {
    fn read(&mut self, offset: u64, data: &mut [u8]) -> Result<(), Fail>;
    /// The box may still lose what this wrote, until the next flush.
    fn write(&mut self, offset: u64, data: &[u8]) -> Result<(), Fail>;
    /// Every write answered before is kept, whatever happens to the box.
    fn flush(&mut self) -> Result<(), Fail>;
}
