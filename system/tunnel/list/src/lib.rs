//! Which machines a guest network goes to through the tunnel
//! (docs/components/tunnel.md, #585).
//!
//! Every machine that runs VMs says on the log which public key it has and
//! where it is ([`report`]). The workload `tunnel` makes one list of it
//! ([`list`]), and every machine reads that list
//! ([`machines`]) and hands it to net-bridge.

#![deny(unsafe_code)]

use std::fmt;
use std::net::Ipv4Addr;

pub mod list;
pub mod machines;
pub mod report;

/// The most machines there can be in the tunnel, as many as net-bridge takes.
pub const MAX_MACHINES: usize = 1024;

/// A machine's public key for WireGuard, 64 digits of hex in a record.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key(pub [u8; 32]);

impl Key {
    pub fn read(hex: &str) -> Option<Key> {
        let bytes = hex.as_bytes();
        if bytes.len() != 64 {
            return None;
        }
        let mut key = [0; 32];
        for (byte, pair) in key.iter_mut().zip(bytes.chunks(2)) {
            let [high, low] = pair else { return None };
            *byte = digit(*high)?.checked_mul(16)?.checked_add(digit(*low)?)?;
        }
        Some(Key(key))
    }

    /// What of it a machine's address in the tunnel is made from (net-bridge.md,
    /// "The tunnel"), so no two machines may have it in common.
    pub fn place(&self) -> [u8; 8] {
        let mut place = [0; 8];
        for (to, from) in place.iter_mut().zip(self.0) {
            *to = from;
        }
        place
    }
}

fn digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => b.checked_sub(b'0'),
        b'a'..=b'f' => b.checked_sub(b'a')?.checked_add(10),
        _ => None,
    }
}

impl fmt::Display for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Not `{:02x}` for each byte: the workload writes a thousand keys in one
        // step, and has so much fuel for it.
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut hex = String::with_capacity(64);
        for b in self.0 {
            for digit in [b >> 4, b & 15] {
                let digit = DIGITS.get(usize::from(digit)).copied();
                hex.push(char::from(digit.unwrap_or_default()));
            }
        }
        f.write_str(&hex)
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Where a machine is in the tunnel's list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place {
    pub key: Key,
    /// Its address on the machines' network.
    pub address: Ipv4Addr,
}

/// An address that another machine can send to.
pub fn is_reachable(a: Ipv4Addr) -> bool {
    !(a.is_unspecified() || a.is_loopback() || a.is_multicast() || a.is_broadcast())
}

/// A machine's name, as the join gives one.
pub fn is_name(name: &str) -> bool {
    let ok = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
    (1..=64).contains(&name.len()) && !name.starts_with('-') && name.bytes().all(ok)
}

/// Which joining of the cluster a machine is by, as its certificates name it
/// (0009): 16 bytes in hex.
pub fn is_incarnation(id: &str) -> bool {
    let hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
    id.len() == 32 && id.bytes().all(hex)
}

#[cfg(test)]
mod tests;
