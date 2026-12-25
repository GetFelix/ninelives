//! What the tests share: a small random source, so property tests need no
//! dependency, and a server's frames.

#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

use std::net::Ipv4Addr;

use crate::client::Random;
use crate::wire::server_frame;

/// xorshift64*, seeded per test so a failure repeats.
pub(crate) struct Rng(pub(crate) u64);

impl Rng {
    pub(crate) fn u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub(crate) fn below(&mut self, n: usize) -> usize {
        (self.u64() % n.max(1) as u64) as usize
    }

    pub(crate) fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.u64() as u8).collect()
    }
}

impl Random for Rng {
    fn next_u32(&mut self) -> u32 {
        (self.u64() >> 32) as u32
    }
}

pub(crate) const CLIENT: [u8; 6] = [0x52, 0x54, 0, 0x12, 0x34, 0x56];
pub(crate) const SERVER_MAC: [u8; 6] = [0x52, 0x54, 0, 0, 0, 0x67];

pub(crate) fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

/// The options of a good lease on 10.0.2.0/24.
pub(crate) fn lease_options(kind: u8) -> Vec<(u8, Vec<u8>)> {
    vec![
        (53, vec![kind]),
        (54, ip("10.0.2.2").octets().to_vec()),
        (51, 3600u32.to_be_bytes().to_vec()),
        (1, ip("255.255.255.0").octets().to_vec()),
        (3, ip("10.0.2.1").octets().to_vec()),
        (
            6,
            [ip("10.0.2.3").octets(), ip("10.0.2.4").octets()].concat(),
        ),
        (26, 1500u16.to_be_bytes().to_vec()),
    ]
}

/// A server's frame to the client with these options.
pub(crate) fn frame(xid: u32, yiaddr: &str, options: &[(u8, Vec<u8>)]) -> Vec<u8> {
    server_frame(
        (SERVER_MAC, ip("10.0.2.2")),
        (CLIENT, ip(yiaddr)),
        xid,
        ip(yiaddr),
        CLIENT,
        options,
    )
}
