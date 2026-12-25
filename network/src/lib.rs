//! NineLives' network service (docs/components/network.md): a DHCPv4
//! client split into a parser that reads every byte from the network with
//! no capability, and an applier that holds `CAP_NET_ADMIN` and reads only
//! the parser's typed answers.
//!
//! - [`wire`]: a server's frame read, a client's frame built.
//! - [`lease`]: the bounds a lease must pass before anything is applied.
//! - [`ipc`]: the messages on the parser's socket.
//! - [`parser`]: one frame in, one answer out.
//! - [`client`]: one NIC's state machine, on a clock the caller passes in.
//! - [`rtnl`]: the routing netlink requests and the link messages.
//! - [`apply`]: applying and removing a lease, behind a trait.
//! - [`nics`]: which NICs get a lease.
//! - [`filter`]: the packet sockets' classic BPF program.
//! - [`resolv`], which writes `/run/resolv/resolv.conf`.
//! - `service`: the two services' loops.

#![deny(unsafe_code)]

pub mod apply;
pub mod client;
pub mod filter;
pub mod ipc;
pub mod lease;
pub mod nics;
pub mod parser;
pub mod resolv;
pub mod rtnl;
#[cfg(target_os = "linux")]
pub mod service;
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod sys;
#[cfg(test)]
mod testutil;
pub mod wire;
