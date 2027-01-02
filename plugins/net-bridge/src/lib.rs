//! `ninelives:net-bridge`'s helper (docs/components/net-bridge.md): the
//! guest bridges, uplinks and taps of guest-network.md, made over
//! rtnetlink, with each guest port's MAC pinned and the port locked before
//! it is up.
//!
//! - [`names`]: the devices' names, VLANs and MACs.
//! - [`rtnl`]: the rtnetlink messages, built and read as bytes, so tests
//!   hold every request to its layout.
//! - [`wg`]: WireGuard's messages, likewise.
//! - [`devices`]: the steps, on a netlink socket in the caller's network
//!   namespace.
//!
//! - [`cli`]: `nl-net-bridge`'s flags and the uplink NIC they name.
//!
//! - [`taps`]: the taps socket that hands the descriptors to the VM driver
//!   and the guest DHCP responder, and the per-VM epoch fence.

#![deny(unsafe_code)]

pub mod cli;
#[cfg(target_os = "linux")]
pub mod devices;
pub mod firewall;
pub mod names;
pub mod rtnl;
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod sys;
#[cfg(target_os = "linux")]
pub mod taps;
pub mod wg;

/// Moves the calling thread into a network namespace of its own, for other
/// crates' tests that run the taps socket.
#[cfg(all(target_os = "linux", feature = "test-util"))]
pub fn enter_new_netns() -> std::io::Result<()> {
    sys::enter_new_netns()
}
