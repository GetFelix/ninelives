//! NineLives' guest DHCP responder (guest-network.md, "The guest DHCP
//! responder"): it answers a guest's DHCP and ARP on its tap, from the
//! leases the log holds for this machine's VMs, and nothing else.
//!
//! - [`frame`]: Ethernet, IPv4, UDP, BOOTP and ARP, read and written as
//!   bytes, with nothing taken on trust.
//! - [`responder`]: what to answer, per VLAN: an OFFER or an ACK only for a
//!   MAC a lease names and only with its address, a NAK for another
//!   address, the announcement a guest with no DHCP client is pinned by, and
//!   ARP for its own address.
//!
//! - [`service`]: the responder's taps, one per VLAN from net-bridge's
//!   socket, read and answered, and the announcements on their schedule.
//!   Where the leases come from is the caller's: Felix, once #331's
//!   records exist.
//! - [`links`]: guest ports getting carrier, from rtnetlink's link changes,
//!   so a guest is announced to as soon as its QEMU opens its tap.

#![deny(unsafe_code)]

pub mod frame;
pub mod leases;
#[cfg(target_os = "linux")]
pub mod links;
pub mod probe;
pub mod responder;
#[cfg(target_os = "linux")]
pub mod service;
#[cfg(target_os = "linux")]
pub mod source;
