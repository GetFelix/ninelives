//! `nl-tunnel` (docs/components/tunnel.md, #585): says on `inputs.tunnel`
//! which key this machine has for the tunnel and where it is, reads the list
//! that the workload `tunnel` makes of what all of them say, and hands the
//! others to net-bridge.
//!
//! - [`bridge`]: net-bridge's socket, for this machine's key and the list
//! - [`list`]: the newest list, believed only from the workload's own output
//! - [`own`]: this machine's address, and its report
//! - [`hand`]: from the list to net-bridge
//! - [`config`]: what it is started with
//!
//! It holds no capability: what it knows is public, and net-bridge takes the
//! list from its user alone.

#![deny(unsafe_code)]

pub mod bridge;
pub mod config;
pub mod hand;
pub mod list;
pub mod own;

/// What goes wrong is said there.
pub const LOG: nl_machine_felix::log::Log = nl_machine_felix::log::Log("nl-tunnel");
