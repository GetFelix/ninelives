//! `ninelives:vm-qemu`'s host part (#264): the QEMU command line for one VM,
//! built from a checked spec, for a child of the VM driver's pool
//! ([0017](../../docs/decisions/0017-jailed-child-pools.md)).
//!
//! The child opens no path of its own but the firmware's code under `/usr`
//! and `/dev/kvm`: its control socket, serial console, firmware variables,
//! disks and taps arrive as file descriptors in the order [`fd_order`]
//! gives, which the pool puts on fd 0 and then 3 upward. [`args`] names each
//! by that number, so the two cannot disagree.

#![deny(unsafe_code)]

mod command;
pub mod firewall;
/// Only on Linux, where QEMU runs: the spec and the command line are also read
/// in felixd workloads, which have no sockets.
#[cfg(target_os = "linux")]
pub mod qmp;
mod reconcile;
mod seed;
mod spec;

pub use command::{
    ARM_FIRMWARE_CODE, Board, FIRMWARE_BIOS, FIRMWARE_CODE, Fd, HOT_PORTS, MAX_ARG_BYTES, MAX_ARGS,
    args, args_incoming, args_incoming_on, args_on, fd_order,
};
pub use firewall::{
    BUILTIN_SECURITY_GROUPS, CidrV4, FirewallAction, FirewallDirection, FirewallError,
    FirewallProtocol, FirewallRule, MAX_FIREWALL_COMMENT, MAX_FIREWALL_RULES, MAX_SECURITY_GROUPS,
    PortRange, check_nic_firewall, comment_ok, expand_security_group, security_group_name_ok,
};
pub use reconcile::{
    Claim, Desired, FIRST_BACKOFF_MS, History, MAX_BACKOFF_MS, Power, Qemu, START_TIMEOUT_MS,
    STOP_GRACE_MS, Step, Stop, Why, backoff_ms, next,
};
pub use seed::{Addressing, CloudInit, MAX_DNS, MAX_KEY_LEN, MAX_KEYS, MAX_KEYS_LEN, SeedError};
pub use spec::{
    App, Bus, Disk, Firmware, MAX_DESCRIPTION, MAX_DISKS, MAX_NICS, MAX_SATA, Mac, Nic, Provider,
    Source, SpecError, VmId, VmSpec, added_disks,
};
