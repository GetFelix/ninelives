//! The helper's one ioctl, `TUNSETIFF`, which makes a tap (0005: unsafe
//! only here). And, for the tests, a network namespace of their own.

use std::io;
use std::os::fd::OwnedFd;

use rustix::fs::{Mode, OFlags, open};
use rustix::ioctl::{Opcode, Updater, ioctl, opcode};

/// `struct ifreq`: the name, then a 24-byte union whose first field is the
/// flags `TUNSETIFF` reads.
#[repr(C)]
#[allow(dead_code, reason = "the kernel reads the fields")]
struct IfReq {
    name: [u8; 16],
    flags: u16,
    rest: [u8; 22],
}

/// `_IOW('T', 202, int)`, as `<linux/if_tun.h>` has it: the size names an
/// int, though the kernel reads and writes a whole `struct ifreq`.
const TUNSETIFF: Opcode = opcode::write::<i32>(b'T', 202);

pub(crate) const IFF_TAP: u16 = 0x0002;
pub(crate) const IFF_NO_PI: u16 = 0x1000;
pub(crate) const IFF_VNET_HDR: u16 = 0x4000;

/// A tap named `name` with `flags`, not persistent: it goes when the last
/// copy of the descriptor is closed.
pub(crate) fn tap(name: &str, flags: u16) -> io::Result<OwnedFd> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 15 || bytes.contains(&0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "tap name"));
    }
    let fd = open(
        "/dev/net/tun",
        OFlags::RDWR | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let mut req = IfReq {
        name: [0; 16],
        flags,
        rest: [0; 22],
    };
    if let Some(slot) = req.name.get_mut(..bytes.len()) {
        slot.copy_from_slice(bytes);
    }
    // SAFETY: TUNSETIFF reads a `struct ifreq` and writes its name back;
    // `IfReq` has its layout (40 bytes, the name first, the flags at 16) and
    // is borrowed mutably for the call.
    let call = unsafe { Updater::<TUNSETIFF, IfReq>::new(&mut req) };
    // SAFETY: `call` is TUNSETIFF on a /dev/net/tun descriptor this function
    // opened, with the argument the kernel expects.
    unsafe { ioctl(&fd, call) }?;
    Ok(fd)
}

/// Moves the calling thread into a new network namespace of its own, for a
/// test that makes devices, here or in a crate with feature `test-util`.
/// Fails without the capability.
#[cfg(any(test, feature = "test-util"))]
pub(crate) fn enter_new_netns() -> io::Result<()> {
    // SAFETY: CLONE_NEWNET changes only this thread's network namespace; no
    // descriptor table is unshared, so every thread's descriptors stay valid.
    unsafe { rustix::thread::unshare_unsafe(rustix::thread::UnshareFlags::NEWNET) }?;
    Ok(())
}

/// Every frame in the calling thread's network namespace, as it passes.
#[cfg(test)]
pub(crate) fn every_frame() -> io::Result<OwnedFd> {
    use rustix::net::{AddressFamily, SocketFlags, SocketType, socket_with};
    // ETH_P_ALL, big-endian.
    let all = std::num::NonZeroU32::new(u32::from(3u16.to_be()));
    Ok(socket_with(
        AddressFamily::PACKET,
        SocketType::RAW,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        all.map(rustix::net::Protocol::from_raw),
    )?)
}
