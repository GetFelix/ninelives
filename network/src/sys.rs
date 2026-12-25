//! The calls rustix has no safe form of (0005: unsafe only here): a packet
//! socket's bind to one NIC, and its filter, attached and locked. And, for
//! the tests, a network namespace of their own.

use std::io;
use std::os::fd::{AsRawFd, OwnedFd};

use rustix::net::{AddressFamily, SocketFlags, SocketType, socket_with};

use crate::filter::{Insn, program};

const ETH_P_IP: u16 = 0x0800;

/// `struct sockaddr_ll` for a bind: the family, the protocol in network
/// order and the interface; the rest zero.
#[repr(C)]
struct SockaddrLl {
    family: u16,
    protocol: u16,
    ifindex: i32,
    hatype: u16,
    pkttype: u8,
    halen: u8,
    addr: [u8; 8],
}

/// `struct sock_fprog`.
#[repr(C)]
struct Fprog {
    len: u16,
    filter: *const Insn,
}

fn check(ret: libc::c_int) -> io::Result<()> {
    if ret == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// A packet socket on NIC `ifindex` that reads only what [`program`]
/// passes for `port`, 68 on the machine. It is made with protocol 0, so it reads nothing until the bind,
/// which comes after the filter is attached and locked: no frame is ever
/// queued on it unfiltered. Needs `CAP_NET_RAW`.
pub(crate) fn packet_socket(ifindex: u32, port: u16) -> io::Result<OwnedFd> {
    let fd = socket_with(
        AddressFamily::PACKET,
        SocketType::RAW,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )?;
    let prog = program(port);
    let fprog = Fprog {
        len: u16::try_from(prog.len()).unwrap_or(0),
        filter: prog.as_ptr(),
    };
    let fprog_len = libc::socklen_t::try_from(size_of::<Fprog>()).unwrap_or(0);
    // SAFETY: SO_ATTACH_FILTER reads a `struct sock_fprog` of `fprog_len`
    // bytes, whose pointer is to `prog`'s `len` instructions, each laid out
    // as `struct sock_filter`; both live past the call, which copies them.
    check(unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            (&raw const fprog).cast(),
            fprog_len,
        )
    })?;
    let one: libc::c_int = 1;
    let int_len = libc::socklen_t::try_from(size_of::<libc::c_int>()).unwrap_or(0);
    // SAFETY: SO_LOCK_FILTER reads one int, `one`, which lives past the call.
    check(unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LOCK_FILTER,
            (&raw const one).cast(),
            int_len,
        )
    })?;
    let addr = SockaddrLl {
        family: u16::try_from(libc::AF_PACKET).unwrap_or(0),
        protocol: ETH_P_IP.to_be(),
        ifindex: i32::try_from(ifindex)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "ifindex"))?,
        hatype: 0,
        pkttype: 0,
        halen: 0,
        addr: [0; 8],
    };
    let addr_len = libc::socklen_t::try_from(size_of::<SockaddrLl>()).unwrap_or(0);
    // SAFETY: bind reads `addr_len` bytes at `addr`, a `struct sockaddr_ll`
    // laid out as the kernel's (20 bytes), which lives past the call.
    check(unsafe { libc::bind(fd.as_raw_fd(), (&raw const addr).cast(), addr_len) })?;
    Ok(fd)
}

/// Moves the calling thread into a new network namespace of its own, for a
/// test. Fails without the capability.
#[cfg(test)]
pub(crate) fn enter_netns() -> io::Result<()> {
    // SAFETY: CLONE_NEWNET changes only this thread's network namespace; no
    // descriptor table is unshared, so every thread's descriptors stay valid.
    unsafe { rustix::thread::unshare_unsafe(rustix::thread::UnshareFlags::NEWNET) }?;
    Ok(())
}
