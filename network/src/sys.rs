//! The calls rustix has no safe form of (0005: unsafe only here): a packet
//! socket's bind to one NIC, its filter, attached and locked, and a read of
//! one frame with the kernel's word on its UDP checksum. And, for the
//! tests, a network namespace of their own.

use std::io;
use std::os::fd::{AsRawFd, OwnedFd};

use rustix::net::{AddressFamily, SocketFlags, SocketType, socket_with};

use crate::filter::{Insn, program};

#[cfg(test)]
mod tests;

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
    // SAFETY: PACKET_AUXDATA reads one int, `one`, which lives past the
    // call. With it each read carries a `struct tpacket_auxdata`
    // ([`recv_frame`]).
    check(unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_PACKET,
            PACKET_AUXDATA,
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

/// `PACKET_AUXDATA` (linux/if_packet.h).
const PACKET_AUXDATA: libc::c_int = 8;
/// `tpacket_auxdata.tp_status`'s bit for a frame whose transport checksum
/// is not filled in yet: one this host's own stack sent, or a virtio peer
/// on it with checksum offload, which only fills it in on the way out of
/// the host (linux/if_packet.h).
const TP_STATUS_CSUMNOTREADY: u32 = 1 << 3;
/// The control buffer's size: a `cmsghdr` and a `tpacket_auxdata`, with
/// room to spare, in `u64`s so it is aligned for the header.
const CONTROL_WORDS: usize = 8;

/// One frame read from a packet socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Frame {
    /// The bytes copied into the buffer.
    pub(crate) copied: usize,
    /// The frame's whole length, longer than `copied` if it was cut.
    pub(crate) length: usize,
    /// The kernel says its UDP checksum is not filled in yet
    /// ([`TP_STATUS_CSUMNOTREADY`]), so it cannot be checked.
    pub(crate) checksum_not_ready: bool,
}

/// Reads one frame from packet socket `fd` into `buf` without waiting.
pub(crate) fn recv_frame(fd: &OwnedFd, buf: &mut [u8]) -> io::Result<Frame> {
    let mut control = [0u64; CONTROL_WORDS];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    // SAFETY: an all-zero `msghdr` is a valid empty one; its pointers are
    // set below.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = size_of_val(&control);
    // SAFETY: recvmsg writes at most `iov_len` bytes into `buf` and at most
    // `msg_controllen` into `control`, both of which live past the call,
    // and updates `msg`, which does too.
    let n = unsafe {
        libc::recvmsg(
            fd.as_raw_fd(),
            &raw mut msg,
            libc::MSG_DONTWAIT | libc::MSG_TRUNC,
        )
    };
    let length = usize::try_from(n).map_err(|_| io::Error::last_os_error())?;
    let used = msg.msg_controllen.min(size_of_val(&control));
    let bytes: Vec<u8> = control.iter().flat_map(|w| w.to_ne_bytes()).collect();
    Ok(Frame {
        copied: length.min(buf.len()),
        length,
        checksum_not_ready: auxdata_status(bytes.get(..used).unwrap_or_default())
            .is_some_and(|s| s & TP_STATUS_CSUMNOTREADY != 0),
    })
}

/// `tp_status` of the `PACKET_AUXDATA` message among the control messages
/// in `control`, read as the kernel lays them out: each a `cmsghdr`
/// (`cmsg_len`, `cmsg_level`, `cmsg_type`) and its data, aligned to a
/// `usize`.
pub(crate) fn auxdata_status(control: &[u8]) -> Option<u32> {
    const WORD: usize = size_of::<usize>();
    let header = size_of::<libc::cmsghdr>();
    let mut at = 0usize;
    while at.checked_add(header)? <= control.len() {
        let len = usize::from_ne_bytes(control.get(at..at.checked_add(WORD)?)?.try_into().ok()?);
        let int_at = |off: usize| -> Option<i32> {
            let start = at.checked_add(off)?;
            Some(i32::from_ne_bytes(
                control.get(start..start.checked_add(4)?)?.try_into().ok()?,
            ))
        };
        let (level, kind) = (int_at(WORD)?, int_at(WORD.checked_add(4)?)?);
        if len < header {
            return None;
        }
        if level == libc::SOL_PACKET && kind == PACKET_AUXDATA {
            let data = at.checked_add(header)?;
            return Some(u32::from_ne_bytes(
                control.get(data..data.checked_add(4)?)?.try_into().ok()?,
            ));
        }
        let step = len
            .checked_add(WORD.checked_sub(1)?)?
            .checked_div(WORD)?
            .checked_mul(WORD)?;
        at = at.checked_add(step)?;
    }
    None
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
