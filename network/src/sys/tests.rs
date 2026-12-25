#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use super::*;

/// One control message as the kernel lays it out: `cmsghdr`, then data,
/// padded to a `usize`.
fn cmsg(level: i32, kind: i32, data: &[u8]) -> Vec<u8> {
    let header = size_of::<libc::cmsghdr>();
    let mut m = (header + data.len()).to_ne_bytes().to_vec();
    m.extend_from_slice(&level.to_ne_bytes());
    m.extend_from_slice(&kind.to_ne_bytes());
    m.resize(header, 0);
    m.extend_from_slice(data);
    while !m.len().is_multiple_of(size_of::<usize>()) {
        m.push(0);
    }
    m
}

fn auxdata(status: u32) -> Vec<u8> {
    let mut d = status.to_ne_bytes().to_vec();
    d.extend_from_slice(&[0; 16]);
    d
}

#[test]
fn the_auxdata_status_is_read_wherever_it_is() {
    let not_ready = cmsg(
        libc::SOL_PACKET,
        PACKET_AUXDATA,
        &auxdata(TP_STATUS_CSUMNOTREADY),
    );
    assert_eq!(auxdata_status(&not_ready), Some(TP_STATUS_CSUMNOTREADY));
    // After another message, which is stepped over by its length.
    let mut two = cmsg(libc::SOL_SOCKET, 1, &[1, 2, 3, 4, 5]);
    two.extend(cmsg(libc::SOL_PACKET, PACKET_AUXDATA, &auxdata(1)));
    assert_eq!(auxdata_status(&two), Some(1));
}

#[test]
fn no_auxdata_or_a_broken_header_reads_as_none() {
    assert_eq!(auxdata_status(&[]), None);
    assert_eq!(auxdata_status(&cmsg(libc::SOL_SOCKET, 1, &[0; 4])), None);
    // A length shorter than a header would loop for ever; it ends the read.
    let mut short = cmsg(libc::SOL_PACKET, PACKET_AUXDATA, &auxdata(8));
    short[..size_of::<usize>()].copy_from_slice(&1usize.to_ne_bytes());
    assert_eq!(auxdata_status(&short), None);
    // Data cut short.
    let cut = cmsg(libc::SOL_PACKET, PACKET_AUXDATA, &auxdata(8));
    assert_eq!(auxdata_status(&cut[..size_of::<libc::cmsghdr>() + 2]), None);
    // A length that runs past the buffer is not followed.
    let mut long = cmsg(libc::SOL_SOCKET, 1, &[0; 4]);
    long[..size_of::<usize>()].copy_from_slice(&usize::MAX.to_ne_bytes());
    assert_eq!(auxdata_status(&long), None);
}
