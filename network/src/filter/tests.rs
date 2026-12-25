#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use crate::testutil::{Rng, frame, lease_options};

/// [`run_as`] for a frame to this NIC's own address (`PACKET_HOST`).
fn run(p: &[Insn], f: &[u8]) -> u32 {
    run_as(p, f, 0)
}

/// A classic BPF interpreter for the instructions [`PROGRAM`] uses, as
/// the kernel runs them: a load past the frame drops it, and the one from
/// [`PKTTYPE`] reads the frame's packet type.
fn run_as(p: &[Insn], f: &[u8], pkttype: u32) -> u32 {
    let (mut a, mut x, mut pc) = (0u32, 0u32, 0usize);
    let byte = |at: usize| f.get(at).map(|b| u32::from(*b));
    let half = |at: usize| Some((byte(at)? << 8) | byte(at + 1)?);
    loop {
        let i = p[pc];
        pc += 1;
        match i.code {
            LD_H_ABS => match half(i.k as usize) {
                Some(v) => a = v,
                None => return 0,
            },
            LD_B_ABS if i.k == PKTTYPE => a = pkttype,
            LD_B_ABS => match byte(i.k as usize) {
                Some(v) => a = v,
                None => return 0,
            },
            LDX_B_MSH => match byte(i.k as usize) {
                Some(v) => x = (v & 0xf) * 4,
                None => return 0,
            },
            LD_H_IND => match half((x + i.k) as usize) {
                Some(v) => a = v,
                None => return 0,
            },
            JEQ_K => pc += usize::from(if a == i.k { i.jt } else { i.jf }),
            JSET_K => pc += usize::from(if a & i.k != 0 { i.jt } else { i.jf }),
            RET_K => return i.k,
            c => panic!("instruction {c:#x}"),
        }
    }
}

#[test]
fn a_reply_to_port_68_is_kept() {
    let f = frame(1, "10.0.2.15", &lease_options(5));
    assert_eq!(run(&program(68), &f), KEEP);
    assert_eq!(run(&program(67), &f), 0);
}

/// Broadcast and multicast frames are for this NIC; one for another host,
/// as the kernel marks a frame whose 802.1Q tag it took off, is not.
#[test]
fn a_frame_for_another_host_is_dropped() {
    let f = frame(1, "10.0.2.15", &lease_options(5));
    for pkttype in [0, 1, 2] {
        assert_eq!(run_as(&program(68), &f, pkttype), KEEP);
    }
    assert_eq!(run_as(&program(68), &f, OTHERHOST), 0);
}

#[test]
fn everything_else_is_dropped() {
    let good = frame(1, "10.0.2.15", &lease_options(5));
    let mut arp = good.clone();
    arp[12..14].copy_from_slice(&[0x08, 0x06]);
    let mut tcp = good.clone();
    tcp[23] = 6;
    let mut fragment = good.clone();
    fragment[20] |= 0x20;
    let mut offset = good.clone();
    offset[21] = 8;
    let mut port = good.clone();
    port[36..38].copy_from_slice(&69u16.to_be_bytes());
    for f in [
        arp,
        tcp,
        fragment,
        offset,
        port,
        good[..30].to_vec(),
        vec![],
    ] {
        assert_eq!(run(&program(68), &f), 0);
    }
}

#[test]
fn the_ports_offset_follows_the_ipv4_header_length() {
    let good = frame(1, "10.0.2.15", &lease_options(5));
    let mut f = good[..15].to_vec();
    f[14] = 0x46;
    f.extend_from_slice(&good[15..34]);
    f.extend_from_slice(&[1, 1, 1, 0]);
    f.extend_from_slice(&good[34..]);
    assert_eq!(run(&program(68), &f), KEEP);
}

#[test]
fn property_kept_means_ipv4_udp_to_port_68_unfragmented() {
    let mut rng = Rng(7);
    let good = frame(1, "10.0.2.15", &lease_options(5));
    for _ in 0..50_000 {
        let mut f = good.clone();
        for _ in 0..=rng.below(3) {
            let at = rng.below(40);
            f[at] = rng.u64() as u8;
        }
        if run(&program(68), &f) != 0 {
            let ihl = usize::from(f[14] & 0xf) * 4;
            assert_eq!(&f[12..14], &[8, 0]);
            assert_eq!(f[23], 17);
            assert_eq!(u16::from_be_bytes([f[20], f[21]]) & 0x3fff, 0);
            assert_eq!(&f[14 + ihl + 2..14 + ihl + 4], &[0, 68]);
        }
    }
}
