//! The program at each guest's port (0023, vm-rules.md, "The program"). It is
//! attached twice: to what a guest sends, where it remembers what the guest
//! began, and to what goes to the guest, where it passes answers to that and
//! what the card's rules let in, and drops everything else.
//!
//! It narrows and never widens: a frame it passes still meets the packet
//! filter's rules for guests (guest-network.md). So it trusts them for what
//! they hold already: a guest's own address, no IPv6, no DHCP but from the
//! responder.
//!
//! What the guest began is kept in a map of its own, and not in the kernel's
//! connection tracking, which the compute kernel leaves out for bridges (T70)
//! and which the host's own connections share.

use crate::asm::{Asm, Label, Map, Op, Reg, Size, When};
use crate::rule::{ENTRY, MOST, OPEN, RULE};

use Reg::{R0, R1, R2, R3, R4, R5, R6, R7, R8, R9, R10};

/// Each port's [`crate::rule::entry`], by the port's interface index.
pub const PORTS: Map = Map(0);
/// When a guest last sent something of what it began, by [`FLOW`]'s bytes, in
/// nanoseconds since boot.
pub const FLOWS: Map = Map(1);

/// The bytes of a key of [`FLOWS`]: the port's index; the other side's address
/// and port, and the guest's port, as they are in a packet; the protocol; three
/// bytes of nothing. An echo's id is in place of the guest's port.
pub const FLOW: usize = 16;

/// For how long an answer may still come after the guest last sent, except for
/// TCP, which begins with a packet of its own and stays until its place is
/// needed.
pub const QUIET_S: u64 = 180;
/// How often a guest's sending is written down again.
const AGAIN_S: u64 = 5;
const SECOND: u64 = 1_000_000_000;

/// What the kernel does with a frame (`enum tcx_action_base`).
const PASS: i32 = 0;
const DROP: i32 = 2;

// Helpers (include/uapi/linux/bpf.h).
const MAP_LOOKUP: i32 = 1;
const MAP_UPDATE: i32 = 2;
const KTIME: i32 = 5;
const LOAD_BYTES: i32 = 26;

/// `ifindex` in `struct __sk_buff`.
const IFINDEX: i16 = 40;

// The stack.
const KEY: i16 = -4;
/// The IPv4 header.
const IP: i16 = -24;
/// The first eight bytes after it.
const L4: i16 = -32;
const F: i16 = -48;
const F_ADDRESS: i16 = F + 4;
const F_THEIRS: i16 = F + 8;
const F_OURS: i16 = F + 10;
const F_PROTO: i16 = F + 12;
const NOW: i16 = -56;
const BYTE: i16 = -57;

const ETHERNET: i32 = 14;
const TCP: i32 = 6;
const UDP: i32 = 17;
const ICMP: i32 = 1;

/// A number as it is in a packet, read as the machine reads one.
const fn wire(n: u16) -> i32 {
    n.to_be() as i32
}

/// Which way a frame goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Way {
    FromGuest,
    ToGuest,
}

/// Copies `n` bytes of the frame, from what `at` holds, to the stack.
fn load(a: &mut Asm, at: Reg, to: i16, n: i32, or: Label) {
    a.op_reg(Op::Mov, R1, R6);
    a.op_reg(Op::Mov, R2, at);
    a.op_reg(Op::Mov, R3, R10);
    a.op(Op::Add, R3, i32::from(to));
    a.op(Op::Mov, R4, n);
    a.call(LOAD_BYTES);
    a.jump_if(R0, When::Ne, 0, or);
}

/// Reads the IPv4 header at what `R9` holds, and leaves in `R9` where the
/// next one begins.
fn ip(a: &mut Asm, or: Label) {
    load(a, R9, IP, 20, or);
    a.load(Size::Byte, R1, R10, IP);
    a.op_reg(Op::Mov, R2, R1);
    a.op(Op::Rsh, R2, 4);
    a.jump_if(R2, When::Ne, 4, or);
    a.op(Op::And, R1, 15);
    a.jump_if(R1, When::Lt, 5, or);
    a.op(Op::Lsh, R1, 2);
    a.op_reg(Op::Add, R9, R1);
}

/// Leaves in `R1` how far into its packet a fragment begins, in eights of
/// bytes.
fn fragment(a: &mut Asm) {
    a.load(Size::Half, R1, R10, IP + 6);
    a.be16(R1);
    a.op(Op::And, R1, 0x1fff);
}

/// Copies one field of the headers to the key.
fn key(a: &mut Asm, size: Size, from: i16, to: i16) {
    a.load(size, R1, R10, from);
    a.store(size, R10, to, R1);
}

/// `R0` is the key's place in `map`, or 0.
fn lookup(a: &mut Asm, map: Map, key: i16) {
    a.map(R1, map);
    a.op_reg(Op::Mov, R2, R10);
    a.op(Op::Add, R2, i32::from(key));
    a.call(MAP_LOOKUP);
}

/// Goes to `yes` if a rule of the entry lets in what the key says, and on if
/// none does. `R8` is the entry.
fn rules(a: &mut Asm, yes: Label) {
    let (top, next, no) = (a.label(), a.label(), a.label());
    // The number of rules, in bytes of them.
    a.load(Size::Word, R5, R8, 0);
    a.jump_if(R5, When::Gt, MOST as i32, yes);
    a.op(Op::Lsh, R5, RULE.trailing_zeros() as i32);
    a.op(Op::Mov, R7, 0);
    a.put(top);
    a.jump_if_reg(R7, When::Ge, R5, no);
    a.jump_if(R7, When::Ge, (MOST * RULE) as i32, no);
    a.op_reg(Op::Mov, R4, R8);
    a.op_reg(Op::Add, R4, R7);
    // Of its protocol, or of any.
    a.load(Size::Byte, R1, R4, 8 + 12);
    a.load(Size::Byte, R2, R10, F_PROTO);
    let ours = a.label();
    a.jump_if(R1, When::Eq, 255, ours);
    a.jump_if_reg(R1, When::Ne, R2, next);
    a.put(ours);
    // From an address of its range.
    a.load(Size::Word, R1, R10, F_ADDRESS);
    a.load(Size::Word, R2, R4, 8 + 4);
    a.op_reg(Op::And, R1, R2);
    a.load(Size::Word, R2, R4, 8);
    a.jump_if_reg(R1, When::Ne, R2, next);
    // To one of its ports.
    a.load(Size::Half, R1, R10, F_OURS);
    a.be16(R1);
    a.load(Size::Half, R2, R4, 8 + 8);
    a.jump_if_reg(R1, When::Lt, R2, next);
    a.load(Size::Half, R2, R4, 8 + 10);
    a.jump_if_reg(R1, When::Le, R2, yes);
    a.put(next);
    a.op(Op::Add, R7, RULE as i32);
    a.jump(top);
    a.put(no);
}

/// What both ways begin with: the port's entry in `R8`, or a drop. A port
/// that nobody has written an entry for passes nothing. Then whether the frame
/// is IPv4.
fn begin(a: &mut Asm, drop: Label, other: Label) {
    a.op_reg(Op::Mov, R6, R1);
    a.load(Size::Word, R1, R6, IFINDEX);
    a.store(Size::Word, R10, KEY, R1);
    // The key, whole: the kernel compares every byte.
    a.store(Size::Word, R10, F, R1);
    a.store_imm(Size::Word, R10, F_THEIRS, 0);
    a.store_imm(Size::Word, R10, F_PROTO, 0);
    lookup(a, PORTS, KEY);
    a.jump_if(R0, When::Eq, 0, drop);
    a.op_reg(Op::Mov, R8, R0);
    a.op(Op::Mov, R9, 12);
    load(a, R9, L4, 2, drop);
    a.load(Size::Half, R1, R10, L4);
    a.jump_if(R1, When::Ne, wire(0x0800), other);
    a.op(Op::Mov, R9, ETHERNET);
}

fn end(a: &mut Asm, pass: Label, drop: Label) {
    a.put(pass);
    a.op(Op::Mov, R0, PASS);
    a.exit();
    a.put(drop);
    a.op(Op::Mov, R0, DROP);
    a.exit();
}

/// The age of what `R0` points at in [`FLOWS`], in `R0`, in seconds' worth of
/// shifted nanoseconds: `R7` is lost.
fn age(a: &mut Asm) {
    a.load(Size::Double, R7, R0, 0);
    a.call(KTIME);
    a.op_reg(Op::Sub, R0, R7);
    // In steps of 2^20 ns, a little over a millisecond, to fit an immediate.
    a.op(Op::Rsh, R0, 20);
}

const fn steps(seconds: u64) -> i32 {
    (seconds.saturating_mul(SECOND) >> 20) as i32
}

fn to_guest() -> Asm {
    let mut a = Asm::default();
    let (pass, drop, other) = (a.label(), a.label(), a.label());
    let (known, only_rules, ports, echo) = (a.label(), a.label(), a.label(), a.label());
    begin(&mut a, drop, other);

    ip(&mut a, drop);
    // Who sent it.
    key(&mut a, Size::Word, IP + 12, F_ADDRESS);
    key(&mut a, Size::Byte, IP + 9, F_PROTO);
    // The rest of a packet whose first part was dropped is never put
    // together. One that begins inside the TCP header could change it.
    fragment(&mut a);
    a.jump_if(R1, When::Eq, 1, drop);
    a.jump_if(R1, When::Ne, 0, pass);
    a.load(Size::Byte, R1, R10, F_PROTO);
    a.jump_if(R1, When::Eq, TCP, ports);
    a.jump_if(R1, When::Eq, UDP, ports);
    a.jump_if(R1, When::Ne, ICMP, known);

    // An answer to an echo, one of the errors, or something that the guest
    // didn't ask for.
    load(&mut a, R9, L4, 8, drop);
    a.load(Size::Byte, R1, R10, L4);
    a.jump_if(R1, When::Eq, 0, echo);
    let error = a.label();
    for kind in [3, 11, 12] {
        a.jump_if(R1, When::Eq, kind, error);
    }
    a.jump(only_rules);
    a.put(echo);
    key(&mut a, Size::Half, L4 + 4, F_OURS);
    a.jump(known);

    // An error is about a packet that the guest sent, whose beginning is in
    // it. It goes where an answer to that packet would.
    a.put(error);
    a.op(Op::Add, R9, 8);
    ip(&mut a, drop);
    fragment(&mut a);
    a.jump_if(R1, When::Ne, 0, drop);
    key(&mut a, Size::Word, IP + 16, F_ADDRESS);
    key(&mut a, Size::Byte, IP + 9, F_PROTO);
    a.load(Size::Byte, R7, R10, F_PROTO);
    let (inner_ports, inner_echo) = (a.label(), a.label());
    a.jump_if(R7, When::Eq, TCP, inner_ports);
    a.jump_if(R7, When::Eq, UDP, inner_ports);
    a.jump_if(R7, When::Eq, ICMP, inner_echo);
    a.jump(known);
    a.put(inner_ports);
    load(&mut a, R9, L4, 8, drop);
    key(&mut a, Size::Half, L4, F_OURS);
    key(&mut a, Size::Half, L4 + 2, F_THEIRS);
    a.jump(known);
    a.put(inner_echo);
    load(&mut a, R9, L4, 8, drop);
    a.load(Size::Byte, R1, R10, L4);
    a.jump_if(R1, When::Eq, 8, echo);
    a.jump(drop);

    a.put(ports);
    load(&mut a, R9, L4, 8, drop);
    key(&mut a, Size::Half, L4, F_THEIRS);
    key(&mut a, Size::Half, L4 + 2, F_OURS);
    // The responder's, or the packet filter has dropped it: the guest asked
    // everybody, so it is no answer to anything that it began.
    let not_dhcp = a.label();
    a.load(Size::Byte, R1, R10, F_PROTO);
    a.jump_if(R1, When::Ne, UDP, not_dhcp);
    a.load(Size::Half, R1, R10, F_THEIRS);
    a.jump_if(R1, When::Ne, wire(67), not_dhcp);
    a.load(Size::Half, R1, R10, F_OURS);
    a.jump_if(R1, When::Eq, wire(68), pass);
    a.put(not_dhcp);

    // What the guest began, unless it has been quiet for long.
    a.put(known);
    lookup(&mut a, FLOWS, F);
    a.jump_if(R0, When::Eq, 0, only_rules);
    a.load(Size::Byte, R1, R10, F_PROTO);
    a.jump_if(R1, When::Eq, TCP, pass);
    age(&mut a);
    a.jump_if(R0, When::Le, steps(QUIET_S), pass);
    a.put(only_rules);
    rules(&mut a, pass);
    a.jump(drop);

    a.put(other);
    a.jump_if(R1, When::Eq, wire(0x0806), pass);
    a.jump(drop);
    end(&mut a, pass, drop);
    a
}

fn from_guest() -> Asm {
    let mut a = Asm::default();
    let (pass, drop) = (a.label(), a.label());
    let (ports, other, write, seen) = (a.label(), a.label(), a.label(), a.label());
    // What isn't IPv4, or doesn't read as it, is the packet filter's.
    begin(&mut a, drop, pass);
    ip(&mut a, pass);
    key(&mut a, Size::Word, IP + 16, F_ADDRESS);
    key(&mut a, Size::Byte, IP + 9, F_PROTO);
    fragment(&mut a);
    a.jump_if(R1, When::Ne, 0, pass);
    a.load(Size::Byte, R1, R10, F_PROTO);
    a.jump_if(R1, When::Eq, TCP, ports);
    a.jump_if(R1, When::Eq, UDP, ports);
    a.jump_if(R1, When::Ne, ICMP, other);
    load(&mut a, R9, L4, 8, pass);
    a.load(Size::Byte, R1, R10, L4);
    a.jump_if(R1, When::Ne, 8, pass);
    key(&mut a, Size::Half, L4 + 4, F_OURS);
    a.jump(seen);

    a.put(ports);
    load(&mut a, R9, L4, 8, pass);
    key(&mut a, Size::Half, L4, F_OURS);
    key(&mut a, Size::Half, L4 + 2, F_THEIRS);
    a.load(Size::Byte, R1, R10, F_PROTO);
    a.jump_if(R1, When::Ne, TCP, other);
    // TCP: the packet that begins a connection says so, and an answer to
    // one that came in isn't it. So a rule that is taken away ends what
    // came in by it, whatever the guest goes on sending.
    a.op(Op::Add, R9, 13);
    load(&mut a, R9, BYTE, 1, pass);
    a.load(Size::Byte, R1, R10, BYTE);
    a.op(Op::And, R1, 0x12);
    a.jump_if(R1, When::Eq, 0x02, write);
    // Looked at, so that its place isn't given to another.
    lookup(&mut a, FLOWS, F);
    a.jump(pass);

    // Nothing in the packet says who began. What a rule lets in needs no
    // place, and gets none, for the same reason.
    a.put(other);
    let not_open = a.label();
    a.load(Size::Word, R1, R8, 0);
    a.jump_if(R1, When::Le, MOST as i32, not_open);
    a.jump(seen);
    a.put(not_open);
    rules(&mut a, pass);

    a.put(seen);
    lookup(&mut a, FLOWS, F);
    a.jump_if(R0, When::Eq, 0, write);
    age(&mut a);
    a.jump_if(R0, When::Lt, steps(AGAIN_S), pass);

    a.put(write);
    a.call(KTIME);
    a.store(Size::Double, R10, NOW, R0);
    a.map(R1, FLOWS);
    a.op_reg(Op::Mov, R2, R10);
    a.op(Op::Add, R2, i32::from(F));
    a.op_reg(Op::Mov, R3, R10);
    a.op(Op::Add, R3, i32::from(NOW));
    a.op(Op::Mov, R4, 0);
    a.call(MAP_UPDATE);
    end(&mut a, pass, drop);
    a
}

/// The program for one way, with the maps' descriptors, in the order of
/// [`PORTS`] and [`FLOWS`]. `None` never comes: a test makes both.
pub fn program(way: Way, maps: [i32; 2]) -> Option<Vec<u8>> {
    let a = match way {
        Way::FromGuest => from_guest(),
        Way::ToGuest => to_guest(),
    };
    a.finish(&maps)
}

// An entry's first word is told apart from a number of rules.
const _: () = assert!(OPEN > MOST as u32 && ENTRY == 8 + MOST * RULE && RULE == 16);

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn both_ways_are_programs() {
        for way in [Way::FromGuest, Way::ToGuest] {
            let bytes = program(way, [3, 4]).unwrap();
            assert_eq!(bytes.len() % 8, 0);
            // The kernel takes 4,096 instructions of anybody.
            assert!(bytes.len() / 8 < 512, "{}", bytes.len() / 8);
        }
    }
}
