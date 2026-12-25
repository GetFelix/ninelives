//! The classic BPF program on every packet socket (network.md, "The
//! applier's sockets"): it passes an unfragmented IPv4 UDP datagram to
//! port 68 in an Ethernet frame, and nothing else. `sys` attaches and locks
//! it; the tests run it on frames with a small interpreter.

#[cfg(test)]
mod tests;

/// `struct sock_filter`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct Insn {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

const fn insn(code: u16, jt: u8, jf: u8, k: u32) -> Insn {
    Insn { code, jt, jf, k }
}

const LD_H_ABS: u16 = 0x28;
const LD_B_ABS: u16 = 0x30;
const LDX_B_MSH: u16 = 0xb1;
const LD_H_IND: u16 = 0x48;
const JEQ_K: u16 = 0x15;
const JSET_K: u16 = 0x45;
const RET_K: u16 = 0x06;

/// What a passed frame keeps: all of it.
pub const KEEP: u32 = 0x0004_0000;

/// The program, for destination port 68. Each jump counts from the next
/// instruction.
const PROGRAM: [Insn; 11] = [
    insn(LD_H_ABS, 0, 0, 12),   // 0: EtherType
    insn(JEQ_K, 0, 7, 0x0800),  // 1: IPv4, or drop
    insn(LD_B_ABS, 0, 0, 23),   // 2: protocol
    insn(JEQ_K, 0, 5, 17),      // 3: UDP, or drop
    insn(LD_H_ABS, 0, 0, 20),   // 4: flags and fragment offset
    insn(JSET_K, 3, 0, 0x3fff), // 5: a fragment: drop
    insn(LDX_B_MSH, 0, 0, 14),  // 6: X = the IPv4 header's length
    insn(LD_H_IND, 0, 0, 16),   // 7: UDP destination port
    insn(JEQ_K, 1, 0, 68),      // 8: port 68: keep
    insn(RET_K, 0, 0, 0),       // 9: drop
    insn(RET_K, 0, 0, KEEP),    // 10: keep
];

/// Where [`PROGRAM`] holds the port.
const PORT_AT: usize = 8;

/// The program as the kernel takes it, for datagrams to `port`: 68 on the
/// machine, 67 for the tests' server.
pub fn program(port: u16) -> [Insn; 11] {
    let mut p = PROGRAM;
    if let Some(i) = p.get_mut(PORT_AT) {
        i.k = u32::from(port);
    }
    p
}
