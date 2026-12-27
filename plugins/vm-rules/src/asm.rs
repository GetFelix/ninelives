//! eBPF instructions as bytes (Linux, Documentation/bpf/standardization), as
//! many of them as [`crate::program`] needs. The image has no compiler for
//! eBPF, and the program is short: written so, what is loaded is what is read
//! here, as the packet filter's messages are (firewall.md).

/// A register. `R10` is the stack's end and can't be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Reg {
    R0 = 0,
    R1 = 1,
    R2 = 2,
    R3 = 3,
    R4 = 4,
    R5 = 5,
    R6 = 6,
    R7 = 7,
    R8 = 8,
    R9 = 9,
    R10 = 10,
}

/// How much a load or a store takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Size {
    Word = 0x00,
    Half = 0x08,
    Byte = 0x10,
    Double = 0x18,
}

/// What an operation on 64 bits does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Op {
    Add = 0x00,
    Sub = 0x10,
    And = 0x50,
    Lsh = 0x60,
    Rsh = 0x70,
    Mov = 0xb0,
}

/// When a jump is taken; the comparisons are unsigned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum When {
    Eq = 0x10,
    Gt = 0x20,
    Ge = 0x30,
    Ne = 0x50,
    Lt = 0xa0,
    Le = 0xb0,
}

/// A place in the program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Label(usize);

/// One of the maps, by its place in what [`Asm::finish`] is given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Map(pub usize);

#[derive(Debug, Clone, Copy)]
struct Insn {
    code: u8,
    dst: u8,
    src: u8,
    off: i16,
    imm: i32,
    /// Where it jumps, which sets `off`.
    to: Option<Label>,
    /// The map whose descriptor is `imm`.
    map: Option<Map>,
}

/// A program under way.
#[derive(Debug, Default)]
pub struct Asm {
    insns: Vec<Insn>,
    labels: Vec<Option<usize>>,
}

const IMM: u8 = 0x00;
const X: u8 = 0x08;

impl Asm {
    fn push(&mut self, code: u8, dst: Reg, src: Reg, off: i16, imm: i32) {
        self.insns.push(Insn {
            code,
            dst: dst as u8,
            src: src as u8,
            off,
            imm,
            to: None,
            map: None,
        });
    }

    /// A label that is put down later.
    pub fn label(&mut self) -> Label {
        self.labels.push(None);
        Label(self.labels.len().saturating_sub(1))
    }

    /// Puts `label` here.
    pub fn put(&mut self, label: Label) {
        let here = self.insns.len();
        if let Some(at) = self.labels.get_mut(label.0) {
            *at = Some(here);
        }
    }

    pub fn op(&mut self, op: Op, dst: Reg, imm: i32) {
        self.push(0x07 | IMM | op as u8, dst, Reg::R0, 0, imm);
    }

    pub fn op_reg(&mut self, op: Op, dst: Reg, src: Reg) {
        self.push(0x07 | X | op as u8, dst, src, 0, 0);
    }

    /// The low 16 bits of `dst` from the network's order to the machine's, or
    /// back. The bits above them are cleared.
    pub fn be16(&mut self, dst: Reg) {
        self.push(0xdc, dst, Reg::R0, 0, 16);
    }

    pub fn load(&mut self, size: Size, dst: Reg, from: Reg, off: i16) {
        self.push(0x61 | size as u8, dst, from, off, 0);
    }

    pub fn store(&mut self, size: Size, to: Reg, off: i16, src: Reg) {
        self.push(0x63 | size as u8, to, src, off, 0);
    }

    pub fn store_imm(&mut self, size: Size, to: Reg, off: i16, imm: i32) {
        self.push(0x62 | size as u8, to, Reg::R0, off, imm);
    }

    /// `dst` is the map.
    pub fn map(&mut self, dst: Reg, map: Map) {
        // BPF_PSEUDO_MAP_FD, in two slots.
        self.push(0x18, dst, Reg::R1, 0, 0);
        if let Some(last) = self.insns.last_mut() {
            last.map = Some(map);
        }
        self.push(0x00, Reg::R0, Reg::R0, 0, 0);
    }

    pub fn call(&mut self, helper: i32) {
        self.push(0x85, Reg::R0, Reg::R0, 0, helper);
    }

    pub fn exit(&mut self) {
        self.push(0x95, Reg::R0, Reg::R0, 0, 0);
    }

    fn jump_to(&mut self, to: Label) {
        if let Some(last) = self.insns.last_mut() {
            last.to = Some(to);
        }
    }

    pub fn jump(&mut self, to: Label) {
        self.push(0x05, Reg::R0, Reg::R0, 0, 0);
        self.jump_to(to);
    }

    /// Jumps when `dst` compares so with `imm`, over 64 bits.
    pub fn jump_if(&mut self, dst: Reg, when: When, imm: i32, to: Label) {
        self.push(0x05 | IMM | when as u8, dst, Reg::R0, 0, imm);
        self.jump_to(to);
    }

    pub fn jump_if_reg(&mut self, dst: Reg, when: When, src: Reg, to: Label) {
        self.push(0x05 | X | when as u8, dst, src, 0, 0);
        self.jump_to(to);
    }

    /// The program's bytes, with the maps' descriptors in it. `None` for a
    /// jump to a label that was never put down or is too far, or for a map that
    /// isn't among `maps`.
    pub fn finish(&self, maps: &[i32]) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(self.insns.len().saturating_mul(8));
        for (at, insn) in self.insns.iter().enumerate() {
            let off = match insn.to {
                None => insn.off,
                Some(label) => {
                    let to = i64::try_from((*self.labels.get(label.0)?)?).ok()?;
                    let next = i64::try_from(at).ok()?.checked_add(1)?;
                    i16::try_from(to.checked_sub(next)?).ok()?
                }
            };
            let imm = match insn.map {
                None => insn.imm,
                Some(Map(n)) => *maps.get(n)?,
            };
            out.push(insn.code);
            // Two fields of four bits, the first in the low ones where the
            // machine is little-endian, which each of ours is.
            out.push(insn.dst | insn.src << 4);
            out.extend_from_slice(&off.to_le_bytes());
            out.extend_from_slice(&imm.to_le_bytes());
        }
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// Against what `llvm-objdump -d` shows of the same lines.
    #[test]
    fn instructions_are_the_kernels() {
        let mut a = Asm::default();
        let end = a.label();
        a.op_reg(Op::Mov, Reg::R6, Reg::R1);
        a.load(Size::Word, Reg::R1, Reg::R6, 40);
        a.store(Size::Word, Reg::R10, -4, Reg::R1);
        a.map(Reg::R1, Map(0));
        a.call(1);
        a.jump_if(Reg::R0, When::Ne, 0, end);
        a.op(Op::Mov, Reg::R0, 2);
        a.be16(Reg::R3);
        a.put(end);
        a.exit();
        let want: [[u8; 8]; 10] = [
            [0xbf, 0x16, 0, 0, 0, 0, 0, 0],
            [0x61, 0x61, 0x28, 0, 0, 0, 0, 0],
            [0x63, 0x1a, 0xfc, 0xff, 0, 0, 0, 0],
            [0x18, 0x11, 0, 0, 7, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 0],
            [0x85, 0, 0, 0, 1, 0, 0, 0],
            [0x55, 0, 2, 0, 0, 0, 0, 0],
            [0xb7, 0, 0, 0, 2, 0, 0, 0],
            [0xdc, 3, 0, 0, 16, 0, 0, 0],
            [0x95, 0, 0, 0, 0, 0, 0, 0],
        ];
        assert_eq!(a.finish(&[7]).unwrap(), want.concat());
        assert_eq!(a.finish(&[]), None);
    }

    #[test]
    fn a_label_that_was_not_put_down_is_no_program() {
        let mut a = Asm::default();
        let to = a.label();
        a.jump(to);
        assert_eq!(a.finish(&[]), None);
    }
}
