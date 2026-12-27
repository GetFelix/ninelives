//! The firewall rules of VMs (0023, docs/components/vm-rules.md, #340).
//!
//! - [`rule`]: what a card's `allow` says, and the entry of its port that it
//!   makes.
//! - [`asm`]: eBPF instructions, and labels to jump to.
//! - [`program`]: the program at each guest's port, which reads the entries.
//! - [`bpf`]: the maps and the program in the kernel.

#![deny(unsafe_code)]

pub mod asm;
#[cfg(target_os = "linux")]
pub mod bpf;
pub mod program;
pub mod rule;
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod sys;
