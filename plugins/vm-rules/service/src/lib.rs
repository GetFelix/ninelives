//! What `nl-vm-rules` does on a machine that runs VMs (vm-rules.md): at boot
//! it loads the program and its maps, and from then on, with no capability
//! left, it writes each card's rules into the map as vm-placement says them.
//!
//! - [`record`]: a VM's rules as vm-placement's view has them, and the entry
//!   that a card's make with the networks they name.
//! - [`read`]: the two views, read for this machine's VMs.
//! - [`cards`]: which port of this machine is which VM's card.
//! - [`keep`]: the map, kept at what the two say.

#![deny(unsafe_code)]

#[cfg(target_os = "linux")]
pub mod cards;
#[cfg(target_os = "linux")]
pub mod keep;
#[cfg(target_os = "linux")]
pub mod read;
pub mod record;
