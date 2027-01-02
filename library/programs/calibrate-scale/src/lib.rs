//! Linear sensor calibration, unit conversion, clamping and rounding.
//!
//! Pure deterministic logic lives in [`State::take`]; the felixd contract 0.5
//! Wasm component wrapper lives in `sys`.

#![deny(unsafe_code)]

mod rules;
mod state;
mod text;

#[allow(unsafe_code)]
#[cfg(target_arch = "wasm32")]
mod sys;

pub use rules::{Preset, Rules};
pub use state::{Refused, State, Unreadable, Written, code};

/// Primary output carrying calibrated sensor records.
pub const OUT: &str = "out";
