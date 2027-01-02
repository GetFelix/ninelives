//! Sensor quality gate (README.md): checks physical bounds, single-step EMI
//! spikes, and frozen/stuck probes per sensor series, routing clean readings
//! to [`OUT`] and faulty readings to [`QUARANTINE`].

#![deny(unsafe_code)]

mod rules;
mod state;
mod text;

// The component: wit-bindgen's bindings and exports, and the snapshot layout's
// section, which need `unsafe` (decision 0005).
#[allow(unsafe_code)]
#[cfg(target_arch = "wasm32")]
mod sys;

pub use rules::{PassBad, Rules};
pub use state::{Refused, State, Unreadable, Written, code};

/// Primary output for clean readings (or tagged readings when `pass-bad = "tag"`).
pub const OUT: &str = "out";
/// Side output for quarantined bad readings (`out_of_range`, `spike`, `stuck`).
pub const QUARANTINE: &str = "quarantine";
