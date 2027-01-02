//! Crash-proof trapezoidal rate integrator and rollover-safe pulse counter totalizer.

#![deny(unsafe_code)]

mod rules;
mod state;
mod text;

#[allow(unsafe_code)]
#[cfg(target_arch = "wasm32")]
mod sys;

pub use rules::{Mode, RateUnit, Rules};
pub use state::{Refused, State, Unreadable, Written, code};

/// Primary output carrying cumulative totalizer records per device.
pub const OUT: &str = "out";
