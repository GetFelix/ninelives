//! Debounced equipment state machine and OEE run-cycle tracker.

#![deny(unsafe_code)]

mod rules;
mod state;
mod text;

#[allow(unsafe_code)]
#[cfg(target_arch = "wasm32")]
mod sys;

pub use rules::Rules;
pub use state::{Phase, Refused, State, Unreadable, Written, code};

/// Primary output carrying machine state transitions.
pub const OUT: &str = "out";
/// Side output carrying completed run-cycle OEE summaries.
pub const CYCLE: &str = "cycle";
