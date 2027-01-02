//! Cold-chain HACCP and SLA cumulative excursion duration and degree-minutes tracker.

#![deny(unsafe_code)]

mod rules;
mod state;
mod text;

#[allow(unsafe_code)]
#[cfg(target_arch = "wasm32")]
mod sys;

pub use rules::Rules;
pub use state::{Refused, State, Unreadable, Written, code};

/// Primary output carrying live compliance status per device.
pub const OUT: &str = "out";
/// Side output carrying auditable compliance breach and recovery alerts.
pub const ALERT: &str = "alert";
