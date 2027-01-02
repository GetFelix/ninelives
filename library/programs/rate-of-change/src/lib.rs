//! Sensor rate-of-change and Welford baseline drift detector (README.md):
//! computes `slope_per_min` and `drift_sigma` per sensor on [`OUT`] and emits
//! plain-English alerts on [`ALERT`] when ramp or drift limits are exceeded.

#![deny(unsafe_code)]

mod rules;
mod state;
mod text;

// The component: wit-bindgen's bindings and exports, and the snapshot layout's
// section, which need `unsafe` (decision 0005).
#[allow(unsafe_code)]
#[cfg(target_arch = "wasm32")]
mod sys;

pub use rules::Rules;
pub use state::{Refused, State, Unreadable, Written, code};

/// Primary output with enriched `slope_per_min`, `drift_sigma`, and `state`.
pub const OUT: &str = "out";
/// Alert output emitted whenever `max-rise`, `max-fall`, or `drift-sigma` triggers.
pub const ALERT: &str = "alert";
