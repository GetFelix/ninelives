//! Cross-sensor redundant probe divergence and guarded fault correlation.

#![deny(unsafe_code)]

mod rules;
mod state;
mod text;

#[allow(unsafe_code)]
#[cfg(target_arch = "wasm32")]
mod sys;

pub use rules::{Mode, Rules};
pub use state::{Refused, State, Unreadable, Written, code};

/// Primary output carrying enriched correlation status per device.
pub const OUT: &str = "out";
/// Side output carrying fault and recovery alerts with plain-English `reason`.
pub const ALERT: &str = "alert";
