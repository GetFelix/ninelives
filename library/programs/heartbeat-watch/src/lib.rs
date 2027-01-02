//! Device heartbeat and LWT offline watchdog (README.md): tracks last-seen
//! timestamps per device, detects immediate LWT/NDEATH offline markers, and
//! emits online/offline/recovered transitions on [`OUT`] and [`ALERT`].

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

/// Primary status output with every device's current online/offline/recovered state.
pub const OUT: &str = "out";
/// Alert output for offline and recovery transitions.
pub const ALERT: &str = "alert";
