//! Deterministic stateful sensor signal denoiser (README.md): supports EWMA,
//! rolling median, and Hampel outlier replacement per sensor series on [`OUT`].

#![deny(unsafe_code)]

mod rules;
mod state;
mod text;

// The component: wit-bindgen's bindings and exports, and the snapshot layout's
// section, which need `unsafe` (decision 0005).
#[allow(unsafe_code)]
#[cfg(target_arch = "wasm32")]
mod sys;

pub use rules::{Method, Rules};
pub use state::{Refused, State, Unreadable, Written, code};

/// Primary output carrying the smoothed value and `raw_value`.
pub const OUT: &str = "out";
