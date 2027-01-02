//! MQTT sensor payload normalizer (README.md): parses incoming MQTT topic and
//! payload envelopes, nested JSON sensor objects, and Sparkplug B metric arrays
//! into flat, consistently keyed records on [`OUT`].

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

/// The primary output with one flat normalized reading per sensor metric.
pub const OUT: &str = "out";
