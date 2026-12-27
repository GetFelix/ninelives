//! The order fraud check (README.md): approves each order of a shop or holds
//! it for a person, and says in plain words which rule it met.
//!
//! What it decides is [`State::take`], over the orders alone: the time is the
//! one the broker appended an order at. The component around it, in `sys`, is
//! felixd's contract 0.5.

#![deny(unsafe_code)]

mod order;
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

/// The output with one decision an order, for whatever comes next.
pub const DECISION: &str = "decision";
/// The output felixd keeps as a view, for the program's page: the totals, the
/// newest decisions and the last hour by the minute.
pub const PAGE: &str = "page";
