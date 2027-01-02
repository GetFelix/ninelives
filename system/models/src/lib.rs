//! `models` (docs/components/models-and-people.md, #552): it asks a language
//! model for an app's other programs, and keeps to a budget.
//!
//! - [`limits`]: what a person wrote in the setting (tokens and USD/micro-dollars).
//! - [`calendar`]: when a day, a week and a month begin.
//! - [`pricing`]: multi-provider pricing table (Anthropic, OpenAI, Gemini, and
//!   local cluster VM `nl-runner`) in integer micro-dollars per million tokens.
//! - [`ledger`]: what is set aside, what is spent, and whether a call fits.
//! - [`provider`]: request validation, field allowlists, usage extraction, and
//!   wire record encoding for `getfelix:models/ask@1`.
//! - [`queue`]: fair round-robin queueing, backpressure (16 in-flight / 256
//!   waiting), 429/529 hold-offs, and retry accounting.
//!
//! It opens nothing and takes the time from its caller, which has it from the
//! input's record, so a replay finds the same budget.

#![deny(unsafe_code)]

pub mod calendar;
pub mod ledger;
pub mod limits;
pub mod pricing;
pub mod provider;
pub mod queue;
