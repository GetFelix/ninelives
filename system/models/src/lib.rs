//! `models` (docs/components/models-and-people.md, #552): it asks a language
//! model for an app's other programs, and keeps to a budget.
//!
//! So far the budget alone:
//!
//! - [`limits`]: what a person wrote in the setting.
//! - [`calendar`]: when a day, a week and a month begin.
//! - [`ledger`]: what is set aside, what is spent, and whether a call fits.
//!
//! It opens nothing and takes the time from its caller, which has it from the
//! input's record, so a replay finds the same budget. The program around it
//! needs web calls (GetFelix/felixd#455) and requests with answers
//! (GetFelix/felixd#457).

#![deny(unsafe_code)]

pub mod calendar;
pub mod ledger;
pub mod limits;
