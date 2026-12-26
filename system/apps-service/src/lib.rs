//! `nl-apps`: what the program `apps` can't do itself (docs/components/apps.md,
//! "What `apps` asks for").
//!
//! `apps` is a felixd workload. It publishes on no stream but its own, and reads
//! no cache. This service runs on each machine that may hold it, as an executor
//! service of felixd's agent there, and does two things: it asks admission for a
//! step of an update ([`service`]), and it looks at how an app's programs do
//! ([`look`]).
//!
//! It decides nothing. Which step is next is for `apps`, and whether it may be
//! done for admission.

#![deny(unsafe_code)]

pub mod config;
pub mod look;
pub mod service;
