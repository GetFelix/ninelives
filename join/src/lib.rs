//! `nl-join`, a NineLives machine's first-boot join (docs/components/join.md).
//!
//! This first slice is only the reader of the config partition: the bytes the
//! init hands the join on fd 3, checked against the format in join.md's "The
//! config partition" before anything else looks at them.
#![deny(unsafe_code)]

pub mod config;
