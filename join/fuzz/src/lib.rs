//! What the fuzz targets check, one function per parser (join/README.md,
//! "Fuzzing"). Each takes any bytes, panics when a property does not hold
//! and says whether the bytes were accepted.
//!
//! They are plain functions, so the seeds also run through them as ordinary
//! unit tests, without a fuzzer.
#![deny(unsafe_code)]

pub mod cert;
pub mod config;
pub mod frame;
pub mod tpm;
pub mod trustset;

#[allow(unsafe_code)]
mod sys;

pub use sys::peak;

#[cfg(test)]
mod tests;
