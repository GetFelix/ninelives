//! `nl-security-relay` (docs/components/security-log.md, slice 3): copies
//! the issuer's signed registry mirror to `security.registry` and its signed
//! head to `security.head`. It holds no issuer key and cannot sign, so it
//! can only withhold or delay, which a reader sees from the head.
//!
//! This crate is the relay's rounds, over an [`relay::Issuer`] and a
//! [`relay::Streams`]. The service that holds the operator certificate and
//! the Felix connection comes with the image's core-machine services.

#![deny(unsafe_code)]

pub mod relay;
