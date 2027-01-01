//! `nl-security-relay` (docs/components/security-log.md, slices 3 & 4):
//!
//! - [`relay`]: copies the issuer's signed registry mirror to
//!   `security.registry` and its signed head to `security.head`. It holds no
//!   issuer key and cannot sign, so it can only withhold or delay, which a
//!   reader sees from the head.
//! - [`boot_report`]: per-boot conformance & privilege-drop records on
//!   `security.boots`, hash-chained across boots per node and signed by a
//!   dedicated `report` certificate (L4).
//! - [`config`], [`issuer_client`], [`felix_streams`] (behind the `service`
//!   feature): the production `nl-security-relay` daemon on core machines.

#![deny(unsafe_code)]

pub mod boot_report;
#[cfg(feature = "service")]
pub mod config;
#[cfg(feature = "service")]
pub mod felix_streams;
#[cfg(feature = "service")]
pub mod issuer_client;
pub mod relay;
