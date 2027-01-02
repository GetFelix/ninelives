//! `nl-update`: A/B root partition updates with automatic boot-health rollback
//! (#8) and S22 authenticated, fresh, anti-rollback, quorum-safe updates (#66).
//!
//! Modules:
//! - [`manifest`]: Signed update manifests (`UpdateManifest`, `SignedUpdate`),
//!   M-of-N Ed25519 quorum verification over domain-separated canonical bytes,
//!   authenticated-time freshness checks (S15), S13 anti-rollback security epoch
//!   enforcement, T49 production-vs-development rejection, T51 Felix data-format
//!   compatibility checks, S9 patch-deadline evaluation, and streaming SHA-256
//!   verification of rootfs, kernel, optional initrd, and `dm-verity` hash tree.
//! - [`slots`]: Explicit A/B root slot state machine (`Slot::A | Slot::B`),
//!   atomic persistence (`fsync` + `rename` + directory `fsync` + integrity
//!   checksum), staging strictly into the inactive slot with post-write SHA-256
//!   readback verification, boot-trial decrement & automatic fallback on boot
//!   failure, and boot confirmation advancing the persisted S13 anti-rollback
//!   floor.
//! - [`rollout`]: Quorum-safe staged rollout planner enforcing cluster fault
//!   tolerance (never updating more than one core/storage node concurrently,
//!   halting immediately on degraded quorum or canary rollback/unhealthiness,
//!   and reporting S9 overdue nodes).
//! - [`secure_boot`]: UEFI Secure Boot UKI PE/COFF Authenticode digest &
//!   certificate-table validation, `dbx` SHA-256 revocation enforcement
//!   (JSON / UEFI `.esl` / `.auth`), and `dm-verity` root-hash cmdline binding (#9).
//! - [`cli`]: Single-purpose `nl-update` command-line interface with structured
//!   JSON output and zero `unsafe` code.
#![deny(unsafe_code)]

pub mod cli;
pub mod manifest;
pub mod rollout;
pub mod secure_boot;
pub mod slots;
