//! What a person's device sends, against the service that the core machines
//! run, three of them in memory.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::await_holding_refcell_ref
)]

use std::cell::{Cell, RefCell};

use felixd_core::names;
use felixd_core::output::{OutputHeader, encode};
use ninelives_reader::testing::{MemLog, run};
use ninelives_reader::walk::{Page, ReadError};
use nl_credentials::sealed::SealingKey;
use nl_credentials::target::Target;
use nl_credentials_service::desk::{Begin, Desk, Do, Place, Read, Roots};
use nl_credentials_service::rules::Rules;
use serde_json::json;

use super::*;
use crate::writes::Published;

#[allow(dead_code)]
#[path = "../../../../system/credentials/src/tests/certs.rs"]
mod certs;

const NOW: u64 = 1_798_156_800;
const HOUR: u64 = 3600;
const CORES: [&str; 3] = ["core-1", "core-2", "core-3"];
const DECIDED: &str = "wl.admission.out";

/// `system` with three core machines: what is written there reaches all that
/// are up at once.
struct System {
    log: RefCell<MemLog>,
    desks: RefCell<BTreeMap<&'static str, Desk>>,
    says: RefCell<Vec<Vec<u8>>>,
    decisions: RefCell<Vec<Vec<u8>>>,
    rules: Rules,
    people: certs::Ca,
    credentials: certs::Ca,
    /// Admission refuses the next request.
    refuses: Cell<bool>,
    /// Somebody else's request for the same version lands just before.
    before: RefCell<Option<Vec<u8>>>,
}
