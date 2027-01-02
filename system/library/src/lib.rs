//! The `library` program (docs/components/library.md): the cluster's own list
//! of what can be started, as a felixd workload.
//!
//! It reads two streams: [`STREAM`], where manifests and signed indexes are
//! put, and admission's decisions, for the offers it accepted. It writes the
//! output `entry`, which felixd keeps as a view, and clients draw the library
//! from that alone. What it does is `nl_library::state`; the component around
//! it, in `sys`, is felixd's contract 0.5.
//!
//! The entries in `library/entries/` come with the module. It offers them at
//! the first record it reads, which on a new cluster is its own acceptance.

#![deny(unsafe_code)]

use std::sync::LazyLock;

use nl_library::shipped::{SHIPPED, SHIPPED_ALL, SHIPPED_HASHES};
use nl_library::state::{Changes, Publishers, State, Verify};

// The component: wit-bindgen's bindings and exports, and the snapshot layout's
// section, which need `unsafe` (decision 0005).
#[allow(unsafe_code)]
#[cfg(target_arch = "wasm32")]
mod sys;

/// Where manifests and indexes are put. felixd lets no workload but its own
/// read a stream under `sys.`.
pub const STREAM: &str = "inputs.library";
/// Admission's decisions.
pub const DECISIONS: &str = "wl.admission.out";
/// The output that is the view.
pub const ENTRY: &str = "entry";

/// What a step comes to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The record is passed over, with a reason on the log.
    Rejected { code: u32, why: String },
    /// The spec has an input the program doesn't know.
    Input(String),
}

/// The publishers whose signed indexes are taken: GetFelix, with no key yet.
/// So nobody can offer an entry under its name, and its entries are the ones
/// that come with the module. The key comes in as a setting once there is one.
fn publishers() -> &'static Publishers {
    static PUBLISHERS: LazyLock<Publishers> =
        LazyLock::new(|| [("getfelix".to_owned(), Vec::new())].into());
    &PUBLISHERS
}

/// With no key listed, there is nothing to check a signature with.
struct NoKeys;

impl Verify for NoKeys {
    fn verify(&self, _: &[u8; 32], _: &[u8], _: &[u8; 64]) -> bool {
        false
    }
}

/// Takes one record of `stream`, appended at `at` microseconds.
pub fn step(state: &mut State, stream: &str, record: &[u8], at: u64) -> Result<Changes, Refused> {
    let mut changes = state.ship_hashed(&SHIPPED, &SHIPPED_HASHES, SHIPPED_ALL, at);
    let taken = match stream {
        STREAM => state.step(record, at, publishers(), &NoKeys),
        DECISIONS => state.decided(record, at, publishers()),
        other => return Err(Refused::Input(other.to_owned())),
    };
    match taken {
        Ok(more) => changes.extend(more),
        // A rejected record has no outputs, so one that changes the view as
        // well is taken, and the view says what was wrong with it.
        Err(no) if changes.is_empty() && no.changes.is_empty() => {
            return Err(Refused::Rejected {
                code: no.code,
                why: no.why,
            });
        }
        Err(no) => changes.extend(no.changes),
    }
    Ok(changes)
}

/// As [`step`], returning pre-serialized JSON payloads so the Wasm component
/// uses compile-time view templates for shipped entries on step 0.
pub fn step_bytes(
    state: &mut State,
    stream: &str,
    record: &[u8],
    at: u64,
) -> Result<Vec<(String, Vec<u8>)>, Refused> {
    let mut out = state.ship_hashed_bytes(&SHIPPED, &SHIPPED_HASHES, SHIPPED_ALL, at);
    let taken = match stream {
        STREAM => state.step(record, at, publishers(), &NoKeys),
        DECISIONS => state.decided(record, at, publishers()),
        other => return Err(Refused::Input(other.to_owned())),
    };
    let dynamic = match taken {
        Ok(more) => more,
        Err(no) if out.is_empty() && no.changes.is_empty() => {
            return Err(Refused::Rejected {
                code: no.code,
                why: no.why,
            });
        }
        Err(no) => no.changes,
    };
    let mut last: Option<(_, Vec<u8>)> = None;
    for (key, value) in dynamic {
        let payload = match &last {
            Some((prev, bytes)) if *prev == value => bytes.clone(),
            _ => {
                let bytes = value.to_string().into_bytes();
                last = Some((value, bytes.clone()));
                bytes
            }
        };
        out.push((key, payload));
    }
    Ok(out)
}

/// The state for a person, as JSON: how many entries and manifests it holds.
pub fn inspect(state: &State) -> String {
    let (entries, versions, manifests) = state.counts();
    format!(r#"{{"format":1,"entries":{entries},"versions":{versions},"manifests":{manifests}}}"#)
}
