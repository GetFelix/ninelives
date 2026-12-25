//! The name service (docs/components/names.md): the `names` program, a
//! felixd workload that keeps NineLives' namespace, a tree of paths each
//! naming one stream, cache entry or workload.
//!
//! Its one input is `sys.names.in`, bind and unbind requests as JSON. For
//! each it outputs one `decision`, keyed by the request's offset in decimal,
//! and for an accepted one an `entry` too, keyed `<view>:<path>`, with the
//! new binding or an empty payload for an unbind. Its state is the tree,
//! which its snapshots carry and its `inspect` renders as JSON.
//!
//! [`decide`] is the whole program and reads nothing but the request, who
//! published it, the [`Policy`] compiled in and the tree, so the same
//! requests always give the same decisions, entries and tree (N4). The
//! component around it, in `sys`, is felixd's contract 0.3, which hands each
//! step the record's publisher.

#![deny(unsafe_code)]

mod decide;
mod path;
mod target;
mod tree;

pub use decide::{
    Ask, DECISION, Decision, ENTRY, Emitted, MAX_REQUEST, Op, Outcome, REQUESTS, Reason, View,
    decide,
};
pub use path::{BUILT_IN, check_dir, check_name, principal_of, segment_of};
pub use target::Target;
pub use tree::{
    Entry, MAX_ENTRY, MAX_NAMES, MAX_VIEW, ROOT_VIEW, Rendering, Tree, entry_key, own_view,
    split_key,
};

// The component: wit-bindgen's bindings and exports, and the snapshot layout
// section, which need `unsafe` (decision 0005).
#[allow(unsafe_code)]
#[cfg(target_arch = "wasm32")]
mod sys;

/// What the program allows beyond the design's fixed rules.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Policy {
    /// The principals that may bind and unbind in the root view, exactly as
    /// the broker records them, as admission's `Policy::operators` lists
    /// them. Empty, nobody can.
    pub operators: &'static [&'static str],
}

impl Policy {
    /// Whether `principal` is an operator.
    pub fn is_operator(&self, principal: &str) -> bool {
        self.operators.contains(&principal)
    }
}

/// The operators this module is built with. A change is a new module, which
/// `felixd replay --diff` checks against the recorded requests first, as an
/// admission policy change is.
#[cfg(not(feature = "test-operators"))]
const OPERATORS: &[&str] = &[];
#[cfg(feature = "test-operators")]
const OPERATORS: &[&str] = &["p:operator"];

/// The policy this module is built with.
pub fn policy() -> Policy {
    Policy {
        operators: OPERATORS,
    }
}
