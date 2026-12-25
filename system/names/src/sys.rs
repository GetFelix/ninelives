//! The component around [`crate::decide`]: felixd's workload contract 0.3,
//! which hands each step its record's publisher. wit-bindgen's bindings and
//! exports, and the snapshot layout's link section, are the crate's only
//! `unsafe` (decision 0005).

wit_bindgen::generate!({
    path: "wit/0.3",
    world: "workload",
});

use std::cell::{Cell, RefCell};

use exports::felixd::workload::state;
use exports::felixd::workload::step::{self, Addressed, Input, InputBody, Output, StepError};

use crate::{Tree, decide, policy};

// The layout of `names`'s snapshots, so a later module that keeps the tree
// the same way can start from them (felixd's contract, "Snapshot layouts").
// SAFETY: the static only places these bytes in a custom section of the
// module, which nothing executes; felixd reads it as JSON.
#[used]
#[unsafe(link_section = "felixd.snapshot")]
static SNAPSHOT_LAYOUT: [u8; 46] = *br#"{"format":"ninelives.names.tree/1","reads":[]}"#;

/// The most a snapshot chunk holds. The host refuses one over 4 MiB; a full
/// tree is a little over 3 MiB.
const CHUNK: usize = 1 << 20;

thread_local! {
    static TREE: RefCell<Tree> = RefCell::new(Tree::default());
    /// The encoded tree a snapshot is being taken of, or a restore read.
    static ENCODED: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    /// How many chunks the restore under way reads, and how many it has.
    static RESTORING: Cell<(u32, u32)> = const { Cell::new((0, 0)) };
}

/// Stops the workload. A trap is how a component refuses what the host
/// hands it in `restore`, which returns nothing, and how it gives up on
/// what cannot happen; felixd fails the workload and says where.
#[allow(clippy::panic)]
fn trap(why: &str) -> ! {
    panic!("names: {why}")
}

struct Component;

impl step::Guest for Component {
    /// One decision per request, a rejection included, and an `entry` for
    /// each accepted one.
    fn step(input: Input) -> Result<Vec<Output>, StepError> {
        let InputBody::Record(record) = input.body else {
            return Err(StepError::Poison(
                "names binds no effects and takes no effect responses".to_owned(),
            ));
        };
        // The publisher is what the broker authenticated. Nothing in the
        // payload says who asked.
        let emitted = TREE.with_borrow_mut(|tree| {
            decide(
                &policy(),
                tree,
                input.offset,
                record.publisher.as_deref(),
                &record.payload,
            )
        });
        Ok(emitted
            .into_iter()
            .map(|e| {
                Output::Record(Addressed {
                    name: e.name.to_owned(),
                    key: Some(e.key),
                    payload: e.payload,
                })
            })
            .collect())
    }
}

impl state::Guest for Component {
    fn snapshot() -> u32 {
        let encoded = TREE
            .with_borrow(Tree::encode)
            .unwrap_or_else(|e| trap(&format!("the tree does not encode: {e}")));
        let chunks = encoded.len().div_ceil(CHUNK).max(1);
        ENCODED.set(encoded);
        u32::try_from(chunks).unwrap_or_else(|_| trap("the tree is too large to snapshot"))
    }

    fn snapshot_chunk(index: u32) -> Vec<u8> {
        let index = usize::try_from(index).unwrap_or(usize::MAX);
        ENCODED.with_borrow(|encoded| {
            encoded
                .chunks(CHUNK)
                .nth(index)
                .map(<[u8]>::to_vec)
                .unwrap_or_default()
        })
    }

    fn restore(chunks: u32) {
        ENCODED.set(Vec::new());
        RESTORING.set((chunks, 0));
        if chunks == 0 {
            TREE.set(Tree::default());
        }
    }

    fn restore_chunk(index: u32, chunk: Vec<u8>) {
        let (chunks, read) = RESTORING.get();
        if index != read || index >= chunks {
            trap("snapshot chunks restore in order");
        }
        ENCODED.with_borrow_mut(|encoded| encoded.extend_from_slice(&chunk));
        let read = read.saturating_add(1);
        RESTORING.set((chunks, read));
        if read == chunks {
            let tree = ENCODED
                .with_borrow(|encoded| Tree::decode(encoded))
                .unwrap_or_else(|e| trap(&format!("the snapshot does not hold a tree: {e}")));
            ENCODED.set(Vec::new());
            TREE.set(tree);
        }
    }

    /// The tree as JSON, which felixd writes beside each snapshot of a spec
    /// with `render` (names.md, "The tree, as outputs and a cache").
    fn inspect() -> String {
        TREE.with_borrow(Tree::encode)
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .unwrap_or_else(|| trap("the tree does not encode"))
    }
}

export!(Component);
