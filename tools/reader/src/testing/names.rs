//! What felixd and the `names` program write: snapshot records, their
//! renderings, and keyed outputs, for tests that read the name service's tree.

use felixd_core::output::{self, Addressed, OutputHeader};
use felixd_core::snapshot::{self, SnapshotHeader};

use super::MemLog;
use crate::names::{Entry, Target, Tree, WORKLOAD};

/// The two streams of `names`.
pub const SNAP: &str = "wl.names.snap";
pub const OUT: &str = "wl.names.out";

/// A log where `names` runs: its spec in `workloads`, its two streams made,
/// empty.
pub fn running() -> MemLog {
    let mut log = MemLog::default();
    log.cache.insert(WORKLOAD.to_owned(), b"{}".to_vec());
    log.streams.insert(SNAP.to_owned(), Vec::new());
    log.streams.insert(OUT.to_owned(), Vec::new());
    log
}

pub fn entry(stream: &str, by: &str, request: u64) -> Entry {
    Entry {
        target: Target::Stream {
            stream: stream.to_owned(),
        },
        bound_by: by.to_owned(),
        request,
    }
}

/// The `entry` output of request `request`, as the program writes it: the
/// second output of the step, after its decision.
pub fn entry_out(request: u64, key: &str, payload: &[u8]) -> Vec<u8> {
    let header = OutputHeader {
        input_offset: request,
        index: 1,
    };
    let addressed = Addressed {
        name: "entry",
        key: Some(key.as_bytes()),
        payload,
    };
    output::encode_addressed(header, 1, addressed).unwrap()
}

fn decision_out(request: u64) -> Vec<u8> {
    let key = request.to_string();
    let addressed = Addressed {
        name: "decision",
        key: Some(key.as_bytes()),
        payload: br#"{"format":1}"#,
    };
    let header = OutputHeader {
        input_offset: request,
        index: 0,
    };
    output::encode_addressed(header, 1, addressed).unwrap()
}

/// Appends request `request`'s outputs at `offset`: its decision, and an
/// `entry` binding `key` to `stream`, or unbinding it when `stream` is
/// `None`. Returns the next offset.
pub fn put_change(
    log: &mut MemLog,
    offset: u64,
    request: u64,
    key: &str,
    stream: Option<&str>,
) -> u64 {
    log.put(OUT, offset, decision_out(request));
    let payload = match stream {
        Some(stream) => entry(stream, "p:operator", request).encode().unwrap(),
        None => Vec::new(),
    };
    log.put(OUT, offset + 1, entry_out(request, key, &payload));
    offset + 2
}

/// Appends a snapshot of `tree` after request `input` at `offset`, when
/// `wl.names.out` ended at `output_tail`, and its rendering after it unless
/// `rendered` is false.
pub fn put_snapshot(
    log: &mut MemLog,
    offset: u64,
    input: u64,
    output_tail: u64,
    tree: &Tree,
    rendered: bool,
) {
    let header = SnapshotHeader {
        input_offset: input,
        output_tail,
        outstanding: 0,
        alarm: None,
    };
    let bytes = tree.encode().unwrap();
    log.put(SNAP, offset, snapshot::encode(header, 1, &bytes));
    if rendered {
        let text = String::from_utf8(bytes).unwrap();
        log.put(
            SNAP,
            offset + 1,
            snapshot::encode_rendering(1, input, &text),
        );
    }
}

pub fn tree_of(pairs: &[(&str, &str)]) -> Tree {
    let mut tree = Tree::default();
    for (n, (key, stream)) in (0u64..).zip(pairs) {
        let payload = entry(stream, "p:operator", n).encode().unwrap();
        tree.apply(key, &payload).unwrap();
    }
    tree
}
