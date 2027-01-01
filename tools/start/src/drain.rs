//! Draining and undraining a machine via felixd's `drains` cache (decision 0014).
//!
//! Writing a mark under `<node>` in `drains` tells felixd's agent on `<node>`
//! to stop claiming new workloads and release its leases. Setting `returning`
//! tells the scheduler that `<node>` is expected back after maintenance
//! (felixd #82). Deleting the mark lifts the drain so `<node>` claims work again.

use felixd_core::node::Drain;
use ninelives_reader::path::valid_id;
use ninelives_reader::walk::ReadError;

use crate::writes::{Drains, WriteError};

/// Encodes a felixd `drains` cache mark for a node. Guarantees a non-zero nonce
/// so agents never treat the mark as absent.
pub fn encode_mark(nonce: u64, returning: bool) -> Vec<u8> {
    Drain {
        nonce: nonce | 1,
        returning,
    }
    .encode()
}

/// Writes a drain mark for `node` into felixd's `drains` cache.
pub async fn mark<D: Drains>(
    drains: &D,
    namespace: Option<&str>,
    node: &str,
    nonce: u64,
    returning: bool,
) -> Result<(), WriteError> {
    let node = node.trim();
    if !valid_id(node) {
        return Err(WriteError::NotWritten(ReadError::Refused(format!(
            "Machine id “{node}” is not valid"
        ))));
    }
    let bytes = encode_mark(nonce, returning);
    drains.put_drain(namespace, node, bytes).await
}

/// Deletes `node`'s drain mark from felixd's `drains` cache.
pub async fn lift<D: Drains>(
    drains: &D,
    namespace: Option<&str>,
    node: &str,
) -> Result<(), WriteError> {
    let node = node.trim();
    if !valid_id(node) {
        return Err(WriteError::NotWritten(ReadError::Refused(format!(
            "Machine id “{node}” is not valid"
        ))));
    }
    drains.delete_drain(namespace, node).await
}

#[cfg(test)]
mod tests;
