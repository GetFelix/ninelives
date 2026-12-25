//! The parser's whole job (network.md, "Two services, one socket"): one
//! `frame` message in, one answer out. A reply that is an offer or an ack
//! is held to the lease bounds here as well as in the applier.

#[cfg(test)]
mod tests;

use crate::ipc::{self, Answer, Malformed};
use crate::lease;
use crate::wire::{self, Kind};

/// The answer to one message from the applier, or why the message itself
/// was refused (the applier's bug, which ends the connection).
pub fn answer(message: &[u8]) -> Result<Vec<u8>, Malformed> {
    let (frame, sum) = ipc::decode_frame(message)?;
    let a = match wire::parse_as(frame, sum) {
        Err(reason) => Answer::Ignored(reason),
        Ok(r) if r.kind == Kind::Nak => Answer::Reply(r),
        Ok(r) => match lease::check(&r) {
            Ok(_) => Answer::Reply(r),
            Err(reason) => Answer::Ignored(reason),
        },
    };
    ipc::encode_answer(&a)
}
