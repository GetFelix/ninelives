//! The frames and messages between the join, or a joined machine or an
//! operator, and the issuer (docs/components/join.md, "Message layout").
//! The issuer reads its side with the same code.

use ninelives_join::wire::{MAX_FRAME, Message, read_frame};

use crate::peak;

/// Room for the reader's fixed-size buffers and small values.
const SLACK: usize = 4 * 1024;
/// How many bytes the decoder may hold for each byte of the body. An empty
/// record is 4 bytes on the wire and 24 in the list of records, which may
/// have twice the room it needs; the decoded values are no longer than the
/// body.
const PER_BYTE: usize = 14;

/// Checks `data` twice: as the bytes a connection carries, which reaches the
/// length, and as the body of a frame. True if the body was a message.
///
/// # Panics
///
/// The reader or decoder panics, reads past the frame, holds too much
/// memory, or accepts a body that is not the one encoding of its message.
pub fn check(data: &[u8]) -> bool {
    stream(data);

    let Some(framed) = frame(data) else {
        return false;
    };
    let body = stream(&framed).expect("a whole frame reads");
    assert_eq!(body, data, "the frame's body changed");

    let (message, held) = peak(|| Message::decode(data));
    let bound = data.len() * PER_BYTE + SLACK;
    assert!(held <= bound, "decoding held {held} bytes, over {bound}");
    match message {
        Ok(m) => {
            let again = m.encode().expect("a decoded message encodes");
            assert_eq!(*again, framed, "the message does not encode to its frame");
            true
        }
        Err(e) => {
            // It is logged, so writing it must not fail either.
            let _ = e.to_string();
            false
        }
    }
}

/// `body` behind its length, if a frame can hold it.
fn frame(body: &[u8]) -> Option<Vec<u8>> {
    let length = u32::try_from(body.len()).ok()?;
    if !(1..=MAX_FRAME).contains(&body.len()) {
        return None;
    }
    Some([&length.to_be_bytes()[..], body].concat())
}

/// Reads one frame off `data` and gives its body, if there is a whole one.
fn stream(data: &[u8]) -> Option<Vec<u8>> {
    let mut rest = data;
    // The length is the sender's claim, so the buffer it asks for is bounded
    // by the limit, not by what arrived.
    let (read, held) = peak(|| read_frame(&mut rest));
    assert!(held <= MAX_FRAME + SLACK, "reading held {held} bytes");
    match read {
        Ok(body) => {
            let framed = frame(&body).expect("a frame that was read has a valid length");
            assert!(data.starts_with(&framed), "the frame is not what arrived");
            assert_eq!(rest.len(), data.len() - framed.len(), "read past the frame");
            Some(body)
        }
        Err(e) => {
            let _ = e.to_string();
            None
        }
    }
}
