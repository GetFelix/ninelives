//! The keeper's side of a session: one volume's frames from its holder,
//! applied to this machine's copy through its gate, each answered in order.
//!
//! The hello raises the copy's gate to the holder's ticket, which ends any
//! session before it before the first new frame is applied (V4), and is
//! answered only once a new epoch is durable here, which is what lets the
//! holder offer the disk to its VM (V8). A write or flush that fails on this
//! disk is answered `Failed` and closes the copy for good (V11).

use std::io::{self, Read, Write};
use std::sync::Arc;

use crate::copy::CopyFile;
use crate::frame::{self, Answer, Bad, Frame, HEADER_BYTES};
use crate::gate::{Gate, Refused, Ticket};

/// The machine that opened a session, as its certificate names it: the
/// chain is already checked against the storage roots (0029), and this
/// answers whether it names `node`.
pub trait Caller {
    /// Whether the caller's certificate names the machine `node`.
    fn is(&self, node: &str) -> bool;
}

/// What the service gives a session for its hello.
pub trait Volumes {
    /// The copy's gate and file, once `caller` is known to be the volume's
    /// holder at `ticket.epoch` in the record, and `copy` is the id of the
    /// copy kept here. `None` ends the session unanswered.
    fn accept(
        &self,
        volume: &str,
        copy: &str,
        ticket: Ticket,
        caller: &dyn Caller,
    ) -> Option<(Arc<Gate>, Arc<CopyFile>)>;
    /// Makes `epoch` durable in the copy's state file.
    fn persist(&self, volume: &str, epoch: u64) -> io::Result<()>;
    /// A write or flush failed on the copy: marks it so that it stays
    /// refused after a restart too (V11). The holder's service calls it as
    /// well, when its own copy fails.
    fn failed(&self, volume: &str) -> io::Result<()>;
    /// This start of the service: random, made when the service starts.
    fn process(&self) -> u64;
}

/// Why a session ended.
#[derive(Debug)]
pub enum Ended {
    /// The holder closed it between frames.
    Closed,
    /// Bytes that are not a frame, or a frame out of place.
    Bad(Bad),
    /// The caller may not hold the volume, or it isn't kept here.
    NotAccepted,
    /// The gate holds a higher ticket: answered, and ended.
    Fenced(Ticket),
    /// The copy failed: answered, and ended.
    Failed,
    Io(io::Error),
}

impl From<io::Error> for Ended {
    fn from(e: io::Error) -> Ended {
        Ended::Io(e)
    }
}

/// Reads one frame: the header first, then no more body than its kind
/// allows. A clean end of the stream before a header is `None`.
fn read_frame(stream: &mut impl Read, length: Option<u64>) -> Result<Option<Frame>, Ended> {
    let mut header = [0u8; HEADER_BYTES];
    let mut got = 0;
    while got < HEADER_BYTES {
        let rest = header.get_mut(got..).ok_or(Ended::Bad(Bad::Short))?;
        match stream.read(rest)? {
            0 if got == 0 => return Ok(None),
            0 => return Err(Ended::Bad(Bad::Short)),
            n => got = got.saturating_add(n),
        }
    }
    let body = frame::body_length(&header).map_err(Ended::Bad)?;
    let mut bytes = header.to_vec();
    bytes.resize(HEADER_BYTES.saturating_add(body), 0);
    stream.read_exact(
        bytes
            .get_mut(HEADER_BYTES..)
            .ok_or(Ended::Bad(Bad::Short))?,
    )?;
    let (frame, _) = Frame::decode(&bytes, length).map_err(Ended::Bad)?;
    Ok(Some(frame))
}

fn answer(stream: &mut impl Write, a: &Answer) -> Result<(), Ended> {
    stream.write_all(&a.encode())?;
    stream.flush()?;
    Ok(())
}

fn refused(stream: &mut impl Write, why: Refused) -> Ended {
    let (a, ended) = match why {
        Refused::Fenced(t) => (
            Answer::Fenced {
                epoch: t.epoch,
                session: t.session,
            },
            Ended::Fenced(t),
        ),
        Refused::Failed | Refused::Persist(_) => (Answer::Failed, Ended::Failed),
    };
    match answer(stream, &a) {
        Ok(()) => ended,
        Err(e) => e,
    }
}

/// Serves one session from `caller` to its end.
pub fn serve<S: Read + Write>(
    stream: &mut S,
    caller: &dyn Caller,
    volumes: &impl Volumes,
) -> Ended {
    match session(stream, caller, volumes) {
        Ok(ended) | Err(ended) => ended,
    }
}

fn session<S: Read + Write>(
    stream: &mut S,
    caller: &dyn Caller,
    volumes: &impl Volumes,
) -> Result<Ended, Ended> {
    let Some(Frame::Hello {
        volume,
        copy: copy_id,
        epoch,
        session,
    }) = read_frame(stream, None)?
    else {
        return Err(Ended::Bad(Bad::Body(0)));
    };
    let ticket = Ticket { epoch, session };
    let Some((gate, copy)) = volumes.accept(&volume, &copy_id, ticket, caller) else {
        return Err(Ended::NotAccepted);
    };
    if let Err(why) = gate.open_session(ticket, |e| volumes.persist(&volume, e)) {
        return Err(refused(stream, why));
    }
    answer(
        stream,
        &Answer::Welcome {
            process: volumes.process(),
        },
    )?;
    loop {
        let Some(frame) = read_frame(stream, Some(copy.length()))? else {
            return Ok(Ended::Closed);
        };
        if matches!(frame, Frame::Hello { .. }) {
            return Err(Ended::Bad(Bad::Body(1)));
        }
        let pass = match gate.enter(ticket) {
            Ok(pass) => pass,
            Err(why) => return Err(refused(stream, why)),
        };
        let done = match &frame {
            Frame::Write { offset, data } => copy.write(*offset, data).map(|()| Answer::Done),
            Frame::Zero { offset, length } => copy.zero(*offset, *length).map(|()| Answer::Done),
            Frame::Flush => copy.flush().map(|()| Answer::Done),
            Frame::Hash { first, count } => copy.digests(*first, *count).map(Answer::Digests),
            Frame::Read { offset, length } => {
                let mut data = vec![0u8; usize::try_from(*length).unwrap_or(0)];
                copy.read(*offset, &mut data).map(|()| Answer::Data(data))
            }
            Frame::Hello { .. } => return Err(Ended::Bad(Bad::Body(1))),
        };
        // The pass is dropped before the answer is written: a holder that
        // stops reading must not hold up a raise for a takeover. The write
        // is in the copy before any later raise, so a late `Done` is true.
        drop(pass);
        match done {
            Ok(a) => answer(stream, &a)?,
            Err(_) if matches!(frame, Frame::Hash { .. } | Frame::Read { .. }) => {
                // A read that failed changes nothing on the disk.
                return Err(refused(stream, Refused::Failed));
            }
            Err(_) => {
                gate.fail();
                // The gate refuses it from here; the mark is for the next
                // start, and a disk that can't take it is refused now.
                let _ = volumes.failed(&volume);
                return Err(refused(stream, Refused::Failed));
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
