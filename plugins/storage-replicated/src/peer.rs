//! The holder's side of a session with the keeper of the other copy: the
//! hello, then one frame at a time, each waited for. A stream with a read
//! timeout set gives the 3 s limit; a timeout is `Io`, like a closed
//! connection, and the holder decides from there.

use std::io::{self, Read, Write};

use crate::frame::{self, Answer, Bad, DIGEST, Frame, HEADER_BYTES};
use crate::gate::Ticket;

/// Why the peer did not answer `Done`.
#[derive(Debug)]
pub enum PeerError {
    /// The keeper has seen a higher ticket: this holder is over, or this
    /// session was replaced by a later one of its own.
    Fenced(Ticket),
    /// The write or flush failed on the keeper's disk; its copy is not
    /// used again.
    Failed,
    /// No answer: closed, timed out, or cut.
    Io(io::Error),
    /// The answer was not one, or not the one the frame calls for.
    Bad(Bad),
}

impl From<io::Error> for PeerError {
    fn from(e: io::Error) -> PeerError {
        PeerError::Io(e)
    }
}

/// An open session, after the keeper accepted the hello.
#[derive(Debug)]
pub struct PeerSession<S> {
    stream: S,
    process: u64,
    /// After any error the session is over: a late answer to the frame that
    /// timed out would otherwise be read as the answer to the next one.
    broken: bool,
}

impl<S: Read + Write> PeerSession<S> {
    /// Sends the hello for the keeper's copy `copy` and waits for it to be
    /// accepted, which is when the keeper has the epoch durable (V8).
    pub fn open(
        mut stream: S,
        volume: &str,
        copy: &str,
        ticket: Ticket,
    ) -> Result<PeerSession<S>, PeerError> {
        let hello = Frame::Hello {
            volume: volume.to_owned(),
            copy: copy.to_owned(),
            epoch: ticket.epoch,
            session: ticket.session,
        };
        stream.write_all(&hello.encode())?;
        stream.flush()?;
        let mut session = PeerSession {
            stream,
            process: 0,
            broken: false,
        };
        match session.answer()? {
            Answer::Welcome { process } => session.process = process,
            _ => return Err(PeerError::Bad(Bad::Body(0))),
        }
        Ok(session)
    }

    /// The keeper's process, from its answer to the hello.
    pub fn process(&self) -> u64 {
        self.process
    }

    fn answer(&mut self) -> Result<Answer, PeerError> {
        let mut header = [0u8; HEADER_BYTES];
        self.stream.read_exact(&mut header)?;
        let length = answer_length(&header)?;
        let mut bytes = header.to_vec();
        bytes.resize(HEADER_BYTES.saturating_add(length), 0);
        self.stream.read_exact(
            bytes
                .get_mut(HEADER_BYTES..)
                .ok_or(PeerError::Bad(Bad::Short))?,
        )?;
        let (answer, _) = Answer::decode(&bytes).map_err(PeerError::Bad)?;
        match answer {
            Answer::Fenced { epoch, session } => Err(PeerError::Fenced(Ticket { epoch, session })),
            Answer::Failed => Err(PeerError::Failed),
            other => Ok(other),
        }
    }

    fn done(&mut self) -> Result<(), PeerError> {
        match self.answer()? {
            Answer::Done => Ok(()),
            _ => Err(PeerError::Bad(Bad::Body(0))),
        }
    }

    /// Sends a write, zero or flush and waits for it to be applied.
    fn send_inner(&mut self, frame: &Frame) -> Result<(), PeerError> {
        if matches!(
            frame,
            Frame::Hello { .. } | Frame::Hash { .. } | Frame::Read { .. }
        ) {
            return Err(PeerError::Bad(Bad::Body(0)));
        }
        self.stream.write_all(&frame.encode())?;
        self.stream.flush()?;
        self.done()
    }

    /// Bytes of the keeper's copy.
    fn read_inner(&mut self, offset: u64, data: &mut [u8]) -> Result<(), PeerError> {
        let length = u32::try_from(data.len()).map_err(|_| PeerError::Bad(Bad::Body(0)))?;
        self.stream
            .write_all(&Frame::Read { offset, length }.encode())?;
        self.stream.flush()?;
        match self.answer()? {
            Answer::Data(got) if got.len() == data.len() => {
                data.copy_from_slice(&got);
                Ok(())
            }
            _ => Err(PeerError::Bad(Bad::Body(0))),
        }
    }

    /// The keeper's digests of `count` regions from `first`.
    fn digests_inner(&mut self, first: u64, count: u32) -> Result<Vec<[u8; DIGEST]>, PeerError> {
        self.stream
            .write_all(&Frame::Hash { first, count }.encode())?;
        self.stream.flush()?;
        match self.answer()? {
            Answer::Digests(d) if d.len() <= usize::try_from(count).unwrap_or(usize::MAX) => Ok(d),
            _ => Err(PeerError::Bad(Bad::Body(0))),
        }
    }
}

impl<S: Read + Write> PeerSession<S> {
    fn guard<T>(
        &mut self,
        call: impl FnOnce(&mut Self) -> Result<T, PeerError>,
    ) -> Result<T, PeerError> {
        if self.broken {
            return Err(PeerError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "the session ended at an earlier error",
            )));
        }
        let result = call(self);
        if result.is_err() {
            self.broken = true;
        }
        result
    }

    /// Sends a write, zero or flush and waits for it to be applied. After
    /// any error the session is over, and every later call fails.
    pub fn send(&mut self, frame: &Frame) -> Result<(), PeerError> {
        self.guard(|s| s.send_inner(frame))
    }

    /// Bytes of the keeper's copy.
    pub fn read(&mut self, offset: u64, data: &mut [u8]) -> Result<(), PeerError> {
        self.guard(|s| s.read_inner(offset, data))
    }

    /// The keeper's digests of `count` regions from `first`.
    pub fn digests(&mut self, first: u64, count: u32) -> Result<Vec<[u8; DIGEST]>, PeerError> {
        self.guard(|s| s.digests_inner(first, count))
    }
}

fn answer_length(header: &[u8]) -> Result<usize, PeerError> {
    // Answers have their own limits; decode checks them with the body.
    // Here only the digests' bound matters for how much to read.
    let length = u32::from_be_bytes(
        header
            .get(1..HEADER_BYTES)
            .and_then(|b| b.try_into().ok())
            .ok_or(PeerError::Bad(Bad::Short))?,
    );
    let kind = header.first().copied().unwrap_or(0);
    if length > frame::MAX_ANSWER {
        return Err(PeerError::Bad(Bad::TooLong { kind, length }));
    }
    usize::try_from(length).map_err(|_| PeerError::Bad(Bad::TooLong { kind, length }))
}

#[cfg(test)]
mod tests;
