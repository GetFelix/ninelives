//! The holder's write path for one volume: its own copy through its gate,
//! the peer's through a session, the map of what the peer lacks, and the
//! state that says which of them a write goes to (`holder`).
//!
//! Writes are taken one at a time, so writes that overlap reach both copies
//! in the same order (V6). A write is answered only when every copy the
//! record may call current has it (V1): in `Both` that is both; once the
//! peer fails, nothing is answered until the record has dropped it.

use std::io::{Read, Write};
use std::sync::Arc;

use crate::copy::CopyFile;
use crate::frame::{Frame, MAX_HASH_REGIONS, REGION};
use crate::gate::{Gate, Refused, Ticket};
use crate::holder::{Event, State, Writes};
use crate::peer::{PeerError, PeerSession};
use crate::region::Regions;

/// What became of a write or flush.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Every copy that may count has it: answer the guest.
    Answered,
    /// Not answered: the peer failed, and the record must drop it first.
    /// The service asks `drop` and calls `dropped` once it is accepted.
    AskDrop,
    /// Not answered: the volume is catching up or holds for an `add`.
    Wait,
    /// Refused: the volume is over here. The VM driver stops this QEMU.
    Over,
    /// This request failed, and the volume goes on: a read this disk could
    /// not serve, with no current peer to serve it.
    Failed,
}

/// What a step of catching up did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Progress {
    /// Sent or compared some regions; call again.
    More,
    /// Nothing is left: writes are held, both copies flushed. The service
    /// asks `add` naming the generation from before catching up began, then
    /// calls `added` or `add_refused`. If the peer fails meanwhile, the
    /// volume holds for the record (`AskDrop`), since the add may have been
    /// accepted.
    AskAdd,
    /// The peer failed again; writes go on here.
    PeerFailed,
    /// Not catching up.
    Idle,
}

/// Opens a new session to the same keeper at a ticket, for the retry after
/// a connection broke.
pub type Connect<S> = Box<dyn FnMut(Ticket) -> Result<PeerSession<S>, PeerError> + Send>;

pub struct Volume<S> {
    gate: Arc<Gate>,
    ticket: Ticket,
    copy: Arc<CopyFile>,
    state: State,
    regions: Regions,
    peer: Option<PeerSession<S>>,
    /// While comparing, the regions below this have been compared.
    compared: u64,
    /// The ticket of the session to the peer, and the keeper's process.
    peer_ticket: Ticket,
    process: u64,
    connect: Option<Connect<S>>,
    read_failures: u64,
}

impl<S: Read + Write> Volume<S> {
    /// A volume opened at `ticket` with a session to the peer: both copies
    /// count. The record leaves both current at an open only before the
    /// first one or after a clean close, when the copies are equal and
    /// flushed; after any other open only the opener's copy counts, and the
    /// volume starts with `one`.
    ///
    /// The gate and the copy are shared with the store, whose keeper fences
    /// the copy by the same gate when another machine holds the volume.
    pub fn both(
        gate: impl Into<Arc<Gate>>,
        ticket: Ticket,
        copy: impl Into<Arc<CopyFile>>,
        peer: PeerSession<S>,
    ) -> Self {
        let mut regions = Regions::new();
        regions.equal();
        let process = peer.process();
        Volume {
            gate: gate.into(),
            ticket,
            copy: copy.into(),
            state: State::Both,
            regions,
            peer: Some(peer),
            compared: 0,
            peer_ticket: ticket,
            process,
            connect: None,
            read_failures: 0,
        }
    }

    /// Lets a broken connection be tried once more before the peer counts
    /// as failed: if the same keeper process answers, only the connection
    /// was lost, and what was in flight is sent again on the new session.
    pub fn with_reconnect(mut self, connect: Connect<S>) -> Self {
        self.connect = Some(connect);
        self
    }

    /// A volume opened with only its own copy current.
    pub fn one(gate: impl Into<Arc<Gate>>, ticket: Ticket, copy: impl Into<Arc<CopyFile>>) -> Self {
        Volume {
            gate: gate.into(),
            ticket,
            copy: copy.into(),
            state: State::One,
            regions: Regions::new(),
            peer: None,
            compared: 0,
            peer_ticket: ticket,
            process: 0,
            connect: None,
            read_failures: 0,
        }
    }

    pub fn state(&self) -> State {
        self.state
    }

    /// The ticket of the last session to the peer: a new one, after the
    /// peer failed, has to be higher.
    pub fn peer_ticket(&self) -> Ticket {
        self.peer_ticket
    }

    /// Whether a write or flush failed on this machine's copy: the volume is
    /// over here, and the service marks the copy (`Store`, V11).
    pub fn disk_failed(&self) -> bool {
        self.gate.failed()
    }

    fn event(&mut self, event: Event) {
        self.state = self.state.after(event);
        if matches!(self.state, State::Hold | State::One | State::Over) {
            self.peer = None;
        }
    }

    /// The peer failed one way or another.
    fn peer_failed(&mut self, e: &PeerError) {
        match e {
            PeerError::Fenced(_) => self.event(Event::Replaced),
            PeerError::Failed | PeerError::Io(_) | PeerError::Bad(_) => {
                // What the peer answered and didn't flush may be gone.
                self.regions.peer_failed();
                self.event(Event::PeerFailed);
            }
        }
    }

    /// Sends a frame of the guest's to the peer, trying a broken connection
    /// once more. False when the peer counts as failed, or the volume is
    /// over.
    fn send_to_peer(&mut self, frame: &Frame) -> bool {
        let Some(peer) = self.peer.as_mut() else {
            // Only a state that writes to the peer calls this, so no
            // session there means the peer is gone: never answer a write
            // only one copy has.
            self.peer_failed(&PeerError::Failed);
            return false;
        };
        let e = match peer.send(frame) {
            Ok(()) => return true,
            Err(e) => e,
        };
        if matches!(e, PeerError::Io(_))
            && let Some(connect) = self.connect.as_mut()
            && let Some(session) = self.peer_ticket.session.checked_add(1)
        {
            let next = Ticket {
                epoch: self.peer_ticket.epoch,
                session,
            };
            if let Ok(mut fresh) = connect(next)
                && fresh.process() == self.process
                && fresh.send(frame).is_ok()
            {
                self.peer_ticket = next;
                self.peer = Some(fresh);
                return true;
            }
        }
        self.peer_failed(&e);
        false
    }

    /// Writes to this copy through the gate; a failure here is over.
    fn here(
        &mut self,
        apply: impl FnOnce(&CopyFile) -> std::io::Result<()>,
    ) -> Result<(), Outcome> {
        let done = match self.gate.enter(self.ticket) {
            Ok(pass) => {
                let done = apply(&self.copy);
                drop(pass);
                Some(done)
            }
            Err(Refused::Fenced(_) | Refused::Failed | Refused::Persist(_)) => None,
        };
        match done {
            None => {
                self.event(Event::Replaced);
                Err(Outcome::Over)
            }
            Some(Err(_)) => {
                self.gate.fail();
                self.event(Event::DiskFailed);
                Err(Outcome::Over)
            }
            Some(Ok(())) => Ok(()),
        }
    }

    /// Whether the peer has every region a write touches, so the write can
    /// go to it at once while catching up.
    fn up_to_date(&self, offset: u64, length: u64) -> bool {
        if !self.regions.clear_of(offset, length) {
            return false;
        }
        if self.regions.trusted() {
            return true;
        }
        // While comparing, only regions already compared are known.
        let last = offset.saturating_add(length.saturating_sub(1)) / REGION;
        last < self.compared
    }

    /// Takes one write or zero from the guest.
    pub fn write(&mut self, frame: Frame) -> Outcome {
        let (offset, length) = match &frame {
            Frame::Write { offset, data } => (*offset, data.len() as u64),
            Frame::Zero { offset, length } => (*offset, *length),
            _ => return Outcome::Over,
        };
        match self.state.writes() {
            Writes::Refused => return Outcome::Over,
            Writes::Wait => return self.waiting(),
            Writes::Both | Writes::Here | Writes::HereAndCaughtUp => {}
        }
        let to_peer = match self.state.writes() {
            Writes::Both => true,
            Writes::HereAndCaughtUp => self.up_to_date(offset, length),
            _ => false,
        };
        if let Err(o) = self.here(|c| match &frame {
            Frame::Write { offset, data } => c.write(*offset, data),
            Frame::Zero { offset, length } => c.zero(*offset, *length),
            _ => Ok(()),
        }) {
            return o;
        }
        if !to_peer {
            self.regions.note(offset, length);
            return Outcome::Answered;
        }
        if !self.send_to_peer(&frame) {
            // Here and not there: owed to the peer.
            self.regions.note(offset, length);
            return self.waiting();
        }
        // There, not yet flushed: a power cut there may still take it.
        self.regions.answered(offset, length);
        Outcome::Answered
    }

    fn waiting(&self) -> Outcome {
        match self.state {
            State::Hold => Outcome::AskDrop,
            State::Over => Outcome::Over,
            _ => Outcome::Wait,
        }
    }

    /// Reads from this copy. Writes are taken one at a time, so a read sees
    /// every write answered before it.
    pub fn read(&mut self, offset: u64, data: &mut [u8]) -> Outcome {
        if !self.state.reads() {
            return Outcome::Over;
        }
        if self.copy.read(offset, data).is_ok() {
            return Outcome::Answered;
        }
        // The read failed on this disk. While both copies count, the peer
        // answers instead, and the failure is reported. Otherwise the guest
        // gets an I/O error for this read; writes go on as before.
        self.read_failures = self.read_failures.saturating_add(1);
        let step = crate::frame::MAX_WRITE as usize;
        if self.state == State::Both
            && let Some(peer) = self.peer.as_mut()
            && data.chunks_mut(step).enumerate().all(|(i, chunk)| {
                let at = offset.saturating_add((i as u64).saturating_mul(step as u64));
                peer.read(at, chunk).is_ok()
            })
        {
            return Outcome::Answered;
        }
        Outcome::Failed
    }

    /// Reads that failed on this disk since the volume was opened, for the
    /// service to report.
    pub fn read_failures(&self) -> u64 {
        self.read_failures
    }

    /// The volume's length.
    pub fn length(&self) -> u64 {
        self.copy.length()
    }

    /// Takes a flush from the guest.
    pub fn flush(&mut self) -> Outcome {
        match self.state.writes() {
            Writes::Refused => return Outcome::Over,
            Writes::Wait => return self.waiting(),
            _ => {}
        }
        if let Err(o) = self.here(CopyFile::flush) {
            return o;
        }
        if self.state == State::Both {
            if !self.send_to_peer(&Frame::Flush) {
                return self.waiting();
            }
            // What the peer answered is on its disk now. A flush says
            // nothing more: it doesn't make copies equal that weren't (V7).
            self.regions.flushed();
        }
        Outcome::Answered
    }

    /// The record dropped the peer: what was held is answered, from this
    /// copy alone.
    pub fn dropped(&mut self) {
        self.event(Event::Dropped);
    }

    /// The record names another holder, or a higher epoch.
    pub fn replaced(&mut self) {
        self.event(Event::Replaced);
    }

    /// The peer answers again, on a new session.
    pub fn peer_back(&mut self, peer: PeerSession<S>, ticket: Ticket) {
        if self.state == State::One {
            self.process = peer.process();
            self.peer_ticket = ticket;
            self.peer = Some(peer);
            self.compared = 0;
            self.event(Event::PeerBack);
        }
    }

    /// The record accepted the `add`.
    pub fn added(&mut self) {
        self.event(Event::Added);
        if self.state == State::Both {
            self.regions.equal();
        }
    }

    /// The `add` was refused: the generation moved.
    pub fn add_refused(&mut self) {
        self.event(Event::AddRefused);
    }

    /// Sends the peer what it lacks, a batch at a time: the noted regions if
    /// the map is trusted, else every region that hashes differently.
    pub fn catch_up(&mut self) -> Progress {
        if self.state != State::CatchingUp {
            return Progress::Idle;
        }
        let batch: Vec<u64> = match self.regions.noted() {
            Some(noted) => noted.iter().take(64).copied().collect(),
            None => match self.compare_batch() {
                Ok(differ) => differ,
                Err(e) => {
                    self.peer_failed(&e);
                    return Progress::PeerFailed;
                }
            },
        };
        for region in &batch {
            if let Err(e) = self.send_region(*region) {
                self.peer_failed(&e);
                return Progress::PeerFailed;
            }
            self.regions.sent(*region);
        }
        let done = match self.regions.noted() {
            Some(noted) => noted.is_empty(),
            None => {
                self.compared.saturating_mul(REGION) >= self.copy.length()
                    && self.regions.written().is_empty()
            }
        };
        if !done {
            return Progress::More;
        }
        // Hold writes for the peer, then flush both, then ask to add.
        self.event(Event::NothingLeft);
        if self.here(CopyFile::flush).is_err() {
            return Progress::Idle;
        }
        match self.peer.as_mut().map(|p| p.send(&Frame::Flush)) {
            Some(Ok(())) => {
                self.regions.flushed();
                self.event(Event::AddAsked);
                Progress::AskAdd
            }
            Some(Err(e)) => {
                self.peer_failed(&e);
                Progress::PeerFailed
            }
            None => {
                self.peer_failed(&PeerError::Failed);
                Progress::PeerFailed
            }
        }
    }

    /// Compares the next batch of regions by hash, and returns those that
    /// differ, plus those written meanwhile.
    fn compare_batch(&mut self) -> Result<Vec<u64>, PeerError> {
        let regions = self.copy.length().div_ceil(REGION);
        let mut differ: Vec<u64> = self
            .regions
            .written()
            .iter()
            .copied()
            .filter(|r| *r < self.compared)
            .collect();
        if self.compared < regions {
            let count = u32::try_from(
                (regions.saturating_sub(self.compared)).min(u64::from(MAX_HASH_REGIONS)),
            )
            .unwrap_or(MAX_HASH_REGIONS);
            let theirs = self
                .peer
                .as_mut()
                .ok_or(PeerError::Failed)?
                .digests(self.compared, count)?;
            let ours = self
                .copy
                .digests(self.compared, count)
                .map_err(PeerError::Io)?;
            for (i, (a, b)) in ours.iter().zip(theirs.iter()).enumerate() {
                if a != b {
                    differ.push(self.compared.saturating_add(i as u64));
                }
            }
            if ours.len() != theirs.len() {
                return Err(PeerError::Failed);
            }
            self.compared = self.compared.saturating_add(u64::from(count));
        }
        Ok(differ)
    }

    fn send_region(&mut self, region: u64) -> Result<(), PeerError> {
        let offset = region.saturating_mul(REGION);
        let n = self.copy.length().saturating_sub(offset).min(REGION);
        let mut data = vec![0u8; usize::try_from(n).map_err(|_| PeerError::Failed)?];
        self.copy.read(offset, &mut data).map_err(PeerError::Io)?;
        self.peer
            .as_mut()
            .ok_or(PeerError::Failed)?
            .send(&Frame::Write { offset, data })
    }
}

#[cfg(test)]
mod tests;
