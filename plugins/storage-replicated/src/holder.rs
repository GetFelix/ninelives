//! What the holder's service does with a volume, as the design's table has
//! it: where a write or flush goes, when it is answered, and what moves it
//! from one state to the next. Pure, so the order of events is all that
//! decides, and every path can be tested without a disk or a network.

/// The holder's state for one volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Writes and flushes go to both copies, answered when both have them.
    Both,
    /// The peer failed and a `drop` is asked: writes wait, reads go on.
    Hold,
    /// The record dropped the peer: writes go to this copy and are noted.
    One,
    /// The peer is back: writes go here, and to the peer where it is
    /// already up to date, while the rest is sent.
    CatchingUp,
    /// Nothing is left to send: writes are held for the peer while both
    /// copies flush. The `add` is not asked yet.
    Adding,
    /// The `add` is asked: writes wait for the record's answer.
    AddAsked,
    /// The record names another holder, or this copy failed: everything is
    /// refused, reads too, and the VM driver stops this QEMU.
    Over,
}

/// Something that happened to the volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// A request to the peer failed, or went unanswered for 3 s, and the
    /// retry did not reach the same process.
    PeerFailed,
    /// The record dropped the peer's copy.
    Dropped,
    /// The peer answers again.
    PeerBack,
    /// Nothing is left to send to the peer.
    NothingLeft,
    /// Both copies flushed and the `add` was asked.
    AddAsked,
    /// The record added the peer's copy back.
    Added,
    /// The `add` was refused: the generation moved.
    AddRefused,
    /// The record names another holder or a higher epoch.
    Replaced,
    /// A write or flush failed on this machine's disk.
    DiskFailed,
}

/// Where a write goes and when it is answered, in a state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Writes {
    /// To both copies; answered when both have it.
    Both,
    /// Not answered yet.
    Wait,
    /// To this copy, noted for the peer; answered when this copy has it.
    Here,
    /// To this copy, and to the peer only for regions it has; answered
    /// when this copy has it.
    HereAndCaughtUp,
    Refused,
}

impl State {
    pub fn writes(self) -> Writes {
        match self {
            State::Both => Writes::Both,
            State::Hold | State::Adding | State::AddAsked => Writes::Wait,
            State::One => Writes::Here,
            State::CatchingUp => Writes::HereAndCaughtUp,
            State::Over => Writes::Refused,
        }
    }

    /// Whether reads are served.
    pub fn reads(self) -> bool {
        self != State::Over
    }

    /// The state after `event`. An event that doesn't apply leaves it.
    pub fn after(self, event: Event) -> State {
        use Event as E;
        use State as S;
        match (self, event) {
            (S::Over, _) => S::Over,
            (_, E::Replaced | E::DiskFailed) => S::Over,
            (S::Both, E::PeerFailed) => S::Hold,
            (S::Hold, E::Dropped) => S::One,
            (S::One, E::PeerBack) => S::CatchingUp,
            (S::CatchingUp, E::PeerFailed) => S::One,
            (S::CatchingUp, E::NothingLeft) => S::Adding,
            // The peer failed before the add was asked: nothing changed on
            // the record, and writes go on here.
            (S::Adding, E::PeerFailed) => S::One,
            (S::Adding, E::AddAsked) => S::AddAsked,
            (S::AddAsked, E::Added) => S::Both,
            (S::AddAsked, E::AddRefused) => S::One,
            // The peer failed after the add was asked: the add may have
            // been accepted, so the peer may count. Hold until the record
            // has dropped it (a drop refused because the copy isn't current
            // says the same).
            (S::AddAsked, E::PeerFailed) => S::Hold,
            (state, _) => state,
        }
    }
}

#[cfg(test)]
mod tests;
