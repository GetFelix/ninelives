//! One NIC's DHCP client (network.md, "Its state machine"): RFC 2131's
//! states, with the clock and the random source passed in, so every
//! transition is a pure function of what happened. It reads only typed
//! replies and asks for typed frames, applies and removals.
//!
//! Times are milliseconds on a monotonic clock the caller keeps.

#[cfg(test)]
mod tests;

use std::net::Ipv4Addr;

use crate::lease::{self, Lease};
use crate::wire::{Kind, Outgoing, Reason, Reply, Send, To};

/// The first retransmit's wait, doubling to [`MAX_BACKOFF_MS`].
const FIRST_BACKOFF_MS: u64 = 4_000;
const MAX_BACKOFF_MS: u64 = 64_000;
/// Each wait gets up to this much more, at random.
const JITTER_MS: u64 = 1_000;
/// No two DISCOVERs closer than this (N5).
pub const DISCOVER_GAP_MS: u64 = 4_000;
/// The wait after a NAK before starting over (N5).
pub const NAK_WAIT_MS: u64 = 10_000;
/// REQUESTs sent in REQUESTING before starting over: 4, 8, 16 and 32 s.
const REQUEST_TRIES: u32 = 4;
/// The shortest wait between renewal or rebinding REQUESTs (RFC 2131 4.4.5).
const MIN_RENEW_WAIT_MS: u64 = 60_000;

/// The random numbers the client needs: transaction ids and jitter.
pub trait Random {
    fn next_u32(&mut self) -> u32;
}

/// What the caller is to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Build this frame and send it on the NIC.
    Send(Outgoing),
    /// Apply `new`, replacing `old` where there is one. Every ack asks for
    /// it, the same lease again included: the address carries the lease as
    /// its kernel lifetime, which only applying it again renews.
    Apply { old: Option<Lease>, new: Lease },
    /// Take a lease's address and routes away.
    Remove(Lease),
    /// Something to record.
    Note(Note),
}

/// What the client records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Note {
    /// A reply for this NIC that failed the lease bounds.
    Refused(Reason),
    /// A NAK from the server it was asking.
    Nak,
    /// The lease ran out with no ack.
    Expired,
    /// No lease yet, this long after the client started or last lost one.
    NoLease { since_ms: u64 },
}

/// A lease the client holds, and when it was acked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    pub lease: Lease,
    pub acked_ms: u64,
    /// Where renewals go: the Ethernet source of the ack.
    pub server_mac: [u8; 6],
    /// When renewing starts: T1, or sooner once carrier comes back.
    pub renew_ms: u64,
}

impl Held {
    fn at(&self, secs: u32) -> u64 {
        self.acked_ms
            .saturating_add(u64::from(secs).saturating_mul(1000))
    }

    pub fn t1_ms(&self) -> u64 {
        self.renew_ms
    }

    pub fn t2_ms(&self) -> u64 {
        self.at(self.lease.t2)
    }

    pub fn end_ms(&self) -> u64 {
        self.at(self.lease.lease_secs)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    Init,
    Selecting,
    Requesting { offer: Lease },
    Bound,
    Renewing,
    Rebinding,
}

/// One NIC's client.
#[derive(Debug, Clone)]
pub struct Client {
    mac: [u8; 6],
    state: State,
    xid: u32,
    /// Frames sent in this exchange.
    tries: u32,
    /// When the current exchange began, for the `secs` field.
    began_ms: u64,
    /// When the client next acts on its own.
    next_ms: u64,
    last_discover_ms: Option<u64>,
    /// When it last sent a REQUEST while holding a lease.
    last_renew_ms: Option<u64>,
    /// No DISCOVER before this: the end of a NAK's wait.
    hold_until_ms: u64,
    held: Option<Held>,
    /// Since when it has held no lease, and when it last said so.
    without_since_ms: u64,
    noted_ms: Option<u64>,
}

/// The first "no lease" note, then one an hour.
const NO_LEASE_FIRST_MS: u64 = 60_000;
const NO_LEASE_EVERY_MS: u64 = 3_600_000;

impl Client {
    /// A client that sends its first DISCOVER within a second of `now`.
    pub fn new(mac: [u8; 6], now: u64, rng: &mut impl Random) -> Client {
        Client {
            mac,
            state: State::Init,
            xid: 0,
            tries: 0,
            began_ms: now,
            next_ms: now.saturating_add(jitter(rng)),
            last_discover_ms: None,
            last_renew_ms: None,
            hold_until_ms: 0,
            held: None,
            without_since_ms: now,
            noted_ms: None,
        }
    }

    pub fn state(&self) -> &State {
        &self.state
    }

    pub fn held(&self) -> Option<&Held> {
        self.held.as_ref()
    }

    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }

    /// When [`Client::tick`] next has something to do.
    pub fn next_ms(&self) -> u64 {
        match self.held {
            None => self.next_ms.min(self.next_note_ms().unwrap_or(u64::MAX)),
            Some(_) => self.next_ms,
        }
    }

    fn next_note_ms(&self) -> Option<u64> {
        match self.noted_ms {
            None => Some(self.without_since_ms.saturating_add(NO_LEASE_FIRST_MS)),
            Some(t) => Some(t.saturating_add(NO_LEASE_EVERY_MS)),
        }
    }

    /// The timers: retransmits, T1, T2, the lease's end.
    pub fn tick(&mut self, now: u64, rng: &mut impl Random) -> Vec<Action> {
        let mut out = Vec::new();
        if self.held.is_none()
            && let Some(due) = self.next_note_ms()
            && now >= due
        {
            self.noted_ms = Some(now);
            out.push(Action::Note(Note::NoLease {
                since_ms: now.saturating_sub(self.without_since_ms),
            }));
        }
        if now < self.next_ms {
            return out;
        }
        match self.state.clone() {
            State::Init => self.discover(now, rng, &mut out),
            State::Selecting => {
                self.tries = self.tries.saturating_add(1);
                self.send_discover(now, rng, &mut out);
            }
            State::Requesting { offer } => {
                if self.tries >= REQUEST_TRIES {
                    self.state = State::Init;
                    self.discover(now, rng, &mut out);
                } else {
                    self.tries = self.tries.saturating_add(1);
                    out.push(Action::Send(self.selecting_request(now, &offer)));
                    self.next_ms = now.saturating_add(backoff(self.tries, rng));
                }
            }
            State::Bound | State::Renewing | State::Rebinding => {
                self.lease_timers(now, rng, &mut out)
            }
        }
        out
    }

    fn lease_timers(&mut self, now: u64, rng: &mut impl Random, out: &mut Vec<Action>) {
        let Some(held) = self.held.clone() else {
            self.state = State::Init;
            self.next_ms = now;
            return;
        };
        if now >= held.end_ms() {
            self.held = None;
            self.without_since_ms = now;
            self.noted_ms = None;
            out.push(Action::Note(Note::Expired));
            out.push(Action::Remove(held.lease));
            self.state = State::Init;
            self.discover(now, rng, out);
            return;
        }
        let (state, to, until) = if now >= held.t2_ms() {
            (State::Rebinding, To::Broadcast, held.end_ms())
        } else if now >= held.t1_ms() {
            let to = To::Server {
                mac: held.server_mac,
                ip: held.lease.server,
            };
            (State::Renewing, to, held.t2_ms())
        } else {
            self.state = State::Bound;
            self.next_ms = held.t1_ms();
            return;
        };
        if self.state != state {
            self.state = state;
            self.xid = rng.next_u32();
            self.began_ms = now;
            self.tries = 0;
        }
        self.tries = self.tries.saturating_add(1);
        self.last_renew_ms = Some(now);
        out.push(Action::Send(Outgoing {
            kind: Send::Request,
            xid: self.xid,
            secs: self.secs(now),
            ciaddr: held.lease.address,
            requested: None,
            server: None,
            to,
        }));
        // Half the time left, at least a minute, never past the next stage.
        let wait = (until.saturating_sub(now) / 2).max(MIN_RENEW_WAIT_MS);
        self.next_ms = now.saturating_add(wait).min(until);
    }

    /// Starts an exchange with a DISCOVER, or waits until one may go.
    fn discover(&mut self, now: u64, rng: &mut impl Random, out: &mut Vec<Action>) {
        let earliest = self
            .last_discover_ms
            .map_or(0, |last| last.saturating_add(DISCOVER_GAP_MS))
            .max(self.hold_until_ms);
        if now < earliest {
            self.state = State::Init;
            self.next_ms = earliest;
            return;
        }
        self.state = State::Selecting;
        self.xid = rng.next_u32();
        self.began_ms = now;
        self.tries = 0;
        self.send_discover(now, rng, out);
    }

    fn send_discover(&mut self, now: u64, rng: &mut impl Random, out: &mut Vec<Action>) {
        self.last_discover_ms = Some(now);
        out.push(Action::Send(Outgoing {
            kind: Send::Discover,
            xid: self.xid,
            secs: self.secs(now),
            ciaddr: Ipv4Addr::UNSPECIFIED,
            requested: None,
            server: None,
            to: To::Broadcast,
        }));
        self.next_ms = now.saturating_add(backoff(self.tries, rng));
    }

    fn selecting_request(&self, now: u64, offer: &Lease) -> Outgoing {
        Outgoing {
            kind: Send::Request,
            xid: self.xid,
            secs: self.secs(now),
            ciaddr: Ipv4Addr::UNSPECIFIED,
            requested: Some(offer.address),
            server: Some(offer.server),
            to: To::Broadcast,
        }
    }

    fn secs(&self, now: u64) -> u16 {
        u16::try_from(now.saturating_sub(self.began_ms) / 1000).unwrap_or(u16::MAX)
    }

    /// A reply the parser read for this NIC. Only one whose xid and chaddr
    /// are this exchange's counts, and in REQUESTING and RENEWING only from
    /// the server asked.
    pub fn reply(&mut self, now: u64, r: &Reply, rng: &mut impl Random) -> Vec<Action> {
        let mut out = Vec::new();
        if r.xid != self.xid || r.chaddr != self.mac {
            return out;
        }
        let asked = match &self.state {
            State::Requesting { offer } => Some(offer.server),
            State::Renewing => self.held.as_ref().map(|h| h.lease.server),
            _ => None,
        };
        if asked.is_some() && r.server != asked {
            return out;
        }
        match (&self.state, r.kind) {
            (State::Selecting, Kind::Offer) => match lease::check(r) {
                Ok(offer) => {
                    self.tries = 0;
                    out.push(Action::Send(self.selecting_request(now, &offer)));
                    self.state = State::Requesting { offer };
                    self.next_ms = now.saturating_add(backoff(0, rng));
                }
                Err(reason) => out.push(Action::Note(Note::Refused(reason))),
            },
            (State::Requesting { .. } | State::Renewing | State::Rebinding, Kind::Ack) => {
                match lease::check(r) {
                    Ok(new) => self.bind(now, new, r.eth_src, &mut out),
                    Err(reason) => out.push(Action::Note(Note::Refused(reason))),
                }
            }
            (State::Requesting { .. } | State::Renewing | State::Rebinding, Kind::Nak) => {
                out.push(Action::Note(Note::Nak));
                if let Some(held) = self.held.take() {
                    out.push(Action::Remove(held.lease));
                    self.without_since_ms = now;
                    self.noted_ms = None;
                }
                self.state = State::Init;
                self.xid = 0;
                self.hold_until_ms = now.saturating_add(NAK_WAIT_MS);
                self.next_ms = self.hold_until_ms;
            }
            _ => {}
        }
        out
    }

    fn bind(&mut self, now: u64, new: Lease, server_mac: [u8; 6], out: &mut Vec<Action>) {
        let old = self.held.take().map(|h| h.lease);
        out.push(Action::Apply {
            old,
            new: new.clone(),
        });
        let mut held = Held {
            lease: new,
            acked_ms: now,
            server_mac,
            renew_ms: 0,
        };
        held.renew_ms = held.at(held.lease.t1);
        self.next_ms = held.t1_ms();
        self.held = Some(held);
        self.state = State::Bound;
        self.xid = 0;
        self.tries = 0;
    }

    /// The NIC got carrier back: renew at once if it holds a lease, or
    /// discover again as soon as N5 lets it.
    pub fn carrier_up(&mut self, now: u64) {
        match self.state {
            State::Bound | State::Renewing => {
                // Renew now, or once N5's gap has passed since the last
                // request: T1 is moved, never T2 or the lease's end.
                let at = self
                    .last_renew_ms
                    .map_or(now, |t| t.saturating_add(DISCOVER_GAP_MS).max(now));
                if let Some(held) = &mut self.held {
                    held.renew_ms = held.renew_ms.min(at);
                }
                self.state = State::Bound;
                self.next_ms = self.next_ms.min(at);
            }
            State::Init | State::Selecting => {
                self.state = State::Init;
                self.next_ms = now;
            }
            State::Requesting { .. } | State::Rebinding => {}
        }
    }
}

/// A random wait of up to [`JITTER_MS`].
fn jitter(rng: &mut impl Random) -> u64 {
    u64::from(rng.next_u32())
        .checked_rem(JITTER_MS.saturating_add(1))
        .unwrap_or(0)
}

/// The wait after the `tries`-th retransmit: 4 s doubling to 64 s, plus
/// jitter.
fn backoff(tries: u32, rng: &mut impl Random) -> u64 {
    let base = FIRST_BACKOFF_MS
        .checked_shl(tries.min(4))
        .unwrap_or(MAX_BACKOFF_MS)
        .min(MAX_BACKOFF_MS);
    base.saturating_add(jitter(rng))
}
