//! The proxy's sessions as a state machine, with no I/O: events in, the
//! actions to take out, in the order to take them. The service around it
//! reads the VMs' `in` streams, writes records and `out` messages, asks
//! the driver for consoles and moves bytes, and calls back here with what
//! happened.
//!
//! The order is what C3 rests on: an open record goes out first and the
//! console is asked for only once [`Proxy::recorded`] says Felix took it;
//! a close record goes out before `closed`.

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use crate::session::{Ended, In, Out, Record, SessionId};
use crate::wire::{Which, vm_ok};

/// How long a session lives without `alive` or `data`.
pub const IDLE_MS: u64 = 90_000;

/// The most sessions one VM has at a time, open or opening: each holds a
/// descriptor here and a client in QEMU.
pub const MAX_SESSIONS: usize = 16;

/// What the service does next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Write to the machine's `sessions` stream and wait for Felix's
    /// acknowledgement; then call [`Proxy::recorded`], or
    /// [`Proxy::record_failed`].
    Record(Record),
    /// Ask the driver for the console; then [`Proxy::console`].
    Ask {
        session: SessionId,
        vm: String,
        which: Which,
    },
    /// Write the person's bytes into the session's console.
    Write { session: SessionId, bytes: Vec<u8> },
    /// Close the session's console descriptor: once what the person sent
    /// before they closed it is written, if `flush`.
    Drop { session: SessionId, flush: bool },
    /// Publish on the VM's `out` stream.
    Publish { vm: String, message: Out },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// The open record is on its way.
    Recording,
    /// The driver is asked for the console.
    Asking,
    /// Bytes flow.
    Open,
    /// Over while its open record was on its way: the close record waits for
    /// it, so the log never holds a close before its open.
    Over(Ended),
}

#[derive(Debug)]
struct Session {
    vm: String,
    which: Which,
    principal: Vec<u8>,
    state: State,
    seen_ms: u64,
}

impl Session {
    fn over(&self) -> bool {
        matches!(self.state, State::Over(_))
    }
}

/// The sessions of one machine's proxy.
#[derive(Debug)]
pub struct Proxy {
    machine: String,
    sessions: BTreeMap<SessionId, Session>,
}

impl Proxy {
    pub fn new(machine: impl Into<String>) -> Self {
        Self {
            machine: machine.into(),
            sessions: BTreeMap::new(),
        }
    }

    /// At start: close the sessions this machine's proxy left open (from
    /// [`crate::session::unclosed`]); their descriptors went with it.
    pub fn restart(&self, unclosed: &[SessionId], now_ms: u64) -> Vec<Action> {
        unclosed
            .iter()
            .map(|session| {
                Action::Record(Record::Close {
                    session: *session,
                    machine: self.machine.clone(),
                    why: Ended::Restart,
                    at_ms: now_ms,
                })
            })
            .collect()
    }

    /// An event from `vm`'s `in` stream, with the principal Felix stamped
    /// on it. Anything that does not read, has no principal, or comes from
    /// another principal than the one that opened its session, is dropped
    /// (C2).
    pub fn input(
        &mut self,
        vm: &str,
        publisher: Option<&[u8]>,
        bytes: &[u8],
        now_ms: u64,
    ) -> Vec<Action> {
        let Some(principal) = publisher.filter(|p| !p.is_empty() && p.len() <= 255) else {
            return Vec::new();
        };
        let Ok(message) = In::decode(bytes) else {
            return Vec::new();
        };
        if !vm_ok(vm) {
            return Vec::new();
        }
        if let In::Open { session, which } = message {
            return self.open(vm, principal, session, which, now_ms);
        }
        let session = *message.session();
        let Some(s) = self
            .sessions
            .get_mut(&session)
            .filter(|s| s.vm == vm && s.principal == principal && !s.over())
        else {
            return Vec::new();
        };
        s.seen_ms = now_ms;
        match message {
            In::Data { bytes, .. } if s.state == State::Open => {
                vec![Action::Write { session, bytes }]
            }
            In::Close { .. } => self.end(session, Ended::Closed, now_ms),
            _ => Vec::new(),
        }
    }

    fn open(
        &mut self,
        vm: &str,
        principal: &[u8],
        session: SessionId,
        which: Which,
        now_ms: u64,
    ) -> Vec<Action> {
        if self.sessions.contains_key(&session) {
            return Vec::new();
        }
        // QEMU's socket chardev serves one client; this proxy is the only
        // one that asks for it on this machine.
        let here = || self.sessions.values().filter(|s| s.vm == vm);
        if here().count() >= MAX_SESSIONS
            || (which == Which::Serial && here().any(|s| s.which == Which::Serial))
        {
            return vec![Action::Publish {
                vm: vm.to_owned(),
                message: Out::Closed {
                    session,
                    why: Ended::Busy,
                },
            }];
        }
        self.sessions.insert(
            session,
            Session {
                vm: vm.to_owned(),
                which,
                principal: principal.to_vec(),
                state: State::Recording,
                seen_ms: now_ms,
            },
        );
        vec![Action::Record(Record::Open {
            session,
            machine: self.machine.clone(),
            vm: vm.to_owned(),
            which,
            principal: principal.to_vec(),
            at_ms: now_ms,
        })]
    }

    /// Felix acknowledged the open record.
    pub fn recorded(&mut self, session: &SessionId, now_ms: u64) -> Vec<Action> {
        match self.sessions.get_mut(session) {
            Some(Session {
                state: State::Over(why),
                ..
            }) => {
                let why = *why;
                self.over(*session, why, now_ms)
            }
            Some(s) if s.state == State::Recording => {
                s.state = State::Asking;
                vec![Action::Ask {
                    session: *session,
                    vm: s.vm.clone(),
                    which: s.which,
                }]
            }
            _ => Vec::new(),
        }
    }

    /// The open record could not be written.
    pub fn record_failed(&mut self, session: &SessionId, now_ms: u64) -> Vec<Action> {
        match self.sessions.get(session) {
            Some(s) if s.state == State::Recording => self.over(*session, Ended::Failed, now_ms),
            Some(Session {
                state: State::Over(why),
                ..
            }) => {
                let why = *why;
                self.over(*session, why, now_ms)
            }
            _ => Vec::new(),
        }
    }

    /// The driver's answer: `true` with a descriptor the service now holds
    /// for the session, `false` refused.
    pub fn console(&mut self, session: &SessionId, ok: bool, now_ms: u64) -> Vec<Action> {
        match self.sessions.get_mut(session) {
            Some(s) if s.state == State::Asking => {
                if !ok {
                    return self.end(*session, Ended::Failed, now_ms);
                }
                s.state = State::Open;
                vec![Action::Publish {
                    vm: s.vm.clone(),
                    message: Out::Opened { session: *session },
                }]
            }
            // The session ended while the driver was asked: let the
            // descriptor go.
            _ if ok => vec![Action::Drop {
                session: *session,
                flush: false,
            }],
            _ => Vec::new(),
        }
    }

    /// Bytes read from the session's console.
    pub fn output(&self, session: &SessionId, bytes: Vec<u8>) -> Vec<Action> {
        match self.sessions.get(session) {
            Some(s) if s.state == State::Open && !bytes.is_empty() => vec![Action::Publish {
                vm: s.vm.clone(),
                message: Out::Data {
                    session: *session,
                    bytes,
                },
            }],
            _ => Vec::new(),
        }
    }

    /// The session's console descriptor closed from the other side.
    pub fn console_closed(&mut self, session: &SessionId, now_ms: u64) -> Vec<Action> {
        self.end(*session, Ended::Gone, now_ms)
    }

    /// The guest reads its console too slowly for what the person sent.
    pub fn stuck(&mut self, session: &SessionId, now_ms: u64) -> Vec<Action> {
        self.end(*session, Ended::Failed, now_ms)
    }

    /// `vm` stopped or left this machine.
    pub fn vm_gone(&mut self, vm: &str, now_ms: u64) -> Vec<Action> {
        let ids: Vec<SessionId> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.vm == vm)
            .map(|(id, _)| *id)
            .collect();
        ids.into_iter()
            .flat_map(|id| self.end(id, Ended::Moved, now_ms))
            .collect()
    }

    /// Ends sessions idle for [`IDLE_MS`].
    pub fn tick(&mut self, now_ms: u64) -> Vec<Action> {
        let ids: Vec<SessionId> = self
            .sessions
            .iter()
            .filter(|(_, s)| now_ms.saturating_sub(s.seen_ms) > IDLE_MS)
            .map(|(id, _)| *id)
            .collect();
        ids.into_iter()
            .flat_map(|id| self.end(id, Ended::Idle, now_ms))
            .collect()
    }

    /// How many sessions are open or opening.
    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    /// Ends a session, once: one whose open record is still on its way ends
    /// when that is known.
    fn end(&mut self, session: SessionId, why: Ended, now_ms: u64) -> Vec<Action> {
        match self.sessions.get_mut(&session) {
            Some(s) if s.state == State::Recording => {
                s.state = State::Over(why);
                Vec::new()
            }
            Some(s) if !s.over() => self.over(session, why, now_ms),
            _ => Vec::new(),
        }
    }

    /// The close record before `closed`; the descriptor first, so no byte
    /// moves once the session is over.
    fn over(&mut self, session: SessionId, why: Ended, now_ms: u64) -> Vec<Action> {
        let Some(s) = self.sessions.remove(&session) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if s.state == State::Open {
            out.push(Action::Drop {
                session,
                flush: why == Ended::Closed,
            });
        }
        out.push(Action::Record(Record::Close {
            session,
            machine: self.machine.clone(),
            why,
            at_ms: now_ms,
        }));
        out.push(Action::Publish {
            vm: s.vm,
            message: Out::Closed { session, why },
        });
        out
    }
}
