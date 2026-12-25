//! The gate every write to a copy passes, whether from this machine's VM or
//! from the peer (V3, V4, V11).
//!
//! The gate holds a ticket: the copy's epoch and, within it, the session
//! writes may come from. A write enters only at the gate's own ticket. A
//! higher ticket replaces it: the gate at once refuses every later write at
//! the old one, waits for those already in hand, and has the new epoch
//! made durable before anything at the new ticket enters. So a stalled
//! connection cannot deliver old writes after new ones, and a frozen holder
//! that wakes completes no write. After a write or flush fails on the copy,
//! the gate takes nothing more: Linux reports a failed fsync once, and a
//! later one would say yes to data that is gone.

use std::sync::{Condvar, Mutex, MutexGuard};

/// An epoch and a session within it, compared in that order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ticket {
    pub epoch: u64,
    pub session: u64,
}

/// Why a write or a raise was not let in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    /// The gate holds a higher ticket.
    Fenced(Ticket),
    /// A write or flush failed on this copy; it is not used again.
    Failed,
    /// The new epoch could not be made durable, so the copy is failed too.
    Persist(String),
}

#[derive(Debug)]
struct Inner {
    ticket: Ticket,
    in_hand: usize,
    raising: bool,
    failed: bool,
}

/// One copy's gate.
#[derive(Debug)]
pub struct Gate {
    inner: Mutex<Inner>,
    changed: Condvar,
}

/// A write in hand. The gate counts it until it is dropped.
#[derive(Debug)]
pub struct Pass<'a> {
    gate: &'a Gate,
}

impl Drop for Pass<'_> {
    fn drop(&mut self) {
        let mut inner = self.gate.lock();
        inner.in_hand = inner.in_hand.saturating_sub(1);
        self.gate.changed.notify_all();
    }
}

impl Gate {
    /// A gate at the epoch the state file holds, before any session.
    pub fn new(epoch: u64) -> Gate {
        Gate {
            inner: Mutex::new(Inner {
                ticket: Ticket { epoch, session: 0 },
                in_hand: 0,
                raising: false,
                failed: false,
            }),
            changed: Condvar::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        // A panic while holding the lock leaves counts that are still right:
        // every change under it is a single assignment.
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn wait<'g>(&self, guard: MutexGuard<'g, Inner>) -> MutexGuard<'g, Inner> {
        self.changed
            .wait(guard)
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The gate's ticket now.
    pub fn ticket(&self) -> Ticket {
        self.lock().ticket
    }

    /// Lets a write or flush at `ticket` in, until the pass is dropped.
    pub fn enter(&self, ticket: Ticket) -> Result<Pass<'_>, Refused> {
        let mut inner = self.lock();
        loop {
            if inner.failed {
                return Err(Refused::Failed);
            }
            if ticket != inner.ticket {
                return Err(Refused::Fenced(inner.ticket));
            }
            if !inner.raising {
                break;
            }
            // The ticket is the new one, still being made durable.
            inner = self.wait(inner);
        }
        inner.in_hand = inner.in_hand.saturating_add(1);
        Ok(Pass { gate: self })
    }

    /// Moves the gate to `ticket`. A higher epoch is passed to `persist`,
    /// which must have it durable when it returns; a session within the same
    /// epoch needs nothing written. The same ticket again changes nothing.
    pub fn raise(
        &self,
        ticket: Ticket,
        persist: impl FnOnce(u64) -> std::io::Result<()>,
    ) -> Result<(), Refused> {
        self.raise_to(ticket, persist, false)
    }

    /// Opens a new session at `ticket`, which must be higher than the
    /// gate's: a hello at the gate's own ticket would let two sessions run
    /// at once (V4).
    pub fn open_session(
        &self,
        ticket: Ticket,
        persist: impl FnOnce(u64) -> std::io::Result<()>,
    ) -> Result<(), Refused> {
        self.raise_to(ticket, persist, true)
    }

    fn raise_to(
        &self,
        ticket: Ticket,
        persist: impl FnOnce(u64) -> std::io::Result<()>,
        strictly: bool,
    ) -> Result<(), Refused> {
        let mut inner = self.lock();
        while inner.raising {
            inner = self.wait(inner);
        }
        if inner.failed {
            return Err(Refused::Failed);
        }
        if ticket < inner.ticket || (strictly && ticket == inner.ticket) {
            return Err(Refused::Fenced(inner.ticket));
        }
        if ticket == inner.ticket {
            return Ok(());
        }
        let new_epoch = ticket.epoch > inner.ticket.epoch;
        // From here every write at the old ticket is refused.
        inner.ticket = ticket;
        inner.raising = true;
        while inner.in_hand > 0 {
            inner = self.wait(inner);
        }
        drop(inner);
        let persisted = if new_epoch {
            persist(ticket.epoch)
        } else {
            Ok(())
        };
        let mut inner = self.lock();
        inner.raising = false;
        let result = match persisted {
            // A write in hand may have failed the copy while this waited.
            Ok(()) if inner.failed => Err(Refused::Failed),
            Ok(()) => Ok(()),
            Err(e) => {
                inner.failed = true;
                Err(Refused::Persist(e.to_string()))
            }
        };
        self.changed.notify_all();
        result
    }

    /// A write or flush failed on the copy: nothing enters again (V11).
    pub fn fail(&self) {
        self.lock().failed = true;
        self.changed.notify_all();
    }

    pub fn failed(&self) -> bool {
        self.lock().failed
    }
}

#[cfg(test)]
mod tests;
