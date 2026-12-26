//! The service's plugin for felixd-driver's reconcile loop: one loop per
//! volume of two copies listed for this machine, which keeps this machine's
//! copy as the volume's record has it (storage-replicated.md).
//!
//! | The record | This machine's copy | Step |
//! |---|---|---|
//! | deleted | there | `delete` |
//! | places a copy here | none | `make`: the file under a new id, then `made` |
//! | places a copy here | not one of the record's copies | `made`, once for each version of the entry |
//! | names it | not kept by this process yet | `keep`: opened at the record's length |
//! | names it, but its write or flush failed and it no longer counts | | `delete`, then it is made again under a new id (V11) |
//! | doesn't place a copy here and doesn't name it | there | `delete` |
//!
//! A copy the record still counts is never deleted. The answers are read
//! from the record itself: an accepted `made` puts the copy in it.

use std::future::Future;
use std::net::SocketAddr;

use anyhow::{Context as _, Result, anyhow};
use felixd_driver::actions::{ActionKey, Intent, Verdict};
use felixd_driver::claim::State;
use felixd_driver::desired::Desired;
use felixd_driver::reconcile::{Next, Plugin};
use nl_volume_copies::{Ask, Record};
use serde_json::json;

use crate::wire;

/// This machine's copies: the store, or a stand-in in tests.
pub trait Copies: Send + Sync {
    /// The id of this machine's copy of `volume`, from its state file.
    fn copy_id(&self, volume: &str) -> Result<Option<String>>;
    /// Whether this process keeps the copy open for sessions.
    fn kept(&self, volume: &str) -> bool;
    /// Whether a write or flush ever failed on it (V11).
    fn failed(&self, volume: &str) -> bool;
    /// Makes the copy, and returns its new id.
    fn make(&self, volume: &str, length: u64) -> Result<String>;
    /// Keeps the copy found on disk, at the record's length.
    fn adopt(&self, volume: &str, length: u64) -> Result<()>;
    fn delete(&self, volume: &str) -> Result<()>;
    /// The bytes that copies may take on this machine.
    fn room(&self) -> Result<u64>;
}

/// Where the service's requests go: its events, on the plugin's stream.
pub trait Asks: Send + Sync {
    fn ask(&self, volume: &str, ask: &Ask, epoch: u64) -> impl Future<Output = Result<()>> + Send;
}

/// What the service sees of a volume here.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Seen {
    pub copy: Option<String>,
    pub kept: bool,
    pub failed: bool,
}

/// Where the other machines reach this machine's keeper.
#[derive(Clone, Debug)]
pub enum Peer {
    /// Nowhere: no copy here can be kept for another machine.
    None,
    At(SocketAddr),
    /// At the address by which it reaches the brokers now, on this port.
    Own(nl_driver_host::felix::Felix, u16),
}

impl Peer {
    pub async fn now(&self) -> Result<Option<SocketAddr>> {
        Ok(match self {
            Peer::None => None,
            Peer::At(address) => Some(*address),
            Peer::Own(felix, port) => Some((felix.own_address().await?, *port).into()),
        })
    }
}

pub struct CopiesPlugin<C, A> {
    pub copies: C,
    pub asks: A,
    pub host: String,
    pub labels: Vec<String>,
    /// Where the other machines reach this machine's keeper.
    pub peer: Peer,
    /// Each volume's holder as its record says, for the keeper.
    pub book: std::sync::Arc<crate::book::Book>,
}

impl<C: Copies, A: Asks> CopiesPlugin<C, A> {
    async fn take(
        &self,
        volume: &str,
        step: &str,
        desired: Option<&Desired>,
        epoch: u64,
    ) -> Result<()> {
        let record = || match desired {
            Some(Desired::Set { value, .. }) => wire::record(value),
            _ => Err(anyhow!("{volume}: no record to act on")),
        };
        match step {
            "make" => {
                // One made before a crash, whose `made` may not have gone.
                let copy = match self.copies.copy_id(volume)? {
                    Some(copy) => copy,
                    None => self.copies.make(volume, record()?.length)?,
                };
                self.asks.ask(volume, &Ask::Made { copy }, epoch).await
            }
            "made" => {
                let copy = self.copies.copy_id(volume)?;
                let copy = copy.with_context(|| format!("{volume}: no copy here"))?;
                self.asks.ask(volume, &Ask::Made { copy }, epoch).await
            }
            "keep" => self.copies.adopt(volume, record()?.length),
            "delete" => self.copies.delete(volume),
            other => Err(anyhow!("no step {other}")),
        }
    }
}

/// The step for a volume, from its entry and what is here.
pub fn decide(
    host: &str,
    desired: Option<&Desired>,
    seen: &Seen,
    claim: &State,
    acted_on: u64,
    placed: bool,
) -> Next {
    if *claim != State::Held {
        return Next::Wait;
    }
    let done = if placed { Next::Settled } else { Next::Release };
    let (version, record) = match desired {
        None => return Next::Wait,
        Some(Desired::Deleted { .. }) => {
            return match seen.copy {
                Some(_) => Next::Step("delete".to_owned()),
                None => done,
            };
        }
        Some(Desired::Set { version, value }) => match wire::record(value) {
            Ok(record) => (*version, record),
            // volume-copies wrote it; a later build may read it.
            Err(_) => return Next::Wait,
        },
    };
    let here = placed && record.placed.contains(host);
    let Some(copy) = &seen.copy else {
        return if here {
            Next::Step("make".to_owned())
        } else {
            done
        };
    };
    if counts(&record, copy, host) {
        if seen.failed && !record.current.contains(copy) {
            return Next::Step("delete".to_owned());
        }
        if !seen.kept {
            return Next::Step("keep".to_owned());
        }
        return done;
    }
    if here && !seen.failed {
        // Its `made` went for this version already: the record's next
        // version says whether it was taken.
        return if version > acted_on {
            Next::Step("made".to_owned())
        } else {
            Next::Wait
        };
    }
    Next::Step("delete".to_owned())
}

/// Whether the record names `copy` as this machine's.
fn counts(record: &Record, copy: &str, host: &str) -> bool {
    record.copies.get(copy).map(String::as_str) == Some(host)
}

impl<C: Copies, A: Asks> Plugin for CopiesPlugin<C, A> {
    type Seen = Seen;

    async fn see(&self, resource: &str) -> Result<Seen> {
        let volume = wire::volume(resource)?;
        Ok(Seen {
            copy: self.copies.copy_id(volume)?,
            kept: self.copies.kept(volume),
            failed: self.copies.failed(volume),
        })
    }

    fn status(&self, seen: &Seen) -> serde_json::Value {
        json!({"copy": seen.copy, "failed": seen.failed})
    }

    fn next(
        &self,
        resource: &str,
        desired: Option<&Desired>,
        seen: &Seen,
        claim: &State,
        acted_on: u64,
        placed: bool,
    ) -> Next {
        // The keeper takes a session only from the holder this read names.
        if let Ok(volume) = wire::volume(resource) {
            match desired {
                Some(Desired::Set { value, .. }) => {
                    if let Ok(read) = wire::entry(value) {
                        self.book.read(volume, Some(read));
                    }
                }
                Some(Desired::Deleted { .. }) => self.book.read(volume, None),
                None => {}
            }
        }
        decide(&self.host, desired, seen, claim, acted_on, placed)
    }

    /// A deleted copy is gone, so the loop reads the record again first.
    fn destructive(&self, step: &str) -> bool {
        step == "delete"
    }

    async fn act(
        &self,
        resource: &str,
        step: &str,
        desired: Option<&Desired>,
        _version: u64,
        epoch: u64,
        _key: &ActionKey,
    ) -> Result<Verdict> {
        let volume = wire::volume(resource)?;
        self.take(volume, step, desired, epoch).await?;
        Ok(Verdict::Done)
    }

    /// Each step is told by what is on disk: a copy made, or gone. A request
    /// that may not have gone is sent again by the next round, which finds
    /// the copy not in the record.
    async fn probe(&self, intent: &Intent, _key: &ActionKey) -> Result<Verdict> {
        let volume = wire::volume(&intent.resource)?;
        let there = self.copies.copy_id(volume)?.is_some();
        Ok(match intent.step.as_str() {
            "make" if there => Verdict::Done,
            "delete" if !there => Verdict::Done,
            "make" | "delete" => Verdict::Failed,
            _ => Verdict::Done,
        })
    }
}

#[cfg(test)]
mod tests;
