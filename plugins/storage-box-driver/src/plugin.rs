//! The service as a plugin of felixd-driver's reconcile loop: one loop for
//! each volume on the machine's list, which holds the volume's claim, takes
//! one step a round and reports the volume.
//!
//! | The entry | The volume | Step |
//! |---|---|---|
//! | wants it | never acted on | `make` |
//! | wants it | acted on, not looked for since the service started | `look` |
//! | wants it longer | there | `grow` |
//! | is to delete it | not open here | `delete` |
//!
//! The claim is what lets one machine at a time have a volume. It is let go
//! of, once the volume is off this machine's list, only when no disk of it is
//! open here. vm-placement gives it to another machine only once this one has
//! said, under an entry that names no VM, that the disk isn't open: its `start`
//! in the report is that entry's. After that nothing here can open it.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
use felixd_driver::actions::{ActionKey, Intent, Verdict};
use felixd_driver::claim::State;
use felixd_driver::desired::Desired;
use felixd_driver::reconcile::{Next, Plugin};
use nl_driver_host::Reasons;
use nl_storage_box::Fail;
use serde_json::json;

use crate::book::{Book, Found, Known};
use crate::boxes::Boxes;
use crate::disks::Disks;
use crate::wire;

pub struct BoxPlugin<B> {
    pub disks: Arc<Disks<B>>,
    pub book: Arc<Book>,
    pub boxes: Arc<B>,
    pub host: String,
    pub reasons: Reasons,
}

/// What the service sees of a volume here.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Seen {
    pub volume: String,
    pub known: Known,
    pub open: bool,
    /// What its disk waits for.
    pub waits: Option<String>,
}

fn volume(resource: &str) -> Result<&str> {
    wire::volume_of(resource).with_context(|| format!("{resource} is not a volume's"))
}

/// What to do next. Pure.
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
    if !placed {
        return if seen.open { Next::Wait } else { Next::Release };
    }
    let Some(Desired::Set { value, .. }) = desired else {
        return Next::Wait;
    };
    let step = |s: &str| Next::Step(s.to_owned());
    let Ok(wanted) = wire::wanted(&seen.volume, value) else {
        return Next::Wait;
    };
    if wanted.host != host {
        return Next::Wait;
    }
    if wanted.deleting {
        return match seen.known.found {
            Found::Gone => Next::Settled,
            _ if seen.open => Next::Wait,
            _ => step("delete"),
        };
    }
    match seen.known.found {
        Found::Unknown if acted_on == 0 => step("make"),
        Found::Unknown => step("look"),
        Found::There(length) if length < wanted.length => step("grow"),
        Found::There(_) => Next::Settled,
        // Never an empty disk in place of one that had data. A person decides.
        Found::Lost | Found::Gone => Next::Wait,
    }
}

pub fn status(seen: &Seen, host: &str) -> serde_json::Value {
    let (state, length) = match seen.known.found {
        Found::Unknown => ("absent", None),
        Found::There(length) => ("present", Some(length)),
        Found::Lost => ("lost", None),
        Found::Gone => ("deleted", None),
    };
    let mut status = json!({"state": state, "open": seen.open, "hosts": [host]});
    if let Some(map) = status.as_object_mut() {
        if let Some(length) = length {
            map.insert("length".to_owned(), length.into());
        }
        if let Some(wanted) = &seen.known.wanted {
            map.insert("start".to_owned(), wanted.start.into());
        }
        if let Some(waits) = &seen.waits {
            map.insert("waits".to_owned(), waits.as_str().into());
        }
    }
    status
}

impl<B: Boxes> BoxPlugin<B> {
    /// Takes `step`: what the box has now, or why not.
    async fn take(&self, volume: &str, step: &str, value: &[u8]) -> Result<Result<Found, Fail>> {
        let wanted = wire::wanted(volume, value)?;
        let boxes = self.boxes.clone();
        let step = step.to_owned();
        let volume = volume.to_owned();
        tokio::task::spawn_blocking(move || {
            Ok(match step.as_str() {
                "make" => boxes.make(&wanted.at, wanted.length).map(Found::There),
                "look" => (boxes.find(&wanted.at)).map(|f| f.map_or(Found::Lost, Found::There)),
                "grow" => (boxes.lengthen(&wanted.at, wanted.length)).map(Found::There),
                "delete" => boxes.delete(&wanted.at).map(|()| Found::Gone),
                other => bail!("{volume}: no step {other}"),
            })
        })
        .await
        .map_err(|e| anyhow!("a step on a box: {e}"))?
    }
}

impl<B: Boxes> Plugin for BoxPlugin<B> {
    type Seen = Seen;

    async fn see(&self, resource: &str) -> Result<Seen> {
        let volume = volume(resource)?;
        // The entry first, and what is open after: a disk that isn't open now
        // can't be opened any more for a start before the entry's.
        let known = self.book.of(volume);
        let (open, waits) = self.disks.open_here(volume);
        Ok(Seen {
            volume: volume.to_owned(),
            known,
            open,
            waits,
        })
    }

    fn status(&self, seen: &Seen) -> serde_json::Value {
        self.reasons.with(&seen.volume, status(seen, &self.host))
    }

    fn next(
        &self,
        _resource: &str,
        desired: Option<&Desired>,
        seen: &Seen,
        claim: &State,
        acted_on: u64,
        placed: bool,
    ) -> Next {
        let next = decide(&self.host, desired, seen, claim, acted_on, placed);
        // The VM driver's requests are held against this round's read.
        let wanted = match desired {
            Some(Desired::Set { value, .. }) => wire::wanted(&seen.volume, value).ok(),
            _ => None,
        };
        let new = wanted != seen.known.wanted;
        let displaced =
            *claim != State::Held || wanted.as_ref().is_some_and(|w| w.host != self.host);
        if displaced {
            self.disks.drop_now(&seen.volume);
        }
        self.book.change(&seen.volume, |known| {
            known.held = *claim == State::Held && placed;
            known.wanted = wanted;
        });
        // A disk may have been asked for since this round looked. Its opening is
        // written down before the book is read, and the book was changed just
        // now, so one of the two sees the other.
        let lets_go = next == Next::Release || next == Next::Step("delete".to_owned());
        if lets_go && self.disks.open_here(&seen.volume).0 {
            return Next::Wait;
        }
        // What was seen is from before this entry. The report that vm-placement
        // waits for is the next round's.
        if new && matches!(next, Next::Settled | Next::Wait) {
            return Next::WaitFor(Duration::ZERO);
        }
        if matches!(next, Next::Settled | Next::Release) {
            self.reasons.clear(&seen.volume);
        }
        if next == Next::Release {
            self.book.forget(&seen.volume);
        }
        next
    }

    /// A deleted file is gone, so the loop reads the entry again first.
    fn destructive(&self, step: &str) -> bool {
        step == "delete"
    }

    async fn act(
        &self,
        resource: &str,
        step: &str,
        desired: Option<&Desired>,
        version: u64,
        _epoch: u64,
        _key: &ActionKey,
    ) -> Result<Verdict> {
        let volume = volume(resource)?;
        let value = match desired {
            Some(Desired::Set { version: v, value }) if *v == version => value,
            _ => bail!("{volume}: {step} with no entry at version {version}"),
        };
        let (how, why) = match self.take(volume, step, value).await {
            Ok(Ok(found)) => {
                self.book.change(volume, |known| known.found = found);
                (Ok(Verdict::Done), None)
            }
            Ok(Err(fail)) => (Ok(Verdict::Failed), Some(fail.to_string())),
            Err(e) => (Err(e), None),
        };
        self.reasons.took(volume, step, &how, || why);
        how
    }

    /// Every step can be taken again, and what it did is found on the box by
    /// the next `look`, so one that was under way counts as not done.
    async fn probe(&self, intent: &Intent, _key: &ActionKey) -> Result<Verdict> {
        volume(&intent.resource)?;
        Ok(Verdict::Failed)
    }
}

#[cfg(test)]
mod tests;
