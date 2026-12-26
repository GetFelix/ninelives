//! The answer to one request.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use anyhow::{Result, anyhow};
use nl_vm_backup::links::{Facts, State};
use nl_vm_images::links::{Answer, What, reply, seal};
use ring::rand::SystemRandom;
use tokio::time::{Instant, sleep};

use crate::ask::Ask;
use crate::keys::Now;
use crate::records::{Records, find};

/// How long a person's request waits for the records to show what they did just
/// before: `images` acts on the decision before this one, and its view follows.
const PATIENCE: Duration = Duration::from_secs(5);
const LOOK: Duration = Duration::from_millis(250);

/// How many requests of one person wait at a time. One more is answered by the
/// records as they are, so nobody takes all the room there is.
const WAITING: usize = 4;

/// What signs and seals.
pub struct Links {
    pub signer: Now,
    pub random: SystemRandom,
    /// The time, in Unix seconds.
    pub now: fn() -> i64,
    /// Whose requests wait, and how many of each.
    pub waiting: Waiting,
}

#[derive(Default)]
pub struct Waiting(Mutex<BTreeMap<String, usize>>);

/// A request that waits, until it is dropped.
struct Place<'a> {
    waiting: &'a Waiting,
    principal: &'a str,
}

impl Waiting {
    fn all(&self) -> MutexGuard<'_, BTreeMap<String, usize>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn place<'a>(&'a self, principal: &'a str) -> Option<Place<'a>> {
        let mut all = self.all();
        let n = all.get(principal).copied().unwrap_or(0);
        let more = n.checked_add(1).filter(|n| *n <= WAITING)?;
        all.insert(principal.to_owned(), more);
        Some(Place {
            waiting: self,
            principal,
        })
    }
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        let mut all = self.waiting.all();
        match all.get_mut(self.principal) {
            Some(n) if *n > 1 => *n = n.saturating_sub(1),
            _ => drop(all.remove(self.principal)),
        }
    }
}

impl Links {
    /// The record for the answers' stream. An error is of the records, and
    /// nobody is told: who asked asks again.
    pub async fn answer(&self, records: &impl Records, ask: &Ask) -> Result<Vec<u8>> {
        let until = Instant::now()
            .checked_add(PATIENCE)
            .unwrap_or_else(Instant::now);
        let mut place = None;
        let answer = loop {
            let answer = self.once(records, ask).await?;
            // A machine asks again by itself, for an image that is there.
            let soon = matches!(&answer, Answer::Refused(why) if why == "state" || why == "record");
            if !soon || ask.who.machine || Instant::now() >= until {
                break answer;
            }
            if place.is_none() {
                place = self.waiting.place(&ask.who.principal);
            }
            if place.is_none() {
                break answer;
            }
            sleep(LOOK).await;
        };
        let sealed = seal(&self.random, &ask.request, &answer).map_err(|why| anyhow!("{why}"))?;
        Ok(reply(&ask.request.request, &sealed))
    }

    async fn once(&self, records: &impl Records, ask: &Ask) -> Result<Answer> {
        let mut found = find(records, &ask.request).await?;
        // One that was given up is no reason not to begin again.
        if ask.request.what == What::Create && found.state == Some(State::Refused) {
            found = Default::default();
        }
        let facts = Facts {
            entry: found.entry.as_ref(),
            state: found.state.as_ref(),
        };
        let now = (self.now)();
        // Nobody is told, as they ask again and the next key may be there then.
        let signer = self.signer.borrow().clone();
        let signer = signer.ok_or_else(|| anyhow!("the keys were ended"))?;
        let answer = signer.answer(&ask.request, &ask.who, facts, now, &self.random);
        Ok(answer)
    }
}
