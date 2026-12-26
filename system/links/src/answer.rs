//! The answer to one request.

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

/// What signs and seals.
pub struct Links {
    pub signer: Now,
    pub random: SystemRandom,
    /// The time, in Unix seconds.
    pub now: fn() -> i64,
}

impl Links {
    /// The record for the answers' stream. An error is of the records, and
    /// nobody is told: who asked asks again.
    pub async fn answer(&self, records: &impl Records, ask: &Ask) -> Result<Vec<u8>> {
        let until = Instant::now()
            .checked_add(PATIENCE)
            .unwrap_or_else(Instant::now);
        let answer = loop {
            let answer = self.once(records, ask).await?;
            // A machine asks again by itself, for an image that is there.
            let soon = matches!(&answer, Answer::Refused(why) if why == "state" || why == "record");
            if !soon || ask.who.machine || Instant::now() >= until {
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
