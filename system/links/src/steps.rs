//! The answer to what a backup's step asks (vm-backup.md, "Keys and
//! credentials"). A machine says which step it asks for, and nothing that it
//! says is believed: the log has the step, the machine it is on and until when,
//! and the broker has who published the ask.

use anyhow::{Result, anyhow};
use nl_vm_backup::asks::{For, Of};
use nl_vm_backup::links::ask::Asked;
use nl_vm_backup::links::steps::Step;
use nl_vm_backup::workload::{self, principal};
use nl_vm_images::links::{Answer, reply, seal_to};

use crate::answer::Links;

/// What the controllers want of the machines, by their views `desired`.
pub trait Desired: Sync {
    /// `None` when there is none, or it was deleted.
    fn desired(
        &self,
        workload: &str,
        key: &str,
    ) -> impl Future<Output = Result<Option<Vec<u8>>>> + Send;
}

/// The controller of the steps.
const STEPS: &str = "vm-backup";
/// The controller of the volumes, and the key of one's entry before its id.
const VOLUMES: &str = "vm-placement";
const VOLUME: &str = "storage-local.volume.";

/// An ask, and who published it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepAsk {
    pub whose: For,
    pub asked: Asked,
    pub publisher: String,
}

impl StepAsk {
    /// `None` for a record that is none, or that nobody knows the publisher of.
    pub fn read(record: &[u8], publisher: Option<&str>) -> Option<StepAsk> {
        let (whose, asked) = For::read(record)?;
        Some(StepAsk {
            whose,
            asked: Asked::decode(asked).ok()?,
            publisher: publisher?.to_owned(),
        })
    }
}

/// A volume that is to be made from a backup: its machine, and the backup.
fn restore(entry: &[u8]) -> Option<(String, Step)> {
    let entry: serde_json::Value = serde_json::from_slice(entry).ok()?;
    let backup = entry.get("backup")?;
    let text = |of: &serde_json::Value, name: &str| of.get(name)?.as_str().map(str::to_owned);
    let step = Step::Restore {
        vm: text(backup, "vm")?,
        backup: text(backup, "id")?,
    };
    Some((text(&entry, "host")?, step))
}

impl Links {
    /// The record for the answers' stream. A refusal is one word: `machine` (it
    /// wasn't published by the service of the machine that it names), `step`
    /// (nothing on the log has this machine do this now, or it needs no such
    /// link), or one of [`nl_vm_backup::links::Signer::answer_step`]'s.
    pub async fn answer_step(
        &self,
        desired: &impl Desired,
        issuer: &str,
        ask: &StepAsk,
    ) -> Result<Vec<u8>> {
        let answer = self.of_step(desired, issuer, ask).await?;
        let Asked { id, key, .. } = &ask.asked;
        let sealed = seal_to(&self.random, id, key, &answer).map_err(|why| anyhow!("{why}"))?;
        Ok(reply(id, &sealed))
    }

    async fn of_step(&self, desired: &impl Desired, issuer: &str, ask: &StepAsk) -> Result<Answer> {
        let refused = |why: &str| Ok(Answer::Refused(why.to_owned()));
        let For {
            host,
            incarnation,
            of,
        } = &ask.whose;
        if principal(issuer, host, incarnation).as_ref() != Some(&ask.publisher) {
            return refused("machine");
        }
        let now = (self.now)();
        let step = match of {
            Of::Step(step) => {
                let entry = desired.desired(STEPS, &workload::step_key(step)).await?;
                entry
                    .and_then(|entry| workload::going(&entry))
                    .filter(|going| now < going.until_s)
                    .map(|going| (going.host, Step::Asked(going.what)))
            }
            Of::Volume(volume) => {
                let key = format!("{VOLUME}{volume}");
                let entry = desired.desired(VOLUMES, &key).await?;
                entry.and_then(|entry| restore(&entry))
            }
        };
        let Some((_, step)) = step.filter(|(on, _)| on == host) else {
            return refused("step");
        };
        let signer = self.signer.borrow().clone();
        let signer = signer.ok_or_else(|| anyhow!("the keys were ended"))?;
        Ok(signer.answer_step(&step, &ask.asked.wants, now))
    }
}
