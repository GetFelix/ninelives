//! What each person's VMs and volumes take, and the quotas that an operator set
//! on it (volumes-and-networks.md, "Who may do what").
//!
//! It is counted here and not in admission, since only this controller knows
//! what there is: admission doesn't see that a create found no room, or that a
//! volume was in use and stayed.

use nl_quota::{Quota, Used, What};

use super::{
    Answer, Cause, Of, Outcome, Output, Placement, Refusal, Resolved, Step, Vm, VmAsk, Vol,
};

/// What this controller counts of [`What::ALL`].
pub const COUNTED: [What; 5] = [
    What::Vms,
    What::Vcpus,
    What::MemoryMib,
    What::Volumes,
    What::VolumesGib,
];

/// A VM, its volumes aside.
pub(super) fn vm(ask: &VmAsk) -> Used {
    let base = ask.base();
    Used {
        vms: 1,
        vcpus: base.vcpus.into(),
        memory_mib: base.memory_mib,
        ..Used::default()
    }
}

/// A volume of `bytes`.
pub(super) fn volume(bytes: u64) -> Used {
    Used {
        volumes: 1,
        volumes_gib: bytes.div_ceil(1 << 30),
        ..Used::default()
    }
}

/// The volumes that are made for `disks`.
pub(super) fn made(disks: &[Resolved]) -> Used {
    let new = disks.iter().filter_map(|d| match d {
        Resolved::New { bytes, .. } => Some(volume(*bytes)),
        Resolved::Existing(_) | Resolved::Image { .. } => None,
    });
    new.fold(Used::default(), |all, one| all.plus(&one))
}

impl Vm {
    pub(super) fn used(&self) -> Used {
        vm(&self.ask)
    }
}

impl Vol {
    /// A clone that was made for a try takes nothing until it is kept: no room is
    /// promised to it.
    pub(super) fn used(&self) -> Used {
        match self.rare.of_try {
            Some(_) => Used::default(),
            None => self.used_at(self.bytes),
        }
    }

    /// What it would take if it were `bytes` long. Each of its snapshots takes its
    /// whole length too, and one of two copies takes its own twice.
    pub(super) fn used_at(&self, bytes: u64) -> Used {
        let first = match self.rare.two {
            Some(_) => volume(bytes).plus(&room(bytes)),
            None => volume(bytes),
        };
        let snaps = self.rare.past.snaps.iter();
        snaps.fold(first, |all, s| all.plus(&room(s.bytes)))
    }
}

/// `bytes` more of a volume.
pub(super) fn room(bytes: u64) -> Used {
    Used {
        volumes: 0,
        ..volume(bytes)
    }
}

impl Placement {
    /// An accepted request about quotas, of the type `kind` and about `key`. None
    /// if it is about something else.
    pub fn quota(
        &mut self,
        cause: Cause,
        kind: &str,
        key: &str,
        body: &serde_json::Value,
    ) -> Option<Vec<Output>> {
        let (outcome, now) = match self.quotas.take(kind, key, body)? {
            Ok(quota) => {
                let outcome = match quota {
                    Some(_) => Outcome::Changed,
                    None => Outcome::Deleted,
                };
                let key = key.to_owned();
                (outcome, Some(Output::Quota { key, quota }))
            }
            // Admission reads the body the same way, so this is for one that didn't.
            Err(why) => {
                let why = Refusal::Quota(why.to_string());
                (Outcome::Refused(why), None)
            }
        };
        let answer = Output::Answer(Answer {
            cause,
            of: Of::Quota,
            name: key.to_owned(),
            outcome,
            passed: Vec::new(),
        });
        Some(now.into_iter().chain([answer]).collect())
    }

    /// Refuses unless `person` may turn `was`, a part of what they have, into
    /// `now`.
    pub(super) fn within(&self, person: &str, was: &Used, now: &Used) -> Result<(), Refusal> {
        let used = self.used.get(person).copied().unwrap_or_default();
        let quota: Quota = self.quotas.of(person);
        quota.allows(&used, was, now).map_err(Refusal::OverQuota)
    }

    /// Counts what `person` has as `now` in place of `was`.
    pub(super) fn count(&mut self, step: &mut Step, person: &str, was: &Used, now: &Used) {
        if was == now {
            return;
        }
        let had = self.used.get(person).copied().unwrap_or_default();
        step.used.entry(person.to_owned()).or_insert(had);
        let has = had.plus(now).minus(was);
        if has.is_none() {
            self.used.remove(person);
        } else {
            self.used.insert(person.to_owned(), has);
        }
    }

    /// Writes what each person has whose VMs or volumes the step changed.
    pub(super) fn tell_used(&self, step: &mut Step) {
        for (person, had) in std::mem::take(&mut step.used) {
            let has = self.used.get(&person).copied();
            if has.unwrap_or_default() != had {
                step.out.push(Output::Used { person, used: has });
            }
        }
    }
}
