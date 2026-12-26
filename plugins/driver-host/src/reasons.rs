//! Why a machine doesn't do what is asked of it, for the status that the
//! controller reads: the action log has only that a step failed.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use anyhow::Result;
use felixd_driver::actions::Verdict;

/// The longest reason, in characters.
const MAX: usize = 200;

/// For each resource the step that was refused last, and why, until that step
/// is taken or nothing is left to do.
#[derive(Debug, Default)]
pub struct Reasons(Mutex<BTreeMap<String, (String, String)>>);

impl Reasons {
    fn all(&self) -> MutexGuard<'_, BTreeMap<String, (String, String)>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `step` on `resource` went as `how` says. `why` is asked for a refusal
    /// alone, and one that has no reason leaves the last there was.
    pub fn took(
        &self,
        resource: &str,
        step: &str,
        how: &Result<Verdict>,
        why: impl FnOnce() -> Option<String>,
    ) {
        let why = match how {
            Ok(Verdict::Done) => {
                let mut all = self.all();
                if all.get(resource).is_some_and(|(of, _)| of == step) {
                    all.remove(resource);
                }
                return;
            }
            Ok(Verdict::Failed) => why(),
            Ok(Verdict::Unknown) => None,
            Err(e) => Some(format!("{e:#}")),
        };
        if let Some(why) = why {
            self.say(resource, step, &why);
        }
    }

    /// `step` isn't taken on `resource`, for the reason `why`. True if that is
    /// news.
    pub fn say(&self, resource: &str, step: &str, why: &str) -> bool {
        let line = |c: char| if c.is_control() { ' ' } else { c };
        let why: String = why.chars().map(line).take(MAX).collect();
        let now = (step.to_owned(), why);
        self.all().insert(resource.to_owned(), now.clone()) != Some(now)
    }

    /// Nothing is left to do for `resource`.
    pub fn clear(&self, resource: &str) {
        self.all().remove(resource);
    }

    /// `status`, a map, with why `resource` waits, if it does.
    pub fn with(&self, resource: &str, mut status: serde_json::Value) -> serde_json::Value {
        if let (Some((_, why)), Some(status)) = (self.all().get(resource), status.as_object_mut()) {
            status.insert("why".to_owned(), why.as_str().into());
        }
        status
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl Reasons {
        fn of(&self, resource: &str) -> Option<String> {
            let status = self.with(resource, serde_json::json!({"state": "stopped"}));
            assert_eq!(status["state"], "stopped");
            status.get("why")?.as_str().map(str::to_owned)
        }
    }

    #[test]
    fn a_reason_stays_until_its_step_is_taken() {
        let reasons = Reasons::default();
        let none = || panic!("not asked");
        let failed = Ok(Verdict::Failed);
        reasons.took("a", "start", &failed, || Some("no\nroom".to_owned()));
        assert_eq!(reasons.of("a").as_deref(), Some("no room"));
        // Opening the disks again is no start.
        reasons.took("a", "open-disks", &Ok(Verdict::Done), none);
        reasons.took("a", "start", &failed, || None);
        reasons.took("a", "start", &Ok(Verdict::Unknown), none);
        assert_eq!(reasons.of("a").as_deref(), Some("no room"));
        reasons.took("a", "start", &Err(anyhow::anyhow!("x".repeat(900))), none);
        assert_eq!(reasons.of("a").unwrap().len(), MAX);
        reasons.took("a", "start", &Ok(Verdict::Done), none);
        assert_eq!(reasons.of("a"), None);
        assert!(reasons.say("b", "start", "why"));
        assert!(!reasons.say("b", "start", "why"));
        reasons.clear("b");
        assert_eq!(reasons.of("b"), None);
    }
}
