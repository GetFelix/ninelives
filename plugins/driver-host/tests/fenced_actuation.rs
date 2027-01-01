//! Fault tests for the actuation contract (docs/decisions/0013-actuation-contract.md,
//! docs/decisions/0039-actuation-and-signed-responses.md, #261):
//!
//! - A lease holder frozen between writing `start` and calling `perform` on an
//!   **unfenced** target causes a double action when it wakes after failover.
//! - With atomic target-side epoch fencing (`FenceAtClaim` + `PassToken`), the
//!   failover holder raises the target fence before recording `unknown`, so the
//!   frozen holder's late `perform` is rejected (`StaleEpoch`) with **0** double
//!   actions.
//! - When a holder completes `perform` before failover and freezes before
//!   writing `ok`, the failover holder truthfully records `unknown`, and a
//!   reissue carrying the same workload-chosen idempotency key deduplicates on
//!   the target without executing a second side effect (`DedupeKey`).
//! - Requests arriving past their deadline return `PastDeadline` (`Outcome::Timeout`)
//!   without mutating the target.
//! - `nl_driver_host::resource_task` drains a resource immediately without
//!   re-claiming when its target reports `OnHost { here: true, fenced: true }`.

#![deny(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::arithmetic_side_effects
)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::Result;
use felixd_core::lease::Lease;
use felixd_driver::actions::{ActionKey, Intent, Verdict};
use felixd_driver::claim::State;
use felixd_driver::desired::Desired;
use felixd_driver::reconcile::{Next, Plugin};
use nl_driver_host::{Has, HostPlugin, OnHost, Resources, resource_task};
use tokio::sync::{Mutex, Notify, watch};

/// Terminal outcome recorded on `wl.<id>.resp` for one effect attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Ok,
    Unknown,
    Fenced,
    Timeout,
}

/// One record on the epoch-fenced response stream `wl.<id>.resp`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ResponseRecord {
    Claim {
        epoch: u64,
    },
    Start {
        attempt: u64,
        epoch: u64,
    },
    Answer {
        attempt: u64,
        epoch: u64,
        outcome: Outcome,
    },
}

/// An append-only response stream enforcing felixd's log-side epoch fence:
/// an append at `epoch` lands only if no record from a strictly higher epoch
/// is already on the stream.
#[derive(Default)]
struct ResponseStream {
    records: Mutex<Vec<ResponseRecord>>,
}

impl ResponseStream {
    async fn append_fenced(&self, epoch: u64, record: ResponseRecord) -> bool {
        let mut guard = self.records.lock().await;
        let max_seen = guard
            .iter()
            .map(|r| match r {
                ResponseRecord::Claim { epoch }
                | ResponseRecord::Start { epoch, .. }
                | ResponseRecord::Answer { epoch, .. } => *epoch,
            })
            .max()
            .unwrap_or(0);
        if max_seen > epoch {
            return false;
        }
        guard.push(record);
        true
    }

    async fn interrupted_attempts(&self) -> Vec<u64> {
        let guard = self.records.lock().await;
        let started: BTreeSet<u64> = guard
            .iter()
            .filter_map(|r| match r {
                ResponseRecord::Start { attempt, .. } => Some(*attempt),
                _ => None,
            })
            .collect();
        let answered: BTreeSet<u64> = guard
            .iter()
            .filter_map(|r| match r {
                ResponseRecord::Answer { attempt, .. } => Some(*attempt),
                _ => None,
            })
            .collect();
        started.difference(&answered).copied().collect()
    }

    async fn answers_for(&self, attempt: u64) -> Vec<(u64, Outcome)> {
        let guard = self.records.lock().await;
        guard
            .iter()
            .filter_map(|r| match r {
                ResponseRecord::Answer {
                    attempt: a,
                    epoch,
                    outcome,
                } if *a == attempt => Some((*epoch, *outcome)),
                _ => None,
            })
            .collect()
    }
}

/// Reply from the external target.
#[derive(Debug, Clone, PartialEq, Eq)]
enum TargetReply {
    Executed,
    Deduplicated,
    StaleEpoch { got: u64, current: u64 },
    PastDeadline,
}

#[derive(Default)]
struct TargetState {
    highest_epoch: BTreeMap<String, u64>,
    applied_keys: BTreeSet<(String, String)>,
    executed_calls: Vec<(u64, u64, String)>,
    rejected_stale: u64,
    deduped_calls: u64,
}

/// Fake external target (e.g. hypervisor, storage keeper, or BMC) counting
/// real side effects and optionally enforcing atomic epoch fencing and
/// workload-derived idempotency keys.
struct FakeTarget {
    fencing_enabled: bool,
    dedupe_enabled: bool,
    clock_s: AtomicU64,
    state: Mutex<TargetState>,
}

impl FakeTarget {
    fn new(fencing_enabled: bool, dedupe_enabled: bool, now_s: u64) -> Self {
        Self {
            fencing_enabled,
            dedupe_enabled,
            clock_s: AtomicU64::new(now_s),
            state: Mutex::new(TargetState::default()),
        }
    }

    fn set_clock(&self, now_s: u64) {
        self.clock_s.store(now_s, Ordering::SeqCst);
    }

    /// Atomic compare-and-raise called by a new holder on claim before
    /// answering `unknown` or performing any request (`FenceAtClaim`).
    async fn fence(&self, domain: &str, epoch: u64) -> Result<(), (u64, u64)> {
        if !self.fencing_enabled {
            return Ok(());
        }
        let mut st = self.state.lock().await;
        let current = st.highest_epoch.get(domain).copied().unwrap_or(0);
        if epoch < current {
            return Err((epoch, current));
        }
        st.highest_epoch.insert(domain.to_owned(), epoch);
        Ok(())
    }

    /// Atomic check-fence + check-deadline + check-idempotency-key + act.
    async fn perform(
        &self,
        domain: &str,
        attempt: u64,
        epoch: u64,
        idempotency_key: &str,
        deadline_s: u64,
    ) -> TargetReply {
        let mut st = self.state.lock().await;
        if self.fencing_enabled {
            let current = st.highest_epoch.get(domain).copied().unwrap_or(0);
            if epoch < current {
                st.rejected_stale += 1;
                return TargetReply::StaleEpoch {
                    got: epoch,
                    current,
                };
            }
            if epoch > current {
                st.highest_epoch.insert(domain.to_owned(), epoch);
            }
        }
        if self.clock_s.load(Ordering::SeqCst) > deadline_s {
            return TargetReply::PastDeadline;
        }
        let dedupe_slot = (domain.to_owned(), idempotency_key.to_owned());
        if self.dedupe_enabled && st.applied_keys.contains(&dedupe_slot) {
            st.deduped_calls += 1;
            return TargetReply::Deduplicated;
        }
        st.applied_keys.insert(dedupe_slot);
        st.executed_calls
            .push((attempt, epoch, idempotency_key.to_owned()));
        TargetReply::Executed
    }

    async fn action_count(&self) -> usize {
        self.state.lock().await.executed_calls.len()
    }

    async fn rejected_stale(&self) -> u64 {
        self.state.lock().await.rejected_stale
    }

    async fn deduped_calls(&self) -> u64 {
        self.state.lock().await.deduped_calls
    }
}

/// Fault-injection barrier mirroring felixd's `faults::after_effect_started`
/// and `faults::after_effect_performed` hooks (#261).
#[derive(Default)]
struct PauseSeam {
    entered: Notify,
    resume: Notify,
}

impl PauseSeam {
    async fn pause(&self) {
        self.entered.notify_one();
        self.resume.notified().await;
    }

    async fn wait_until_paused(&self) {
        self.entered.notified().await;
    }

    fn resume(&self) {
        self.resume.notify_one();
    }
}

struct ActuationRequest<'a> {
    domain: &'a str,
    attempt: u64,
    idempotency_key: &'a str,
    deadline_s: u64,
}

/// Simulates one lease holder's executor running the 0013/0039 claim -> fence ->
/// settle `unknown` -> `start` -> `perform` -> `answer` protocol.
struct HolderExecutor {
    epoch: u64,
    stream: Arc<ResponseStream>,
    target: Arc<FakeTarget>,
}

impl HolderExecutor {
    async fn claim_and_settle(&self, domain: &str) -> bool {
        if !self
            .stream
            .append_fenced(self.epoch, ResponseRecord::Claim { epoch: self.epoch })
            .await
        {
            return false;
        }
        if self.target.fence(domain, self.epoch).await.is_err() {
            return false;
        }
        for interrupted in self.stream.interrupted_attempts().await {
            if !self
                .stream
                .append_fenced(
                    self.epoch,
                    ResponseRecord::Answer {
                        attempt: interrupted,
                        epoch: self.epoch,
                        outcome: Outcome::Unknown,
                    },
                )
                .await
            {
                return false;
            }
        }
        true
    }

    /// Executes one request with optional pause seams after `start` and/or
    /// after `perform`. Returns `(target_reply, stream_answer_landed)`.
    async fn execute(
        &self,
        req: ActuationRequest<'_>,
        after_start: Option<Arc<PauseSeam>>,
        after_perform: Option<Arc<PauseSeam>>,
    ) -> (Option<TargetReply>, bool) {
        if !self
            .stream
            .append_fenced(
                self.epoch,
                ResponseRecord::Start {
                    attempt: req.attempt,
                    epoch: self.epoch,
                },
            )
            .await
        {
            return (None, false);
        }
        if let Some(seam) = after_start {
            seam.pause().await;
        }
        let reply = self
            .target
            .perform(
                req.domain,
                req.attempt,
                self.epoch,
                req.idempotency_key,
                req.deadline_s,
            )
            .await;
        if let Some(seam) = after_perform {
            seam.pause().await;
        }
        let outcome = match reply {
            TargetReply::Executed | TargetReply::Deduplicated => Outcome::Ok,
            TargetReply::StaleEpoch { .. } => Outcome::Fenced,
            TargetReply::PastDeadline => Outcome::Timeout,
        };
        let landed = self
            .stream
            .append_fenced(
                self.epoch,
                ResponseRecord::Answer {
                    attempt: req.attempt,
                    epoch: self.epoch,
                    outcome,
                },
            )
            .await;
        (Some(reply), landed)
    }
}

/// Without target-side epoch fencing (pre-0013 behavior), a lease holder frozen
/// between `start` and `perform` wakes after failover and causes a double
/// action on the target even though the log's own fence rejects its answer.
#[tokio::test(flavor = "current_thread")]
async fn unfenced_target_allows_double_action_when_holder_freezes() {
    let stream = Arc::new(ResponseStream::default());
    let target = Arc::new(FakeTarget::new(false, false, 100));
    let domain = "home/system/vm-power";
    let key = "bmc:node-7:power-off:v1";

    let holder_a = HolderExecutor {
        epoch: 1,
        stream: Arc::clone(&stream),
        target: Arc::clone(&target),
    };
    assert!(holder_a.claim_and_settle(domain).await);

    // Holder A writes `start` and freezes before calling `perform`.
    let pause_after_start = Arc::new(PauseSeam::default());
    let seam_for_a = Arc::clone(&pause_after_start);
    let task_a = tokio::spawn(async move {
        holder_a
            .execute(
                ActuationRequest {
                    domain,
                    attempt: 1,
                    idempotency_key: key,
                    deadline_s: 200,
                },
                Some(seam_for_a),
                None,
            )
            .await
    });
    pause_after_start.wait_until_paused().await;

    // Lease passes to Holder B (epoch 2): claims, answers attempt 1 `unknown`,
    // and executes reissued attempt 2.
    let holder_b = HolderExecutor {
        epoch: 2,
        stream: Arc::clone(&stream),
        target: Arc::clone(&target),
    };
    assert!(holder_b.claim_and_settle(domain).await);
    assert_eq!(stream.answers_for(1).await, vec![(2, Outcome::Unknown)]);
    let (reply_b, landed_b) = holder_b
        .execute(
            ActuationRequest {
                domain,
                attempt: 2,
                idempotency_key: key,
                deadline_s: 200,
            },
            None,
            None,
        )
        .await;
    assert_eq!(reply_b, Some(TargetReply::Executed));
    assert!(landed_b);
    assert_eq!(target.action_count().await, 1);

    // Holder A wakes up and calls `perform` on the unfenced target.
    pause_after_start.resume();
    let (reply_a, landed_a) = task_a.await.unwrap();
    // The log fenced Holder A's response, but the unfenced target still acted twice!
    assert!(!landed_a, "stream fence rejects stale holder A's response");
    assert_eq!(reply_a, Some(TargetReply::Executed));
    assert_eq!(
        target.action_count().await,
        2,
        "unfenced target suffers double actuation from frozen holder"
    );
}

/// With target-side epoch fencing (0013 / 0039 / S26), the failover holder
/// raises the target's epoch before answering `unknown` or acting; when the
/// frozen holder wakes, the target rejects its stale epoch with zero double
/// actions.
#[tokio::test(flavor = "current_thread")]
async fn fenced_target_prevents_double_action_on_frozen_holder() {
    let stream = Arc::new(ResponseStream::default());
    let target = Arc::new(FakeTarget::new(true, true, 100));
    let domain = "home/system/vm-power";
    let key = "bmc:node-7:power-off:v1";

    let holder_a = HolderExecutor {
        epoch: 1,
        stream: Arc::clone(&stream),
        target: Arc::clone(&target),
    };
    assert!(holder_a.claim_and_settle(domain).await);

    // Holder A writes `start` and freezes before calling `perform`.
    let pause_after_start = Arc::new(PauseSeam::default());
    let seam_for_a = Arc::clone(&pause_after_start);
    let task_a = tokio::spawn(async move {
        holder_a
            .execute(
                ActuationRequest {
                    domain,
                    attempt: 1,
                    idempotency_key: key,
                    deadline_s: 200,
                },
                Some(seam_for_a),
                None,
            )
            .await
    });
    pause_after_start.wait_until_paused().await;

    // Holder B (epoch 2) claims, fences target to epoch 2, records `unknown`
    // for attempt 1, and executes reissued attempt 2 at epoch 2.
    let holder_b = HolderExecutor {
        epoch: 2,
        stream: Arc::clone(&stream),
        target: Arc::clone(&target),
    };
    assert!(holder_b.claim_and_settle(domain).await);
    assert_eq!(stream.answers_for(1).await, vec![(2, Outcome::Unknown)]);

    let (reply_b, landed_b) = holder_b
        .execute(
            ActuationRequest {
                domain,
                attempt: 2,
                idempotency_key: key,
                deadline_s: 200,
            },
            None,
            None,
        )
        .await;
    assert_eq!(reply_b, Some(TargetReply::Executed));
    assert!(landed_b);
    assert_eq!(stream.answers_for(2).await, vec![(2, Outcome::Ok)]);

    // Holder A wakes and attempts `perform` at stale epoch 1 -> refused!
    pause_after_start.resume();
    let (reply_a, landed_a) = task_a.await.unwrap();
    assert_eq!(
        reply_a,
        Some(TargetReply::StaleEpoch { got: 1, current: 2 })
    );
    assert!(!landed_a, "stale holder A cannot append to response stream");
    assert_eq!(target.action_count().await, 1, "zero double actions");
    assert_eq!(target.rejected_stale().await, 1);
    assert_eq!(
        stream.answers_for(1).await,
        vec![(2, Outcome::Unknown)],
        "attempt 1 keeps its single terminal `unknown` answer"
    );
}

/// If Holder A executed on the target *before* failover and froze before
/// writing `ok`, Holder B truthfully records `unknown`. When the workload
/// reissues the intent under attempt 2 with the same workload-chosen
/// idempotency key, the target deduplicates it and executes only once.
#[tokio::test(flavor = "current_thread")]
async fn idempotency_key_dedupes_reissued_request_after_unknown() {
    let stream = Arc::new(ResponseStream::default());
    let target = Arc::new(FakeTarget::new(true, true, 100));
    let domain = "home/system/volume-attach";
    let key = "vol:pgdata:attach:v4";

    let holder_a = HolderExecutor {
        epoch: 1,
        stream: Arc::clone(&stream),
        target: Arc::clone(&target),
    };
    assert!(holder_a.claim_and_settle(domain).await);

    // Holder A writes `start`, completes `perform` on the target, and freezes
    // before appending `ok` to the stream (`after_effect_performed`).
    let pause_after_perform = Arc::new(PauseSeam::default());
    let seam_for_a = Arc::clone(&pause_after_perform);
    let task_a = tokio::spawn(async move {
        holder_a
            .execute(
                ActuationRequest {
                    domain,
                    attempt: 1,
                    idempotency_key: key,
                    deadline_s: 200,
                },
                None,
                Some(seam_for_a),
            )
            .await
    });
    pause_after_perform.wait_until_paused().await;
    assert_eq!(target.action_count().await, 1);

    // Holder B (epoch 2) claims, fences target to epoch 2, truthfully records
    // `unknown` for attempt 1, then runs the workload's reissue (attempt 2)
    // carrying the same workload-derived idempotency key.
    let holder_b = HolderExecutor {
        epoch: 2,
        stream: Arc::clone(&stream),
        target: Arc::clone(&target),
    };
    assert!(holder_b.claim_and_settle(domain).await);
    assert_eq!(stream.answers_for(1).await, vec![(2, Outcome::Unknown)]);

    let (reply_b, landed_b) = holder_b
        .execute(
            ActuationRequest {
                domain,
                attempt: 2,
                idempotency_key: key,
                deadline_s: 200,
            },
            None,
            None,
        )
        .await;
    assert_eq!(reply_b, Some(TargetReply::Deduplicated));
    assert!(landed_b);
    assert_eq!(stream.answers_for(2).await, vec![(2, Outcome::Ok)]);
    assert_eq!(
        target.action_count().await,
        1,
        "idempotency key prevents second side effect after pre-fence unknown"
    );
    assert_eq!(target.deduped_calls().await, 1);

    // Holder A wakes up: its late `ok` is rejected by the stream's epoch fence.
    pause_after_perform.resume();
    let (reply_a, landed_a) = task_a.await.unwrap();
    assert_eq!(reply_a, Some(TargetReply::Executed));
    assert!(!landed_a);
    assert_eq!(target.action_count().await, 1);
}

/// A call arriving at the target past its deadline is rejected before acting
/// and recorded as `Outcome::Timeout`, never `unknown`.
#[tokio::test(flavor = "current_thread")]
async fn deadline_expired_returns_timeout_without_acting() {
    let stream = Arc::new(ResponseStream::default());
    let target = Arc::new(FakeTarget::new(true, true, 100));
    let domain = "home/system/inference";

    let holder = HolderExecutor {
        epoch: 1,
        stream: Arc::clone(&stream),
        target: Arc::clone(&target),
    };
    assert!(holder.claim_and_settle(domain).await);

    // Clock advances past the request deadline before `perform` reaches target.
    target.set_clock(250);
    let (reply, landed) = holder
        .execute(
            ActuationRequest {
                domain,
                attempt: 1,
                idempotency_key: "infer:req-42",
                deadline_s: 200,
            },
            None,
            None,
        )
        .await;
    assert_eq!(reply, Some(TargetReply::PastDeadline));
    assert!(landed);
    assert_eq!(target.action_count().await, 0);
    assert_eq!(stream.answers_for(1).await, vec![(1, Outcome::Timeout)]);
}

/// End-to-end check on `nl_driver_host::resource_task`: when a resource's
/// target reports `fenced: true` (because a newer holder raised its epoch),
/// `driver-host` drains the stale local resource immediately without attempting
/// to claim or act on it.
#[tokio::test(flavor = "current_thread")]
async fn driver_host_drains_when_target_reports_fenced() {
    struct FencedPlugin {
        state: Mutex<OnHost>,
        claims_attempted: AtomicU64,
        drains: AtomicU64,
    }

    impl Plugin for FencedPlugin {
        type Seen = ();
        async fn see(&self, _: &str) -> Result<()> {
            Ok(())
        }
        fn status(&self, _: &()) -> serde_json::Value {
            serde_json::Value::Null
        }
        fn next(&self, _: &str, _: Option<&Desired>, _: &(), _: &State, _: u64, _: bool) -> Next {
            Next::Wait
        }
        async fn act(
            &self,
            _: &str,
            _: &str,
            _: Option<&Desired>,
            _: u64,
            _: u64,
            _: &ActionKey,
        ) -> Result<Verdict> {
            Ok(Verdict::Done)
        }
        async fn probe(&self, _: &Intent, _: &ActionKey) -> Result<Verdict> {
            Ok(Verdict::Done)
        }
    }

    impl HostPlugin for FencedPlugin {
        fn name(&self) -> &str {
            "vm-qemu"
        }
        async fn has(&self) -> Result<Has> {
            Ok(Has::new())
        }
        fn list(&self, _: &[u8]) -> Result<BTreeSet<String>> {
            Ok(BTreeSet::new())
        }
        async fn on_host(&self, _: &str) -> Result<OnHost> {
            Ok(*self.state.lock().await)
        }
        async fn here(&self) -> Result<Vec<String>> {
            Ok(Vec::new())
        }
        async fn drain(&self, _: &str, _: u64, _: &ActionKey) -> Result<Verdict> {
            self.drains.fetch_add(1, Ordering::SeqCst);
            let mut st = self.state.lock().await;
            st.here = false;
            st.fenced = false;
            Ok(Verdict::Done)
        }
    }

    struct CountingResources {
        plugin: Arc<FencedPlugin>,
    }

    impl Resources for CountingResources {
        type Held = ();
        async fn claim(&self, _: &str) -> Result<Option<Self::Held>> {
            self.plugin.claims_attempted.fetch_add(1, Ordering::SeqCst);
            Ok(None)
        }
        async fn holder(&self, _: &str) -> Result<Option<Lease>> {
            Ok(Some(Lease::held("node-2/driver-2", 2)))
        }
        async fn run_held(
            &self,
            (): Self::Held,
            _: watch::Receiver<bool>,
            _: watch::Receiver<bool>,
        ) -> Result<bool> {
            Ok(true)
        }
    }

    let plugin = Arc::new(FencedPlugin {
        state: Mutex::new(OnHost {
            here: true,
            fenced: true,
        }),
        claims_attempted: AtomicU64::new(0),
        drains: AtomicU64::new(0),
    });
    let resources = Arc::new(CountingResources {
        plugin: Arc::clone(&plugin),
    });
    let (_placed_tx, placed_rx) = watch::channel(false);
    let (stop_tx, stop_rx) = watch::channel(false);

    // Pause time so the 5 s RECLAIM sleep after drain finishes instantly.
    tokio::time::pause();
    let ended = resource_task(
        resources,
        Arc::clone(&plugin),
        "node-1".to_owned(),
        "vm-qemu.vm.web".to_owned(),
        placed_rx,
        stop_rx,
    )
    .await;
    drop(stop_tx);

    assert_eq!(ended, "vm-qemu.vm.web");
    assert_eq!(
        plugin.drains.load(Ordering::SeqCst),
        1,
        "fenced resource must be drained"
    );
    assert_eq!(
        plugin.claims_attempted.load(Ordering::SeqCst),
        0,
        "fenced resource must not attempt to re-claim"
    );
}
