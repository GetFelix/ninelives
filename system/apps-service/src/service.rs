//! The two effects, for felixd's agent on this machine.
//!
//! **Not fenced.** An `apps` that was replaced and doesn't know it can still ask
//! for a step. Admission takes each step of an update once and in its order, so
//! that does what the new one would have done, or is refused. A look changes
//! nothing.

use std::collections::HashMap;
use std::io;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use felixd_core::names;
use felixd_core::service::{Perform, Reply};
use felixd_service::Target;
use ninelives_reader::cluster::Caches;
use ninelives_reader::error::said;
use ninelives_reader::walk::Log;
use ninelives_start::writes::Intake;
use ninelives_start::{Unpublished, publish_at_tail};
use nl_library::carry::{ASK, LOOK, STEP, Watched, write_asked, write_found};
use nl_library::drive::Ask;
use serde_json::json;
use tokio::runtime::Handle;

use crate::look::look;

/// The workload that this is for.
pub const APPS: &str = "apps";

/// How long one effect may take. felixd waits 30 seconds past its deadline.
const WITHIN: Duration = Duration::from_secs(20);

/// What a program compares in an answer that isn't `ok`.
pub mod code {
    /// The call isn't one that this service does.
    pub const NOT_OURS: u32 = 1;
    /// Nothing was asked for, or nobody could look.
    pub const FAILED: u32 = 2;
    /// Nobody knows whether the request is on the log.
    pub const UNKNOWN: u32 = 3;
}

/// A connection to Felix, which [`Connect`] makes.
pub struct Open<L, I> {
    pub log: L,
    /// The same log's other namespace, where the machines' agents are nodes.
    pub machines: L,
    pub intake: I,
}

/// Makes a connection, once there is none or the last one failed.
pub trait Connect: Send + Sync + 'static {
    type Log: Log + Caches;
    type Intake: Intake;

    fn connect(&self) -> impl Future<Output = Result<Open<Self::Log, Self::Intake>, String>>;
}

/// What an effect comes to: its answer, or a code and why.
type Done = Result<Vec<u8>, (u32, String)>;

/// Whose effects are performed, and how.
pub struct Service<C: Connect> {
    tenant: String,
    domain: String,
    connect: C,
    open: tokio::sync::Mutex<Option<Open<C::Log, C::Intake>>>,
    runs: Handle,
    epochs: Mutex<HashMap<(String, String), u64>>,
}

impl<C: Connect> Service<C> {
    /// For `apps` in `namespace` of `tenant`. Its calls run on `runs`.
    pub fn new(tenant: &str, namespace: &str, connect: C, runs: Handle) -> Self {
        Service {
            tenant: tenant.to_owned(),
            domain: format!("{namespace}/{APPS}"),
            connect,
            open: tokio::sync::Mutex::new(None),
            runs,
            epochs: Mutex::default(),
        }
    }

    async fn done(&self, kind: &str, body: &[u8]) -> Done {
        let refused = |why: nl_library::request::Refused| (code::NOT_OURS, why.detail);
        // One at a time: `apps` has few, and none is long.
        let mut kept = self.open.lock().await;
        let open = match kept.take() {
            Some(open) => open,
            None => match self.connect.connect().await {
                Ok(open) => open,
                Err(why) => return Err((code::FAILED, why)),
            },
        };
        let done = match kind {
            ASK => match Ask::read(body) {
                Ok(Ask { n, key, body }) => {
                    // The type is this service's word. So nothing but a step can
                    // be asked for through it.
                    let request = json!({"format": 2, "type": STEP, "key": key, "body": body});
                    let at = ask(&open.intake, request.to_string().into_bytes()).await;
                    at.map(|at| write_asked(n, at))
                }
                Err(why) => Err(refused(why)),
            },
            LOOK => match Watched::read(body) {
                Ok(watched) => match look(&open.log, &open.machines, &watched).await {
                    Ok(found) => Ok(write_found(watched.n, &found)),
                    Err(why) => Err((code::FAILED, format!("{:#}", said(why)))),
                },
                Err(why) => Err(refused(why)),
            },
            other => Err((code::NOT_OURS, format!("{other} isn't done here"))),
        };
        // After a failure the next one goes over a new connection, which reads
        // the certificate's files again.
        if !matches!(done, Err((code::FAILED | code::UNKNOWN, _))) {
            *kept = Some(open);
        }
        done
    }
}

/// Publishes the request, and gives the offset it got.
async fn ask<I: Intake>(intake: &I, request: Vec<u8>) -> Result<u64, (u32, String)> {
    let decisions = names::output_stream(names::ADMISSION);
    let published = publish_at_tail(
        names::INTAKE,
        &decisions,
        request,
        async |payload, expected| intake.publish_request(payload, expected).await,
    );
    match published.await {
        Ok(offset) => Ok(offset),
        Err(Unpublished::Not(why)) => Err((code::FAILED, format!("{why:#}"))),
        Err(Unpublished::Maybe { why, .. }) => Err((code::UNKNOWN, format!("{why:#}"))),
    }
}

impl<C: Connect> Target for Service<C>
where
    C::Log: Send,
    C::Intake: Send,
{
    fn fence(&self, tenant: &str, domain: &str, epoch: u64) -> io::Result<Result<(), u64>> {
        let mut epochs = self.epochs.lock().unwrap_or_else(PoisonError::into_inner);
        let at = epochs
            .entry((tenant.to_owned(), domain.to_owned()))
            .or_default();
        if epoch < *at {
            return Ok(Err(*at));
        }
        *at = epoch;
        Ok(Ok(()))
    }

    fn perform(&self, call: &Perform) -> Reply {
        if let Ok(Err(at)) = self.fence(&call.tenant, &call.domain, call.epoch) {
            return Reply::Fenced { at };
        }
        if (&call.tenant, &call.domain) != (&self.tenant, &self.domain) {
            return Reply::Error {
                code: code::NOT_OURS,
                detail: format!("{} of {} isn't {APPS}", call.domain, call.tenant),
            };
        }
        let done = self.done(&call.kind, &call.body);
        let done = self.runs.block_on(async {
            let within = tokio::time::timeout(WITHIN, done).await;
            // What was under way may have been done.
            within.unwrap_or_else(|_| Err((code::UNKNOWN, "it took too long".to_owned())))
        });
        match done {
            Ok(body) => Reply::Ok(body),
            Err((code, detail)) => Reply::Error { code, detail },
        }
    }
}
