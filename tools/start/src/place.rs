//! Where a workload runs, and where what runs there is decided.
//!
//! On a NineLives cluster one admission, in `system`, decides for the other
//! namespaces too (decision 0036). A request for a workload in `default` goes
//! on `system`'s `sys.intake` and names `default`, and its spec is recorded
//! there. A felixd namespace by itself has an admission of its own.

use anyhow::{Context, Result};
use felixd_core::names;
use ninelives_reader::error::said;
use ninelives_reader::walk::{Log, ReadError};
use serde_json::{Map, Value};

use crate::ask::decisions_stream;
use crate::typed::CONTROL;

/// The felixd record level that brought a namespace in a request and in its
/// decision. An admission module from before it reads past the field, and
/// would start the workload beside the controllers.
pub(crate) const NAMESPACE_LEVEL: u32 = 20;

/// A namespace as the reader's `Log`, and the one whose admission decides what
/// runs there.
#[derive(Debug)]
pub struct Place<'a, L> {
    namespace: &'a str,
    pub(crate) runs: &'a L,
    pub(crate) decides: &'a L,
    /// The namespace that decides, when it is another.
    elsewhere: Option<&'static str>,
}

// Derived, these would ask it of the log too.
impl<L> Clone for Place<'_, L> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<L> Copy for Place<'_, L> {}

impl<'a, L> Place<'a, L> {
    /// `namespace`, read as `runs`, with an admission of its own.
    pub fn own(namespace: &'a str, runs: &'a L) -> Place<'a, L> {
        Place {
            namespace,
            runs,
            decides: runs,
            elsewhere: None,
        }
    }

    /// `namespace`, read as `runs`, whose workloads the admission in
    /// [`CONTROL`], read as `system`, decides.
    pub fn decided_by(namespace: &'a str, runs: &'a L, system: &'a L) -> Place<'a, L> {
        Place {
            namespace,
            runs,
            decides: system,
            elsewhere: Some(CONTROL),
        }
    }

    /// The namespace whose admission decides, when it isn't the one the
    /// workload runs in.
    pub fn elsewhere(&self) -> Option<&'static str> {
        self.elsewhere
    }

    /// The namespace the workload runs in, as it is read.
    pub fn runs(&self) -> &'a L {
        self.runs
    }

    /// The namespace on whose `sys.intake` a request goes.
    pub(crate) fn intake(&self) -> &str {
        self.elsewhere.unwrap_or(self.namespace)
    }

    /// The record level a request for a workload here needs.
    pub(crate) fn level(&self, needs: u32) -> u32 {
        match self.elsewhere {
            Some(_) => needs.max(NAMESPACE_LEVEL),
            None => needs,
        }
    }

    /// `request`, saying where the workload runs. One in [`CONTROL`] says so
    /// too, as the admission there takes one that names nothing for `default`.
    pub(crate) fn asked(&self, mut request: Map<String, Value>) -> Map<String, Value> {
        if self.elsewhere.is_some() || self.namespace == CONTROL {
            request.insert("namespace".to_owned(), self.namespace.into());
        }
        let level = self.level(0);
        if let Some(reads) = request
            .get_mut("spec")
            .and_then(|spec| spec.as_object_mut())
            .map(|spec| spec.entry("reads").or_insert(0.into()))
            && reads.as_u64().unwrap_or(0) < u64::from(level)
        {
            *reads = level.into();
        }
        request
    }

    /// Whether a decision's `namespace` is this one: a decision leaves out its
    /// admission's own.
    pub(crate) fn is(&self, namespace: Option<&str>) -> bool {
        namespace == self.elsewhere.map(|_| self.namespace)
    }

    /// Admission's decisions, as people name them from here.
    pub(crate) fn decisions(&self) -> String {
        let stream = decisions_stream().name;
        match self.elsewhere {
            Some(namespace) => format!("{namespace}/{stream}"),
            None => stream,
        }
    }
}

impl<'a, L: Log> Place<'a, L> {
    /// Whether an admission is meant to decide here at all.
    pub async fn decided(&self) -> Result<bool> {
        has_admission(self.decides).await
    }

    /// `namespace`, read as `runs`, with whichever admission decides there: its
    /// own where it has one, else the one in [`CONTROL`], read as `system`.
    /// Where there is neither it is its own, which then says so.
    pub async fn find(namespace: &'a str, runs: &'a L, system: &'a L) -> Result<Place<'a, L>> {
        let own = Place::own(namespace, runs);
        if namespace == CONTROL || has_admission(runs).await? {
            return Ok(own);
        }
        // Someone who may ask in a namespace with an admission of its own need
        // not be allowed to read any other.
        match has_admission(system).await {
            Ok(true) => Ok(Place::decided_by(namespace, runs, system)),
            Ok(false) => Ok(own),
            Err(why) => Err(why),
        }
    }
}

/// Whether admission has an entry in the `workloads` cache of `log`.
async fn has_admission<L: Log>(log: &L) -> Result<bool> {
    match log.cache_get(names::WORKLOADS, names::ADMISSION).await {
        Ok(entry) => Ok(entry.is_some()),
        Err(ReadError::Refused(_)) => Ok(false),
        Err(why) => Err(said(why)).context("read admission's entry in the workloads cache"),
    }
}

#[cfg(test)]
mod tests;
