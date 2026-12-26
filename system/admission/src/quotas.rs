//! Requests about quotas (docs/components/volumes-and-networks.md, "Who may do
//! what"), which `vm-placement` and `ipam` keep to: they know what there is.

use felixd_core::admission::{Allowed, Asked, Change, Refusal};
use nl_quota::{Quota, key_ok};
use serde_json::Value;

use crate::networks::nothing;
use crate::{invalid, known};

/// Who may set a quota may take it away: having none is the larger one.
pub(crate) const SET: &str = "quota.set";

pub(crate) fn set(asked: &Asked) -> Result<Allowed, Refusal> {
    named(asked)?;
    Quota::read(&asked.request.body).map_err(invalid)?;
    known()
}

pub(crate) fn delete(asked: &Asked) -> Result<Allowed, Refusal> {
    named(asked)?;
    nothing(asked)?;
    match asked.held().map(|held| &held.body) {
        Some(Value::Null) => Ok(Change::Delete.into()),
        _ => Err(Refusal::new("no_such", "there is no such quota")),
    }
}

fn named(asked: &Asked) -> Result<(), Refusal> {
    if key_ok(&asked.request.key) {
        Ok(())
    } else {
        Err(Refusal::new(
            "invalid_key",
            "a quota is a person's, by their principal, or everyone's",
        ))
    }
}
