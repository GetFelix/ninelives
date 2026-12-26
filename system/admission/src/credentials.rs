//! Requests about stored passwords and keys (docs/components/credentials.md),
//! which `nl-credentials` acts on.
//!
//! Admission can't say that a request is good: its signature is checked on each
//! core machine, against rules that no storage machine holds. What is refused
//! here is what would be refused there anyway, sooner and where a person looks.

use felixd_core::admission::{Allowed, Asked, Change, Refusal};
use nl_credentials::name::Name;
use nl_credentials::request::{Does, Signed};

use crate::{invalid, known};

pub(crate) const SET: &str = "credential.set";
pub(crate) const DELETE: &str = "credential.delete";
/// For a key of the cluster's own, which is for operators.
const CLUSTER: &str = "credential.cluster";

pub(crate) const ALSO: &[&str] = &[CLUSTER];

/// `set`, `make`, `end` and `delete`: the body's own type says which.
pub(crate) fn any(asked: &Asked) -> Result<Allowed, Refusal> {
    let request = asked.request;
    // The full name is in what was signed. Only its last part is said here.
    let name = Name::new("tenant", "namespace", &request.key)
        .filter(Name::is_credential)
        .ok_or_else(|| {
            Refusal::new(
                "invalid_key",
                "a credential's name is 1 to 64 of a-z, 0-9 and -",
            )
        })?;
    let signed = Signed::from_body(&request.kind, name, &request.body)
        .ok_or_else(|| invalid("a field is missing, or isn't what this type of request has"))?;
    match &signed.request().does {
        Does::Set { targets, .. } if targets.is_cluster() => {
            Err(invalid("a key of the cluster's own is made and never set"))
        }
        Does::Make { targets, .. } if targets.is_cluster() => {
            asked.holds(CLUSTER, &request.key)?;
            known()
        }
        // Whether the credential is a key of the cluster's own is in the core
        // machines' books. They ask for the same grant for one that is.
        Does::Set { .. } | Does::Make { .. } | Does::End => known(),
        Does::Delete => Ok(Change::Delete.into()),
    }
}
