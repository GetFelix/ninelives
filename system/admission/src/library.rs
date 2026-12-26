//! Requests to offer a tenant's own library entries, and to withdraw them,
//! which the `library` program acts on.

use std::collections::BTreeSet;

use felixd_core::admission::{Allowed, Asked, Change, Refusal};
use nl_library::request;
use serde_json::Map;

/// Who may offer an entry may withdraw it.
pub(crate) const OFFER: &str = "library.offer";

/// The publishers whose entries come from an index they sign. An offer under
/// one of these names would pass for theirs.
const SIGNED: [&str; 1] = ["getfelix"];

pub(crate) fn offer(asked: &Asked) -> Result<Allowed, Refusal> {
    decide(asked, false)
}

pub(crate) fn withdraw(asked: &Asked) -> Result<Allowed, Refusal> {
    decide(asked, true)
}

/// Keeps, for each entry, the manifest of every version that was ever offered:
/// a version means one manifest for good, withdrawn or not.
fn decide(asked: &Asked, withdraw: bool) -> Result<Allowed, Refusal> {
    let signed: BTreeSet<String> = SIGNED.map(str::to_owned).into();
    let had = asked.held().and_then(|held| held.body.as_object());
    let offered = |offer: &request::Offer| {
        let manifest = had?.get(&offer.version.to_string())?;
        manifest.as_str().map(str::to_owned)
    };
    let request = &asked.request;
    let offer =
        request::offer(&request.key, &request.body, withdraw, &signed, offered).map_err(refused)?;
    let mut versions = had.cloned().unwrap_or_else(Map::new);
    versions.insert(offer.version.to_string(), offer.manifest.into());
    Ok(Change::Hold(versions.into()).into())
}

pub(crate) fn refused(refused: request::Refused) -> Refusal {
    Refusal::new(refused.reason, refused.detail)
}
