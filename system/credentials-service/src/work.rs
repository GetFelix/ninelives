//! What a machine's work uses, by the records of the programs that give it the
//! work (credentials.md, "An ask").

use std::net::SocketAddr;

use anyhow::Result;
use nl_credentials::ask::{Ask, Use, Work};
use nl_credentials::name::Name;
use nl_credentials::target::Target;
use nl_views::View;
use serde::Deserialize;

use crate::felix::Shared;

/// Which says which machine sees to a volume, and which box it is on.
const PLACEMENT: &str = "vm-placement";
const DESIRED: &str = "desired";
/// The form of its entries that is read here.
const FORMAT: u32 = 1;

/// A volume's entry (storage-box.md, "What it is told"), as far as it matters
/// here. Another field of it changes nothing about who may ask.
#[derive(Deserialize)]
struct Volume {
    format: u32,
    host: String,
    at: Where,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
enum Where {
    Iscsi {
        address: SocketAddr,
        sign_in: Option<SignIn>,
    },
    #[serde(other)]
    Another,
}

#[derive(Deserialize)]
struct SignIn {
    credential: String,
}

impl Shared<'_> {
    /// What the work in `ask` uses and where it is, by the newest records.
    /// `None` if there is no such work, or none that uses a credential.
    pub(crate) async fn work(&self, ask: &Ask) -> Result<Option<Use>> {
        // A workload that calls websites has no record yet that says where it
        // is and what it uses.
        let Some(Work::Volume(volume)) = &ask.work else {
            return Ok(None);
        };
        let here = Name::new(&self.felix.tenant, &self.felix.namespace, volume.last());
        if here.as_ref() != Some(volume) {
            return Ok(None);
        }
        let view = View {
            client: self.client.clone(),
            tenant: self.felix.tenant.clone(),
            namespace: self.felix.namespace.clone(),
            workload: PLACEMENT.to_owned(),
            output: DESIRED.to_owned(),
        };
        let entry = view.get(&entry_key(volume.last())).await?;
        Ok(entry.and_then(|entry| volume_uses(volume, &entry)))
    }
}

/// The key of a volume's entry, by the volume's id.
fn entry_key(id: &str) -> String {
    format!("storage-box.volume.{id}")
}

pub(crate) fn volume_uses(volume: &Name, entry: &[u8]) -> Option<Use> {
    let entry: Volume = serde_json::from_slice(entry).ok()?;
    let Where::Iscsi {
        address,
        sign_in: Some(sign_in),
    } = entry.at
    else {
        return None;
    };
    if entry.format != FORMAT {
        return None;
    }
    Some(Use {
        node: entry.host,
        credential: volume.beside_named(&sign_in.credential)?,
        targets: vec![Target::Iscsi(address)],
        on: None,
    })
}
