//! storage-local's side of the host loop (`nl_driver_host`): which volumes
//! a machine's list names. A volume is never acted on without its claim:
//! nothing of one counts as here for the loop, so one taken off the list
//! while the driver was down is left as it is, and one whose claim another
//! driver holds is waited for, never drained. Only a deleted desired entry,
//! under the claim, deletes a volume.

use std::collections::BTreeSet;

use anyhow::Result;
use felixd_driver::actions::{ActionKey, Verdict};
use nl_driver_host::{Has, HostPlugin, OnHost};

use crate::plugin::{VolumePlugin, Volumes};
use crate::wire;

impl<V: Volumes + 'static> HostPlugin for VolumePlugin<V> {
    fn name(&self) -> &str {
        wire::PLUGIN
    }

    async fn has(&self) -> Result<Has> {
        let mut has = Has::new();
        has.insert(
            "pool_bytes".to_owned(),
            self.volumes.capacity().await?.into(),
        );
        Ok(has)
    }

    fn list(&self, value: &[u8]) -> Result<BTreeSet<String>> {
        Ok(wire::host_volumes(value)?
            .iter()
            .map(wire::volume_key)
            .collect())
    }

    async fn on_host(&self, _key: &str) -> Result<OnHost> {
        Ok(OnHost {
            here: false,
            fenced: false,
        })
    }

    async fn here(&self) -> Result<Vec<String>> {
        Ok(Vec::new())
    }

    /// Never asked for, since nothing counts as here: a volume's data is
    /// not let go of without its claim.
    async fn drain(&self, key: &str, _epoch: u64, _step: &ActionKey) -> Result<Verdict> {
        anyhow::bail!("{key}: a volume is not drained without its claim")
    }
}

#[cfg(test)]
mod tests;
