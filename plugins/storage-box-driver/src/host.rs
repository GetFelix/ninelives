//! The service's side of the host loop (`nl_driver_host`): which volumes a
//! machine's list names, and which disks are open here. A disk that is open
//! while another machine holds its volume's claim is dropped.

use std::collections::BTreeSet;

use anyhow::{Context as _, Result};
use felixd_driver::actions::{ActionKey, Verdict};
use nl_driver_host::{Has, HostPlugin, OnHost};

use crate::boxes::Boxes;
use crate::plugin::BoxPlugin;
use crate::wire;

impl<B: Boxes> HostPlugin for BoxPlugin<B> {
    fn name(&self) -> &str {
        wire::PLUGIN
    }

    /// That it is there is all that vm-placement needs: a box has its own room.
    async fn has(&self) -> Result<Has> {
        let mut has = Has::new();
        has.insert("kinds".to_owned(), vec!["nfs", "iscsi", "ceph"].into());
        Ok(has)
    }

    fn list(&self, value: &[u8]) -> Result<BTreeSet<String>> {
        Ok(wire::host_volumes(value)?
            .iter()
            .map(|v| wire::volume_key(v))
            .collect())
    }

    async fn on_host(&self, key: &str) -> Result<OnHost> {
        let volume = wire::volume_of(key).with_context(|| format!("{key} is not a volume's"))?;
        Ok(OnHost {
            here: self.disks.open_here(volume).0,
            fenced: false,
        })
    }

    async fn here(&self) -> Result<Vec<String>> {
        Ok(self
            .disks
            .all()
            .iter()
            .map(|v| wire::volume_key(v))
            .collect())
    }

    async fn drain(&self, key: &str, _epoch: u64, _step: &ActionKey) -> Result<Verdict> {
        let volume = wire::volume_of(key).with_context(|| format!("{key} is not a volume's"))?;
        self.disks.drop_now(volume);
        Ok(Verdict::Done)
    }
}
