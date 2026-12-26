//! The service's side of the host loop (`nl_driver_host`): which volumes a
//! machine's list names, and what the machine has for copies. Nothing of a
//! volume counts as here for the loop, so a copy is never deleted without
//! its claim and the record in hand.

use std::collections::BTreeSet;

use anyhow::Result;
use felixd_driver::actions::{ActionKey, Verdict};
use nl_driver_host::{Has, HostPlugin, OnHost};

use crate::plugin::{Asks, Copies, CopiesPlugin};
use crate::wire;

impl<C: Copies + 'static, A: Asks + 'static> HostPlugin for CopiesPlugin<C, A> {
    fn name(&self) -> &str {
        wire::PLUGIN
    }

    /// The fields volume-copies places by: the bytes for copies, the machine's
    /// labels, and the plugin; and where the keeper takes sessions.
    async fn has(&self) -> Result<Has> {
        let mut has = Has::new();
        has.insert("room_bytes".to_owned(), self.copies.room()?.into());
        has.insert("labels".to_owned(), self.labels.clone().into());
        has.insert("plugins".to_owned(), vec![wire::PLUGIN].into());
        if let Some(peer) = self.peer.now().await? {
            has.insert("peer".to_owned(), peer.to_string().into());
        }
        Ok(has)
    }

    fn list(&self, value: &[u8]) -> Result<BTreeSet<String>> {
        Ok(wire::host_volumes(value)?
            .iter()
            .map(|v| wire::copy_key(v, &self.host))
            .collect())
    }

    /// Both machines of a volume follow its one entry.
    fn desired_key<'a>(&self, key: &'a str) -> &'a str {
        wire::entry_key(key)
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

    /// Never asked for, since nothing counts as here.
    async fn drain(&self, key: &str, _epoch: u64, _step: &ActionKey) -> Result<Verdict> {
        anyhow::bail!("{key}: a copy is not drained without its claim")
    }
}
