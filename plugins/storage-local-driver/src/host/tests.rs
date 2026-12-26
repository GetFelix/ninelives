#![allow(clippy::unwrap_used)]

use std::sync::{Arc, Mutex};

use felixd_driver::desired::Desired;
use nl_driver_host::placed_keys;
use nl_storage_local::Store;

use super::*;
use crate::plugin::StoreVolumes;

#[tokio::test]
async fn a_machines_volumes_and_nothing_acted_on_without_a_claim() {
    let dir = std::env::temp_dir().join(format!("nl-sl-host-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let plugin = VolumePlugin {
        volumes: StoreVolumes(Arc::new(Mutex::new(Store::open(&dir, 1 << 20).unwrap()))),
        host: "pve-2".to_owned(),
    };
    assert_eq!(plugin.name(), "storage-local");
    let list = Desired::Set {
        version: 3,
        value: br#"{"format":1,"volumes":["v1a-vars","v1a-d0"]}"#.to_vec(),
    };
    let keys: Vec<String> = placed_keys(&plugin, &list).unwrap().into_iter().collect();
    assert_eq!(
        keys,
        [
            "storage-local.volume.v1a-d0",
            "storage-local.volume.v1a-vars"
        ]
    );
    // The machine's room is the store's, whatever is in it.
    assert_eq!(
        serde_json::Value::from(plugin.has().await.unwrap()),
        serde_json::json!({"pool_bytes": 1 << 20})
    );
    let on = plugin.on_host(&keys[0]).await.unwrap();
    assert!(!on.here && !on.fenced);
    assert!(plugin.here().await.unwrap().is_empty());
    let step = ActionKey {
        resource: keys[0].clone(),
        desired_version: 0,
        step: "drain".to_owned(),
        intent: u64::MAX,
    };
    assert!(plugin.drain(&keys[0], 9, &step).await.is_err());
    let _ = std::fs::remove_dir_all(&dir);
}
