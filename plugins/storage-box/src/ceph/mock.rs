//! Deterministic in-memory Ceph RBD cluster implementing [`RbdCtl`] and
//! [`RbdDataPath`] for unit and integration testing without a live Ceph cluster.
//!
//! Faithfully models:
//! - RADOS header omap `ninelives.start` atomic CAS (`Fail::Fenced` on stale epoch)
//! - Exclusive-lock holders and entity addresses (`v2:<ip>:0/<nonce>`)
//! - OSDMap blocklisting: any previously opened [`Remote`] whose entity address
//!   was blocklisted immediately receives [`Fail::Fenced`] on read/write/flush
//! - Native RBD CoW snapshots, rollback, and clones (preventing deletion of
//!   images or snapshots with active dependents)
//! - CephX key authentication, pool checks, quota exhaustion, and transient faults

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::ceph::{CephKey, Cluster, FenceOutcome, ImageInfo, Locker, RbdCtl, RbdDataPath};
use crate::{Fail, Remote};

/// Key identifying an RBD image inside `(pool, optional rados_namespace, image)`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ImageKey {
    pool: String,
    namespace: Option<String>,
    image: String,
}

impl ImageKey {
    fn of(cluster: &Cluster) -> Self {
        Self {
            pool: cluster.pool.clone(),
            namespace: cluster.rados_namespace.clone(),
            image: cluster.image.clone(),
        }
    }

    fn with_image(cluster: &Cluster, image: &str) -> Self {
        Self {
            pool: cluster.pool.clone(),
            namespace: cluster.rados_namespace.clone(),
            image: image.to_owned(),
        }
    }
}

struct ImageState {
    data: Vec<u8>,
    /// Monotonic `ninelives.start` omap epoch.
    epoch: u64,
    snapshots: BTreeMap<String, Vec<u8>>,
    /// Active exclusive lockers keyed by client entity address.
    lockers: Vec<Locker>,
    /// If this image is a CoW clone, the `(parent_key, parent_snapshot)` it depends on.
    parent: Option<(ImageKey, String)>,
}

struct ClusterState {
    pools: BTreeSet<String>,
    expected_key: Option<String>,
    fault: Option<Fail>,
    quota_bytes: Option<u64>,
    next_nonce: u64,
    blocklisted: BTreeSet<String>,
    images: BTreeMap<ImageKey, ImageState>,
}

/// Thread-safe in-memory Ceph RBD cluster stand-in.
#[derive(Clone)]
pub struct MockCephCluster(Arc<Mutex<ClusterState>>);

impl Default for MockCephCluster {
    fn default() -> Self {
        Self::new()
    }
}

impl MockCephCluster {
    /// Creates an empty mock cluster with pool `"vms"` ready.
    pub fn new() -> Self {
        let mut pools = BTreeSet::new();
        pools.insert("vms".to_owned());
        Self(Arc::new(Mutex::new(ClusterState {
            pools,
            expected_key: None,
            fault: None,
            quota_bytes: None,
            next_nonce: 1,
            blocklisted: BTreeSet::new(),
            images: BTreeMap::new(),
        })))
    }

    fn lock(&self) -> MutexGuard<'_, ClusterState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn add_pool(&self, pool: impl Into<String>) {
        self.lock().pools.insert(pool.into());
    }

    pub fn remove_pool(&self, pool: &str) {
        self.lock().pools.remove(pool);
    }

    /// Requires every call to authenticate with this exact CephX secret.
    pub fn set_expected_key(&self, key: Option<String>) {
        self.lock().expected_key = key;
    }

    /// Injects a fault returned by subsequent control and data operations.
    pub fn set_fault(&self, fault: Option<Fail>) {
        self.lock().fault = fault;
    }

    /// Caps total bytes across all images; exceeding it fails with [`Fail::Full`].
    pub fn set_quota_bytes(&self, bytes: Option<u64>) {
        self.lock().quota_bytes = bytes;
    }

    /// Returns all currently blocklisted client entity addresses.
    pub fn blocklisted(&self) -> BTreeSet<String> {
        self.lock().blocklisted.clone()
    }

    /// Returns the raw bytes currently stored for an image, if present.
    pub fn image_bytes(&self, cluster: &Cluster) -> Option<Vec<u8>> {
        self.lock()
            .images
            .get(&ImageKey::of(cluster))
            .map(|i| i.data.clone())
    }

    fn check_access(state: &ClusterState, cluster: &Cluster, key: &CephKey) -> Result<(), Fail> {
        if let Some(fault) = &state.fault {
            return Err(fault.clone());
        }
        let given = key.as_str()?;
        if let Some(expected) = &state.expected_key
            && given != expected
        {
            return Err(Fail::SignIn(format!(
                "auth_refused: CephX authentication failed for client.{}",
                cluster.user
            )));
        }
        if !state.pools.contains(&cluster.pool) {
            return Err(Fail::Refused(format!(
                "pool_missing: Ceph pool {:?} does not exist",
                cluster.pool
            )));
        }
        Ok(())
    }

    fn check_quota(state: &ClusterState, added_bytes: u64) -> Result<(), Fail> {
        let Some(limit) = state.quota_bytes else {
            return Ok(());
        };
        let used: u64 = state.images.values().fold(0_u64, |acc, img| {
            acc.saturating_add(u64::try_from(img.data.len()).unwrap_or(u64::MAX))
        });
        if used.saturating_add(added_bytes) > limit {
            return Err(Fail::Full);
        }
        Ok(())
    }

    fn has_clones_of(state: &ClusterState, parent: &ImageKey, snap: Option<&str>) -> bool {
        state.images.values().any(|img| match (&img.parent, snap) {
            (Some((p, s)), Some(target_snap)) => p == parent && s == target_snap,
            (Some((p, _)), None) => p == parent,
            (None, _) => false,
        })
    }
}

impl RbdCtl for MockCephCluster {
    fn stat(&self, cluster: &Cluster, key: &CephKey) -> Result<Option<ImageInfo>, Fail> {
        let state = self.lock();
        Self::check_access(&state, cluster, key)?;
        let Some(img) = state.images.get(&ImageKey::of(cluster)) else {
            return Ok(None);
        };
        Ok(Some(ImageInfo {
            length: u64::try_from(img.data.len()).unwrap_or(u64::MAX),
            epoch: img.epoch,
            snapshots: img.snapshots.keys().cloned().collect(),
            lockers: img.lockers.clone(),
        }))
    }

    fn create(&self, cluster: &Cluster, key: &CephKey, length: u64) -> Result<u64, Fail> {
        let mut state = self.lock();
        Self::check_access(&state, cluster, key)?;
        let id = ImageKey::of(cluster);
        if let Some(existing) = state.images.get(&id) {
            let cur = u64::try_from(existing.data.len()).unwrap_or(u64::MAX);
            if cur < length {
                return Err(Fail::Refused(format!(
                    "RBD image {} already exists with smaller size {cur} < {length}",
                    cluster.image_spec()
                )));
            }
            return Ok(cur);
        }
        Self::check_quota(&state, length)?;
        let len = usize::try_from(length).map_err(|_| {
            Fail::Refused(format!(
                "RBD image size {length} exceeds host address space"
            ))
        })?;
        state.images.insert(
            id,
            ImageState {
                data: vec![0u8; len],
                epoch: 0,
                snapshots: BTreeMap::new(),
                lockers: Vec::new(),
                parent: None,
            },
        );
        Ok(length)
    }

    fn resize(&self, cluster: &Cluster, key: &CephKey, length: u64) -> Result<u64, Fail> {
        let mut state = self.lock();
        Self::check_access(&state, cluster, key)?;
        let id = ImageKey::of(cluster);
        let cur = state
            .images
            .get(&id)
            .map(|i| u64::try_from(i.data.len()).unwrap_or(u64::MAX))
            .ok_or_else(|| {
                Fail::Refused(format!("RBD image {} does not exist", cluster.image_spec()))
            })?;
        if cur >= length {
            return Ok(cur);
        }
        Self::check_quota(&state, length.saturating_sub(cur))?;
        let new_len = usize::try_from(length).map_err(|_| {
            Fail::Refused(format!(
                "RBD image size {length} exceeds host address space"
            ))
        })?;
        if let Some(img) = state.images.get_mut(&id) {
            img.data.resize(new_len, 0);
        }
        Ok(length)
    }

    fn remove(
        &self,
        cluster: &Cluster,
        key: &CephKey,
        expected_epoch: Option<u64>,
    ) -> Result<(), Fail> {
        let mut state = self.lock();
        Self::check_access(&state, cluster, key)?;
        let id = ImageKey::of(cluster);
        if Self::has_clones_of(&state, &id, None) {
            return Err(Fail::Refused(format!(
                "busy: RBD image {} has dependent clones",
                cluster.image_spec()
            )));
        }
        let Some(img) = state.images.get(&id) else {
            return Ok(());
        };
        if let Some(expected) = expected_epoch
            && img.epoch > expected
        {
            return Err(Fail::Fenced(format!(
                "epoch {} already holds {} (delete asked for {expected})",
                img.epoch,
                cluster.image_spec()
            )));
        }
        if !img.snapshots.is_empty() {
            return Err(Fail::Refused(format!(
                "busy: RBD image {} still has {} snapshot(s)",
                cluster.image_spec(),
                img.snapshots.len()
            )));
        }
        state.images.remove(&id);
        Ok(())
    }

    fn fence(
        &self,
        cluster: &Cluster,
        key: &CephKey,
        epoch: u64,
        _blocklist_ttl_secs: u32,
    ) -> Result<FenceOutcome, Fail> {
        if epoch == 0 {
            return Err(Fail::Refused("fencing epoch must be non-zero".to_owned()));
        }
        let mut state = self.lock();
        Self::check_access(&state, cluster, key)?;
        let id = ImageKey::of(cluster);
        let Some(img) = state.images.get_mut(&id) else {
            return Err(Fail::Refused(format!(
                "RBD image {} does not exist",
                cluster.image_spec()
            )));
        };
        if img.epoch > epoch {
            return Err(Fail::Fenced(format!(
                "ninelives.start is already {} on {} (ours is {epoch})",
                img.epoch,
                cluster.image_spec()
            )));
        }
        let mut blocklisted = Vec::new();
        let mut broke_locks = 0usize;
        if img.epoch < epoch {
            img.epoch = epoch;
            for locker in img.lockers.drain(..) {
                blocklisted.push(locker.address);
                broke_locks = broke_locks.saturating_add(1);
            }
        }
        for addr in &blocklisted {
            state.blocklisted.insert(addr.clone());
        }
        Ok(FenceOutcome {
            epoch,
            blocklisted,
            broke_locks,
        })
    }

    fn snap_create(
        &self,
        cluster: &Cluster,
        key: &CephKey,
        name: &str,
        epoch: u64,
    ) -> Result<(), Fail> {
        let mut state = self.lock();
        Self::check_access(&state, cluster, key)?;
        let id = ImageKey::of(cluster);
        let img = state.images.get_mut(&id).ok_or_else(|| {
            Fail::Refused(format!("RBD image {} does not exist", cluster.image_spec()))
        })?;
        if epoch > 0 && img.epoch > epoch {
            return Err(Fail::Fenced(format!(
                "snapshot create fenced: epoch {} > {epoch}",
                img.epoch
            )));
        }
        if img.snapshots.contains_key(name) {
            return Err(Fail::Refused(format!("snapshot {name:?} already exists")));
        }
        let bytes = img.data.clone();
        img.snapshots.insert(name.to_owned(), bytes);
        Ok(())
    }

    fn snap_rollback(
        &self,
        cluster: &Cluster,
        key: &CephKey,
        name: &str,
        epoch: u64,
    ) -> Result<(), Fail> {
        let mut state = self.lock();
        Self::check_access(&state, cluster, key)?;
        let id = ImageKey::of(cluster);
        let img = state.images.get_mut(&id).ok_or_else(|| {
            Fail::Refused(format!("RBD image {} does not exist", cluster.image_spec()))
        })?;
        if epoch > 0 && img.epoch > epoch {
            return Err(Fail::Fenced(format!(
                "snapshot rollback fenced: epoch {} > {epoch}",
                img.epoch
            )));
        }
        let Some(snap_bytes) = img.snapshots.get(name).cloned() else {
            return Err(Fail::Refused(format!("snapshot {name:?} does not exist")));
        };
        img.data = snap_bytes;
        Ok(())
    }

    fn snap_remove(
        &self,
        cluster: &Cluster,
        key: &CephKey,
        name: &str,
        epoch: u64,
    ) -> Result<(), Fail> {
        let mut state = self.lock();
        Self::check_access(&state, cluster, key)?;
        let id = ImageKey::of(cluster);
        if Self::has_clones_of(&state, &id, Some(name)) {
            return Err(Fail::Refused(format!(
                "busy: snapshot {name:?} on {} has dependent clones",
                cluster.image_spec()
            )));
        }
        let img = state.images.get_mut(&id).ok_or_else(|| {
            Fail::Refused(format!("RBD image {} does not exist", cluster.image_spec()))
        })?;
        if epoch > 0 && img.epoch > epoch {
            return Err(Fail::Fenced(format!(
                "snapshot remove fenced: epoch {} > {epoch}",
                img.epoch
            )));
        }
        if img.snapshots.remove(name).is_none() {
            return Err(Fail::Refused(format!("snapshot {name:?} does not exist")));
        }
        Ok(())
    }

    fn clone_image(
        &self,
        cluster: &Cluster,
        key: &CephKey,
        snapshot: &str,
        target_image: &str,
        epoch: u64,
    ) -> Result<(), Fail> {
        let mut state = self.lock();
        Self::check_access(&state, cluster, key)?;
        let parent_id = ImageKey::of(cluster);
        let child_id = ImageKey::with_image(cluster, target_image);
        if state.images.contains_key(&child_id) {
            return Err(Fail::Refused(format!(
                "clone target image {target_image:?} already exists"
            )));
        }
        let snap_bytes = {
            let parent = state.images.get(&parent_id).ok_or_else(|| {
                Fail::Refused(format!("RBD image {} does not exist", cluster.image_spec()))
            })?;
            if epoch > 0 && parent.epoch > epoch {
                return Err(Fail::Fenced(format!(
                    "clone fenced: epoch {} > {epoch}",
                    parent.epoch
                )));
            }
            parent
                .snapshots
                .get(snapshot)
                .cloned()
                .ok_or_else(|| Fail::Refused(format!("snapshot {snapshot:?} does not exist")))?
        };
        state.images.insert(
            child_id,
            ImageState {
                data: snap_bytes,
                epoch: 0,
                snapshots: BTreeMap::new(),
                lockers: Vec::new(),
                parent: Some((parent_id, snapshot.to_owned())),
            },
        );
        Ok(())
    }
}

/// An open mock RBD handle carrying its unique RADOS entity address so
/// OSDMap blocklisting synchronously rejects post-failover I/O.
struct MockRbdHandle {
    state: Arc<Mutex<ClusterState>>,
    id: ImageKey,
    entity_addr: String,
    epoch: u64,
}

impl MockRbdHandle {
    fn check_active(&self, state: &ClusterState) -> Result<(), Fail> {
        if let Some(fault) = &state.fault {
            return Err(fault.clone());
        }
        if state.blocklisted.contains(&self.entity_addr) {
            return Err(Fail::Fenced(format!(
                "OSD rejected blocklisted client {} (-EBLACKLISTED)",
                self.entity_addr
            )));
        }
        if let Some(img) = state.images.get(&self.id)
            && self.epoch > 0
            && img.epoch > self.epoch
        {
            return Err(Fail::Fenced(format!(
                "ninelives.start advanced to {} (ours is {})",
                img.epoch, self.epoch
            )));
        }
        Ok(())
    }
}

impl Remote for MockRbdHandle {
    fn read(&mut self, offset: u64, data: &mut [u8]) -> Result<(), Fail> {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        self.check_active(&state)?;
        let img = state
            .images
            .get(&self.id)
            .ok_or_else(|| Fail::Refused("RBD image was removed".to_owned()))?;
        let start = usize::try_from(offset)
            .map_err(|_| Fail::Refused("read offset out of range".to_owned()))?;
        let end = start
            .checked_add(data.len())
            .ok_or_else(|| Fail::Refused("read range overflow".to_owned()))?;
        let slice = img
            .data
            .get(start..end)
            .ok_or_else(|| Fail::Refused("read past end of RBD image".to_owned()))?;
        data.copy_from_slice(slice);
        Ok(())
    }

    fn write(&mut self, offset: u64, data: &[u8]) -> Result<(), Fail> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        self.check_active(&state)?;
        let img = state
            .images
            .get_mut(&self.id)
            .ok_or_else(|| Fail::Refused("RBD image was removed".to_owned()))?;
        let start = usize::try_from(offset)
            .map_err(|_| Fail::Refused("write offset out of range".to_owned()))?;
        let end = start
            .checked_add(data.len())
            .ok_or_else(|| Fail::Refused("write range overflow".to_owned()))?;
        let slice = img
            .data
            .get_mut(start..end)
            .ok_or_else(|| Fail::Refused("write past end of RBD image".to_owned()))?;
        slice.copy_from_slice(data);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Fail> {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        self.check_active(&state)?;
        if !state.images.contains_key(&self.id) {
            return Err(Fail::Refused("RBD image was removed".to_owned()));
        }
        Ok(())
    }
}

impl RbdDataPath for MockCephCluster {
    fn open_data(
        &self,
        cluster: &Cluster,
        key: &CephKey,
        length: u64,
        epoch: u64,
    ) -> Result<Box<dyn Remote>, Fail> {
        let mut state = self.lock();
        Self::check_access(&state, cluster, key)?;
        let id = ImageKey::of(cluster);
        let nonce = state.next_nonce;
        state.next_nonce = state.next_nonce.saturating_add(1);
        let entity_addr = format!("v2:10.10.0.50:0/{nonce}");
        let img = state.images.get_mut(&id).ok_or_else(|| {
            Fail::Refused(format!("RBD image {} does not exist", cluster.image_spec()))
        })?;
        let actual = u64::try_from(img.data.len()).unwrap_or(u64::MAX);
        if actual < length {
            return Err(Fail::Refused(format!(
                "RBD image {} is {actual} bytes, smaller than requested {length}",
                cluster.image_spec()
            )));
        }
        if epoch > 0 && img.epoch > epoch {
            return Err(Fail::Fenced(format!(
                "epoch {} already holds {} (ours is {epoch})",
                img.epoch,
                cluster.image_spec()
            )));
        }
        img.lockers.push(Locker {
            client: format!("client.{}", cluster.user),
            cookie: format!("auto {nonce}"),
            address: entity_addr.clone(),
        });
        Ok(Box::new(MockRbdHandle {
            state: self.0.clone(),
            id,
            entity_addr,
            epoch,
        }))
    }
}
