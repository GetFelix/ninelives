//! Host-side Ceph RBD driver adapter (ADR 0040 / `docs/components/storage-ceph.md`).
//!
//! Provides:
//! - [`CephBackend`]: the trait plugged into [`crate::boxes::Network`] so
//!   volumes on `kind: "ceph"` use atomic epoch fencing, RADOS blocklisting,
//!   in-memory CephX keys, and full lifecycle operations.
//! - [`SocketRbdCtl`]: JSON-over-`AF_UNIX` `socketpair` client for jailed
//!   `nl-ceph-ctl` slots (30 s bounded deadline; secret delivered only in-memory
//!   over fd 3, never on argv, env, disk, or logs).
//! - [`QmpClient`]: QMP client over a private `AF_UNIX` `socketpair` for jailed
//!   `qemu-storage-daemon` slots (`object-add` secret, `blockdev-add` `rbd`,
//!   `block-export-add` `nbd`, live `block_resize`, and `quit`).

use std::fmt;
use std::io::{BufRead as _, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use nl_storage_box::Fail;
use nl_storage_box::ceph::{
    CephClient, CephKey, CephRemote, Cluster, FenceOutcome, ImageInfo, Locker, RbdCtl, RbdDataPath,
    SnapshotOp,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Bounded per-operation deadline for a short-lived `nl-ceph-ctl` slot (`storage-ceph.md`).
pub const CTL_TIMEOUT: Duration = Duration::from_secs(30);
/// Maximum reply size accepted from `nl-ceph-ctl` or QMP (1 MiB).
pub const MAX_REPLY_BYTES: u64 = 1 << 20;

/// Host-side Ceph RBD backend plugged into [`crate::boxes::Network`].
pub trait CephBackend: Send + Sync + 'static {
    fn stat(&self, cluster: &Cluster, key: &CephKey) -> Result<Option<ImageInfo>, Fail>;
    fn create(&self, cluster: &Cluster, key: &CephKey, length: u64) -> Result<u64, Fail>;
    fn resize(&self, cluster: &Cluster, key: &CephKey, length: u64) -> Result<u64, Fail>;
    fn remove(
        &self,
        cluster: &Cluster,
        key: &CephKey,
        expected_epoch: Option<u64>,
    ) -> Result<(), Fail>;
    fn snapshot(
        &self,
        cluster: &Cluster,
        key: &CephKey,
        op: &SnapshotOp,
        epoch: u64,
    ) -> Result<(), Fail>;
    fn open_fenced(
        &self,
        cluster: &Cluster,
        key: &CephKey,
        length: u64,
        epoch: u64,
    ) -> Result<CephRemote, Fail>;
}

impl<C: RbdCtl + 'static, D: RbdDataPath + 'static> CephBackend for CephClient<C, D> {
    fn stat(&self, cluster: &Cluster, key: &CephKey) -> Result<Option<ImageInfo>, Fail> {
        CephClient::stat(self, cluster, key)
    }

    fn create(&self, cluster: &Cluster, key: &CephKey, length: u64) -> Result<u64, Fail> {
        CephClient::create(self, cluster, key, length)
    }

    fn resize(&self, cluster: &Cluster, key: &CephKey, length: u64) -> Result<u64, Fail> {
        CephClient::resize(self, cluster, key, length)
    }

    fn remove(
        &self,
        cluster: &Cluster,
        key: &CephKey,
        expected_epoch: Option<u64>,
    ) -> Result<(), Fail> {
        CephClient::remove(self, cluster, key, expected_epoch)
    }

    fn snapshot(
        &self,
        cluster: &Cluster,
        key: &CephKey,
        op: &SnapshotOp,
        epoch: u64,
    ) -> Result<(), Fail> {
        CephClient::snapshot(self, cluster, key, op, epoch)
    }

    fn open_fenced(
        &self,
        cluster: &Cluster,
        key: &CephKey,
        length: u64,
        epoch: u64,
    ) -> Result<CephRemote, Fail> {
        CephClient::open_fenced(self, cluster, key, length, epoch).map(|(r, _)| r)
    }
}

/// Stand-in Ceph backend used when `nl-storage-box` runs without jailed Ceph
/// slot launchers configured.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoCephBackend;

impl NoCephBackend {
    fn unavailable() -> Fail {
        Fail::Refused(
            "Ceph RBD backend requires jailed nl-ceph-ctl and qemu-storage-daemon slots (ADR 0040)"
                .to_owned(),
        )
    }
}

impl CephBackend for NoCephBackend {
    fn stat(&self, _: &Cluster, _: &CephKey) -> Result<Option<ImageInfo>, Fail> {
        Err(Self::unavailable())
    }
    fn create(&self, _: &Cluster, _: &CephKey, _: u64) -> Result<u64, Fail> {
        Err(Self::unavailable())
    }
    fn resize(&self, _: &Cluster, _: &CephKey, _: u64) -> Result<u64, Fail> {
        Err(Self::unavailable())
    }
    fn remove(&self, _: &Cluster, _: &CephKey, _: Option<u64>) -> Result<(), Fail> {
        Err(Self::unavailable())
    }
    fn snapshot(&self, _: &Cluster, _: &CephKey, _: &SnapshotOp, _: u64) -> Result<(), Fail> {
        Err(Self::unavailable())
    }
    fn open_fenced(&self, _: &Cluster, _: &CephKey, _: u64, _: u64) -> Result<CephRemote, Fail> {
        Err(Self::unavailable())
    }
}

/// Structured subcommand sent to a short-lived `nl-ceph-ctl` slot over fd 3.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case")]
pub enum CtlOp {
    Stat,
    Create {
        length: u64,
    },
    Resize {
        length: u64,
    },
    Remove {
        expected_epoch: Option<u64>,
    },
    Fence {
        epoch: u64,
        blocklist_ttl_secs: u32,
    },
    SnapCreate {
        name: String,
        epoch: u64,
    },
    SnapRollback {
        name: String,
        epoch: u64,
    },
    SnapRemove {
        name: String,
        epoch: u64,
    },
    Clone {
        snapshot: String,
        target_image: String,
        epoch: u64,
    },
}

/// Full JSON request sent over a private `AF_UNIX` `socketpair` to `nl-ceph-ctl`.
/// `Debug` redacts `key` so secrets never reach logs.
#[derive(Clone, Serialize, Deserialize)]
pub struct CtlRequest {
    pub monitors: Vec<String>,
    pub pool: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rados_namespace: Option<String>,
    pub image: String,
    pub user: String,
    pub conf: String,
    pub key: String,
    #[serde(flatten)]
    pub op: CtlOp,
}

impl fmt::Debug for CtlRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CtlRequest")
            .field("monitors", &self.monitors)
            .field("pool", &self.pool)
            .field("rados_namespace", &self.rados_namespace)
            .field("image", &self.image)
            .field("user", &self.user)
            .field("key", &"<redacted>")
            .field("op", &self.op)
            .finish()
    }
}

/// Locker record returned by `nl-ceph-ctl stat`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CtlLocker {
    pub client: String,
    pub cookie: String,
    pub address: String,
}

/// Structured error category returned by `nl-ceph-ctl`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CtlErrorKind {
    Fenced,
    AuthRefused,
    PoolMissing,
    Busy,
    NoSpace,
    MonitorsUnreachable,
    Refused,
}

/// Structured JSON reply written by `nl-ceph-ctl` over fd 3 before exit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case", deny_unknown_fields)]
pub enum CtlReply {
    Absent,
    Stat {
        length: u64,
        epoch: u64,
        #[serde(default)]
        snapshots: Vec<String>,
        #[serde(default)]
        lockers: Vec<CtlLocker>,
    },
    Sized {
        length: u64,
    },
    Done,
    FencedOk {
        epoch: u64,
        #[serde(default)]
        blocklisted: Vec<String>,
        #[serde(default)]
        broke_locks: usize,
    },
    Error {
        kind: CtlErrorKind,
        message: String,
    },
}

impl CtlErrorKind {
    pub fn into_fail(self, message: String) -> Fail {
        match self {
            Self::Fenced => Fail::Fenced(message),
            Self::AuthRefused => Fail::SignIn(format!("auth_refused: {message}")),
            Self::PoolMissing => Fail::Refused(format!("pool_missing: {message}")),
            Self::Busy => Fail::Refused(format!("busy: {message}")),
            Self::NoSpace => Fail::Full,
            Self::MonitorsUnreachable => Fail::Away(format!("monitors_unreachable: {message}")),
            Self::Refused => Fail::Refused(message),
        }
    }
}

/// Transport sending one JSON request line to a bounded `nl-ceph-ctl` slot and
/// returning its JSON reply line.
pub trait CtlTransport: Send + Sync {
    fn exchange(&self, request_json: &[u8]) -> Result<Vec<u8>, Fail>;
}

impl<T: CtlTransport + ?Sized> CtlTransport for std::sync::Arc<T> {
    fn exchange(&self, request_json: &[u8]) -> Result<Vec<u8>, Fail> {
        (**self).exchange(request_json)
    }
}

/// Exchanges one bounded JSON line over a pre-connected `UnixStream` socketpair
/// (the exact fd-3 IPC contract of `nl-ceph-ctl`).
pub fn exchange_unix_json(
    stream: &mut UnixStream,
    request_json: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, Fail> {
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| Fail::Away(format!("set_read_timeout: {e}")))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|e| Fail::Away(format!("set_write_timeout: {e}")))?;
    stream
        .write_all(request_json)
        .and_then(|()| stream.write_all(b"\n"))
        .and_then(|()| stream.flush())
        .map_err(|e| Fail::Away(format!("writing nl-ceph-ctl request: {e}")))?;
    let mut line = Vec::new();
    let mut reader = BufReader::new(stream.take(MAX_REPLY_BYTES));
    reader
        .read_until(b'\n', &mut line)
        .map_err(|e| Fail::Away(format!("reading nl-ceph-ctl reply: {e}")))?;
    if line.is_empty() {
        return Err(Fail::Away(
            "nl-ceph-ctl closed socket without a reply".to_owned(),
        ));
    }
    Ok(line)
}

/// [`RbdCtl`] implementation speaking the ADR 0040 JSON-over-socketpair wire
/// protocol to jailed `nl-ceph-ctl` slots.
pub struct SocketRbdCtl<T> {
    transport: T,
}

impl<T: CtlTransport> SocketRbdCtl<T> {
    pub fn new(transport: T) -> Self {
        Self { transport }
    }

    fn call(&self, cluster: &Cluster, key: &CephKey, op: CtlOp) -> Result<CtlReply, Fail> {
        let req = CtlRequest {
            monitors: cluster.monitors.iter().map(ToString::to_string).collect(),
            pool: cluster.pool.clone(),
            rados_namespace: cluster.rados_namespace.clone(),
            image: cluster.image.clone(),
            user: cluster.user.clone(),
            conf: cluster.render_conf(),
            key: key.as_str()?.to_owned(),
            op,
        };
        let encoded = serde_json::to_vec(&req)
            .map_err(|e| Fail::Refused(format!("encoding nl-ceph-ctl request: {e}")))?;
        let raw = self.transport.exchange(&encoded)?;
        let reply: CtlReply = serde_json::from_slice(&raw)
            .map_err(|e| Fail::Away(format!("malformed nl-ceph-ctl reply: {e}")))?;
        if let CtlReply::Error { kind, message } = reply {
            return Err(kind.into_fail(message));
        }
        Ok(reply)
    }
}

impl<T: CtlTransport> RbdCtl for SocketRbdCtl<T> {
    fn stat(&self, cluster: &Cluster, key: &CephKey) -> Result<Option<ImageInfo>, Fail> {
        match self.call(cluster, key, CtlOp::Stat)? {
            CtlReply::Absent => Ok(None),
            CtlReply::Stat {
                length,
                epoch,
                snapshots,
                lockers,
            } => Ok(Some(ImageInfo {
                length,
                epoch,
                snapshots,
                lockers: lockers
                    .into_iter()
                    .map(|l| Locker {
                        client: l.client,
                        cookie: l.cookie,
                        address: l.address,
                    })
                    .collect(),
            })),
            other => Err(Fail::Away(format!("unexpected stat reply: {other:?}"))),
        }
    }

    fn create(&self, cluster: &Cluster, key: &CephKey, length: u64) -> Result<u64, Fail> {
        match self.call(cluster, key, CtlOp::Create { length })? {
            CtlReply::Sized { length } => Ok(length),
            other => Err(Fail::Away(format!("unexpected create reply: {other:?}"))),
        }
    }

    fn resize(&self, cluster: &Cluster, key: &CephKey, length: u64) -> Result<u64, Fail> {
        match self.call(cluster, key, CtlOp::Resize { length })? {
            CtlReply::Sized { length } => Ok(length),
            other => Err(Fail::Away(format!("unexpected resize reply: {other:?}"))),
        }
    }

    fn remove(
        &self,
        cluster: &Cluster,
        key: &CephKey,
        expected_epoch: Option<u64>,
    ) -> Result<(), Fail> {
        match self.call(cluster, key, CtlOp::Remove { expected_epoch })? {
            CtlReply::Done => Ok(()),
            other => Err(Fail::Away(format!("unexpected remove reply: {other:?}"))),
        }
    }

    fn fence(
        &self,
        cluster: &Cluster,
        key: &CephKey,
        epoch: u64,
        blocklist_ttl_secs: u32,
    ) -> Result<FenceOutcome, Fail> {
        match self.call(
            cluster,
            key,
            CtlOp::Fence {
                epoch,
                blocklist_ttl_secs,
            },
        )? {
            CtlReply::FencedOk {
                epoch,
                blocklisted,
                broke_locks,
            } => Ok(FenceOutcome {
                epoch,
                blocklisted,
                broke_locks,
            }),
            other => Err(Fail::Away(format!("unexpected fence reply: {other:?}"))),
        }
    }

    fn snap_create(
        &self,
        cluster: &Cluster,
        key: &CephKey,
        name: &str,
        epoch: u64,
    ) -> Result<(), Fail> {
        match self.call(
            cluster,
            key,
            CtlOp::SnapCreate {
                name: name.to_owned(),
                epoch,
            },
        )? {
            CtlReply::Done => Ok(()),
            other => Err(Fail::Away(format!(
                "unexpected snap-create reply: {other:?}"
            ))),
        }
    }

    fn snap_rollback(
        &self,
        cluster: &Cluster,
        key: &CephKey,
        name: &str,
        epoch: u64,
    ) -> Result<(), Fail> {
        match self.call(
            cluster,
            key,
            CtlOp::SnapRollback {
                name: name.to_owned(),
                epoch,
            },
        )? {
            CtlReply::Done => Ok(()),
            other => Err(Fail::Away(format!(
                "unexpected snap-rollback reply: {other:?}"
            ))),
        }
    }

    fn snap_remove(
        &self,
        cluster: &Cluster,
        key: &CephKey,
        name: &str,
        epoch: u64,
    ) -> Result<(), Fail> {
        match self.call(
            cluster,
            key,
            CtlOp::SnapRemove {
                name: name.to_owned(),
                epoch,
            },
        )? {
            CtlReply::Done => Ok(()),
            other => Err(Fail::Away(format!(
                "unexpected snap-remove reply: {other:?}"
            ))),
        }
    }

    fn clone_image(
        &self,
        cluster: &Cluster,
        key: &CephKey,
        snapshot: &str,
        target_image: &str,
        epoch: u64,
    ) -> Result<(), Fail> {
        match self.call(
            cluster,
            key,
            CtlOp::Clone {
                snapshot: snapshot.to_owned(),
                target_image: target_image.to_owned(),
                epoch,
            },
        )? {
            CtlReply::Done => Ok(()),
            other => Err(Fail::Away(format!("unexpected clone reply: {other:?}"))),
        }
    }
}

/// Classifies a QMP / `librbd` error description into a structured [`Fail`].
pub fn classify_qmp_error(desc: &str) -> Fail {
    let lower = desc.to_ascii_lowercase();
    if lower.contains("blacklisted")
        || lower.contains("blocklisted")
        || lower.contains("eshutdown")
        || lower.contains("fenced")
    {
        Fail::Fenced(desc.to_owned())
    } else if lower.contains("permission denied")
        || lower.contains("eacces")
        || lower.contains("eperm")
        || lower.contains("auth")
        || lower.contains("cephx")
    {
        Fail::SignIn(desc.to_owned())
    } else if lower.contains("no space") || lower.contains("enospc") || lower.contains("quota") {
        Fail::Full
    } else if lower.contains("timed out")
        || lower.contains("unreachable")
        || lower.contains("connection refused")
        || lower.contains("temporarily unavailable")
    {
        Fail::Away(desc.to_owned())
    } else {
        Fail::Refused(desc.to_owned())
    }
}

/// QMP protocol driver for a jailed `qemu-storage-daemon` data slot over its
/// private `AF_UNIX` `socketpair` (fd 3), delivering CephX secrets and RBD
/// config strictly in memory (`object-add` + `/dev/fdset/<id>`).
pub struct QmpClient<S> {
    stream: BufReader<S>,
}

impl<S: Read + Write> QmpClient<S> {
    pub fn new(stream: S) -> Self {
        Self {
            stream: BufReader::new(stream),
        }
    }

    fn read_message(&mut self) -> Result<Value, Fail> {
        loop {
            let mut line = String::new();
            let n = (&mut self.stream)
                .take(MAX_REPLY_BYTES)
                .read_line(&mut line)
                .map_err(|e| Fail::Away(format!("reading QMP message: {e}")))?;
            if n == 0 {
                return Err(Fail::Away("QMP peer closed connection".to_owned()));
            }
            let msg: Value = serde_json::from_str(&line)
                .map_err(|e| Fail::Away(format!("malformed QMP JSON: {e}")))?;
            // Skip asynchronous QMP events while waiting for command replies.
            if msg.get("event").is_some() {
                continue;
            }
            return Ok(msg);
        }
    }

    fn execute(&mut self, command: &Value) -> Result<Value, Fail> {
        let mut encoded = serde_json::to_vec(command)
            .map_err(|e| Fail::Refused(format!("encoding QMP command: {e}")))?;
        encoded.push(b'\n');
        self.stream
            .get_mut()
            .write_all(&encoded)
            .and_then(|()| self.stream.get_mut().flush())
            .map_err(|e| Fail::Away(format!("writing QMP command: {e}")))?;
        let reply = self.read_message()?;
        if let Some(err) = reply.get("error") {
            let desc = err
                .get("desc")
                .and_then(Value::as_str)
                .unwrap_or("unknown QMP error");
            return Err(classify_qmp_error(desc));
        }
        reply
            .get("return")
            .cloned()
            .ok_or_else(|| Fail::Away("QMP reply missing return/error".to_owned()))
    }

    /// Reads the QMP greeting and completes `qmp_capabilities` negotiation.
    pub fn handshake(&mut self) -> Result<(), Fail> {
        let greeting = self.read_message()?;
        if greeting.get("QMP").is_none() {
            return Err(Fail::Away("missing QMP greeting".to_owned()));
        }
        let _ = self.execute(&json!({"execute": "qmp_capabilities"}))?;
        Ok(())
    }

    /// Pushes the in-memory CephX secret (`object-add`), adds the RBD blockdev
    /// referencing the sealed read-only config fdset (`/dev/fdset/<conf_fdset>`),
    /// and exports it over NBD.
    pub fn configure_rbd_export(
        &mut self,
        cluster: &Cluster,
        key: &CephKey,
        conf_fdset: u32,
        export_name: &str,
    ) -> Result<(), Fail> {
        let _ = cluster.validate()?;
        let secret = key.as_str()?;
        let _ = self.execute(&json!({
            "execute": "object-add",
            "arguments": {
                "qom-type": "secret",
                "id": "ceph-key",
                "data": secret,
            }
        }))?;

        let servers: Vec<Value> = cluster
            .monitors
            .iter()
            .map(|m| json!({"host": m.ip().to_string(), "port": m.port().to_string()}))
            .collect();
        let mut blockdev_args = json!({
            "driver": "rbd",
            "node-name": "rbd0",
            "pool": cluster.pool,
            "image": cluster.image,
            "user": cluster.user,
            "server": servers,
            "auth-client-required": ["cephx"],
            "key-secret": "ceph-key",
            "conf": format!("/dev/fdset/{conf_fdset}"),
            "cache": {"direct": true, "no-flush": false},
        });
        if let (Some(ns), Some(map)) = (&cluster.rados_namespace, blockdev_args.as_object_mut()) {
            map.insert("namespace".to_owned(), ns.as_str().into());
        }
        let _ = self.execute(&json!({
            "execute": "blockdev-add",
            "arguments": blockdev_args,
        }))?;

        let _ = self.execute(&json!({
            "execute": "block-export-add",
            "arguments": {
                "type": "nbd",
                "id": format!("exp-{export_name}"),
                "node-name": "rbd0",
                "writable": true,
                "name": export_name,
            }
        }))?;
        Ok(())
    }

    /// Resizes the open RBD blockdev live without restarting the slot or VM.
    pub fn block_resize(&mut self, length: u64) -> Result<(), Fail> {
        let _ = self.execute(&json!({
            "execute": "block_resize",
            "arguments": {
                "node-name": "rbd0",
                "size": length,
            }
        }))?;
        Ok(())
    }

    /// Gracefully shuts down the `qemu-storage-daemon` slot.
    pub fn quit(&mut self) -> Result<(), Fail> {
        let _ = self.execute(&json!({"execute": "quit"}))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
