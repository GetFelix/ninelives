//! What the service reads from vm-placement's view, as JSON, and what it
//! says of a volume:
//!
//! - `storage-box.host.<host>`: the volumes this machine is to see to, by id.
//! - `storage-box.volume.<id>`: one of them: where it is, how long, which VM
//!   has it, and the start that it is to be opened for.
//!
//! Both are read strictly: an unknown field or another format is an error,
//! and nothing is done from such an entry.

use std::net::{IpAddr, SocketAddr};

use anyhow::{Context as _, Result, bail};
use nl_storage_box::rpc::User;
use serde::Deserialize;

pub const FORMAT: u32 = 1;
/// The plugin's name, the first part of every key it claims.
pub const PLUGIN: &str = "storage-box";
/// The longest entry read, and the most volumes in a machine's list, as
/// storage-local's.
pub const MAX_ENTRY: usize = 3 << 20;
pub const MAX_VOLUMES: usize = 32_768;
/// The longest path, target or name in an entry.
const MAX_TEXT: usize = 1024;

/// Whether `id` can be a volume's, and part of a socket's path.
pub fn id_ok(id: &str) -> bool {
    let ok = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
    !id.is_empty() && id.len() <= 64 && id.bytes().all(ok)
}

pub fn volume_key(id: &str) -> String {
    format!("{PLUGIN}.volume.{id}")
}

/// The volume a claim key names, if it is one.
pub fn volume_of(key: &str) -> Option<&str> {
    let id = key.strip_prefix(PLUGIN)?.strip_prefix(".volume.")?;
    id_ok(id).then_some(id)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HostWire {
    format: u32,
    volumes: Vec<String>,
}

/// The volumes a machine's list names.
pub fn host_volumes(bytes: &[u8]) -> Result<Vec<String>> {
    if bytes.len() > MAX_ENTRY {
        bail!("a volume list of {} bytes", bytes.len());
    }
    let list: HostWire = serde_json::from_slice(bytes).context("a volume list")?;
    if list.format != FORMAT {
        bail!("a volume list in format {}", list.format);
    }
    if list.volumes.len() > MAX_VOLUMES {
        bail!("a volume list of {} volumes", list.volumes.len());
    }
    if let Some(bad) = list.volumes.iter().find(|v| !id_ok(v)) {
        bail!("{bad:?} is no volume's id");
    }
    Ok(list.volumes)
}

/// Where a volume is.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Where {
    /// A raw file on a share.
    Nfs {
        address: IpAddr,
        path: String,
        #[serde(default)]
        user: u32,
        #[serde(default)]
        group: u32,
        file: String,
    },
    /// A disk of a target.
    Iscsi {
        address: SocketAddr,
        target: String,
        lun: u16,
        #[serde(default)]
        sign_in: Option<By>,
    },
}

/// Who signs in: a user, and the name of the credential with the password.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct By {
    pub user: String,
    pub credential: String,
    /// The volume that needs it, which is what the password is asked for.
    #[serde(skip)]
    pub volume: String,
}

impl Where {
    pub fn user(&self) -> User {
        match self {
            Self::Nfs { user, group, .. } => User {
                uid: *user,
                gid: *group,
            },
            Self::Iscsi { .. } => User::default(),
        }
    }

    fn check(&self) -> Result<()> {
        let text = |what: &str, s: &str| {
            if s.is_empty() || s.len() > MAX_TEXT || s.chars().any(char::is_control) {
                bail!("{what} {s:?}");
            }
            Ok(())
        };
        match self {
            Self::Nfs { path, file, .. } => {
                text("a share", path)?;
                // One name in the share's folder, never a way out of it.
                let ok = |b: u8| b.is_ascii_alphanumeric() || b"-_.".contains(&b);
                if !path.starts_with('/')
                    || file.is_empty()
                    || file.len() > 200
                    || file.starts_with('.')
                    || !file.bytes().all(ok)
                {
                    bail!("a file {file:?} on the share {path:?}");
                }
            }
            Self::Iscsi {
                target,
                lun,
                sign_in,
                ..
            } => {
                text("a target", target)?;
                if *lun >= 1 << 14 {
                    bail!("a disk numbered {lun}");
                }
                if let Some(by) = sign_in {
                    text("a user", &by.user)?;
                    text("a credential", &by.credential)?;
                }
            }
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VolumeWire {
    format: u32,
    host: String,
    length: u64,
    at: Where,
    start: u64,
    #[serde(default)]
    vm: Option<String>,
    #[serde(default)]
    deleting: bool,
}

/// One volume, as vm-placement wants it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wanted {
    /// The machine that sees to it.
    pub host: String,
    pub length: u64,
    pub at: Where,
    /// The start that it may be opened for, new for each VM that gets it and
    /// when it is taken from one.
    pub start: u64,
    /// The VM that has it. With none, nothing opens it.
    pub vm: Option<String>,
    /// It is to be deleted. The entry stays until that is done, since it says
    /// where the volume is.
    pub deleting: bool,
}

/// Reads the entry of `volume`.
pub fn wanted(volume: &str, bytes: &[u8]) -> Result<Wanted> {
    if bytes.len() > MAX_ENTRY {
        bail!("a volume's entry of {} bytes", bytes.len());
    }
    let mut e: VolumeWire = serde_json::from_slice(bytes).context("a volume's entry")?;
    if e.format != FORMAT {
        bail!("a volume's entry in format {}", e.format);
    }
    e.at.check()?;
    if e.length == 0 || !e.length.is_multiple_of(512) {
        bail!("a volume of {} bytes", e.length);
    }
    if let Where::Iscsi {
        sign_in: Some(by), ..
    } = &mut e.at
    {
        volume.clone_into(&mut by.volume);
    }
    Ok(Wanted {
        host: e.host,
        length: e.length,
        at: e.at,
        start: e.start,
        vm: e.vm,
        deleting: e.deleting,
    })
}

#[cfg(test)]
pub(crate) mod tests;
