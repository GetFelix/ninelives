//! The body of `storage/add@1`, a storage box put on record
//! (storage-box.md), and how a volume names one.

use std::net::{IpAddr, SocketAddr};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{BodyError, name_ok, parse};

/// iSCSI's own port.
const ISCSI: u16 = 3260;
/// The longest path, target or user.
const MAX_TEXT: usize = 1024;
/// A target has no more disks than this.
const MAX_LUN: u16 = (1 << 14) - 1;

/// The box that a new volume is on: `{"name": "nas"}`, or
/// `{"name": "san", "lun": 3}` for a disk that a target has.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OnStorage {
    pub name: String,
    #[serde(default)]
    pub lun: Option<u16>,
}

impl OnStorage {
    pub fn check(&self) -> Result<(), BodyError> {
        if !name_ok(&self.name) {
            return Err(BodyError::Limit("storage.name is not a name"));
        }
        if self.lun.is_some_and(|l| l > MAX_LUN) {
            return Err(BodyError::Limit("storage.lun is over 16383"));
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
enum Wire {
    Nfs {
        address: IpAddr,
        path: String,
        #[serde(default)]
        user: u32,
        #[serde(default)]
        group: u32,
    },
    Iscsi {
        address: IpAddr,
        #[serde(default)]
        port: Option<u16>,
        target: String,
        #[serde(default)]
        user: Option<String>,
        #[serde(default)]
        credential: Option<String>,
    },
}

/// Where a box is, as the controller keeps it: the state's form has no names,
/// which the body's tag needs.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub enum Storage {
    Nfs {
        address: IpAddr,
        path: String,
        user: u32,
        group: u32,
    },
    Iscsi {
        address: SocketAddr,
        target: String,
        /// The user, and the name of the credential with the password.
        sign_in: Option<(String, String)>,
    },
}

impl Storage {
    /// The credential it names, which whoever adds the box has to be allowed
    /// to use.
    pub fn credential(&self) -> Option<&str> {
        match self {
            Self::Iscsi {
                sign_in: Some((_, credential)),
                ..
            } => Some(credential),
            _ => None,
        }
    }

    /// What a person sees of it.
    pub fn shown(&self) -> Value {
        match self {
            Self::Nfs {
                address,
                path,
                user,
                group,
            } => json!({"kind": "nfs", "address": address, "path": path, "user": user,
                "group": group}),
            Self::Iscsi {
                address,
                target,
                sign_in,
            } => {
                let mut shown = json!({"kind": "iscsi", "address": address.ip(),
                    "port": address.port(), "target": target});
                if let (Some((user, credential)), Some(map)) = (sign_in, shown.as_object_mut()) {
                    map.insert("user".to_owned(), user.as_str().into());
                    map.insert("credential".to_owned(), credential.as_str().into());
                }
                shown
            }
        }
    }
}

/// A `storage/add@1` body, checked.
pub fn storage(value: &Value) -> Result<Storage, BodyError> {
    let text = |s: &str| !s.is_empty() && s.len() <= MAX_TEXT && !s.chars().any(char::is_control);
    let (storage, address) = match parse(value)? {
        Wire::Nfs {
            address,
            path,
            user,
            group,
        } => {
            if !text(&path) || !path.starts_with('/') {
                return Err(BodyError::Limit(
                    "path is not a share's, which begins with /",
                ));
            }
            let nfs = Storage::Nfs {
                address,
                path,
                user,
                group,
            };
            (nfs, address)
        }
        Wire::Iscsi {
            address,
            port,
            target,
            user,
            credential,
        } => {
            if !text(&target) {
                return Err(BodyError::Limit("target is not a target's name"));
            }
            let sign_in = match (user, credential) {
                (None, None) => None,
                (Some(u), Some(c)) if text(&u) && name_ok(&c) => Some((u, c)),
                _ => {
                    return Err(BodyError::Limit(
                        "a sign-in is a user, and the name of the credential with the password",
                    ));
                }
            };
            let iscsi = Storage::Iscsi {
                address: SocketAddr::new(address, port.unwrap_or(ISCSI)),
                target,
                sign_in,
            };
            (iscsi, address)
        }
    };
    // It would be another box on each machine: the machine itself.
    let address = address.to_canonical();
    if address.is_loopback() || address.is_unspecified() || address.is_multicast() {
        return Err(BodyError::Limit("address is not one that a box can have"));
    }
    Ok(storage)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn a_box_as_it_is_asked_for() {
        let nas = json!({"kind": "nfs", "address": "10.0.0.5", "path": "/volume1/vms"});
        let read = storage(&nas).unwrap();
        assert_eq!(read.credential(), None);
        assert_eq!(read.shown()["user"], 0);
        let san = json!({"kind": "iscsi", "address": "fd00::6", "target": "iqn.2005-10.org.x:vms",
            "user": "nl", "credential": "san-login"});
        let read = storage(&san).unwrap();
        assert_eq!(read.credential(), Some("san-login"));
        assert_eq!(read.shown()["port"], 3260);
        assert_eq!(read.shown()["address"], "fd00::6");
    }

    #[test]
    fn what_no_box_is() {
        let nfs = |k: &str, v: Value| {
            let mut b = json!({"kind": "nfs", "address": "10.0.0.5", "path": "/vms"});
            b[k] = v;
            b
        };
        let iscsi = |k: &str, v: Value| {
            let mut b = json!({"kind": "iscsi", "address": "10.0.0.6", "target": "iqn.x:y"});
            b[k] = v;
            b
        };
        for bad in [
            nfs("address", json!("nas.lan")),
            nfs("address", json!("127.0.0.1")),
            nfs("address", json!("::")),
            nfs("path", json!("vms")),
            nfs("path", json!("/v\nms")),
            nfs("password", json!("x")),
            iscsi("user", json!("nl")),
            iscsi("credential", json!("san-login")),
            iscsi("target", json!("")),
            iscsi("kind", json!("ceph")),
        ] {
            assert!(storage(&bad).is_err(), "{bad}");
        }
    }
}
