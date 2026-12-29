//! What a machine's work uses, by the records of the programs that give it the
//! work (credentials.md, "An ask").

use std::net::SocketAddr;

use anyhow::{Context as _, Result};
use felixd_core::guest_names::Bound;
use felixd_core::lease::Lease;
use felixd_core::names::{LEASES, WORKLOADS};
use felixd_core::spec::{WorkloadSpec, WorkloadState};
use nl_credentials::ask::{Ask, Use, Work};
use nl_credentials::name::Name;
use nl_credentials::target::Target;
use nl_views::View;
use serde::Deserialize;

use crate::felix::Shared;

/// Which says which machine sees to a volume or VM, and which box a volume is on.
const PLACEMENT: &str = "vm-placement";
const DESIRED: &str = "desired";
const OUT: &str = "out";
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
    Ceph {
        monitors: Vec<SocketAddr>,
        sign_in: Option<SignIn>,
    },
    #[serde(other)]
    Another,
}

#[derive(Deserialize)]
struct SignIn {
    credential: String,
}

/// A VM's whereabouts entry on `vm-placement`'s `out` view (`vm/<name>`).
#[derive(Deserialize)]
struct VmWhere {
    format: u32,
    host: String,
}

impl Shared<'_> {
    /// What the work in `ask` uses and where it is, by the newest records.
    /// `None` if there is no such work, or none that uses a credential.
    pub(crate) async fn work(&self, ask: &Ask) -> Result<Option<Use>> {
        let Some(work) = &ask.work else {
            return Ok(None);
        };
        let same_ns = |name: &Name| {
            Name::new(&self.felix.tenant, &self.felix.namespace, name.last()).as_ref() == Some(name)
        };
        match work {
            Work::Volume(volume) => {
                if !same_ns(volume) {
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
            Work::Workload(workload) => {
                if !same_ns(workload) {
                    return Ok(None);
                }
                let (tenant, namespace) = (&self.felix.tenant, &self.felix.namespace);
                let id = workload.last();
                let spec = self
                    .client
                    .cache_get(tenant, namespace, WORKLOADS, id)
                    .await
                    .with_context(|| format!("read {WORKLOADS}/{id}"))?;
                let Some(spec) = spec else {
                    return Ok(None);
                };
                let lease = self
                    .client
                    .cache_get(tenant, namespace, LEASES, id)
                    .await
                    .with_context(|| format!("read {LEASES}/{id}"))?;
                let Some(lease) = lease else {
                    return Ok(None);
                };
                Ok(workload_uses(workload, &ask.credential, &spec, &lease))
            }
            Work::Vm(vm) => {
                if !same_ns(vm) {
                    return Ok(None);
                }
                let view = View {
                    client: self.client.clone(),
                    tenant: self.felix.tenant.clone(),
                    namespace: self.felix.namespace.clone(),
                    workload: PLACEMENT.to_owned(),
                    output: OUT.to_owned(),
                };
                let entry = view.get(&vm_where_key(vm.last())).await?;
                Ok(entry.and_then(|entry| vm_uses(vm, &ask.credential, &entry)))
            }
        }
    }
}

/// The key of a volume's entry, by the volume's id.
fn entry_key(id: &str) -> String {
    format!("storage-box.volume.{id}")
}

/// The key of a VM's whereabouts in `vm-placement`'s `out` view.
fn vm_where_key(name: &str) -> String {
    format!("vm/{name}")
}

pub(crate) fn volume_uses(volume: &Name, entry: &[u8]) -> Option<Use> {
    let entry: Volume = serde_json::from_slice(entry).ok()?;
    if entry.format != FORMAT || entry.host.is_empty() {
        return None;
    }
    let (target, sign_in) = match entry.at {
        Where::Iscsi {
            address,
            sign_in: Some(sign_in),
        } => (Target::Iscsi(address), sign_in),
        Where::Ceph {
            monitors,
            sign_in: Some(sign_in),
        } => (Target::ceph(monitors)?, sign_in),
        _ => return None,
    };
    Some(Use {
        node: entry.host,
        credential: volume.beside_named(&sign_in.credential)?,
        targets: vec![target],
        on: None,
    })
}

/// What a running workload uses on its current lease holder, from its spec and
/// lease cache entries.
///
/// Only `Running` workloads with an active lease (`epoch > 0`) may draw
/// credentials, and only for the `Target::Web` prefixes bound to `credential`
/// in the workload's active `GuestNames`.
pub(crate) fn workload_uses(
    workload: &Name,
    credential: &Name,
    spec_raw: &[u8],
    lease_raw: &[u8],
) -> Option<Use> {
    let spec = WorkloadSpec::decode(spec_raw).ok()?;
    if spec.state != WorkloadState::Running {
        return None;
    }
    let lease = Lease::decode(lease_raw).ok()?;
    if lease.owner.is_empty() || lease.epoch == 0 {
        return None;
    }
    let want = credential.last();
    let names = spec
        .upgrades
        .iter()
        .rev()
        .find_map(|u| u.names.as_ref())
        .unwrap_or(&spec.names);
    let mut targets: Vec<Target> = Vec::new();
    for (_, binding) in names.iter() {
        let Bound::Ask(ask) = &binding.to else {
            continue;
        };
        if ask.credential.as_deref() != Some(want) {
            continue;
        }
        let Some(url) = ask.target.as_deref() else {
            continue;
        };
        if let Some(target) = Target::web(url)
            && !targets.contains(&target)
        {
            targets.push(target);
        }
    }
    if targets.is_empty() {
        return None;
    }
    Some(Use {
        node: lease.owner,
        credential: workload.beside_named(want)?,
        targets,
        on: None,
    })
}

/// Where a VM is placed (`vm-placement`'s `out` view `vm/<name>`) and the
/// VM-scoped SSH target it authorizes for `nl-vm-ssh`.
///
/// The credential itself must still be explicitly bound to `Target::Ssh(<vm>)`
/// in the core machines' books (`may_have` checks C3/C4/C7/C9/C11).
pub(crate) fn vm_uses(vm: &Name, credential: &Name, entry: &[u8]) -> Option<Use> {
    let entry: VmWhere = serde_json::from_slice(entry).ok()?;
    if entry.format != FORMAT || entry.host.is_empty() {
        return None;
    }
    let target = Target::ssh(vm.last())?;
    Some(Use {
        node: entry.host,
        credential: vm.beside_named(credential.last())?,
        targets: vec![target],
        on: None,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use felixd_core::lease::Lease;
    use felixd_core::spec::{WorkloadSpec, WorkloadState};
    use nl_credentials::name::Name;
    use nl_credentials::target::Target;
    use serde_json::json;

    use super::{vm_uses, volume_uses, workload_uses};

    fn name(text: &str) -> Name {
        Name::parse(text).unwrap()
    }

    fn running_spec(cred: &str, url: &str) -> WorkloadSpec {
        serde_json::from_value(json!({
            "module": "a".repeat(64),
            "input": "in",
            "output": "out",
            "state": "running",
            "names": {
                "api": {
                    "ask": {
                        "kind": "felixd:http/fetch@0.1.0",
                        "target": url,
                        "credential": cred
                    }
                }
            }
        }))
        .unwrap()
    }

    #[test]
    fn volume_uses_iscsi_and_ceph() {
        let vol = name("home/system/v1");
        let iscsi = json!({
            "format": 1,
            "host": "machine-2",
            "at": {
                "kind": "iscsi",
                "address": "10.0.0.5:3260",
                "sign_in": {"user": "nl", "credential": "san-login"}
            }
        });
        let got = volume_uses(&vol, iscsi.to_string().as_bytes()).unwrap();
        assert_eq!(got.node, "machine-2");
        assert_eq!(got.credential, name("home/system/san-login"));
        assert_eq!(
            got.targets,
            vec![Target::Iscsi("10.0.0.5:3260".parse().unwrap())]
        );

        let ceph = json!({
            "format": 1,
            "host": "machine-3",
            "at": {
                "kind": "ceph",
                "monitors": ["10.0.0.12:3300", "10.0.0.11:3300"],
                "sign_in": {"credential": "ceph-key"}
            }
        });
        let got = volume_uses(&vol, ceph.to_string().as_bytes()).unwrap();
        assert_eq!(got.node, "machine-3");
        assert_eq!(got.credential, name("home/system/ceph-key"));
        assert_eq!(
            got.targets,
            vec![
                Target::ceph(vec![
                    "10.0.0.11:3300".parse().unwrap(),
                    "10.0.0.12:3300".parse().unwrap(),
                ])
                .unwrap()
            ]
        );

        let nfs = json!({
            "format": 1,
            "host": "machine-2",
            "at": {"kind": "nfs", "address": "10.0.0.5:2049"}
        });
        assert_eq!(volume_uses(&vol, nfs.to_string().as_bytes()), None);
    }

    #[test]
    fn workload_uses_requires_running_active_lease_and_bound_target() {
        let wl = name("home/system/fetcher");
        let cred = name("home/system/api-key");
        let url = "https://api.example/v1/";
        let spec = running_spec("api-key", url);
        let lease = Lease {
            owner: "worker-1".to_owned(),
            epoch: 3,
        };

        let got = workload_uses(&wl, &cred, &spec.encode(), &lease.encode()).unwrap();
        assert_eq!(got.node, "worker-1");
        assert_eq!(got.credential, cred);
        assert_eq!(got.targets, vec![Target::web(url).unwrap()]);

        // Stopped workload is refused.
        let mut stopped = spec.clone();
        stopped.state = WorkloadState::Stopped;
        assert_eq!(
            workload_uses(&wl, &cred, &stopped.encode(), &lease.encode()),
            None
        );

        // Unconfirmed claim (epoch == 0) is refused.
        let unclaimed = Lease::claim("worker-1");
        assert_eq!(
            workload_uses(&wl, &cred, &spec.encode(), &unclaimed.encode()),
            None
        );

        // Asking for a credential not bound in the spec is refused.
        let other = name("home/system/other-key");
        assert_eq!(
            workload_uses(&wl, &other, &spec.encode(), &lease.encode()),
            None
        );

        // Latest upgrade names replace initial names.
        let new_url = "https://v2.example/api/";
        let upgraded: WorkloadSpec = serde_json::from_value(json!({
            "module": "a".repeat(64),
            "input": "in",
            "output": "out",
            "state": "running",
            "names": {
                "api": {
                    "ask": {
                        "kind": "felixd:http/fetch@0.1.0",
                        "target": url,
                        "credential": "api-key"
                    }
                }
            },
            "upgrades": [
                {
                    "at": 10,
                    "module": "b".repeat(64),
                    "names": {
                        "api": {
                            "ask": {
                                "kind": "felixd:http/fetch@0.1.0",
                                "target": new_url,
                                "credential": "api-key"
                            }
                        }
                    }
                }
            ]
        }))
        .unwrap();
        let got = workload_uses(&wl, &cred, &upgraded.encode(), &lease.encode()).unwrap();
        assert_eq!(got.targets, vec![Target::web(new_url).unwrap()]);
    }

    #[test]
    fn vm_uses_reads_whereabouts_and_scopes_ssh_target() {
        let vm = name("home/system/forgejo");
        let cred = name("home/system/vm-ssh-ca");
        let entry = json!({"format": 1, "host": "compute-2", "owner": "alice", "made": 42});
        let got = vm_uses(&vm, &cred, entry.to_string().as_bytes()).unwrap();
        assert_eq!(got.node, "compute-2");
        assert_eq!(got.credential, cred);
        assert_eq!(got.targets, vec![Target::ssh("forgejo").unwrap()]);

        // Bad format or empty host is refused.
        let bad_fmt = json!({"format": 2, "host": "compute-2"});
        assert_eq!(vm_uses(&vm, &cred, bad_fmt.to_string().as_bytes()), None);
        let no_host = json!({"format": 1, "host": ""});
        assert_eq!(vm_uses(&vm, &cred, no_host.to_string().as_bytes()), None);
    }
}
