//! Where a credential's value may go: a kind and an address, bound into the
//! sealed value (C4).

use std::net::SocketAddr;

use serde_json::{Value, json};

use crate::codec::{In, Out, Unreadable};

/// The most targets of one credential, and addresses of one Ceph cluster.
pub const MAX_TARGETS: usize = 8;
const MAX_MONITORS: usize = 16;
/// The longest web address.
const MAX_URL: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Target {
    /// A storage box that speaks iSCSI.
    Iscsi(SocketAddr),
    /// A Ceph cluster, by its monitors, each once and in order.
    Ceph(Vec<SocketAddr>),
    /// Everything under a web address, which ends with a slash.
    Web(String),
    /// A bucket.
    Bucket(String),
    /// A key of the cluster's own, which no person ever has.
    Cluster(String),
    /// An OpenSSH user CA scoped to a VM or VM group (OpenBao-style VM SSH access).
    Ssh(String),
}

/// A service of ours that asks for credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Service {
    /// `nl-storage-box`, on a machine that has volumes on a storage box.
    Storage,
    /// `felixd-http`.
    Http,
    /// `nl-links`.
    Links,
    /// `nl-vm-ssh`, issuing short-lived SSH user certificates for VMs.
    Ssh,
}

impl Service {
    const ALL: [Service; 4] = [
        Service::Storage,
        Service::Http,
        Service::Links,
        Service::Ssh,
    ];

    /// As its principal names it (0009).
    pub fn name(self) -> &'static str {
        match self {
            Service::Storage => "storage-box",
            Service::Http => "felixd-http",
            Service::Links => "links",
            Service::Ssh => "vm-ssh",
        }
    }

    pub fn named(name: &str) -> Option<Service> {
        Service::ALL.into_iter().find(|s| s.name() == name)
    }
}

impl Target {
    pub fn ceph(mut monitors: Vec<SocketAddr>) -> Option<Target> {
        monitors.sort_unstable();
        monitors.dedup();
        (1..=MAX_MONITORS)
            .contains(&monitors.len())
            .then_some(Target::Ceph(monitors))
    }

    /// The part of a website that ends with a slash, or that is a bucket's.
    pub fn web(url: &str) -> Option<Target> {
        (is_https(url) && url.ends_with('/')).then(|| Target::Web(url.to_owned()))
    }

    pub fn bucket(url: &str) -> Option<Target> {
        (is_https(url) && !url.ends_with('/')).then(|| Target::Bucket(url.to_owned()))
    }

    pub fn cluster(key: &str) -> Option<Target> {
        let fits = (1..=64).contains(&key.len())
            && key
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        fits.then(|| Target::Cluster(key.to_owned()))
    }

    /// A VM or VM-group scope for short-lived OpenSSH user certificates.
    pub fn ssh(scope: &str) -> Option<Target> {
        let fits = (1..=64).contains(&scope.len())
            && scope
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        fits.then(|| Target::Ssh(scope.to_owned()))
    }

    /// The one service that may ask for it.
    pub fn service(&self) -> Service {
        match self {
            Target::Iscsi(_) | Target::Ceph(_) => Service::Storage,
            Target::Web(_) => Service::Http,
            Target::Bucket(_) | Target::Cluster(_) => Service::Links,
            Target::Ssh(_) => Service::Ssh,
        }
    }

    /// As a request writes it.
    pub fn from_json(value: &Value) -> Option<Target> {
        let map = value.as_object()?;
        let text = |key: &str| map.get(key).and_then(Value::as_str);
        let address = || map.get("address");
        let target = match (map.len(), text("storage")) {
            (2, Some("iscsi")) => Target::Iscsi(address()?.as_str()?.parse().ok()?),
            (2, Some("ceph")) => {
                let monitor = |m: &Value| m.as_str()?.parse().ok();
                let monitors = address()?.as_array()?;
                // No name twice, so that it is written in one way.
                let read = monitors.iter().map(monitor).collect::<Option<Vec<_>>>()?;
                let target = Target::ceph(read)?;
                return matches!(&target, Target::Ceph(all) if all.len() == monitors.len())
                    .then_some(target);
            }
            (1, None) => match (text("web"), text("bucket"), text("cluster"), text("ssh")) {
                (Some(url), None, None, None) => Target::web(url)?,
                (None, Some(url), None, None) => Target::bucket(url)?,
                (None, None, Some(key), None) => Target::cluster(key)?,
                (None, None, None, Some(scope)) => Target::ssh(scope)?,
                _ => return None,
            },
            _ => return None,
        };
        Some(target)
    }

    pub fn to_json(&self) -> Value {
        match self {
            Target::Iscsi(at) => json!({"storage": "iscsi", "address": at.to_string()}),
            Target::Ceph(monitors) => {
                let monitors: Vec<_> = monitors.iter().map(SocketAddr::to_string).collect();
                json!({"storage": "ceph", "address": monitors})
            }
            Target::Web(url) => json!({"web": url}),
            Target::Bucket(url) => json!({"bucket": url}),
            Target::Cluster(key) => json!({"cluster": key}),
            Target::Ssh(scope) => json!({"ssh": scope}),
        }
    }

    pub(crate) fn write(&self, out: &mut Out) {
        match self {
            Target::Iscsi(at) => out.u8(1).text(&at.to_string()),
            Target::Ceph(monitors) => {
                out.u8(2);
                count(out, monitors.len());
                monitors.iter().fold(out, |out, m| out.text(&m.to_string()))
            }
            Target::Web(url) => out.u8(3).text(url),
            Target::Bucket(url) => out.u8(4).text(url),
            Target::Cluster(key) => out.u8(5).text(key),
            Target::Ssh(scope) => out.u8(6).text(scope),
        };
    }

    pub(crate) fn read(from: &mut In<'_>) -> Result<Target, Unreadable> {
        let address = |from: &mut In<'_>| {
            let text = from.text()?;
            let at: SocketAddr = text.parse().map_err(|_| Unreadable)?;
            Some(at)
                .filter(|at| at.to_string() == text)
                .ok_or(Unreadable)
        };
        let target = match from.u8()? {
            1 => Some(Target::Iscsi(address(from)?)),
            2 => {
                let monitors = from.list((1, 16), address)?;
                Target::ceph(monitors.clone()).filter(|t| *t == Target::Ceph(monitors))
            }
            3 => Target::web(from.text()?),
            4 => Target::bucket(from.text()?),
            5 => Target::cluster(from.text()?),
            6 => Target::ssh(from.text()?),
            _ => None,
        };
        target.ok_or(Unreadable)
    }
}

/// The targets of one credential, each once and in order.
///
/// A key of the cluster's own has no other target: whoever could add a web
/// address to it would have the images' key sent there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Targets(Vec<Target>);

impl Targets {
    pub fn new(mut targets: Vec<Target>) -> Option<Targets> {
        targets.sort_unstable();
        targets.dedup();
        let ours = targets.iter().any(|t| matches!(t, Target::Cluster(_)));
        let fits = (1..=MAX_TARGETS).contains(&targets.len()) && !(ours && targets.len() > 1);
        fits.then_some(Targets(targets))
    }

    /// Whether it is a key of the cluster's own.
    pub fn is_cluster(&self) -> bool {
        matches!(self.0.as_slice(), [Target::Cluster(_)])
    }

    pub fn has(&self, target: &Target) -> bool {
        self.0.contains(target)
    }

    pub fn as_slice(&self) -> &[Target] {
        &self.0
    }

    pub fn from_json(value: &Value) -> Option<Targets> {
        let targets = value.as_array()?;
        let read: Option<Vec<_>> = targets.iter().map(Target::from_json).collect();
        Targets::new(read?).filter(|t| t.0.len() == targets.len())
    }

    pub fn to_json(&self) -> Value {
        self.0.iter().map(Target::to_json).collect()
    }

    pub(crate) fn write(&self, out: &mut Out) {
        count(out, self.0.len());
        for target in &self.0 {
            target.write(out);
        }
    }

    pub(crate) fn read(from: &mut In<'_>) -> Result<Targets, Unreadable> {
        let targets = from.list((1, 8), Target::read)?;
        Targets::new(targets.clone())
            .filter(|t| t.0 == targets)
            .ok_or(Unreadable)
    }
}

pub(crate) fn count(out: &mut Out, n: usize) {
    out.u32(u32::try_from(n).unwrap_or(u32::MAX));
}

/// An address that every client reads in the same way: https, a host in lower
/// case, no user in it, no query, nothing escaped or climbing.
fn is_https(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let (host, path) = match rest.split_once('/') {
        Some((host, path)) => (host, Some(path)),
        None => (rest, None),
    };
    let name = match host.rsplit_once(':') {
        Some((name, port)) => match port.parse::<u16>() {
            Ok(n) if n > 0 && n.to_string() == port => name,
            _ => return false,
        },
        None => host,
    };
    let label = |label: &str| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    let mut steps = path.unwrap_or_default().split('/').peekable();
    let step = |last: bool, step: &str| {
        (last || !step.is_empty())
            && step != "."
            && step != ".."
            && step
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-~".contains(&b))
    };
    while let Some(s) = steps.next() {
        if !step(steps.peek().is_none(), s) {
            return false;
        }
    }
    url.len() <= MAX_URL && name.split('.').all(label)
}
