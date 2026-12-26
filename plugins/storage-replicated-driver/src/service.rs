//! What `nl-storage-replicated` is started with: its flags, which the
//! image's `init.toml` gives, and the machine's name and incarnation from the
//! environment the join writes, as the other drivers have them.
//!
//! ```text
//! nl-storage-replicated --state DIR [--root DIR]
//!                       (--room-bytes N | --promised FILE --beside FILE)
//!                       [--label KEY=VALUE ...] [--namespace NS]
//!                       [--listen ADDR:PORT] [--advertise ADDR:PORT|own] [--data DIR]
//!                       [--vm-driver UID [--attach SOCKET] [--disks DIR]]
//! ```

use std::net::SocketAddr;
use std::path::PathBuf;

pub const USAGE: &str = "usage: nl-storage-replicated --state DIR [--root DIR] (--room-bytes N | --promised FILE --beside FILE) [--label KEY=VALUE ...] [--namespace NS] [--listen ADDR:PORT] [--advertise ADDR:PORT|own] [--data DIR] [--vm-driver UID [--attach SOCKET] [--disks DIR]]
From the environment: FELIXD_NODE_ID, NINELIVES_INCARNATION, and FELIX_BROKERS, FELIX_SERVER_NAME, FELIX_AUTH_TENANT, FELIX_AUTH_TOKEN_FILE and FELIX_CA_FILE (FELIX_CLIENT_CERT_FILE and FELIX_CLIENT_KEY_FILE together, if given).";

/// The copies' directory on the volumes partition (volumes-partition.md),
/// the plugin's own beside storage-local's.
pub const ROOT: &str = "/var/lib/ninelives-volumes/storage-replicated";
/// Where the machine's felixd agent is a node (0019's tenant namespace).
pub const NAMESPACE: &str = "default";
/// The most labels a machine says it has, as volume-copies reads them.
pub const MAX_LABELS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoomFlag {
    /// `--room-bytes`: the machine's operator says, as for a thin pool.
    Bytes(u64),
    /// `--promised` and `--beside`: what storage-local leaves. Each says in
    /// its file how much it has promised (`nl_driver_host::room`).
    Beside { own: PathBuf, other: PathBuf },
}

/// `--advertise`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Advertise {
    At(SocketAddr),
    /// `own`: the address by which this machine reaches the brokers, at the
    /// keeper's port. An image can't name a machine's address.
    Own,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Args {
    pub state: PathBuf,
    pub root: PathBuf,
    /// What copies may take of the partition.
    pub room: RoomFlag,
    /// `site=` and `rack=` among them place a volume's two copies apart.
    pub labels: Vec<String>,
    pub namespace: String,
    /// Where the keeper takes sessions from the other copies' holders.
    pub listen: SocketAddr,
    /// Where the other machines reach the keeper, as volume-copies tells
    /// the holders. With none, no copy here can be kept for another machine.
    pub advertise: Option<Advertise>,
    /// The machine's data directory, with the storage peer certificate
    /// under `credentials/storage-replicated/` and the roots under `trust/`.
    pub data: PathBuf,
    /// The VM driver's uid, on a machine that runs VMs: only it is answered
    /// on the attach socket. With none, no disk is offered here.
    pub vm_driver: Option<u32>,
    /// Where the VM driver asks for a disk.
    pub attach: PathBuf,
    /// Where the disks' NBD sockets are.
    pub disks: PathBuf,
}

impl Args {
    pub fn parse(argv: &[String]) -> Result<Self, String> {
        let (mut state, mut root, mut room, mut namespace) = (None, None, None, None);
        let (mut listen, mut advertise, mut data) = (None, None, None);
        let (mut vm_driver, mut attach, mut disks) = (None, None, None);
        let (mut promised, mut beside) = (None, None);
        let mut labels: Vec<String> = Vec::new();
        let mut it = argv.iter();
        while let Some(flag) = it.next() {
            let value = it.next().ok_or(format!("{flag} needs a value"))?;
            let once = |slot: &mut Option<String>| match slot {
                Some(_) => Err(format!("{flag} given twice")),
                None => {
                    *slot = Some(value.clone());
                    Ok(())
                }
            };
            match flag.as_str() {
                "--state" => once(&mut state)?,
                "--root" => once(&mut root)?,
                "--room-bytes" => once(&mut room)?,
                "--promised" => once(&mut promised)?,
                "--beside" => once(&mut beside)?,
                "--namespace" => once(&mut namespace)?,
                "--listen" => once(&mut listen)?,
                "--advertise" => once(&mut advertise)?,
                "--vm-driver" => once(&mut vm_driver)?,
                "--attach" => once(&mut attach)?,
                "--disks" => once(&mut disks)?,
                "--data" => once(&mut data)?,
                "--label" => {
                    let ok = |b: u8| b.is_ascii_alphanumeric() || b"-_.=".contains(&b);
                    let good = value.contains('=') && value.len() <= 128 && value.bytes().all(ok);
                    if !good {
                        return Err(format!("--label {value}: KEY=VALUE"));
                    }
                    if labels.len() >= MAX_LABELS {
                        return Err(format!("more than {MAX_LABELS} labels"));
                    }
                    labels.push(value.clone());
                }
                other => return Err(format!("{other}: not a flag")),
            }
        }
        let path = |name: &str, v: Option<String>| -> Result<PathBuf, String> {
            let v = v.ok_or(format!("{name} is needed"))?;
            let p = PathBuf::from(&v);
            if p.is_absolute() {
                Ok(p)
            } else {
                Err(format!("{name} {v}: an absolute path"))
            }
        };
        let room = match (room, promised, beside) {
            (Some(room), None, None) => RoomFlag::Bytes(
                room.parse::<u64>()
                    .map_err(|_| format!("--room-bytes {room}: a number of bytes"))?,
            ),
            (None, Some(own), Some(other)) => RoomFlag::Beside {
                own: path("--promised", Some(own))?,
                other: path("--beside", Some(other))?,
            },
            _ => return Err("--room-bytes, or --promised and --beside, is needed".to_owned()),
        };
        let namespace = namespace.unwrap_or_else(|| NAMESPACE.to_owned());
        let ok = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.';
        if namespace.is_empty() || namespace.len() > 128 || !namespace.bytes().all(ok) {
            return Err(format!("--namespace {namespace}: not a namespace"));
        }
        labels.sort();
        labels.dedup();
        let listen = match listen {
            None => crate::keeper::default_listen(),
            Some(l) => l
                .parse::<SocketAddr>()
                .map_err(|_| format!("--listen {l}: ADDR:PORT"))?,
        };
        let advertise = match advertise {
            None => None,
            Some(a) if a == "own" => Some(Advertise::Own),
            Some(a) => match a.parse::<SocketAddr>() {
                Ok(a) if !a.ip().is_unspecified() && a.port() != 0 => Some(Advertise::At(a)),
                _ => {
                    return Err(format!(
                        "--advertise {a}: the ADDR:PORT other machines reach"
                    ));
                }
            },
        };
        let vm_driver = match vm_driver {
            None => None,
            Some(u) => Some(
                u.parse::<u32>()
                    .map_err(|_| format!("--vm-driver {u}: a uid"))?,
            ),
        };
        if vm_driver.is_none() && (attach.is_some() || disks.is_some()) {
            return Err("--attach and --disks are for --vm-driver".to_owned());
        }
        let attach = path(
            "--attach",
            attach.or_else(|| Some(crate::disks::ATTACH.to_owned())),
        )?;
        let disks = path(
            "--disks",
            disks.or_else(|| Some(crate::disks::DISKS.to_owned())),
        )?;
        let data = data.unwrap_or_else(|| crate::keeper::data_default().display().to_string());
        Ok(Self {
            listen,
            advertise,
            vm_driver,
            attach,
            disks,
            data: path("--data", Some(data))?,
            state: path("--state", state)?,
            root: path("--root", root.or_else(|| Some(ROOT.to_owned())))?,
            room,
            labels,
            namespace,
        })
    }
}

#[cfg(test)]
mod tests;
