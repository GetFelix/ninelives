//! `nl-net-bridge`'s flags (net-bridge.md, "The helper's configuration"):
//!
//! ```text
//! nl-net-bridge --taps PATH --epochs DIR --driver UID --responder UID
//!               [--tunnel UID] [--rules DIR] [--uplink only|name:NAME|mac:MAC]
//!               [--max-learned N]
//! ```
//!
//! The image's `init.toml` gives them, with the uids from its `users.toml`.
//! Without `--uplink` the machine has no uplink and every VLAN is refused
//! `no uplink`; the machines' own network and the tunnel's still work. With
//! `--rules` each guest port is held to its VM's firewall rules by the program
//! that has its name in DIR (vm-rules.md); without it no port is.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

/// Learned entries per bridge without `--max-learned`: `devices::MAX_LEARNED`.
pub const MAX_LEARNED_DEFAULT: u32 = 4096;

pub const USAGE: &str = "usage: nl-net-bridge --taps PATH --epochs DIR --driver UID --responder UID [--tunnel UID] [--rules DIR] [--uplink only|name:NAME|mac:MAC] [--max-learned N]";

/// The NIC the VLANs go out on, as `--uplink` names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Uplink {
    /// The machine's one network card. An image that many machines run
    /// can't name theirs; one with more cards needs its own named.
    Only,
    Name(String),
    Mac([u8; 6]),
}

/// What the flags say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Args {
    pub taps: PathBuf,
    pub epochs: PathBuf,
    pub driver: u32,
    pub responder: u32,
    pub tunnel: Option<u32>,
    pub rules: Option<PathBuf>,
    pub uplink: Option<Uplink>,
    pub max_learned: u32,
}

/// Why the flags or the uplink were refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused(pub String);

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn refused(what: impl Into<String>) -> Refused {
    Refused(what.into())
}

const FLAGS: [&str; 8] = [
    "--taps",
    "--epochs",
    "--driver",
    "--responder",
    "--tunnel",
    "--rules",
    "--uplink",
    "--max-learned",
];

impl Args {
    /// The flags after the program's name. Each is given at most once, as
    /// `--flag VALUE`; the four without brackets are needed.
    pub fn parse(args: &[String]) -> Result<Self, Refused> {
        let mut seen: Vec<(&str, &str)> = Vec::new();
        let mut it = args.iter();
        while let Some(flag) = it.next() {
            let name = FLAGS
                .iter()
                .find(|f| **f == flag.as_str())
                .ok_or_else(|| refused(format!("{flag}: not a flag")))?;
            let value = it
                .next()
                .ok_or_else(|| refused(format!("{flag} needs a value")))?;
            if seen.iter().any(|(n, _)| n == name) {
                return Err(refused(format!("{flag} given twice")));
            }
            seen.push((name, value.as_str()));
        }
        let get = |name: &str| seen.iter().find(|(n, _)| *n == name).map(|(_, v)| *v);
        let need = |name: &str| get(name).ok_or_else(|| refused(format!("{name} is needed")));
        let uid = |name: &str, v: &str| {
            v.parse::<u32>()
                .ok()
                .filter(|u| *u != 0)
                .ok_or_else(|| refused(format!("{name} {v}: a uid other than 0")))
        };
        let path = |name: &str, v: &str| {
            let p = PathBuf::from(v);
            if p.is_absolute() {
                Ok(p)
            } else {
                Err(refused(format!("{name} {v}: an absolute path")))
            }
        };
        let driver = uid("--driver", need("--driver")?)?;
        let responder = uid("--responder", need("--responder")?)?;
        let tunnel = get("--tunnel").map(|v| uid("--tunnel", v)).transpose()?;
        let mut peers = vec![driver, responder];
        peers.extend(tunnel);
        for (i, u) in peers.iter().enumerate() {
            if peers.iter().skip(i.saturating_add(1)).any(|o| o == u) {
                return Err(refused(format!("uid {u} is given for two peers")));
            }
        }
        Ok(Self {
            taps: path("--taps", need("--taps")?)?,
            epochs: path("--epochs", need("--epochs")?)?,
            driver,
            responder,
            tunnel,
            rules: get("--rules").map(|v| path("--rules", v)).transpose()?,
            uplink: get("--uplink").map(parse_uplink).transpose()?,
            max_learned: match get("--max-learned") {
                None => MAX_LEARNED_DEFAULT,
                Some(v) => v
                    .parse::<u32>()
                    .ok()
                    .filter(|n| *n != 0)
                    .ok_or_else(|| refused(format!("--max-learned {v}: at least 1")))?,
            },
        })
    }
}

/// `only`, `name:NAME` or `mac:MAC`.
fn parse_uplink(v: &str) -> Result<Uplink, Refused> {
    if v == "only" {
        return Ok(Uplink::Only);
    }
    if let Some(name) = v.strip_prefix("name:") {
        let ok = !name.is_empty()
            && name.len() <= crate::names::IFNAMSIZ
            && name != "."
            && name != ".."
            && !name.contains(['/', ':', ' ', '\0']);
        return if ok {
            Ok(Uplink::Name(name.to_owned()))
        } else {
            Err(refused(format!("--uplink {v}: not an interface name")))
        };
    }
    if let Some(mac) = v.strip_prefix("mac:") {
        return parse_mac(mac)
            .map(Uplink::Mac)
            .ok_or_else(|| refused(format!("--uplink {v}: not a MAC")));
    }
    Err(refused(format!("--uplink {v}: only, name:NAME or mac:MAC")))
}

/// Six bytes in hex, colons between them; either case.
pub fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let mut parts = s.split(':');
    for b in &mut out {
        let p = parts.next()?;
        if p.len() != 2 || !p.bytes().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        *b = u8::from_str_radix(p, 16).ok()?;
    }
    parts.next().is_none().then_some(out)
}

/// The uplink's interface name: the name it was given, or the one device
/// NIC under `sys_class_net` (`/sys/class/net`) with that address. Only
/// links with a `device` count: a VLAN, a bridge or a tap carries a NIC's
/// address too and has none. None if no NIC has it; refused if two do,
/// since the VLANs would go out on a guess.
///
/// `cards` are the machine's network cards, for `only`: refused with more than
/// one, for the same reason.
pub fn uplink_name(
    uplink: &Uplink,
    sys_class_net: &Path,
    cards: &[String],
) -> Result<Option<String>, Refused> {
    let mac = match uplink {
        Uplink::Only => {
            return match cards {
                [] => Ok(None),
                [one] => Ok(Some(one.clone())),
                many => Err(refused(format!(
                    "--uplink only: the machine has {} network cards ({}), so the image has \
                     to name one",
                    many.len(),
                    many.join(", ")
                ))),
            };
        }
        Uplink::Name(n) => return Ok(Some(n.clone())),
        Uplink::Mac(mac) => *mac,
    };
    let entries = fs::read_dir(sys_class_net)
        .map_err(|e| refused(format!("{}: {e}", sys_class_net.display())))?;
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| refused(format!("{}: {e}", sys_class_net.display())))?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if !entry.path().join("device").exists() {
            continue;
        }
        let Ok(addr) = fs::read_to_string(entry.path().join("address")) else {
            continue;
        };
        if parse_mac(addr.trim()) == Some(mac) {
            found.push(name);
        }
    }
    found.sort();
    match found.as_slice() {
        [] => Ok(None),
        [one] => Ok(Some(one.clone())),
        many => Err(refused(format!(
            "--uplink: {} NICs have that MAC ({})",
            many.len(),
            many.join(", ")
        ))),
    }
}

#[cfg(test)]
mod tests;
