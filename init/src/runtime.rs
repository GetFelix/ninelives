//! What step 5 makes on `/run` (init.md, "Boot, as root", step 5): the
//! init's directory with the request FIFO, and the network service's
//! directory for `resolv.conf`, and the sockets' directories of `nl-tpm`
//! and the network service's parser. `/run` is the tmpfs PID 1 mounted in
//! step 1, so it starts empty on every boot.

use crate::config::Config;
use crate::privilege::STOP_GID;

/// What a node on `/run` is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Dir,
    /// The request FIFO (init.md, "Signals and requests").
    Fifo,
}

/// One node beneath `/run`, its path relative to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Node {
    pub(crate) path: &'static str,
    pub(crate) kind: Kind,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) mode: u32,
}

/// The service whose directory `/run/resolv` is: it writes `resolv.conf`
/// there (init.md, "Programs it starts"). A config without it still gets
/// the directory, owned by root, so nothing but root could write there.
pub(crate) const NETWORK: &str = "network";

/// The network service's parser (network.md, "Two services, one socket"),
/// whose socket directory is `/run/ninelives/network`.
pub(crate) const NETWORK_PARSER: &str = "network-parse";

/// The init's directory beneath `/run`.
pub(crate) const INIT_DIR: &str = "ninelives/init";

/// The request FIFO's path beneath `/run`.
pub(crate) const REQUEST: &str = "ninelives/init/request";

/// The state snapshot's name in `INIT_DIR` (init.md, "State reports"), and
/// the name it is written under before the rename puts it there.
pub(crate) const STATE: &str = "state.json";
pub(crate) const STATE_NEW: &str = "state.json.new";

/// Every node, each parent before its children. The FIFO's group is
/// `nl-stop`, which has no members in production; PID 1 gives it the group
/// here, as root, because after the drop `fchown` to a group it is not in
/// would need `CAP_CHOWN`.
pub(crate) fn nodes(config: &Config) -> Vec<Node> {
    let init = (config.machine.init_uid, config.machine.init_gid);
    let signer = config
        .services
        .iter()
        .find(|s| s.name == crate::tpm::SIGNER);
    let network = config
        .services
        .iter()
        .find(|s| s.name == NETWORK)
        .map_or((0, 0), |s| (s.uid, s.gid));
    let parser = config.services.iter().find(|s| s.name == NETWORK_PARSER);
    let mut nodes = vec![
        Node {
            path: "ninelives",
            kind: Kind::Dir,
            uid: 0,
            gid: 0,
            mode: 0o755,
        },
        Node {
            path: INIT_DIR,
            kind: Kind::Dir,
            uid: init.0,
            gid: init.1,
            mode: 0o755,
        },
        Node {
            path: REQUEST,
            kind: Kind::Fifo,
            uid: init.0,
            gid: STOP_GID,
            mode: 0o620,
        },
        Node {
            path: "resolv",
            kind: Kind::Dir,
            uid: network.0,
            gid: network.1,
            mode: 0o755,
        },
    ];
    // `nl-tpm`'s socket directory (attested-join.md, "Its socket").
    if let Some(s) = signer {
        nodes.push(Node {
            path: TPM_DIR,
            kind: Kind::Dir,
            uid: s.uid,
            gid: s.gid,
            mode: 0o755,
        });
    }
    // The network parser's socket directory (network.md, "Two services,
    // one socket"), made as `nl-tpm`'s is.
    if let Some(s) = parser {
        nodes.push(Node {
            path: NETWORK_DIR,
            kind: Kind::Dir,
            uid: s.uid,
            gid: s.gid,
            mode: 0o755,
        });
    }
    // Each service's own directory that its config asks for (`run_dir`),
    // the service's, with the group and mode the config gives: who may
    // reach its sockets. Leaked: made once a boot, for PID 1's lifetime.
    for s in &config.services {
        if let Some(dir) = s.run_dir {
            nodes.push(Node {
                path: String::leak(format!("ninelives/{}", s.name)),
                kind: Kind::Dir,
                uid: s.uid,
                gid: dir.gid,
                mode: dir.mode,
            });
        }
    }
    nodes
}

/// `/run/ninelives/tpm`: `nl-tpm`'s socket directory.
pub(crate) const TPM_DIR: &str = "ninelives/tpm";

/// `/run/ninelives/network`: the network parser's socket directory.
pub(crate) const NETWORK_DIR: &str = "ninelives/network";

/// What a failed node is recorded as. Leaked: it happens at most once a
/// boot, and the failure lives as long as PID 1.
pub(crate) fn node_step(node: &Node) -> &'static str {
    String::leak(format!("run /run/{}", node.path))
}

#[cfg(all(target_os = "linux", not(test)))]
pub(crate) mod linux;

#[cfg(test)]
mod tests;
