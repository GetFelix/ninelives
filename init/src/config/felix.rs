//! The Felix settings S10 rules on (requirements.md, "S10 settings"), as far
//! as a service's `env` and `join_env` show them. Every service is checked,
//! not only the ones that run Felix, so a setting cannot reach Felix through
//! a service named something else.

use std::net::SocketAddr;

use super::{Problems, Service};

/// Settings the image never sets, at any value: each turns off an
/// authentication Felix does by default, links identity-provider groups
/// under bare names so any registered issuer could claim another's grants,
/// is a secret every control plane would share (S19: each Raft member is
/// known by its certificate instead), or mints tokens to whoever reaches the
/// bootstrap listener (S20).
pub(crate) const NEVER_SET: [&str; 6] = [
    "FELIX_INTERNAL_ALLOW_UNAUTHENTICATED",
    "FELIX_RAFT_INSECURE_PEERS",
    "FELIX_CONTROLPLANE_DELEGATE_UNBOUND_TOKENS",
    "FELIX_CONTROLPLANE_LEGACY_UNSCOPED_GROUPS",
    "FELIX_RAFT_PEER_TOKEN",
    "FELIX_BOOTSTRAP_DEV_TOKENS",
];

/// A listener's certificate and the client CA that must come with it, so a
/// listener given TLS also requires a client certificate.
pub(crate) const CLIENT_CA_WITH: [(&str, &str); 4] = [
    ("FELIX_INTERNAL_TLS_CERT", "FELIX_INTERNAL_TLS_CA"),
    ("FELIX_RAFT_TLS_CERT", "FELIX_RAFT_TLS_CA"),
    ("FELIX_BOOTSTRAP_TLS_CERT", "FELIX_BOOTSTRAP_TLS_CLIENT_CA"),
    (
        "FELIX_CONTROLPLANE_TLS_CERT",
        "FELIX_CONTROLPLANE_TLS_CLIENT_CA",
    ),
];

/// With a client CA, the control-plane API binds nothing unless this is
/// `true`: Felix starts without it.
pub(crate) const BIND_SUBJECT: &str = "FELIX_CONTROLPLANE_TLS_CLIENT_CERT_BIND_SUBJECT";

/// The control-plane API's client CA, which [`BIND_SUBJECT`] must follow.
const CONTROLPLANE_CLIENT_CA: &str = "FELIX_CONTROLPLANE_TLS_CLIENT_CA";

/// The client CA bundle the join writes with the People root beside the
/// cluster root (join.md, J5).
pub(crate) const PEOPLE_BUNDLE: &str = "trust/client-ca.pem";

/// The only settings that may name [`PEOPLE_BUNDLE`]: brokers' client
/// listeners and the control-plane API, the two places a person's or an
/// operator's People certificate completes a handshake (sign-in.md, I7).
pub(crate) const PEOPLE_BUNDLE_READERS: [&str; 2] =
    ["FELIX_TLS_CLIENT_CA", "FELIX_CONTROLPLANE_TLS_CLIENT_CA"];

/// Plain HTTP binds that default to every interface; only loopback is
/// allowed, and a scraper carries the metrics off the machine.
pub(crate) const METRICS_BINDS: [&str; 2] = [
    "FELIX_BROKER_METRICS_BIND",
    "FELIX_CONTROLPLANE_METRICS_BIND",
];

/// The bootstrap listener, which takes the bootstrap token in plain HTTP
/// unless it has a certificate: on loopback only, where the token never
/// leaves the machine (S20).
pub(crate) const BOOTSTRAP_BIND: &str = "FELIX_BOOTSTRAP_BIND_ADDR";

/// Whether `name` is one of the settings this module rules on. They come from
/// the image, never from `join_env`, whose values are writable state.
pub(super) fn ruled(name: &str) -> bool {
    NEVER_SET.contains(&name)
        || METRICS_BINDS.contains(&name)
        || name == BOOTSTRAP_BIND
        || name == BIND_SUBJECT
        || CLIENT_CA_WITH
            .iter()
            .any(|(cert, ca)| name == *cert || name == *ca)
}

pub(super) fn check(s: &Service, at: &str, p: &mut Problems) {
    for name in s.env.keys().chain(s.join_env.iter()) {
        if NEVER_SET.contains(&name.as_str()) {
            p.add(at, format!("`{name}` is never set (S10)"));
        }
    }
    for name in &s.join_env {
        if ruled(name) && !NEVER_SET.contains(&name.as_str()) {
            p.add(
                at,
                format!("`{name}` is an S10 setting and comes from the image, not `join_env`"),
            );
        }
    }
    for (cert, ca) in CLIENT_CA_WITH {
        if s.env.contains_key(cert) && !s.env.contains_key(ca) {
            p.add(
                at,
                format!(
                    "`{cert}` without `{ca}`: the listener must require a client certificate (S10)"
                ),
            );
        }
    }
    for (name, value) in &s.env {
        if value.contains(PEOPLE_BUNDLE) && !PEOPLE_BUNDLE_READERS.contains(&name.as_str()) {
            p.add(
                at,
                format!(
                    "`{name}` names `{PEOPLE_BUNDLE}`, which holds the People root: only `{}` and `{}` read it (I7)",
                    PEOPLE_BUNDLE_READERS[0], PEOPLE_BUNDLE_READERS[1]
                ),
            );
        }
    }
    let bind = s.env.get(BIND_SUBJECT).map(String::as_str);
    if s.env.contains_key(CONTROLPLANE_CLIENT_CA) && bind != Some("true") {
        p.add(
            at,
            format!("a control-plane client CA needs `{BIND_SUBJECT} = \"true\"` (S10)"),
        );
    } else if bind.is_some_and(|v| v != "true") {
        p.add(at, format!("`{BIND_SUBJECT}` must be \"true\" (S10)"));
    }
    for name in METRICS_BINDS.into_iter().chain([BOOTSTRAP_BIND]) {
        if let Some(value) = s.env.get(name) {
            let loopback = value
                .parse::<SocketAddr>()
                .is_ok_and(|a| a.ip().is_loopback() && a.port() != 0);
            if !loopback {
                p.add(
                    at,
                    format!("`{name}` must be a loopback address and port, not `{value}` (S10)"),
                );
            }
        }
    }
}

#[cfg(test)]
mod tests;
