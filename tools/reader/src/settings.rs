//! The settings of a connection, the same for every program that reads a
//! cluster: `fx` takes them as flags or from the environment, mission control
//! as fields. Whoever asks for them says what is wrong in its own words.

use std::path::PathBuf;
use std::time::Duration;

use crate::conn::{Broker, Conn, Credentials, Held, broker};
use crate::path::valid_stream;

/// How long to wait for an answer unless a person says otherwise.
pub const TIMEOUT_SECS: u64 = 30;
pub const NAMESPACE: &str = "default";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Setting {
    Brokers,
    ServerName,
    Tenant,
    Namespace,
    TokenFile,
    CaFile,
    CertFile,
    KeyFile,
    TimeoutSecs,
}

impl Setting {
    pub const ALL: [Setting; 9] = [
        Setting::Brokers,
        Setting::ServerName,
        Setting::Tenant,
        Setting::Namespace,
        Setting::TokenFile,
        Setting::CaFile,
        Setting::CertFile,
        Setting::KeyFile,
        Setting::TimeoutSecs,
    ];

    /// The flag `fx` takes it as.
    pub fn flag(self) -> &'static str {
        match self {
            Setting::Brokers => "--brokers",
            Setting::ServerName => "--server-name",
            Setting::Tenant => "--tenant",
            Setting::Namespace => "--namespace",
            Setting::TokenFile => "--token-file",
            Setting::CaFile => "--ca-file",
            Setting::CertFile => "--cert-file",
            Setting::KeyFile => "--key-file",
            Setting::TimeoutSecs => "--timeout-secs",
        }
    }

    /// The environment variable every program reads it from.
    pub fn var(self) -> &'static str {
        match self {
            Setting::Brokers => "FX_BROKERS",
            Setting::ServerName => "FX_SERVER_NAME",
            Setting::Tenant => "FX_TENANT",
            Setting::Namespace => "FX_NAMESPACE",
            Setting::TokenFile => "FX_TOKEN_FILE",
            Setting::CaFile => "FX_CA_FILE",
            Setting::CertFile => "FX_CERT_FILE",
            Setting::KeyFile => "FX_KEY_FILE",
            Setting::TimeoutSecs => "FX_TIMEOUT_SECS",
        }
    }
}

/// What is wrong with one setting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fault {
    /// It is required and was not given.
    Missing,
    /// A certificate or a key was given without the other. The setting is the
    /// missing one.
    Apart,
    /// It was given and cannot be used.
    Bad(String),
}

/// Makes a connection's settings from what `get` answers for each; an empty
/// answer is no answer. Gives every fault, so a form can show them together.
/// Opens no file and dials nothing.
pub fn conn(get: &dyn Fn(Setting) -> Option<String>) -> Result<Conn, Vec<(Setting, Fault)>> {
    build(get, None)
}

/// [`conn`] for credentials a program holds, a signed-in person's: the
/// token, certificate and key settings are not read.
pub fn conn_held(
    get: &dyn Fn(Setting) -> Option<String>,
    held: Held,
) -> Result<Conn, Vec<(Setting, Fault)>> {
    build(get, Some(held))
}

fn build(
    get: &dyn Fn(Setting) -> Option<String>,
    held: Option<Held>,
) -> Result<Conn, Vec<(Setting, Fault)>> {
    let mut faults = Vec::new();
    let files = held.is_none();
    let get = |s: Setting| {
        get(s).filter(|v| !v.is_empty()).filter(|_| {
            files || !matches!(s, Setting::TokenFile | Setting::CertFile | Setting::KeyFile)
        })
    };

    let mut brokers: Vec<Broker> = Vec::new();
    match get(Setting::Brokers) {
        None => faults.push((Setting::Brokers, Fault::Missing)),
        Some(all) => {
            let read: Result<Vec<_>, _> = all.split(',').map(|b| broker(b.trim())).collect();
            match read {
                Ok(read) => brokers = read,
                Err(why) => faults.push((Setting::Brokers, Fault::Bad(why))),
            }
        }
    }
    let namespace = get(Setting::Namespace).unwrap_or_else(|| NAMESPACE.to_owned());
    if namespace.ends_with(".sys") || !valid_stream(&namespace) {
        faults.push((
            Setting::Namespace,
            Fault::Bad("the namespace is a workload namespace, not one ending in .sys".to_owned()),
        ));
    }
    let identity = match (get(Setting::CertFile), get(Setting::KeyFile)) {
        (Some(cert), Some(key)) => Some((PathBuf::from(cert), PathBuf::from(key))),
        (None, None) => None,
        (None, Some(_)) => {
            faults.push((Setting::CertFile, Fault::Apart));
            None
        }
        (Some(_), None) => {
            faults.push((Setting::KeyFile, Fault::Apart));
            None
        }
    };
    let timeout = match get(Setting::TimeoutSecs) {
        None => TIMEOUT_SECS,
        Some(t) => match t.parse::<u64>().ok().filter(|t| (1..=3600).contains(t)) {
            Some(t) => t,
            None => {
                faults.push((
                    Setting::TimeoutSecs,
                    Fault::Bad("1 to 3600 seconds".to_owned()),
                ));
                TIMEOUT_SECS
            }
        },
    };
    let mut need = |s: Setting| {
        get(s).unwrap_or_else(|| {
            faults.push((s, Fault::Missing));
            String::new()
        })
    };
    let server_name = need(Setting::ServerName);
    let tenant = need(Setting::Tenant);
    let credentials = match held {
        Some(held) => Credentials::Held(held),
        None => Credentials::Files {
            token: need(Setting::TokenFile).into(),
            identity,
        },
    };
    let conn = Conn {
        brokers,
        server_name,
        tenant,
        namespace,
        credentials,
        ca_file: need(Setting::CaFile).into(),
        timeout: Duration::from_secs(timeout),
    };
    if faults.is_empty() {
        Ok(conn)
    } else {
        Err(faults)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn given(all: &[(Setting, &str)]) -> Result<Conn, Vec<(Setting, Fault)>> {
        conn(&|s| {
            all.iter()
                .find(|(k, _)| *k == s)
                .map(|(_, v)| (*v).to_owned())
        })
    }

    const ENOUGH: [(Setting, &str); 5] = [
        (Setting::Brokers, "10.0.0.1:7443, b.example:7443"),
        (Setting::ServerName, "brokers"),
        (Setting::Tenant, "acme"),
        (Setting::TokenFile, "/t"),
        (Setting::CaFile, "/ca"),
    ];

    fn with(more: &[(Setting, &str)]) -> Result<Conn, Vec<(Setting, Fault)>> {
        let mut all = more.to_vec();
        all.extend(ENOUGH);
        given(&all)
    }

    #[test]
    fn the_required_settings_are_enough() {
        let conn = given(&ENOUGH).unwrap();
        assert_eq!(conn.brokers.len(), 2);
        assert_eq!(conn.namespace, NAMESPACE);
        assert_eq!(conn.timeout, Duration::from_secs(TIMEOUT_SECS));
        assert_eq!(conn.credentials, Credentials::token_file("/t"));
    }

    #[test]
    fn every_missing_setting_is_named_at_once() {
        let faults = given(&[(Setting::Tenant, "")]).unwrap_err();
        let missing: Vec<_> = faults.iter().map(|(s, _)| *s).collect();
        assert_eq!(
            missing,
            [
                Setting::Brokers,
                Setting::ServerName,
                Setting::Tenant,
                Setting::TokenFile,
                Setting::CaFile
            ]
        );
        assert!(faults.iter().all(|(_, f)| *f == Fault::Missing));
    }

    struct Nobody;

    impl crate::conn::Presents for Nobody {
        fn prepare(&self) -> Result<(), String> {
            Ok(())
        }
        fn identity(&self) -> Result<crate::conn::Identity, String> {
            Err("none".to_owned())
        }
        fn token(&self) -> Result<String, String> {
            Err("none".to_owned())
        }
    }

    #[test]
    fn held_credentials_take_no_token_certificate_or_key_setting() {
        let held = Held(std::sync::Arc::new(Nobody));
        let get = |all: &'static [(Setting, &'static str)]| {
            move |s: Setting| {
                all.iter()
                    .find(|(k, _)| *k == s)
                    .map(|(_, v)| (*v).to_owned())
            }
        };
        let conn = conn_held(
            &get(&[
                (Setting::Brokers, "10.0.0.1:7443"),
                (Setting::ServerName, "brokers"),
                (Setting::Tenant, "acme"),
                (Setting::CaFile, "/ca"),
                // Not read: the held credentials are presented.
                (Setting::KeyFile, "/k"),
            ]),
            held.clone(),
        )
        .unwrap();
        assert_eq!(conn.credentials, Credentials::Held(held.clone()));
        let faults = conn_held(&get(&[(Setting::TokenFile, "/t")]), held).unwrap_err();
        let missing: Vec<_> = faults.iter().map(|(s, _)| *s).collect();
        assert_eq!(
            missing,
            [
                Setting::Brokers,
                Setting::ServerName,
                Setting::Tenant,
                Setting::CaFile
            ]
        );
    }

    #[test]
    fn a_certificate_and_its_key_go_together() {
        let both = with(&[(Setting::CertFile, "/c"), (Setting::KeyFile, "/k")]).unwrap();
        assert_eq!(
            both.credentials,
            Credentials::Files {
                token: "/t".into(),
                identity: Some(("/c".into(), "/k".into()))
            }
        );
        for (one, other) in [
            (Setting::CertFile, Setting::KeyFile),
            (Setting::KeyFile, Setting::CertFile),
        ] {
            assert_eq!(with(&[(one, "/x")]).unwrap_err(), [(other, Fault::Apart)]);
        }
    }

    #[test]
    fn what_cannot_be_used_is_refused() {
        for (setting, value) in [
            (Setting::Brokers, "10.0.0.1"),
            (Setting::Brokers, "10.0.0.1:7443,"),
            (Setting::Namespace, "default.sys"),
            (Setting::TimeoutSecs, "0"),
            (Setting::TimeoutSecs, "3601"),
            (Setting::TimeoutSecs, "soon"),
        ] {
            let faults = with(&[(setting, value)]).unwrap_err();
            assert!(
                matches!(faults.as_slice(), [(s, Fault::Bad(_))] if *s == setting),
                "{value}: {faults:?}"
            );
        }
    }

    #[test]
    fn no_two_settings_share_a_flag_or_a_variable() {
        for (i, a) in Setting::ALL.iter().enumerate() {
            for b in Setting::ALL.iter().skip(i + 1) {
                assert_ne!(a.flag(), b.flag());
                assert_ne!(a.var(), b.var());
            }
        }
    }
}
