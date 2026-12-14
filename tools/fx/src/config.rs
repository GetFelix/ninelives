//! Who fx talks to and as whom: flags, or the environment beside them.
//!
//! No setting has a default that reaches a network. A CA file, a server name
//! and a token file are required, and the token and key files must be the
//! user's own and private (I7).

use std::path::{Path, PathBuf};
use std::time::Duration;

/// A broker to dial: an address, or a `host:port` name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Broker {
    Addr(std::net::SocketAddr),
    Name(String),
}

/// What `fx` was asked to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Command {
    Help,
    Version,
    Why {
        record: String,
        json: bool,
        conn: Box<Conn>,
    },
}

/// How to reach Felix, and as whom.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Conn {
    pub(crate) brokers: Vec<Broker>,
    pub(crate) server_name: String,
    pub(crate) tenant: String,
    pub(crate) namespace: String,
    pub(crate) token_file: PathBuf,
    pub(crate) ca_file: PathBuf,
    pub(crate) identity: Option<(PathBuf, PathBuf)>,
    pub(crate) timeout: Duration,
}

pub(crate) const USAGE: &str = "\
usage: fx why <path>@<offset> [--json] [settings]

Walks back from a record to the input that produced it, through every
workload on the way, and prints each step.

Paths: /proc/<id> (a workload's outputs), /stream/<name>, /sys/<name>.

Settings, each a flag or the environment variable beside it:
  --brokers <host:port,...>  FX_BROKERS       required
  --server-name <name>       FX_SERVER_NAME   required, the name on the brokers' certificate
  --tenant <id>              FX_TENANT        required
  --namespace <name>         FX_NAMESPACE     default \"default\"
  --token-file <path>        FX_TOKEN_FILE    required, your Felix token, private to you
  --ca-file <path>           FX_CA_FILE       required, the cluster CA
  --cert-file <path>         FX_CERT_FILE     your client certificate, with --key-file
  --key-file <path>          FX_KEY_FILE      its key, private to you
  --timeout-secs <n>         FX_TIMEOUT_SECS  default 30

Exit status: 0 when the walk reached its end, 1 when it stopped early,
2 for a usage, settings or connection error.
";

const SETTINGS: [(&str, &str); 9] = [
    ("--brokers", "FX_BROKERS"),
    ("--server-name", "FX_SERVER_NAME"),
    ("--tenant", "FX_TENANT"),
    ("--namespace", "FX_NAMESPACE"),
    ("--token-file", "FX_TOKEN_FILE"),
    ("--ca-file", "FX_CA_FILE"),
    ("--cert-file", "FX_CERT_FILE"),
    ("--key-file", "FX_KEY_FILE"),
    ("--timeout-secs", "FX_TIMEOUT_SECS"),
];

/// Parses the command line, taking unset settings from `env`.
pub(crate) fn parse(
    args: &[String],
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Command, String> {
    let mut args = args.iter();
    let command = match args.next().map(String::as_str) {
        None | Some("help" | "-h" | "--help") => return Ok(Command::Help),
        Some("--version" | "version") => return Ok(Command::Version),
        Some("why") => "why",
        Some(other) => {
            return Err(format!(
                "unknown command {:?}",
                crate::render::escape(other.as_bytes())
            ));
        }
    };
    debug_assert_eq!(command, "why");
    let mut record = None;
    let mut json = false;
    let mut given: Vec<(&str, String)> = Vec::new();
    while let Some(arg) = args.next() {
        if arg == "--json" {
            json = true;
        } else if arg == "-h" || arg == "--help" {
            return Ok(Command::Help);
        } else if let Some((flag, _)) = SETTINGS.iter().find(|(f, _)| f == arg) {
            let value = args.next().ok_or_else(|| format!("{flag} needs a value"))?;
            if given.iter().any(|(f, _)| f == flag) {
                return Err(format!("{flag} given twice"));
            }
            given.push((flag, value.clone()));
        } else if arg.starts_with('-') {
            return Err(format!(
                "unknown flag {:?}",
                crate::render::escape(arg.as_bytes())
            ));
        } else if record.is_none() {
            record = Some(arg.clone());
        } else {
            return Err("give one record".to_owned());
        }
    }
    let record = record.ok_or("give a record, such as /proc/stats@41")?;
    let get = |flag: &str| -> Option<String> {
        given
            .iter()
            .find(|(f, _)| *f == flag)
            .map(|(_, v)| v.clone())
            .or_else(|| {
                SETTINGS
                    .iter()
                    .find(|(f, _)| *f == flag)
                    .and_then(|(_, var)| env(var))
            })
            .filter(|v| !v.is_empty())
    };
    let need = |flag: &str| -> Result<String, String> {
        get(flag).ok_or_else(|| {
            let var = SETTINGS
                .iter()
                .find(|(f, _)| *f == flag)
                .map_or("", |(_, v)| *v);
            format!("{flag} or {var} is required")
        })
    };
    let brokers = need("--brokers")?
        .split(',')
        .map(|b| broker(b.trim()))
        .collect::<Result<Vec<_>, _>>()?;
    let namespace = get("--namespace").unwrap_or_else(|| "default".to_owned());
    if namespace.ends_with(".sys") || !crate::path::valid_stream(&namespace) {
        return Err("the namespace is a workload namespace, not one ending in .sys".to_owned());
    }
    let identity = match (get("--cert-file"), get("--key-file")) {
        (Some(cert), Some(key)) => Some((PathBuf::from(cert), PathBuf::from(key))),
        (None, None) => None,
        _ => return Err("--cert-file and --key-file go together".to_owned()),
    };
    let timeout = match get("--timeout-secs") {
        None => 30,
        Some(t) => t
            .parse::<u64>()
            .ok()
            .filter(|t| (1..=3600).contains(t))
            .ok_or("--timeout-secs is 1 to 3600")?,
    };
    Ok(Command::Why {
        record,
        json,
        conn: Box::new(Conn {
            brokers,
            server_name: need("--server-name")?,
            tenant: need("--tenant")?,
            namespace,
            token_file: need("--token-file")?.into(),
            ca_file: need("--ca-file")?.into(),
            identity,
            timeout: Duration::from_secs(timeout),
        }),
    })
}

fn broker(text: &str) -> Result<Broker, String> {
    if let Ok(addr) = text.parse() {
        return Ok(Broker::Addr(addr));
    }
    match text.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && port.parse::<u16>().is_ok() => {
            Ok(Broker::Name(text.to_owned()))
        }
        _ => Err(format!(
            "broker {:?} is not host:port",
            crate::render::escape(text.as_bytes())
        )),
    }
}

/// Refuses a secret file that is not a regular file, not the user's own, or
/// readable by anyone else (I7).
pub(crate) fn check_private(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let shown = path.display();
    let meta = std::fs::metadata(path).map_err(|e| format!("{shown}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{shown} is not a regular file"));
    }
    if meta.uid() != rustix::process::geteuid().as_raw() {
        return Err(format!("{shown} belongs to another user"));
    }
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(format!(
            "{shown} can be read or written by others; chmod 600 it"
        ));
    }
    Ok(())
}

/// Checks the files a connection needs before anything is dialled (I7).
pub(crate) fn check_files(conn: &Conn) -> Result<(), String> {
    check_private(&conn.token_file)?;
    if let Some((_, key)) = &conn.identity {
        check_private(key)?;
    }
    if !conn.ca_file.is_file() {
        return Err(format!("{} is not a file", conn.ca_file.display()));
    }
    Ok(())
}

/// Reads the token, checking the file again each time.
pub(crate) fn read_token(path: &Path) -> Result<String, String> {
    check_private(path)?;
    let token = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let token = token.trim();
    if token.is_empty() || token.contains(char::is_whitespace) {
        return Err(format!("{} does not hold one token", path.display()));
    }
    Ok(token.to_owned())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    fn full() -> Vec<String> {
        args(&[
            "why",
            "/proc/stats@41",
            "--brokers",
            "10.0.0.1:7000,broker.example:7000",
            "--server-name",
            "felix.example",
            "--tenant",
            "t1",
            "--token-file",
            "/tmp/token",
            "--ca-file",
            "/tmp/ca.pem",
        ])
    }

    fn none(_: &str) -> Option<String> {
        None
    }

    #[test]
    fn reads_flags_with_defaults() {
        let Command::Why { record, json, conn } = parse(&full(), &none).unwrap() else {
            panic!()
        };
        assert_eq!(record, "/proc/stats@41");
        assert!(!json);
        assert_eq!(conn.namespace, "default");
        assert_eq!(conn.timeout, Duration::from_secs(30));
        assert_eq!(conn.brokers.len(), 2);
        assert_eq!(conn.brokers[1], Broker::Name("broker.example:7000".into()));
        assert!(conn.identity.is_none());
    }

    #[test]
    fn i7_refuses_to_start_without_a_ca_server_name_or_token() {
        for drop in [
            "--ca-file",
            "--server-name",
            "--token-file",
            "--brokers",
            "--tenant",
        ] {
            let mut a = full();
            let i = a.iter().position(|x| x == drop).unwrap();
            a.drain(i..i + 2);
            let error = parse(&a, &none).unwrap_err();
            assert!(error.contains(drop), "{drop}: {error}");
        }
        let mut a = full();
        a.extend(args(&["--cert-file", "/tmp/c.pem"]));
        assert!(parse(&a, &none).is_err());
    }

    #[test]
    fn the_environment_fills_what_flags_leave_out() {
        let env = |var: &str| match var {
            "FX_CA_FILE" => Some("/env/ca.pem".to_owned()),
            "FX_NAMESPACE" => Some("prod".to_owned()),
            "FX_SERVER_NAME" => Some("ignored.example".to_owned()),
            _ => None,
        };
        let mut a = full();
        let i = a.iter().position(|x| x == "--ca-file").unwrap();
        a.drain(i..i + 2);
        let Command::Why { conn, .. } = parse(&a, &env).unwrap() else {
            panic!()
        };
        assert_eq!(conn.ca_file, PathBuf::from("/env/ca.pem"));
        assert_eq!(conn.namespace, "prod");
        // A flag wins over the environment.
        assert_eq!(conn.server_name, "felix.example");
    }

    #[test]
    fn refuses_bad_settings() {
        for extra in [
            &["--namespace", "prod.sys"][..],
            &["--timeout-secs", "0"],
            &["--timeout-secs", "x"],
            &["--tenant", "t2"],
            &["--token", "secret"],
            &["/proc/other@1"],
        ] {
            let mut a = full();
            a.extend(args(extra));
            assert!(parse(&a, &none).is_err(), "{extra:?}");
        }
        let mut a = full();
        let i = a.iter().position(|x| x == "--brokers").unwrap();
        a[i + 1] = "no-port".into();
        assert!(parse(&a, &none).is_err());
        assert!(parse(&args(&["fetch"]), &none).is_err());
        assert_eq!(parse(&args(&[]), &none), Ok(Command::Help));
    }

    fn scratch(name: &str, mode: u32) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("fx-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        fs::write(&path, "tok3n\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    #[test]
    fn i7_refuses_token_and_key_files_others_can_read() {
        let private = scratch("private", 0o600);
        assert_eq!(read_token(&private).unwrap(), "tok3n");
        for mode in [0o640, 0o604, 0o660, 0o644] {
            let loose = scratch(&format!("loose-{mode:o}"), mode);
            assert!(check_private(&loose).is_err(), "{mode:o}");
            assert!(read_token(&loose).is_err(), "{mode:o}");
        }
        assert!(check_private(&std::env::temp_dir()).is_err());
        assert!(check_private(Path::new("/nonexistent/fx-token")).is_err());
    }

    #[test]
    fn i7_checks_the_key_before_connecting() {
        let Command::Why { mut conn, .. } = parse(&full(), &none).unwrap() else {
            panic!()
        };
        conn.token_file = scratch("token", 0o600);
        conn.ca_file = scratch("ca", 0o644);
        assert_eq!(check_files(&conn), Ok(()));
        conn.identity = Some((scratch("cert", 0o644), scratch("key", 0o644)));
        assert!(check_files(&conn).unwrap_err().contains("key"));
        conn.identity = Some((scratch("cert", 0o644), scratch("key2", 0o600)));
        assert_eq!(check_files(&conn), Ok(()));
    }

    #[test]
    fn a_token_file_must_hold_one_token() {
        let path = scratch("two", 0o600);
        fs::write(&path, "a b").unwrap();
        assert!(read_token(&path).is_err());
        fs::write(&path, "\n").unwrap();
        assert!(read_token(&path).is_err());
    }
}
