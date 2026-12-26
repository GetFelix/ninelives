//! Who to talk to and as whom.
//!
//! The token and key files must be the user's own and private (I7), and they
//! are checked again on every read.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// A broker to dial: an address, or a `host:port` name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Broker {
    Addr(std::net::SocketAddr),
    Name(String),
}

/// How to reach Felix, and as whom. Nothing here has a default that reaches a
/// network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conn {
    pub brokers: Vec<Broker>,
    pub server_name: String,
    pub tenant: String,
    pub namespace: String,
    pub token_file: PathBuf,
    pub ca_file: PathBuf,
    pub identity: Option<(PathBuf, PathBuf)>,
    pub timeout: Duration,
}

/// Reads one broker as people give it, `host:port` or `address:port`.
pub fn broker(text: &str) -> Result<Broker, String> {
    if let Ok(addr) = text.parse() {
        return Ok(Broker::Addr(addr));
    }
    match text.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && port.parse::<u16>().is_ok() => {
            Ok(Broker::Name(text.to_owned()))
        }
        _ => Err(format!("broker {text:?} is not host:port")),
    }
}

/// Refuses a secret file that is not a regular file, not the user's own, or
/// readable by anyone else (I7).
pub fn check_private(path: &Path) -> Result<(), String> {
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
pub fn check_files(conn: &Conn) -> Result<(), String> {
    check_private(&conn.token_file)?;
    if let Some((_, key)) = &conn.identity {
        check_private(key)?;
    }
    if !conn.ca_file.is_file() {
        return Err(format!("{} is not a file", conn.ca_file.display()));
    }
    Ok(())
}

/// When each file a connection reads was last changed.
pub fn changed(conn: &Conn) -> Vec<Option<SystemTime>> {
    let identity = conn.identity.iter().flat_map(|(cert, key)| [cert, key]);
    [&conn.token_file, &conn.ca_file]
        .into_iter()
        .chain(identity)
        .map(|path| std::fs::metadata(path).and_then(|m| m.modified()).ok())
        .collect()
}

/// Reads the token, checking the file again each time.
pub fn read_token(path: &Path) -> Result<String, String> {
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
        assert!(check_private(Path::new("/nonexistent/token")).is_err());
    }

    #[test]
    fn i7_checks_the_key_before_connecting() {
        let mut conn = Conn {
            brokers: vec![broker("10.0.0.1:7000").unwrap()],
            server_name: "felix.example".into(),
            tenant: "t".into(),
            namespace: "default".into(),
            token_file: scratch("token", 0o600),
            ca_file: scratch("ca", 0o644),
            identity: None,
            timeout: Duration::from_secs(30),
        };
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

    #[test]
    fn a_broker_is_an_address_or_a_name_with_a_port() {
        assert!(matches!(broker("10.0.0.1:7000"), Ok(Broker::Addr(_))));
        assert!(matches!(broker("[::1]:7000"), Ok(Broker::Addr(_))));
        assert!(matches!(broker("felix.example:7000"), Ok(Broker::Name(_))));
        for bad in ["", "felix.example", ":7000", "felix.example:x"] {
            assert!(broker(bad).is_err(), "{bad}");
        }
    }
}
