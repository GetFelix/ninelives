//! Who to talk to and as whom.
//!
//! The token and key files must be the user's own and private (I7), and they
//! are checked again on every read. A signed-in person's token and client
//! certificate are held in memory instead, and their key is in no file
//! (sign-in.md, I2): [`Credentials::Held`].

use std::path::{Path, PathBuf};
use std::sync::Arc;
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
    pub credentials: Credentials,
    pub ca_file: PathBuf,
    pub timeout: Duration,
}

/// What the connection presents: the token, and the client certificate
/// where the listener asks for one (S10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Credentials {
    /// A token file, read again each time a stream opens, and the client
    /// certificate and key files, both or neither.
    Files {
        token: PathBuf,
        identity: Option<(PathBuf, PathBuf)>,
    },
    /// A token and a certificate the program holds, a signed-in person's,
    /// whose key is in a key store and never in a file (sign-in.md, I2). No
    /// file is read for them.
    Held(Held),
}

impl Credentials {
    /// Files, with no client certificate.
    pub fn token_file(token: impl Into<PathBuf>) -> Credentials {
        Credentials::Files {
            token: token.into(),
            identity: None,
        }
    }
}

/// A client certificate chain, leaf first, and its PKCS#8 key, all DER.
pub struct Identity {
    pub chain: Vec<Vec<u8>>,
    pub key: Vec<u8>,
}

/// What a program holds in memory to present: a certificate chain with its
/// key, and a token issued to that certificate's principal.
pub trait Presents: Send + Sync {
    /// Readies what is presented before the first connection, which may
    /// reach the network: a person's session refreshes its token there. The
    /// program calls it before it connects; the reader never does.
    fn prepare(&self) -> Result<(), String>;
    /// The client certificate chain and its key.
    fn identity(&self) -> Result<Identity, String>;
    /// The token to present now.
    fn token(&self) -> Result<String, String>;
}

/// Credentials held in memory, shared by every connection that presents
/// them. Two are equal only when they are the same holder, and neither is
/// ever printed.
#[derive(Clone)]
pub struct Held(pub Arc<dyn Presents>);

impl std::fmt::Debug for Held {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Held(..)")
    }
}

impl PartialEq for Held {
    fn eq(&self, other: &Held) -> bool {
        std::ptr::addr_eq(Arc::as_ptr(&self.0), Arc::as_ptr(&other.0))
    }
}

impl Eq for Held {}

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
    if let Credentials::Files { token, identity } = &conn.credentials {
        check_private(token)?;
        if let Some((_, key)) = identity {
            check_private(key)?;
        }
    }
    if !conn.ca_file.is_file() {
        return Err(format!("{} is not a file", conn.ca_file.display()));
    }
    Ok(())
}

/// When each file a connection reads was last changed.
pub fn changed(conn: &Conn) -> Vec<Option<SystemTime>> {
    let files: Vec<&PathBuf> = match &conn.credentials {
        Credentials::Files { token, identity } => std::iter::once(token)
            .chain(identity.iter().flat_map(|(cert, key)| [cert, key]))
            .collect(),
        Credentials::Held(_) => Vec::new(),
    };
    std::iter::once(&conn.ca_file)
        .chain(files)
        .map(|path| std::fs::metadata(path).and_then(|m| m.modified()).ok())
        .collect()
}

/// The token the connection presents now: the token file's, read again, or
/// the one held.
pub fn token(conn: &Conn) -> Result<String, String> {
    match &conn.credentials {
        Credentials::Files { token, .. } => read_token(token),
        Credentials::Held(held) => held.0.token(),
    }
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
            credentials: Credentials::token_file(scratch("token", 0o600)),
            ca_file: scratch("ca", 0o644),
            timeout: Duration::from_secs(30),
        };
        assert_eq!(check_files(&conn), Ok(()));
        let with = |cert: PathBuf, key: PathBuf| Credentials::Files {
            token: scratch("token", 0o600),
            identity: Some((cert, key)),
        };
        conn.credentials = with(scratch("cert", 0o644), scratch("key", 0o644));
        assert!(check_files(&conn).unwrap_err().contains("key"));
        conn.credentials = with(scratch("cert", 0o644), scratch("key2", 0o600));
        assert_eq!(check_files(&conn), Ok(()));
    }

    struct Holder;

    impl Presents for Holder {
        fn prepare(&self) -> Result<(), String> {
            Ok(())
        }
        fn identity(&self) -> Result<Identity, String> {
            Err("none".to_owned())
        }
        fn token(&self) -> Result<String, String> {
            Ok("h3ld".to_owned())
        }
    }

    #[test]
    fn held_credentials_read_no_file_and_are_never_shown() {
        let held = Held(Arc::new(Holder));
        let conn = Conn {
            brokers: Vec::new(),
            server_name: "felix.example".into(),
            tenant: "t".into(),
            namespace: "default".into(),
            credentials: Credentials::Held(held.clone()),
            ca_file: scratch("ca-held", 0o644),
            timeout: Duration::from_secs(30),
        };
        assert_eq!(check_files(&conn), Ok(()));
        assert_eq!(changed(&conn).len(), 1);
        assert_eq!(token(&conn).unwrap(), "h3ld");
        assert!(!format!("{conn:?}").contains("h3ld"));
        assert_eq!(held, held.clone());
        assert_ne!(held, Held(Arc::new(Holder)));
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
