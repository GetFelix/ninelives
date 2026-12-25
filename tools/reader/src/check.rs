//! What is wrong with a connection, by the setting to look at. The part that
//! dials is [`crate::felix::Felix::check`].

use crate::conn::{Conn, check_private, read_token};
use crate::settings::Setting;
use crate::walk::ReadError;

/// What the check reads once connected: the cache every page starts from. The
/// key need not exist.
pub(crate) const CACHE: &str = "workloads";
pub(crate) const KEY: &str = "mission-control";

/// Every file that cannot be used, before anything is dialled (I7).
pub fn files(conn: &Conn) -> Vec<(Setting, String)> {
    let mut faults = Vec::new();
    if let Err(why) = read_token(&conn.token_file) {
        faults.push((Setting::TokenFile, why));
    }
    if let Err(why) = std::fs::File::open(&conn.ca_file) {
        faults.push((
            Setting::CaFile,
            format!("{}: {why}", conn.ca_file.display()),
        ));
    }
    if let Some((cert, key)) = &conn.identity {
        if let Err(why) = std::fs::File::open(cert) {
            faults.push((Setting::CertFile, format!("{}: {why}", cert.display())));
        }
        if let Err(why) = check_private(key) {
            faults.push((Setting::KeyFile, why));
        }
    }
    faults
}

/// The setting to look at first when no broker let us in. The client gives
/// the TLS library's words and no kind, so this goes by those; the whole
/// message is shown beside it.
pub(crate) fn at_fault(why: &str) -> Setting {
    let has = |any: &[&str]| any.iter().any(|t| why.contains(t));
    if has(&["not valid for name", "NotValidForName"]) {
        Setting::ServerName
    } else if has(&["UnknownIssuer", "invalid peer certificate"]) {
        Setting::CaFile
    } else if has(&[
        "CertificateRequired",
        "certificate required",
        "peer sent no certificates",
        "UnknownCA",
        "unknown ca",
        "BadCertificate",
        "bad certificate",
    ]) {
        Setting::CertFile
    } else {
        Setting::Brokers
    }
}

/// What to say when the brokers let us in and the first read failed.
pub(crate) fn unread(conn: &Conn, error: ReadError) -> (Setting, String) {
    let place = format!("{} in tenant {}", conn.namespace, conn.tenant);
    match error {
        ReadError::Refused(why) => (
            Setting::TokenFile,
            format!("The brokers accept this token, but it may not read {CACHE} of {place}: {why}"),
        ),
        ReadError::NoStream => (
            Setting::Namespace,
            format!("Connected, but felixd keeps no {CACHE} in {place}."),
        ),
        ReadError::NotReady(why) | ReadError::Failed(why) => (
            Setting::Brokers,
            format!("Connected, but reading {CACHE} failed: {why}"),
        ),
        ReadError::Trimmed { .. } | ReadError::NotWritten => (
            Setting::Brokers,
            format!("Connected, but {CACHE} answered as a stream would."),
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::Duration;

    use super::*;

    fn conn(token: &str, ca: &str) -> Conn {
        Conn {
            brokers: Vec::new(),
            server_name: "brokers".into(),
            tenant: "acme".into(),
            namespace: "default".into(),
            token_file: token.into(),
            ca_file: ca.into(),
            identity: None,
            timeout: Duration::from_secs(1),
        }
    }

    #[test]
    fn every_bad_file_is_named_at_once() {
        let mut c = conn("/nonexistent/token", "/nonexistent/ca");
        c.identity = Some(("/nonexistent/cert".into(), "/nonexistent/key".into()));
        let at: Vec<Setting> = files(&c).into_iter().map(|(s, _)| s).collect();
        assert_eq!(
            at,
            [
                Setting::TokenFile,
                Setting::CaFile,
                Setting::CertFile,
                Setting::KeyFile
            ]
        );
    }

    #[test]
    fn a_bad_token_file_is_named_without_what_it_holds() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("reader-check-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let token: PathBuf = dir.join("token");
        for (held, mode) in [("s3cret and more", 0o600), ("s3cret", 0o644)] {
            std::fs::write(&token, held).unwrap();
            std::fs::set_permissions(&token, std::fs::Permissions::from_mode(mode)).unwrap();
            let c = conn(&token.display().to_string(), &token.display().to_string());
            let faults = files(&c);
            assert!(
                matches!(faults.as_slice(), [(Setting::TokenFile, why)] if !why.contains("s3cret")),
                "{faults:?}"
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_refused_handshake_points_at_its_setting() {
        for (why, setting) in [
            (
                "no broker answered (10.0.0.1:7443: invalid peer certificate: certificate not valid for name \"x\")",
                Setting::ServerName,
            ),
            (
                "no broker answered (10.0.0.1:7443: invalid peer certificate: UnknownIssuer)",
                Setting::CaFile,
            ),
            (
                "the cryptographic handshake failed: error 116: peer sent no certificates",
                Setting::CertFile,
            ),
            ("connecting to Felix took too long", Setting::Brokers),
        ] {
            assert_eq!(at_fault(why), setting, "{why}");
        }
    }

    #[test]
    fn a_refused_first_read_is_the_tokens() {
        let c = conn("/t", "/ca");
        let (at, why) = unread(&c, ReadError::Refused("forbidden".into()));
        assert_eq!(at, Setting::TokenFile);
        assert!(why.contains("default in tenant acme") && why.contains("forbidden"));
        assert_eq!(unread(&c, ReadError::NoStream).0, Setting::Namespace);
    }
}
