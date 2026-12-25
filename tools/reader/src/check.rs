//! What is wrong with a connection, by the setting to look at. The part that
//! dials is [`crate::felix::Felix::check`].

use std::path::Path;

use crate::conn::{Conn, Credentials, check_private, read_token};
use crate::settings::Setting;
use crate::walk::ReadError;

/// What the check reads once connected: the cache every page starts from. The
/// key need not exist.
pub(crate) const CACHE: &str = "workloads";
pub(crate) const KEY: &str = "mission-control";

/// Every file that cannot be used, before anything is dialled (I7). A path
/// that opens nothing is not repeated: people paste the token itself there.
pub fn files(conn: &Conn) -> Vec<(Setting, String)> {
    let token = |path: &Path| read_token(path).map(drop);
    let opens = |_: &Path| Ok(());
    let mut faults = Vec::new();
    let mut look = |at: Setting, path: &Path, then: &dyn Fn(&Path) -> Result<(), String>| {
        // Opening a pipe would wait for someone to write to it.
        let opened = std::fs::metadata(path)
            .and_then(|m| match m.is_file() {
                true => std::fs::File::open(path).map(drop),
                false => Err(std::io::ErrorKind::InvalidInput.into()),
            })
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::InvalidInput => "This is not a regular file.".to_owned(),
                kind => format!("This file cannot be opened: {kind}."),
            });
        if let Err(why) = opened.and_then(|()| then(path)) {
            faults.push((at, why));
        }
    };
    // Held credentials are in no file.
    let files = match &conn.credentials {
        Credentials::Files { token, identity } => Some((token, identity)),
        Credentials::Held(_) => None,
    };
    if let Some((token_file, _)) = files {
        look(Setting::TokenFile, token_file, &token);
    }
    look(Setting::CaFile, &conn.ca_file, &opens);
    if let Some((_, Some((cert, key)))) = files {
        look(Setting::CertFile, cert, &opens);
        look(Setting::KeyFile, key, &check_private);
    }
    faults
}

/// Whether a broker said the token was revoked. The client gives that no kind
/// of its own (https://github.com/GetFelix/felix/issues/4182), only the words.
pub(crate) fn token_revoked(why: &str) -> bool {
    why.contains("credential revoked")
}

/// The setting to look at first when no broker let us in. The client gives
/// the TLS library's words and no kind, so this goes by those; the whole
/// message is shown beside it.
pub(crate) fn at_fault(why: &str) -> Setting {
    let has = |any: &[&str]| any.iter().any(|t| why.contains(t));
    let certificate = ["ertificate", "UnknownIssuer", "UnknownCA", "unknown ca"];
    if has(&["aborted by peer", "closed by peer"]) && has(&certificate) {
        // The broker looked at our certificate, and sends its own reason.
        Setting::CertFile
    } else if has(&[
        "invalid server name",
        "not valid for name",
        "NotValidForName",
    ]) {
        Setting::ServerName
    } else if has(&["invalid peer certificate", "UnknownIssuer"]) {
        Setting::CaFile
    } else if has(&certificate) {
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
            format!(
                "The brokers accept this token, but it may not read {CACHE} of {place}. Check the namespace too: {why}"
            ),
        ),
        ReadError::NoStream => (
            Setting::Namespace,
            format!("Connected, but felixd keeps no {CACHE} in {place}."),
        ),
        ReadError::Unassigned => (
            Setting::Namespace,
            format!(
                "Connected, but no broker has {CACHE} of {place}: felixd never ran there, or \
                 started a moment ago."
            ),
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
            credentials: Credentials::token_file(token),
            ca_file: ca.into(),
            timeout: Duration::from_secs(1),
        }
    }

    #[test]
    fn a_revoked_token_is_known_among_several_answers() {
        // As felix-client 0.8.1 puts it.
        let why = "connect to Felix: no broker answered (10.0.0.1:5000: connection refused; 10.0.0.2:5000: auth rejected: credential revoked)";
        assert!(token_revoked(why));
        assert!(!token_revoked(
            "connect to Felix: no broker answered (10.0.0.1:5000: auth rejected: overloaded)"
        ));
    }

    #[test]
    fn every_bad_file_is_named_at_once() {
        let mut c = conn("/nonexistent/token", "/nonexistent/ca");
        c.credentials = Credentials::Files {
            token: "/nonexistent/token".into(),
            identity: Some(("/nonexistent/cert".into(), "/nonexistent/key".into())),
        };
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
    fn what_is_not_a_regular_file_is_not_opened() {
        let dir = std::env::temp_dir().display().to_string();
        let faults = files(&conn(&dir, "/dev/null"));
        assert_eq!(faults.len(), 2, "{faults:?}");
        assert!(
            faults
                .iter()
                .all(|(_, why)| why == "This is not a regular file.")
        );
    }

    #[test]
    fn a_token_pasted_as_a_path_is_not_repeated() {
        let pasted = "eyJhbGciOiJFZERTQSJ9".repeat(40);
        let mut c = conn(&pasted, &pasted);
        c.credentials = Credentials::Files {
            token: pasted.clone().into(),
            identity: Some((pasted.clone().into(), pasted.into())),
        };
        let faults = files(&c);
        assert_eq!(faults.len(), 4);
        assert!(
            faults.iter().all(|(_, why)| !why.contains("eyJ")),
            "{faults:?}"
        );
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
                "no broker answered (10.0.0.1:7443: aborted by peer: the cryptographic handshake failed: error 116: peer sent no certificates)",
                Setting::CertFile,
            ),
            (
                "aborted by peer: the cryptographic handshake failed: error 48: invalid peer certificate: UnknownIssuer",
                Setting::CertFile,
            ),
            (
                "aborted by peer: the cryptographic handshake failed: error 45: invalid peer certificate: certificate expired",
                Setting::CertFile,
            ),
            ("invalid server name: brokers:7443", Setting::ServerName),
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
        assert_eq!(unread(&c, ReadError::Unassigned).0, Setting::Namespace);
    }
}
