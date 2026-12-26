//! The storage brokers a service starts from, newer than the join's
//! (init.md, "Launchers"). The join writes `FELIX_BROKERS` once, before a
//! first core machine has any storage machine to name. The service's renewal
//! helper asks the issuer for the list from then on and keeps it in the
//! service's credential directory, and the launcher puts it in the place of
//! the join's at each start.
//!
//! The helper, the launcher and the service share a uid, so the list tells
//! the service nothing that its own files couldn't. It can name no more than
//! addresses: anything else and the join's value stays.

use crate::launch::{MAX_VALUE, Value};

/// The value it replaces.
pub(crate) const NAME: &str = "FELIX_BROKERS";
/// The file's name (`ninelives_join::brokers::FILE`).
pub(crate) const FILE: &str = "brokers";

/// The list in the file's bytes, if that is what they are: addresses with
/// ports, and commas between them, as the issuer writes `FELIX_BROKERS`.
pub(crate) fn list(bytes: &[u8]) -> Option<&str> {
    let list = std::str::from_utf8(bytes).ok()?;
    let address = |one: &str| one.parse::<std::net::SocketAddr>().is_ok();
    (list.len() <= MAX_VALUE && list.split(',').all(address)).then_some(list)
}

/// The start's values, with `newer` in the place of the join's list.
pub(crate) fn over<'a>(values: &[Value<'a>], newer: Option<&'a str>) -> Vec<Value<'a>> {
    values
        .iter()
        .map(|&(name, value)| match newer {
            Some(list) if name == NAME => (name, list),
            _ => (name, value),
        })
        .collect()
}

#[cfg(all(target_os = "linux", not(test)))]
pub(crate) mod linux {
    use rustix::fs::{CWD, FileType, Mode, OFlags, fstat, openat};
    use rustix::io::{Errno, read};

    use super::MAX_VALUE;

    /// The file's bytes, or `None` for one that isn't there, can't be read,
    /// isn't a regular file or is longer than a value. A link as its last
    /// name is refused, and the open doesn't wait for a pipe's other end.
    pub(crate) fn kept(path: &str) -> Option<Vec<u8>> {
        let flags =
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NOCTTY | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let fd = openat(CWD, path, flags, Mode::empty()).ok()?;
        if FileType::from_raw_mode(fstat(&fd).ok()?.st_mode) != FileType::RegularFile {
            return None;
        }
        let mut bytes = Vec::new();
        let mut buffer = [0u8; 256];
        loop {
            match read(&fd, &mut buffer) {
                Ok(0) => return Some(bytes),
                Ok(n) => bytes.extend_from_slice(buffer.get(..n)?),
                Err(Errno::INTR) => {}
                Err(_) => return None,
            }
            if bytes.len() > MAX_VALUE {
                return None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_addresses_with_ports_are_a_list() {
        for good in ["10.0.0.21:7000", "10.0.0.21:7000,[fd00::22]:7000"] {
            assert_eq!(list(good.as_bytes()), Some(good));
        }
        let long = vec!["10.0.0.21:7000"; 69].join(",");
        for bad in [
            "",
            "10.0.0.21",
            "10.0.0.21:7000\n",
            "10.0.0.21:7000,",
            "storage-1:7000",
            "a=b",
            long.as_str(),
        ] {
            assert_eq!(list(bad.as_bytes()), None, "{bad:?}");
        }
        assert_eq!(list(b"10.0.0.21:7000\0"), None);
        assert_eq!(list(&[0xff]), None);
    }

    #[test]
    fn a_newer_list_takes_the_joins_place_and_nothing_elses() {
        let values = [
            ("FELIXD_NODE_ID", "core-1"),
            (NAME, ""),
            ("FELIX_SERVER_NAME", "b"),
        ];
        assert_eq!(over(&values, None), values);
        assert_eq!(
            over(&values, Some("10.0.0.21:7000")),
            [values[0], (NAME, "10.0.0.21:7000"), values[2]]
        );
        // A service that doesn't take the list is given none.
        assert_eq!(over(&values[..1], Some("10.0.0.21:7000")), values[..1]);
    }
}
