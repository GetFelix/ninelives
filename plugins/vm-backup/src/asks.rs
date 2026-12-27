//! How a backup's step gets its links to the bucket (vm-backup.md, "Keys and
//! credentials"). `nl-backup` has no connection to Felix and `storage-local`
//! has none to the bucket. So the step asks over a descriptor that came with
//! it, one end of a `SOCK_SEQPACKET` pair ([`crate::links::ask`]); the service
//! at the other end puts [`For`] in front, which says whose step it is, and
//! passes it on to `nl-links` on [`ASK`]. The answer on [`REPLY`] is sealed to
//! a key that the step made, so whoever passes it on can't read it.

/// The machines' asks for a step's links.
pub const ASK: &str = "plg.vm-backup.links.ask";
/// The answers, each with its ask's id in front. In memory, and gone after a
/// minute.
pub const REPLY: &str = "plg.vm-backup.links.reply";

/// The longest message between the step and the service, either way.
pub const MAX_MESSAGE: usize = 128 << 10;
/// Before an answer that is passed on: it is `nl-links`'s, sealed.
pub const SEALED: u8 = 0;
/// Before an answer that is the service's own: why there is none, as text.
pub const NONE: u8 = 1;

/// How long an ask's id is, which is the first thing in it.
pub const ID: usize = 16;

const FORMAT: u8 = 1;

/// What the links are for, by its key in a controller's view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Of {
    /// `vm-backup.step.<step>` in vm-backup's.
    Step(String),
    /// `storage-local.volume.<volume>` in vm-placement's: a volume that is made
    /// from a backup.
    Volume(String),
}

/// Whose ask it is. `nl-links` believes none of it: who published the record
/// has to be this machine's service, and the step this machine's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct For {
    pub host: String,
    /// Which joining of the cluster the machine is by (0009).
    pub incarnation: String,
    pub of: Of,
}

fn put(out: &mut Vec<u8>, text: &str) -> Option<()> {
    let n = u8::try_from(text.len()).ok().filter(|n| *n > 0)?;
    out.push(n);
    out.extend_from_slice(text.as_bytes());
    Some(())
}

fn take<'a>(from: &mut &'a [u8]) -> Option<&'a str> {
    let (n, rest) = from.split_first()?;
    let (text, rest) = rest.split_at_checked(usize::from(*n))?;
    *from = rest;
    std::str::from_utf8(text).ok().filter(|t| !t.is_empty())
}

impl For {
    /// The record for [`ASK`], with the step's ask behind. `None` if a name is
    /// longer than any is.
    pub fn record(&self, asked: &[u8]) -> Option<Vec<u8>> {
        let mut out = vec![FORMAT];
        put(&mut out, &self.host)?;
        put(&mut out, &self.incarnation)?;
        let (kind, name) = match &self.of {
            Of::Step(step) => (1, step),
            Of::Volume(volume) => (2, volume),
        };
        out.push(kind);
        put(&mut out, name)?;
        out.extend_from_slice(asked);
        Some(out)
    }

    /// Whose a record is, and the step's ask.
    pub fn read(record: &[u8]) -> Option<(For, &[u8])> {
        let (format, mut rest) = record.split_first()?;
        if *format != FORMAT {
            return None;
        }
        let host = take(&mut rest)?.to_owned();
        let incarnation = take(&mut rest)?.to_owned();
        let (kind, mut rest) = rest.split_first()?;
        let name = take(&mut rest)?.to_owned();
        let of = match kind {
            1 => Of::Step(name),
            2 => Of::Volume(name),
            _ => return None,
        };
        let whose = For {
            host,
            incarnation,
            of,
        };
        Some((whose, rest))
    }
}

/// An ask's id.
pub fn id_of(asked: &[u8]) -> Option<&[u8; ID]> {
    asked.first_chunk::<ID>()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_record_reads_back() {
        for of in [Of::Step("s-1".to_owned()), Of::Volume("v8".to_owned())] {
            let whose = For {
                host: "w1".to_owned(),
                incarnation: "a".repeat(32),
                of,
            };
            let record = whose.record(b"asked").unwrap();
            assert_eq!(For::read(&record), Some((whose.clone(), &b"asked"[..])));
            // Nothing that is cut short reads as another's.
            let names = record.len() - b"asked".len();
            for n in 0..names {
                assert_eq!(For::read(&record[..n]), None, "{n}");
            }
        }
    }

    #[test]
    fn a_name_that_none_has_makes_no_record() {
        for name in [String::new(), "v".repeat(256)] {
            let whose = For {
                host: "w1".to_owned(),
                incarnation: "a".repeat(32),
                of: Of::Step(name),
            };
            assert_eq!(whose.record(b""), None);
        }
    }
}
