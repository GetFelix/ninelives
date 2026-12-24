//! The attested join's TPM decoders (join/src/tpm.rs): public areas,
//! `TPMS_ATTEST` and signatures, which the join and the issuer each take
//! from the other side.
//!
//! The same bytes go to all four decoders, the event log's included. Each must stay within its
//! bounds on memory, and a public area it accepts must decode again from
//! the bytes it kept, to the same thing, since its name and its pin are
//! hashes of those bytes.

use ninelives_join::tpm::{Attest, Public, Signature, eventlog};

use crate::peak;

/// Room for the decoders' small lists: at most 16 PCR banks.
const SLACK: usize = 1024;
/// How many bytes the decoders may hold for each input byte. A public area
/// keeps its fields and its whole encoding, so each byte is held about
/// twice.
const PER_BYTE: usize = 4;

/// Which decoders accepted the bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Accepted {
    /// `TPM2B_PUBLIC`.
    pub public: bool,
    /// `TPMS_ATTEST`.
    pub attest: bool,
    /// `TPMT_SIGNATURE`.
    pub signature: bool,
    /// The firmware's event log.
    pub eventlog: bool,
}

impl Accepted {
    /// Whether any decoder took them.
    #[must_use]
    pub fn any(self) -> bool {
        self.public || self.attest || self.signature || self.eventlog
    }
}

fn bounded(what: &str, held: usize, len: usize) {
    let limit = SLACK.saturating_add(PER_BYTE.saturating_mul(len));
    assert!(held <= limit, "{what} held {held} bytes for {len}");
}

/// Decodes `data` as each structure and checks the properties above.
///
/// # Panics
///
/// When a property does not hold.
#[must_use]
pub fn check(data: &[u8]) -> Accepted {
    let (public, held) = peak(|| Public::parse_sized(data));
    bounded("public", held, data.len());
    if let Ok(p) = &public {
        assert_eq!(Some(p.encoded.as_slice()), data.get(2..));
        assert_eq!(Public::parse(&p.encoded).as_ref(), Ok(p));
        assert_eq!(p.name().get(2..), Some(p.pin().as_slice()));
    }
    let (attest, held) = peak(|| Attest::parse(data));
    bounded("attest", held, data.len());
    let (signature, held) = peak(|| Signature::parse(data));
    bounded("signature", held, data.len());
    let (log, held) = peak(|| eventlog::replay(data));
    bounded("event log", held, data.len());
    if let Ok(log) = &log {
        // At most one application per event, each at least an event long.
        assert!(log.applications.len() <= eventlog::MAX_EVENTS);
    }
    // Trimming keeps a part of the log that replays the same, and changes
    // nothing a second time.
    let (trimmed, held) = peak(|| eventlog::trim(data, eventlog::MAX_LOG));
    bounded("trimmed event log", held, data.len());
    assert_eq!(trimmed.is_ok(), log.is_ok());
    if let (Ok(trimmed), Ok(log)) = (&trimmed, &log) {
        assert!(trimmed.len() <= data.len());
        assert_eq!(eventlog::replay(trimmed).as_ref(), Ok(log));
        assert_eq!(
            eventlog::trim(trimmed, eventlog::MAX_LOG).as_ref(),
            Ok(trimmed)
        );
    }
    Accepted {
        public: public.is_ok(),
        attest: attest.is_ok(),
        signature: signature.is_ok(),
        eventlog: log.is_ok(),
    }
}
