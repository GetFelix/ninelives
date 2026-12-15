//! Frames and messages between the join and the issuer (join.md, "The
//! exchange with the issuer", and its "Message layout").
//!
//! A frame is a 4-byte big-endian length of 1 to 65536, then that many bytes
//! of records ([`crate::records`]). The first record, tag 1, is one byte
//! naming the message; the rest are that message's fields, each tag at most
//! once, every length exact, nothing a message does not define. The issuer
//! is authenticated before any frame is read, but it is still another
//! machine, so a frame is read as hostile: a wrong one is refused whole.
//!
//! So far: every message but Issued, which carries certificates and comes
//! with the slice that checks them.

use std::fmt;
use std::io::{self, Read};
use std::time::Duration;

use zeroize::Zeroizing;

use crate::config::TokenSecret;
use crate::keys::{SIGNATURE_LEN, SPKI_LEN, SPKI_PREFIX};
use crate::records::{self, RecordError};

/// The protocol version in Hello and Join.
pub const PROTOCOL_VERSION: u16 = 1;
/// The largest frame body.
pub const MAX_FRAME: usize = 64 * 1024;

const TAG_TYPE: u16 = 1;
const LAST_TAG: u16 = 4;

const TYPE_HELLO: u8 = 1;
const TYPE_JOIN: u8 = 2;
const TYPE_CHALLENGE: u8 = 3;
const TYPE_PROOF: u8 = 4;
const TYPE_ISSUED: u8 = 5;
const TYPE_AWAITING_APPROVAL: u8 = 6;
const TYPE_REFUSED: u8 = 7;

const CODE_RETRY: u8 = 1;
const CODE_TOKEN_REFUSED: u8 = 2;
const CODE_BAD_REQUEST: u8 = 3;

/// The longest delay a `retry` may ask for, in seconds.
pub const MAX_RETRY_DELAY: u32 = 3600;

/// A certificate kind (join.md, "Certificates per role"). The values are the
/// wire's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// felixd's client certificate.
    FelixdClient,
    /// The broker's client listener.
    BrokerTls,
    /// The broker's internal certificate.
    BrokerInternal,
    /// The broker's control-plane client.
    BrokerControlPlaneClient,
    /// The control plane's API.
    ControlPlaneApi,
    /// The control plane's Raft certificate.
    ControlPlaneRaft,
}

impl Kind {
    /// Every kind, in wire order.
    pub const ALL: [Kind; 6] = [
        Kind::FelixdClient,
        Kind::BrokerTls,
        Kind::BrokerInternal,
        Kind::BrokerControlPlaneClient,
        Kind::ControlPlaneApi,
        Kind::ControlPlaneRaft,
    ];

    /// The kind with this wire value.
    #[must_use]
    pub fn from_wire(value: u8) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| k.wire() == value)
    }

    /// Its wire value.
    #[must_use]
    pub fn wire(self) -> u8 {
        match self {
            Kind::FelixdClient => 1,
            Kind::BrokerTls => 2,
            Kind::BrokerInternal => 3,
            Kind::BrokerControlPlaneClient => 4,
            Kind::ControlPlaneApi => 5,
            Kind::ControlPlaneRaft => 6,
        }
    }
}

/// Why the issuer refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Try again after this delay: rate limits, the issuer's own clock, or
    /// no brokers yet. Exit 75.
    Retry(Duration),
    /// The token is not good, for a reason only the issuer's log names.
    /// Permanent.
    TokenRefused,
    /// The issuer could not read what the join sent. Permanent.
    BadRequest,
}

/// One kind's proof in a Proof message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProofEntry {
    /// The kind.
    pub kind: Kind,
    /// Its public key, a P-256 SubjectPublicKeyInfo.
    pub spki: [u8; SPKI_LEN],
    /// Its signature over [`crate::keys::proof_message`], `r || s`.
    pub signature: [u8; SIGNATURE_LEN],
}

/// The bytes of one [`ProofEntry`] on the wire.
const ENTRY_LEN: usize = 1 + SPKI_LEN + SIGNATURE_LEN;

/// A message, either way. Not comparable: a Join holds the secret, which is
/// never compared outside constant time.
#[derive(Debug)]
pub enum Message {
    /// Issuer to machine, first: the issuer's time, since the epoch.
    Hello {
        /// The issuer's clock.
        time: Duration,
    },
    /// Machine to issuer: the token.
    Join {
        /// The token id.
        token_id: [u8; 16],
        /// The token secret, zeroed when the message is dropped.
        secret: TokenSecret,
    },
    /// Issuer to machine: what to prove.
    Challenge {
        /// The nonce every proof signs.
        nonce: [u8; 32],
        /// The issuer's clock.
        time: Duration,
        /// The kinds the token's role needs, in wire order, none twice.
        kinds: Vec<Kind>,
    },
    /// Machine to issuer: a public key and its proof for each kind.
    Proof {
        /// One per kind the Challenge asked for, in kind order.
        entries: Vec<ProofEntry>,
    },
    /// Issuer to machine: a core join held for an operator.
    AwaitingApproval {
        /// SHA-256 over the kinds and public keys the issuer holds.
        fingerprint: [u8; 32],
    },
    /// Issuer to machine.
    Refused(Refusal),
}

/// Why a frame could not be read.
#[derive(Debug)]
pub enum FrameError {
    /// The connection ended before a frame began.
    Closed,
    /// The connection ended inside a frame.
    Truncated,
    /// A frame of length 0.
    Empty,
    /// A frame longer than [`MAX_FRAME`].
    TooLong(u32),
    /// The read failed.
    Io(io::Error),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => f.write_str("the connection closed"),
            Self::Truncated => f.write_str("the connection closed inside a frame"),
            Self::Empty => f.write_str("an empty frame"),
            Self::TooLong(n) => write!(f, "a frame of {n} bytes, over {MAX_FRAME}"),
            Self::Io(e) => write!(f, "reading a frame: {e}"),
        }
    }
}

impl std::error::Error for FrameError {}

/// Why a frame is not a message. None carries the frame's bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageError {
    /// The records themselves are wrong.
    Record(RecordError),
    /// No type record first.
    NoType,
    /// A type this protocol does not define.
    UnknownType(u8),
    /// Issued, which this join cannot read yet.
    NotBuilt(u8),
    /// A tag the message's type does not define.
    UnexpectedTag {
        /// The message's type.
        message: u8,
        /// The tag.
        tag: u16,
    },
    /// A record's length is not the one its tag allows.
    WrongLength {
        /// The record's tag.
        tag: u16,
        /// Its length.
        length: usize,
    },
    /// A required tag is absent.
    Missing(u16),
    /// A protocol version other than [`PROTOCOL_VERSION`].
    BadVersion(u16),
    /// A kind value that is not a kind.
    BadKind(u8),
    /// Kinds not in strictly increasing order.
    KindsOutOfOrder,
    /// A refusal code that is not one.
    BadCode(u8),
    /// A retry delay of 0 or over [`MAX_RETRY_DELAY`].
    BadDelay(u32),
    /// A delay on a refusal that is not `retry`.
    DelayWithoutRetry,
    /// A public key that is not a P-256 SubjectPublicKeyInfo.
    BadKey,
    /// A delay this side cannot encode.
    Unencodable,
}

impl fmt::Display for MessageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Record(e) => e.fmt(f),
            Self::NoType => f.write_str("no message type first"),
            Self::UnknownType(t) => write!(f, "unknown message type {t}"),
            Self::NotBuilt(t) => write!(f, "message type {t} is not read yet"),
            Self::UnexpectedTag { message, tag } => {
                write!(f, "tag {tag} is not part of message type {message}")
            }
            Self::WrongLength { tag, length } => write!(f, "tag {tag} has length {length}"),
            Self::Missing(t) => write!(f, "tag {t} is missing"),
            Self::BadVersion(v) => write!(
                f,
                "protocol version {v}, this join speaks {PROTOCOL_VERSION}"
            ),
            Self::BadKind(k) => write!(f, "unknown certificate kind {k}"),
            Self::KindsOutOfOrder => f.write_str("kinds not in order or repeated"),
            Self::BadCode(c) => write!(f, "unknown refusal code {c}"),
            Self::BadDelay(d) => write!(f, "retry delay {d}s, not 1..={MAX_RETRY_DELAY}"),
            Self::DelayWithoutRetry => f.write_str("a delay on a refusal that is not retry"),
            Self::BadKey => f.write_str("a public key that is not P-256"),
            Self::Unencodable => f.write_str("a value that cannot be encoded"),
        }
    }
}

impl std::error::Error for MessageError {}

impl From<RecordError> for MessageError {
    fn from(e: RecordError) -> Self {
        Self::Record(e)
    }
}

/// Reads one frame's body.
///
/// # Errors
///
/// See [`FrameError`]. Nothing past the frame is read.
pub fn read_frame(reader: &mut impl Read) -> Result<Vec<u8>, FrameError> {
    let mut header = [0u8; 4];
    let got = fill(reader, &mut header)?;
    if got == 0 {
        return Err(FrameError::Closed);
    }
    if got < header.len() {
        return Err(FrameError::Truncated);
    }
    let length = u32::from_be_bytes(header);
    let n = usize::try_from(length).map_err(|_| FrameError::TooLong(length))?;
    if n == 0 {
        return Err(FrameError::Empty);
    }
    if n > MAX_FRAME {
        return Err(FrameError::TooLong(length));
    }
    let mut body = vec![0u8; n];
    if fill(reader, &mut body)? < n {
        return Err(FrameError::Truncated);
    }
    Ok(body)
}

/// Reads until `buf` is full or the reader ends; how much it read.
fn fill(reader: &mut impl Read, buf: &mut [u8]) -> Result<usize, FrameError> {
    let mut got = 0usize;
    while let Some(rest) = buf.get_mut(got..).filter(|r| !r.is_empty()) {
        match reader.read(rest) {
            Ok(0) => break,
            Ok(n) => got = got.checked_add(n).ok_or(FrameError::Truncated)?,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(FrameError::Io(e)),
        }
    }
    Ok(got)
}

fn time_bytes(time: Duration) -> Result<[u8; 8], MessageError> {
    let ms = u64::try_from(time.as_millis()).map_err(|_| MessageError::Unencodable)?;
    Ok(ms.to_be_bytes())
}

impl Message {
    fn type_byte(&self) -> u8 {
        match self {
            Message::Hello { .. } => TYPE_HELLO,
            Message::Join { .. } => TYPE_JOIN,
            Message::Challenge { .. } => TYPE_CHALLENGE,
            Message::Proof { .. } => TYPE_PROOF,
            Message::AwaitingApproval { .. } => TYPE_AWAITING_APPROVAL,
            Message::Refused(_) => TYPE_REFUSED,
        }
    }

    /// The whole frame: the length, then the records. Zeroed when dropped,
    /// since a Join holds the secret.
    ///
    /// # Errors
    ///
    /// A value the layout cannot hold: kinds out of order, a delay out of
    /// range, a time past what 8 bytes of milliseconds hold.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, MessageError> {
        // Every message so far is under 128 bytes; the capacity is fixed so
        // the secret is never left behind in a buffer that grew.
        let mut body = Zeroizing::new(Vec::with_capacity(256));
        records::push(&mut body, TAG_TYPE, &[self.type_byte()])?;
        match self {
            Message::Hello { time } => {
                records::push(&mut body, 2, &PROTOCOL_VERSION.to_be_bytes())?;
                records::push(&mut body, 3, &time_bytes(*time)?)?;
            }
            Message::Join { token_id, secret } => {
                records::push(&mut body, 2, &PROTOCOL_VERSION.to_be_bytes())?;
                records::push(&mut body, 3, token_id)?;
                records::push(&mut body, 4, secret.expose())?;
            }
            Message::Challenge { nonce, time, kinds } => {
                let wire: Vec<u8> = kinds.iter().map(|k| k.wire()).collect();
                if wire.is_empty() {
                    return Err(MessageError::Unencodable);
                }
                check_kinds(&wire)?;
                records::push(&mut body, 2, nonce)?;
                records::push(&mut body, 3, &time_bytes(*time)?)?;
                records::push(&mut body, 4, &wire)?;
            }
            Message::Proof { entries } => {
                let wire: Vec<u8> = entries.iter().map(|e| e.kind.wire()).collect();
                if wire.is_empty() {
                    return Err(MessageError::Unencodable);
                }
                check_kinds(&wire)?;
                let mut content = Vec::with_capacity(entries.len().saturating_mul(ENTRY_LEN));
                for e in entries {
                    if !e.spki.starts_with(&SPKI_PREFIX) {
                        return Err(MessageError::BadKey);
                    }
                    content.push(e.kind.wire());
                    content.extend_from_slice(&e.spki);
                    content.extend_from_slice(&e.signature);
                }
                records::push(&mut body, 2, &content)?;
            }
            Message::AwaitingApproval { fingerprint } => {
                records::push(&mut body, 2, fingerprint)?;
            }
            Message::Refused(refusal) => match refusal {
                Refusal::Retry(delay) => {
                    let secs = u32::try_from(delay.as_secs())
                        .ok()
                        .filter(|s| (1..=MAX_RETRY_DELAY).contains(s) && delay.subsec_nanos() == 0)
                        .ok_or(MessageError::Unencodable)?;
                    records::push(&mut body, 2, &[CODE_RETRY])?;
                    records::push(&mut body, 3, &secs.to_be_bytes())?;
                }
                Refusal::TokenRefused => records::push(&mut body, 2, &[CODE_TOKEN_REFUSED])?,
                Refusal::BadRequest => records::push(&mut body, 2, &[CODE_BAD_REQUEST])?,
            },
        }
        let length = u32::try_from(body.len()).map_err(|_| MessageError::Unencodable)?;
        let mut frame = Zeroizing::new(Vec::with_capacity(body.len().saturating_add(4)));
        frame.extend_from_slice(&length.to_be_bytes());
        frame.extend_from_slice(&body);
        Ok(frame)
    }

    /// Reads a frame's body as a message.
    ///
    /// # Errors
    ///
    /// See [`MessageError`].
    pub fn decode(body: &[u8]) -> Result<Message, MessageError> {
        let records = records::split(body, LAST_TAG, &[])?;
        let mut fields: [Option<&[u8]>; 5] = [None; 5];
        for r in &records {
            if let Some(slot) = fields.get_mut(usize::from(r.tag)) {
                *slot = Some(r.content);
            }
        }
        let ty = match records.first() {
            Some(r) if r.tag == TAG_TYPE => match r.content {
                [ty] => *ty,
                _ => {
                    return Err(MessageError::WrongLength {
                        tag: TAG_TYPE,
                        length: r.content.len(),
                    });
                }
            },
            _ => return Err(MessageError::NoType),
        };
        let allowed: &[u16] = match ty {
            TYPE_HELLO => &[2, 3],
            TYPE_JOIN | TYPE_CHALLENGE => &[2, 3, 4],
            TYPE_PROOF | TYPE_AWAITING_APPROVAL => &[2],
            TYPE_REFUSED => &[2, 3],
            TYPE_ISSUED => return Err(MessageError::NotBuilt(ty)),
            _ => return Err(MessageError::UnknownType(ty)),
        };
        if let Some(r) = records.iter().skip(1).find(|r| !allowed.contains(&r.tag)) {
            return Err(MessageError::UnexpectedTag {
                message: ty,
                tag: r.tag,
            });
        }
        let get = |tag: u16| -> Result<&[u8], MessageError> {
            fields
                .get(usize::from(tag))
                .copied()
                .flatten()
                .ok_or(MessageError::Missing(tag))
        };

        match ty {
            TYPE_HELLO => {
                version(exact::<2>(2, get(2)?)?)?;
                Ok(Message::Hello {
                    time: time(exact::<8>(3, get(3)?)?),
                })
            }
            TYPE_JOIN => {
                version(exact::<2>(2, get(2)?)?)?;
                let token_id = exact::<16>(3, get(3)?)?;
                let secret = Zeroizing::new(exact::<32>(4, get(4)?)?);
                Ok(Message::Join {
                    token_id,
                    secret: TokenSecret::new(*secret),
                })
            }
            TYPE_CHALLENGE => {
                let nonce = exact::<32>(2, get(2)?)?;
                let time = time(exact::<8>(3, get(3)?)?);
                let wire = get(4)?;
                if !(1..=Kind::ALL.len()).contains(&wire.len()) {
                    return Err(MessageError::WrongLength {
                        tag: 4,
                        length: wire.len(),
                    });
                }
                check_kinds(wire)?;
                let kinds = wire
                    .iter()
                    .map(|&b| Kind::from_wire(b).ok_or(MessageError::BadKind(b)))
                    .collect::<Result<_, _>>()?;
                Ok(Message::Challenge { nonce, time, kinds })
            }
            TYPE_PROOF => decode_proof(get(2)?),
            TYPE_AWAITING_APPROVAL => Ok(Message::AwaitingApproval {
                fingerprint: exact::<32>(2, get(2)?)?,
            }),
            _ => {
                let [code] = exact::<1>(2, get(2)?)?;
                let delay = fields.get(3).copied().flatten();
                let refusal = match code {
                    CODE_RETRY => {
                        let secs = u32::from_be_bytes(exact::<4>(
                            3,
                            delay.ok_or(MessageError::Missing(3))?,
                        )?);
                        if !(1..=MAX_RETRY_DELAY).contains(&secs) {
                            return Err(MessageError::BadDelay(secs));
                        }
                        Refusal::Retry(Duration::from_secs(u64::from(secs)))
                    }
                    CODE_TOKEN_REFUSED | CODE_BAD_REQUEST if delay.is_some() => {
                        return Err(MessageError::DelayWithoutRetry);
                    }
                    CODE_TOKEN_REFUSED => Refusal::TokenRefused,
                    CODE_BAD_REQUEST => Refusal::BadRequest,
                    other => return Err(MessageError::BadCode(other)),
                };
                Ok(Message::Refused(refusal))
            }
        }
    }
}

fn decode_proof(content: &[u8]) -> Result<Message, MessageError> {
    let (chunks, rest) = content.as_chunks::<ENTRY_LEN>();
    if !rest.is_empty() || !(1..=Kind::ALL.len()).contains(&chunks.len()) {
        return Err(MessageError::WrongLength {
            tag: 2,
            length: content.len(),
        });
    }
    let mut entries = Vec::with_capacity(chunks.len());
    let mut kinds = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        let (&kind, rest) = chunk.split_first().ok_or(MessageError::BadKey)?;
        let (spki, signature) = rest
            .split_at_checked(SPKI_LEN)
            .ok_or(MessageError::BadKey)?;
        let spki: [u8; SPKI_LEN] = spki.try_into().map_err(|_| MessageError::BadKey)?;
        if !spki.starts_with(&SPKI_PREFIX) {
            return Err(MessageError::BadKey);
        }
        kinds.push(kind);
        entries.push(ProofEntry {
            kind: Kind::from_wire(kind).ok_or(MessageError::BadKind(kind))?,
            spki,
            signature: signature.try_into().map_err(|_| MessageError::BadKey)?,
        });
    }
    check_kinds(&kinds)?;
    Ok(Message::Proof { entries })
}

fn exact<const N: usize>(tag: u16, content: &[u8]) -> Result<[u8; N], MessageError> {
    content.try_into().map_err(|_| MessageError::WrongLength {
        tag,
        length: content.len(),
    })
}

fn version(bytes: [u8; 2]) -> Result<(), MessageError> {
    match u16::from_be_bytes(bytes) {
        PROTOCOL_VERSION => Ok(()),
        v => Err(MessageError::BadVersion(v)),
    }
}

fn time(bytes: [u8; 8]) -> Duration {
    Duration::from_millis(u64::from_be_bytes(bytes))
}

/// Kinds as wire bytes: each a kind, strictly increasing.
fn check_kinds(wire: &[u8]) -> Result<(), MessageError> {
    if let Some(&b) = wire.iter().find(|&&b| Kind::from_wire(b).is_none()) {
        return Err(MessageError::BadKind(b));
    }
    if wire.windows(2).any(|w| matches!(w, [a, b] if a >= b)) {
        return Err(MessageError::KindsOutOfOrder);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
