//! The virtio-serial channel between `nl-runner` (guest PID 1) and `nl-guest`
//! (host daemon), per `docs/components/app-runner.md` ("The channel").
//!
//! Wire framing (each direction, big-endian):
//! - `len: u32` (`1..=MAX_FRAME`, covering `kind` + `body`)
//! - `kind: u8`
//! - `body: [u8; len - 1]`
//!
//! Pure safe Rust (R6, R7): every allocation is bounded by [`MAX_FRAME`],
//! malformed frames are rejected without panicking, and `{key}` parameters
//! are validated against traversal/encoding bypasses before path substitution.

use std::fmt;
use std::io::{self, Read, Write};

use serde::{Deserialize, Serialize};

/// Channel protocol version.
pub const PROTOCOL_VERSION: u16 = 1;

/// Maximum frame length (`kind` + `body`), 64 KiB (`app-runner.md`).
pub const MAX_FRAME: usize = 64 * 1024;

/// Maximum payload in a single `bytes` chunk (fits cleanly inside `MAX_FRAME`
/// alongside the 9-byte question + last header).
pub const MAX_CHUNK: usize = 60 * 1024;

/// Maximum text in a single `log` frame: 8 KiB (`app-runner.md`).
pub const MAX_LOG_TEXT: usize = 8 * 1024;

/// Maximum concurrent in-flight questions inside one guest (`app-runner.md`).
pub const MAX_IN_FLIGHT: usize = 8;

/// Maximum HTTP request or response body carried over the channel (just under
/// the 4 MiB Felix record envelope cap).
pub const MAX_BODY_BYTES: usize = 3_900_000;

/// To-guest frame kinds.
pub const KIND_TO_HELLO: u8 = 0x01;
pub const KIND_TO_ASK: u8 = 0x02;
pub const KIND_TO_BYTES: u8 = 0x03;
pub const KIND_TO_DROP: u8 = 0x04;
pub const KIND_TO_STOP: u8 = 0x05;

/// From-guest frame kinds.
pub const KIND_FROM_HELLO: u8 = 0x81;
pub const KIND_FROM_STATE: u8 = 0x82;
pub const KIND_FROM_FIGURES: u8 = 0x83;
pub const KIND_FROM_LOG: u8 = 0x84;
pub const KIND_FROM_ANSWER: u8 = 0x85;
pub const KIND_FROM_BYTES: u8 = 0x86;
pub const KIND_FROM_NOT: u8 = 0x87;

/// JSON header carried by [`ToGuest::Ask`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskHead {
    /// Idempotency key forwarded as `Idempotency-Key`.
    pub key: String,
    #[serde(default)]
    pub content_type: String,
    /// Optional variable `{key}` path segment.
    #[serde(default)]
    pub param: Option<String>,
}

/// Frames sent from `nl-guest` (host) to `nl-runner` (guest).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToGuest {
    Hello {
        version: u16,
        connection: u64,
    },
    Ask {
        question: u64,
        answer: u8,
        within_ms: u32,
        head: AskHead,
    },
    Bytes {
        question: u64,
        last: bool,
        data: Vec<u8>,
    },
    Drop {
        question: u64,
    },
    Stop {
        within_ms: u32,
    },
}

/// Lifecycle / health state of one container (`app-runner.md`, `state`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ContainerState {
    Starting,
    Up,
    Well,
    Ill,
    Ended { code: i32 },
    Failed { reason: String },
}

/// Disk usage figures for one mounted volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeFigure {
    pub name: String,
    pub used_bytes: u64,
    pub free_bytes: u64,
}

/// Which output stream a log frame came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogStream {
    Stdout,
    Stderr,
    Runner,
}

/// Why `nl-runner` could not answer a question (`app-runner.md`, `not`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotReason {
    NoConnection,
    TooLarge,
    Timeout,
    BadParam,
    UnknownAnswer,
    Busy,
}

impl NotReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoConnection => "no_connection",
            Self::TooLarge => "too_large",
            Self::Timeout => "timeout",
            Self::BadParam => "bad_param",
            Self::UnknownAnswer => "unknown_answer",
            Self::Busy => "busy",
        }
    }
}

/// Frames sent from `nl-runner` (guest) to `nl-guest` (host).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FromGuest {
    Hello {
        version: u16,
        runner_version: String,
        description_sha256: String,
    },
    State {
        container: String,
        state: ContainerState,
    },
    Figures {
        memory_bytes: u64,
        cpu_ms: u64,
        volumes: Vec<VolumeFigure>,
    },
    Log {
        container: String,
        stream: LogStream,
        dropped: u64,
        text: Vec<u8>,
    },
    Answer {
        question: u64,
        status: u16,
        content_type: String,
    },
    Bytes {
        question: u64,
        last: bool,
        data: Vec<u8>,
    },
    Not {
        question: u64,
        reason: NotReason,
    },
}

/// Wire decoding error (never panics on untrusted guest input).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameError(pub &'static str);

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid app channel frame: {}", self.0)
    }
}

impl std::error::Error for FrameError {}

#[derive(Serialize, Deserialize)]
struct HelloFromWire {
    version: u16,
    runner_version: String,
    description_sha256: String,
}

#[derive(Serialize, Deserialize)]
struct StateWire {
    container: String,
    #[serde(flatten)]
    state: ContainerState,
}

#[derive(Serialize, Deserialize)]
struct FiguresWire {
    memory_bytes: u64,
    cpu_ms: u64,
    volumes: Vec<VolumeFigure>,
}

#[derive(Serialize, Deserialize)]
struct LogHeadWire {
    container: String,
    stream: LogStream,
    dropped: u64,
}

#[derive(Serialize, Deserialize)]
struct AnswerHeadWire {
    question: u64,
    status: u16,
    content_type: String,
}

#[derive(Serialize, Deserialize)]
struct NotWire {
    question: u64,
    reason: NotReason,
}

/// Reads one length-prefixed frame from `r`. Returns `Ok(None)` on clean EOF
/// before the 4-byte header; returns `InvalidData` if the length is 0 or
/// exceeds [`MAX_FRAME`].
pub fn read_raw_frame<R: Read>(r: &mut R) -> io::Result<Option<(u8, Vec<u8>)>> {
    let mut len_buf = [0u8; 4];
    let mut filled = 0usize;
    while filled < 4 {
        let slice = len_buf
            .get_mut(filled..)
            .ok_or_else(|| io::Error::other("header slice"))?;
        match r.read(slice) {
            Ok(0) if filled == 0 => return Ok(None),
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated frame length",
                ));
            }
            Ok(n) => filled = filled.saturating_add(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    let len = usize::try_from(u32::from_be_bytes(len_buf)).unwrap_or(usize::MAX);
    if len == 0 || len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame length out of bounds",
        ));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    let kind = *buf
        .first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing frame kind"))?;
    let body = buf.get(1..).unwrap_or_default().to_vec();
    Ok(Some((kind, body)))
}

/// Writes one length-prefixed frame to `w`, enforcing [`MAX_FRAME`].
pub fn write_raw_frame<W: Write>(w: &mut W, kind: u8, body: &[u8]) -> io::Result<()> {
    let total = body.len().saturating_add(1);
    if total > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "frame exceeds MAX_FRAME",
        ));
    }
    let len = u32::try_from(total)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame length overflow"))?;
    w.write_all(&len.to_be_bytes())?;
    w.write_all(&[kind])?;
    w.write_all(body)?;
    w.flush()
}

impl ToGuest {
    pub fn encode(&self) -> Result<(u8, Vec<u8>), FrameError> {
        match self {
            Self::Hello {
                version,
                connection,
            } => {
                let mut out = Vec::with_capacity(10);
                out.extend_from_slice(&version.to_be_bytes());
                out.extend_from_slice(&connection.to_be_bytes());
                Ok((KIND_TO_HELLO, out))
            }
            Self::Ask {
                question,
                answer,
                within_ms,
                head,
            } => {
                let json = serde_json::to_vec(head).map_err(|_| FrameError("ask json"))?;
                let mut out = Vec::with_capacity(13usize.saturating_add(json.len()));
                out.extend_from_slice(&question.to_be_bytes());
                out.push(*answer);
                out.extend_from_slice(&within_ms.to_be_bytes());
                out.extend_from_slice(&json);
                if out.len().saturating_add(1) > MAX_FRAME {
                    return Err(FrameError("ask exceeds MAX_FRAME"));
                }
                Ok((KIND_TO_ASK, out))
            }
            Self::Bytes {
                question,
                last,
                data,
            } => {
                if data.len() > MAX_CHUNK {
                    return Err(FrameError("bytes chunk exceeds MAX_CHUNK"));
                }
                let mut out = Vec::with_capacity(9usize.saturating_add(data.len()));
                out.extend_from_slice(&question.to_be_bytes());
                out.push(u8::from(*last));
                out.extend_from_slice(data);
                Ok((KIND_TO_BYTES, out))
            }
            Self::Drop { question } => Ok((KIND_TO_DROP, question.to_be_bytes().to_vec())),
            Self::Stop { within_ms } => Ok((KIND_TO_STOP, within_ms.to_be_bytes().to_vec())),
        }
    }

    pub fn decode(kind: u8, body: &[u8]) -> Result<Self, FrameError> {
        match kind {
            KIND_TO_HELLO => {
                let v: [u8; 2] = body
                    .get(0..2)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(FrameError("hello length"))?;
                let c: [u8; 8] = body
                    .get(2..10)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(FrameError("hello length"))?;
                if body.len() != 10 {
                    return Err(FrameError("hello trailing bytes"));
                }
                Ok(Self::Hello {
                    version: u16::from_be_bytes(v),
                    connection: u64::from_be_bytes(c),
                })
            }
            KIND_TO_ASK => {
                let q: [u8; 8] = body
                    .get(0..8)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(FrameError("ask header"))?;
                let answer = *body.get(8).ok_or(FrameError("ask answer"))?;
                let w: [u8; 4] = body
                    .get(9..13)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(FrameError("ask within_ms"))?;
                let json = body.get(13..).ok_or(FrameError("ask head"))?;
                let head: AskHead =
                    serde_json::from_slice(json).map_err(|_| FrameError("ask head json"))?;
                Ok(Self::Ask {
                    question: u64::from_be_bytes(q),
                    answer,
                    within_ms: u32::from_be_bytes(w),
                    head,
                })
            }
            KIND_TO_BYTES => {
                let q: [u8; 8] = body
                    .get(0..8)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(FrameError("bytes question"))?;
                let last_b = *body.get(8).ok_or(FrameError("bytes last"))?;
                let last = match last_b {
                    0 => false,
                    1 => true,
                    _ => return Err(FrameError("bytes last flag")),
                };
                let data = body.get(9..).unwrap_or_default().to_vec();
                Ok(Self::Bytes {
                    question: u64::from_be_bytes(q),
                    last,
                    data,
                })
            }
            KIND_TO_DROP => {
                let q: [u8; 8] = body.try_into().map_err(|_| FrameError("drop length"))?;
                Ok(Self::Drop {
                    question: u64::from_be_bytes(q),
                })
            }
            KIND_TO_STOP => {
                let w: [u8; 4] = body.try_into().map_err(|_| FrameError("stop length"))?;
                Ok(Self::Stop {
                    within_ms: u32::from_be_bytes(w),
                })
            }
            _ => Err(FrameError("unknown to-guest kind")),
        }
    }

    pub fn write_to<W: Write>(&self, w: &mut W) -> io::Result<()> {
        let (kind, body) = self
            .encode()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        write_raw_frame(w, kind, &body)
    }

    pub fn read_from<R: Read>(r: &mut R) -> io::Result<Option<Self>> {
        let Some((kind, body)) = read_raw_frame(r)? else {
            return Ok(None);
        };
        Self::decode(kind, &body)
            .map(Some)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}

impl FromGuest {
    pub fn encode(&self) -> Result<(u8, Vec<u8>), FrameError> {
        match self {
            Self::Hello {
                version,
                runner_version,
                description_sha256,
            } => {
                let w = HelloFromWire {
                    version: *version,
                    runner_version: runner_version.clone(),
                    description_sha256: description_sha256.clone(),
                };
                let body = serde_json::to_vec(&w).map_err(|_| FrameError("hello json"))?;
                Ok((KIND_FROM_HELLO, body))
            }
            Self::State { container, state } => {
                let w = StateWire {
                    container: container.clone(),
                    state: state.clone(),
                };
                let body = serde_json::to_vec(&w).map_err(|_| FrameError("state json"))?;
                Ok((KIND_FROM_STATE, body))
            }
            Self::Figures {
                memory_bytes,
                cpu_ms,
                volumes,
            } => {
                let w = FiguresWire {
                    memory_bytes: *memory_bytes,
                    cpu_ms: *cpu_ms,
                    volumes: volumes.clone(),
                };
                let body = serde_json::to_vec(&w).map_err(|_| FrameError("figures json"))?;
                Ok((KIND_FROM_FIGURES, body))
            }
            Self::Log {
                container,
                stream,
                dropped,
                text,
            } => {
                let capped = text.get(..text.len().min(MAX_LOG_TEXT)).unwrap_or_default();
                let head = LogHeadWire {
                    container: container.clone(),
                    stream: *stream,
                    dropped: *dropped,
                };
                let head_bytes = serde_json::to_vec(&head).map_err(|_| FrameError("log head"))?;
                let head_len =
                    u16::try_from(head_bytes.len()).map_err(|_| FrameError("log head too long"))?;
                let mut out = Vec::with_capacity(
                    2usize
                        .saturating_add(head_bytes.len())
                        .saturating_add(capped.len()),
                );
                out.extend_from_slice(&head_len.to_be_bytes());
                out.extend_from_slice(&head_bytes);
                out.extend_from_slice(capped);
                if out.len().saturating_add(1) > MAX_FRAME {
                    return Err(FrameError("log exceeds MAX_FRAME"));
                }
                Ok((KIND_FROM_LOG, out))
            }
            Self::Answer {
                question,
                status,
                content_type,
            } => {
                let w = AnswerHeadWire {
                    question: *question,
                    status: *status,
                    content_type: content_type.clone(),
                };
                let body = serde_json::to_vec(&w).map_err(|_| FrameError("answer json"))?;
                Ok((KIND_FROM_ANSWER, body))
            }
            Self::Bytes {
                question,
                last,
                data,
            } => {
                if data.len() > MAX_CHUNK {
                    return Err(FrameError("bytes chunk exceeds MAX_CHUNK"));
                }
                let mut out = Vec::with_capacity(9usize.saturating_add(data.len()));
                out.extend_from_slice(&question.to_be_bytes());
                out.push(u8::from(*last));
                out.extend_from_slice(data);
                Ok((KIND_FROM_BYTES, out))
            }
            Self::Not { question, reason } => {
                let w = NotWire {
                    question: *question,
                    reason: *reason,
                };
                let body = serde_json::to_vec(&w).map_err(|_| FrameError("not json"))?;
                Ok((KIND_FROM_NOT, body))
            }
        }
    }

    pub fn decode(kind: u8, body: &[u8]) -> Result<Self, FrameError> {
        match kind {
            KIND_FROM_HELLO => {
                let w: HelloFromWire =
                    serde_json::from_slice(body).map_err(|_| FrameError("hello json"))?;
                Ok(Self::Hello {
                    version: w.version,
                    runner_version: w.runner_version,
                    description_sha256: w.description_sha256,
                })
            }
            KIND_FROM_STATE => {
                let w: StateWire =
                    serde_json::from_slice(body).map_err(|_| FrameError("state json"))?;
                Ok(Self::State {
                    container: w.container,
                    state: w.state,
                })
            }
            KIND_FROM_FIGURES => {
                let w: FiguresWire =
                    serde_json::from_slice(body).map_err(|_| FrameError("figures json"))?;
                Ok(Self::Figures {
                    memory_bytes: w.memory_bytes,
                    cpu_ms: w.cpu_ms,
                    volumes: w.volumes,
                })
            }
            KIND_FROM_LOG => {
                let hl: [u8; 2] = body
                    .get(0..2)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(FrameError("log head length"))?;
                let head_len = usize::from(u16::from_be_bytes(hl));
                let head_end = 2usize.saturating_add(head_len);
                let head_bytes = body.get(2..head_end).ok_or(FrameError("log head slice"))?;
                let head: LogHeadWire =
                    serde_json::from_slice(head_bytes).map_err(|_| FrameError("log head json"))?;
                let text = body.get(head_end..).unwrap_or_default();
                if text.len() > MAX_LOG_TEXT {
                    return Err(FrameError("log text exceeds 8 KiB"));
                }
                Ok(Self::Log {
                    container: head.container,
                    stream: head.stream,
                    dropped: head.dropped,
                    text: text.to_vec(),
                })
            }
            KIND_FROM_ANSWER => {
                let w: AnswerHeadWire =
                    serde_json::from_slice(body).map_err(|_| FrameError("answer json"))?;
                Ok(Self::Answer {
                    question: w.question,
                    status: w.status,
                    content_type: w.content_type,
                })
            }
            KIND_FROM_BYTES => {
                let q: [u8; 8] = body
                    .get(0..8)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(FrameError("bytes question"))?;
                let last_b = *body.get(8).ok_or(FrameError("bytes last"))?;
                let last = match last_b {
                    0 => false,
                    1 => true,
                    _ => return Err(FrameError("bytes last flag")),
                };
                let data = body.get(9..).unwrap_or_default().to_vec();
                Ok(Self::Bytes {
                    question: u64::from_be_bytes(q),
                    last,
                    data,
                })
            }
            KIND_FROM_NOT => {
                let w: NotWire =
                    serde_json::from_slice(body).map_err(|_| FrameError("not json"))?;
                Ok(Self::Not {
                    question: w.question,
                    reason: w.reason,
                })
            }
            _ => Err(FrameError("unknown from-guest kind")),
        }
    }

    pub fn write_to<W: Write>(&self, w: &mut W) -> io::Result<()> {
        let (kind, body) = self
            .encode()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        write_raw_frame(w, kind, &body)
    }

    pub fn read_from<R: Read>(r: &mut R) -> io::Result<Option<Self>> {
        let Some((kind, body)) = read_raw_frame(r)? else {
            return Ok(None);
        };
        Self::decode(kind, &body)
            .map(Some)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}

/// Validates and percent-encodes a `{key}` path parameter (`app-runner.md`):
/// refuses empty, `.`, `..`, or any `/`, `\`, `%`, whitespace, or control char.
pub fn encode_key_param(param: &str) -> Result<String, NotReason> {
    if param.is_empty() || param == "." || param == ".." || param.len() > 256 {
        return Err(NotReason::BadParam);
    }
    let mut out = String::with_capacity(param.len());
    for b in param.bytes() {
        if matches!(b, b'/' | b'\\' | b'%' | b'?' | b'#') || b <= 0x20 || b >= 0x7f {
            return Err(NotReason::BadParam);
        }
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            let hi = hex_nibble(b >> 4);
            let lo = hex_nibble(b & 0x0f);
            out.push('%');
            out.push(hi);
            out.push(lo);
        }
    }
    Ok(out)
}

/// Substitutes `{key}` in an `Answer::path` template with a validated param.
pub fn substitute_path(template: &str, param: Option<&str>) -> Result<String, NotReason> {
    if template.contains("{key}") {
        let raw = param.ok_or(NotReason::BadParam)?;
        let encoded = encode_key_param(raw)?;
        Ok(template.replace("{key}", &encoded))
    } else if param.is_some_and(|p| !p.is_empty()) {
        Err(NotReason::BadParam)
    } else {
        Ok(template.to_owned())
    }
}

fn hex_nibble(n: u8) -> char {
    match n {
        0..=9 => char::from(b'0'.saturating_add(n)),
        10..=15 => char::from(b'A'.saturating_add(n.saturating_sub(10))),
        _ => '0',
    }
}

/// FIPS 180-4 SHA-256 (zero external crate dependencies for the guest PID 1
/// binary). Used to report the SHA-256 of the description in `FromGuest::Hello`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len().saturating_add(72));
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len().rem_euclid(64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, slot) in w.iter_mut().take(16).enumerate() {
            let off = i.saturating_mul(4);
            let bytes: [u8; 4] = chunk
                .get(off..off.saturating_add(4))
                .and_then(|s| s.try_into().ok())
                .unwrap_or([0; 4]);
            *slot = u32::from_be_bytes(bytes);
        }
        for i in 16usize..64 {
            let w15 = w.get(i.saturating_sub(15)).copied().unwrap_or(0);
            let w2 = w.get(i.saturating_sub(2)).copied().unwrap_or(0);
            let w16 = w.get(i.saturating_sub(16)).copied().unwrap_or(0);
            let w7 = w.get(i.saturating_sub(7)).copied().unwrap_or(0);
            let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
            let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
            if let Some(slot) = w.get_mut(i) {
                *slot = w16.wrapping_add(s0).wrapping_add(w7).wrapping_add(s1);
            }
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for (wi, ki) in w.iter().zip(K.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(*ki)
                .wrapping_add(*wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        let adds = [a, b, c, d, e, f, g, hh];
        for (slot, delta) in h.iter_mut().zip(adds.iter()) {
            *slot = slot.wrapping_add(*delta);
        }
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        let off = i.saturating_mul(4);
        if let Some(dst) = out.get_mut(off..off.saturating_add(4)) {
            dst.copy_from_slice(&word.to_be_bytes());
        }
    }
    out
}

/// Lowercase 64-char hex SHA-256 digest.
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = sha256(data);
    let mut out = String::with_capacity(64);
    for b in digest {
        let hi = b >> 4;
        let lo = b & 0x0f;
        out.push(lower_hex(hi));
        out.push(lower_hex(lo));
    }
    out
}

fn lower_hex(n: u8) -> char {
    match n {
        0..=9 => char::from(b'0'.saturating_add(n)),
        10..=15 => char::from(b'a'.saturating_add(n.saturating_sub(10))),
        _ => '0',
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use std::io::Cursor;

    use super::*;

    #[test]
    fn to_guest_roundtrips_every_variant() {
        let frames = vec![
            ToGuest::Hello {
                version: PROTOCOL_VERSION,
                connection: 42,
            },
            ToGuest::Ask {
                question: 7,
                answer: 2,
                within_ms: 15_000,
                head: AskHead {
                    key: "req-1".into(),
                    content_type: "application/json".into(),
                    param: Some("item-9".into()),
                },
            },
            ToGuest::Bytes {
                question: 7,
                last: true,
                data: b"hello".to_vec(),
            },
            ToGuest::Drop { question: 7 },
            ToGuest::Stop { within_ms: 30_000 },
        ];
        let mut wire = Vec::new();
        for f in &frames {
            f.write_to(&mut wire).unwrap();
        }
        let mut cursor = Cursor::new(wire);
        let mut got = Vec::new();
        while let Some(f) = ToGuest::read_from(&mut cursor).unwrap() {
            got.push(f);
        }
        assert_eq!(got, frames);
    }

    #[test]
    fn from_guest_roundtrips_every_variant() {
        let frames = vec![
            FromGuest::Hello {
                version: PROTOCOL_VERSION,
                runner_version: "0.1.0".into(),
                description_sha256: sha256_hex(b"desc"),
            },
            FromGuest::State {
                container: "openbao".into(),
                state: ContainerState::Well,
            },
            FromGuest::State {
                container: "openbao".into(),
                state: ContainerState::Ended { code: 137 },
            },
            FromGuest::Figures {
                memory_bytes: 128 * 1024 * 1024,
                cpu_ms: 4200,
                volumes: vec![VolumeFigure {
                    name: "data".into(),
                    used_bytes: 1024,
                    free_bytes: 9_000_000,
                }],
            },
            FromGuest::Log {
                container: "openbao".into(),
                stream: LogStream::Stdout,
                dropped: 512,
                text: b"OpenBao server started\n".to_vec(),
            },
            FromGuest::Answer {
                question: 7,
                status: 200,
                content_type: "application/json".into(),
            },
            FromGuest::Bytes {
                question: 7,
                last: true,
                data: b"{\"ok\":true}".to_vec(),
            },
            FromGuest::Not {
                question: 8,
                reason: NotReason::Timeout,
            },
        ];
        let mut wire = Vec::new();
        for f in &frames {
            f.write_to(&mut wire).unwrap();
        }
        let mut cursor = Cursor::new(wire);
        let mut got = Vec::new();
        while let Some(f) = FromGuest::read_from(&mut cursor).unwrap() {
            got.push(f);
        }
        assert_eq!(got, frames);
    }

    #[test]
    fn rejects_oversized_and_zero_length_frames() {
        let mut zero = Cursor::new(0u32.to_be_bytes().to_vec());
        assert!(read_raw_frame(&mut zero).is_err());

        let huge = u32::try_from(MAX_FRAME + 1).unwrap().to_be_bytes().to_vec();
        let mut cursor = Cursor::new(huge);
        assert!(read_raw_frame(&mut cursor).is_err());
    }

    #[test]
    fn key_param_blocks_traversal_and_encoding_bypasses() {
        for bad in [
            "", ".", "..", "a/b", r"a\b", "%2e%2e", "a%2fb", "x?y=1", "a b",
        ] {
            assert_eq!(
                substitute_path("/v1/items/{key}", Some(bad)),
                Err(NotReason::BadParam),
                "should reject {bad:?}"
            );
        }
        assert_eq!(
            substitute_path("/v1/items/{key}", Some("order-42")),
            Ok("/v1/items/order-42".into())
        );
        assert_eq!(
            substitute_path("/v1/items/{key}", Some("a+b")),
            Ok("/v1/items/a%2Bb".into())
        );
        assert_eq!(substitute_path("/v1/static", None), Ok("/v1/static".into()));
    }

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
