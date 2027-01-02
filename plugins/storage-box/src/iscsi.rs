//! iSCSI (RFC 7143), as a client of one disk of a box: one session of one
//! connection, one command at a time, no digests, and a sign-in with a user
//! and a password (CHAP) where the box asks for one.
//!
//! The password isn't sent. Everything else is in the clear, which
//! credentials.md says of every box.

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use crate::md5::md5;
use crate::rpc::{ANSWER_WITHIN, CONNECT_WITHIN};
use crate::wire::{In, Out, filling, garbled};
use crate::{Fail, Remote};

const NOP_OUT: u8 = 0x00;
const COMMAND: u8 = 0x01;
const LOGIN: u8 = 0x03;
const DATA_OUT: u8 = 0x05;
const NOP_IN: u8 = 0x20;
const RESPONSE: u8 = 0x21;
const LOGIN_RESPONSE: u8 = 0x23;
const DATA_IN: u8 = 0x25;
const READY: u8 = 0x31;
const ASYNC: u8 = 0x32;
const REJECT: u8 = 0x3f;

const IMMEDIATE: u8 = 0x40;
const FINAL: u8 = 0x80;
const NO_TAG: u32 = u32::MAX;

const HEAD: usize = 48;
/// The longest data one message brings us, which we tell the box.
const MAX_SEGMENT: usize = 256 << 10;
/// The most data between two of the box's go-aheads.
const MAX_BURST: usize = 1 << 20;
/// The most data that goes with a write's command.
const FIRST_BURST: usize = 64 << 10;
/// The most one command reads or writes, where the box says nothing else.
const MAX_AT_ONCE: u32 = 1 << 20;
/// The longest answer to a sign-in taken, over all of its messages.
const MAX_TEXT: usize = 64 << 10;
/// How many messages a sign-in may take.
const MAX_ROUNDS: usize = 16;
/// How often a box that is busy is asked again, and after how long.
const BUSY_TRIES: usize = 50;
const BUSY_WAIT: Duration = Duration::from_millis(100);

/// The disk's address on a box, and who asks for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub address: SocketAddr,
    /// The box's name for a group of its disks.
    pub name: String,
    /// The disk's number in it.
    pub lun: u16,
    /// Our own name, which a box may hold its list of who may ask against.
    pub initiator: String,
    /// The session's own number, or a new one each time. A box ends the
    /// session that has the same one, with every command that it still has
    /// ([`Target::session_of`]).
    pub session: Option<[u8; 5]>,
}

impl Target {
    /// The number of the session that this machine writes the disk over, the
    /// same each time. A connection that broke may leave a write in the box
    /// that it hasn't done yet. With a number of its own, the next session
    /// would write past it, and then the old write would be done over the new.
    /// FNV-1a over the target's name and the disk's number.
    pub fn session_of(name: &str, lun: u16) -> [u8; 5] {
        let bytes = name.bytes().chain(lun.to_be_bytes());
        let hash = bytes.fold(0xcbf2_9ce4_8422_2325_u64, |h, b| {
            (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
        });
        let [.., a, b, c, d, e] = hash.to_be_bytes();
        [a, b, c, d, e]
    }
}

/// Maximum byte length of an iSCSI IQN / target name (RFC 3720 §3.2.6.1).
pub const MAX_IQN_LEN: usize = 223;

/// Validates an iSCSI Qualified Name (`iqn.YYYY-MM.<reverse-domain>[:<id>]`)
/// per RFC 3720 §3.2.6.3.1.
pub fn validate_iqn(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > MAX_IQN_LEN {
        return Err(format!(
            "IQN must be 1 to {MAX_IQN_LEN} ASCII characters (iqn.YYYY-MM.<domain>[:<id>])"
        ));
    }
    if !name.is_ascii() || name.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("IQN must contain only printable non-whitespace ASCII characters".to_owned());
    }
    let Some(rest) = name.strip_prefix("iqn.") else {
        return Err("IQN must start with iqn.YYYY-MM.<domain>".to_owned());
    };
    let bytes = rest.as_bytes();
    if bytes.len() < 9
        || !bytes
            .get(0..4)
            .is_some_and(|y| y.iter().all(u8::is_ascii_digit))
        || bytes.get(4) != Some(&b'-')
        || !bytes
            .get(5..7)
            .is_some_and(|m| m.iter().all(u8::is_ascii_digit))
        || bytes.get(7) != Some(&b'.')
    {
        return Err("IQN must have date prefix iqn.YYYY-MM.<domain>".to_owned());
    }
    let month: u8 = rest.get(5..7).and_then(|m| m.parse().ok()).unwrap_or(0);
    if !(1..=12).contains(&month) {
        return Err("IQN month must be 01..=12".to_owned());
    }
    let after_date = rest.get(8..).unwrap_or_default();
    let (domain, suffix) = match after_date.split_once(':') {
        Some((d, s)) => (d, Some(s)),
        None => (after_date, None),
    };
    if domain.is_empty() {
        return Err("IQN must include a reverse-domain name after iqn.YYYY-MM.".to_owned());
    }
    for label in domain.split('.') {
        let valid_label = !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !valid_label {
            return Err(
                "IQN domain labels must be lowercase [a-z0-9-] without leading or trailing hyphens"
                    .to_owned(),
            );
        }
    }
    if let Some(id) = suffix {
        let valid_id = !id.is_empty()
            && id.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b':')
            });
        if !valid_id {
            return Err(
                "IQN identifier after ':' must be non-empty lowercase [a-z0-9.:-]".to_owned(),
            );
        }
    }
    Ok(())
}

/// Validates an iSCSI target name: strict IQN (`iqn.YYYY-MM.<domain>[:<id>]`),
/// EUI-64 (`eui.<16-hex>`), or NAA (`naa.<16|32-hex>`).
pub fn validate_target_name(name: &str) -> Result<(), String> {
    if name.starts_with("iqn.") {
        return validate_iqn(name);
    }
    if let Some(hex) = name.strip_prefix("eui.") {
        if hex.len() == 16 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(());
        }
        return Err("EUI target name must be eui.<16-hex-digits>".to_owned());
    }
    if let Some(hex) = name.strip_prefix("naa.") {
        if (hex.len() == 16 || hex.len() == 32) && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(());
        }
        return Err("NAA target name must be naa.<16-or-32-hex-digits>".to_owned());
    }
    Err(
        "target must be a valid iSCSI IQN (iqn.YYYY-MM.<domain>[:<id>]), EUI, or NAA name"
            .to_owned(),
    )
}

/// Validates an iSCSI TCP portal port (must be non-zero).
pub fn validate_portal_port(port: u16) -> Result<(), String> {
    if port == 0 {
        return Err("iSCSI portal port must be 1..=65535".to_owned());
    }
    Ok(())
}

/// A user and a password. It is never written anywhere and is zeroized on drop.
#[derive(Clone)]
pub struct SignIn {
    pub user: String,
    pub password: Vec<u8>,
}

impl Drop for SignIn {
    fn drop(&mut self) {
        self.password.fill(0);
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

impl std::fmt::Debug for SignIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SignIn({:?})", self.user)
    }
}

/// A message: its first 48 bytes and its data.
struct Message {
    head: [u8; HEAD],
    data: Vec<u8>,
}

impl Message {
    fn kind(&self) -> u8 {
        self.head.first().copied().unwrap_or(0) & 0x3f
    }

    fn byte(&self, at: usize) -> u8 {
        self.head.get(at).copied().unwrap_or(0)
    }

    fn word(&self, at: usize) -> u32 {
        let bytes = self.head.get(at..).and_then(|b| b.first_chunk::<4>());
        u32::from_be_bytes(bytes.copied().unwrap_or_default())
    }
}

/// The first 48 bytes of a message of ours, before its data's length.
#[derive(Clone)]
struct Head([u8; HEAD]);

impl Head {
    fn new(kind: u8, flags: u8) -> Self {
        let mut h = [0u8; HEAD];
        let [a, b, ..] = &mut h;
        (*a, *b) = (kind, flags);
        Self(h)
    }

    fn at(mut self, at: usize, bytes: &[u8]) -> Self {
        let place = self.0.get_mut(at..at.saturating_add(bytes.len()));
        if let Some(place) = place {
            place.copy_from_slice(bytes);
        }
        self
    }

    fn word(self, at: usize, n: u32) -> Self {
        self.at(at, &n.to_be_bytes())
    }
}

/// How a command ended.
enum End {
    Good,
    Busy,
    /// Its sense: the key and the two bytes that say more.
    Check(u8, u8, u8),
    Conflict,
    Other(u8),
}

/// What a command moves.
enum Move<'a> {
    Nothing,
    In(&'a mut [u8]),
    Out(&'a [u8]),
}

/// A disk of a box, signed in.
pub struct Disk {
    stream: TcpStream,
    lun: [u8; 8],
    tag: u32,
    /// The number of our next command, and the box's next answer.
    command: u32,
    answer: u32,
    /// The last command number the box takes now.
    window: u32,
    /// The longest data the box takes in one message, between two go-aheads,
    /// and with a command.
    segment: usize,
    burst: usize,
    first: usize,
    block: u32,
    blocks: u64,
    at_once: u32,
    fenced: bool,
}

/// A disk's number as SCSI writes it.
fn lun(n: u16) -> [u8; 8] {
    let [high, low] = n.to_be_bytes();
    let high = if high == 0 { 0 } else { 0x40 | (high & 0x3f) };
    [high, low, 0, 0, 0, 0, 0, 0]
}

/// Whether the command number `a` is after `b`, as numbers that go round.
fn later(a: u32, b: u32) -> bool {
    a != b && a.wrapping_sub(b) < 1 << 31
}

/// A box's answer to a sign-in, by its keys.
fn keys(text: &[u8]) -> Vec<(String, String)> {
    text.split(|b| *b == 0)
        .filter_map(|line| {
            let (key, value) = std::str::from_utf8(line).ok()?.split_once('=')?;
            Some((key.to_owned(), value.to_owned()))
        })
        .collect()
}

fn value<'a>(keys: &'a [(String, String)], key: &str) -> Option<&'a str> {
    let found = keys.iter().find(|(k, _)| k == key);
    found.map(|(_, v)| v.as_str())
}

/// Bytes as a sign-in writes them: `0x` and hex, or `0b` and base 64.
fn unwritten(text: &str) -> Option<Vec<u8>> {
    let (kind, rest) = text.split_at_checked(2)?;
    if kind.eq_ignore_ascii_case("0x") {
        let odd = if rest.len() % 2 == 1 { "0" } else { "" };
        let digits = format!("{odd}{rest}");
        return (digits.as_bytes().chunks(2))
            .map(|pair| {
                let pair = std::str::from_utf8(pair).ok()?;
                (pair.bytes().all(|b| b.is_ascii_hexdigit()))
                    .then(|| u8::from_str_radix(pair, 16).ok())?
            })
            .collect();
    }
    if !kind.eq_ignore_ascii_case("0b") {
        return None;
    }
    let (mut bits, mut held, mut out) = (0u32, 0u32, Vec::new());
    for c in rest.trim_end_matches('=').bytes() {
        let six = match c {
            b'A'..=b'Z' => c.wrapping_sub(b'A'),
            b'a'..=b'z' => c.wrapping_sub(b'a').wrapping_add(26),
            b'0'..=b'9' => c.wrapping_sub(b'0').wrapping_add(52),
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        bits = (bits << 6) | u32::from(six);
        held = held.wrapping_add(6);
        if held >= 8 {
            held = held.wrapping_sub(8);
            let [.., byte] = (bits >> held).to_be_bytes();
            out.push(byte);
        }
    }
    Some(out)
}

/// The answer to a box's challenge: MD5 over its number, the password and it.
fn chap(id: u8, password: &[u8], challenge: &[u8]) -> String {
    let mut all = vec![id];
    all.extend_from_slice(password);
    all.extend_from_slice(challenge);
    let digits: String = md5(&all).iter().map(|b| format!("{b:02x}")).collect();
    format!("0x{digits}")
}

/// What the two agree on for the session, beside what a box may do anyway.
const OURS: [(&str, &str); 14] = [
    ("HeaderDigest", "None"),
    ("DataDigest", "None"),
    ("MaxConnections", "1"),
    ("InitialR2T", "Yes"),
    ("ImmediateData", "Yes"),
    ("MaxRecvDataSegmentLength", "262144"),
    ("MaxBurstLength", "1048576"),
    ("FirstBurstLength", "65536"),
    ("DefaultTime2Wait", "2"),
    ("DefaultTime2Retain", "0"),
    ("MaxOutstandingR2T", "1"),
    ("DataPDUInOrder", "Yes"),
    ("DataSequenceInOrder", "Yes"),
    ("ErrorRecoveryLevel", "0"),
];

fn text(pairs: &[(&str, &str)]) -> Vec<u8> {
    (pairs.iter())
        .flat_map(|(k, v)| format!("{k}={v}\0").into_bytes())
        .collect()
}

/// What a box's refusal of a sign-in means.
fn login_refused(class: u8, detail: u8, name: &str) -> Fail {
    match (class, detail) {
        // The service reaches the one address it was given and no other.
        (1, _) => Fail::Refused("it sends us to another address".to_owned()),
        (2, 1) => Fail::SignIn("the user or the password is wrong".to_owned()),
        (2, 2) => Fail::SignIn("this machine's name isn't let in there".to_owned()),
        (2, 3) => Fail::Refused(format!("it has no target {name}")),
        (2, d) => Fail::Refused(format!("it refuses the session (0x02{d:02x})")),
        (c, d) => Fail::Away(format!("it takes no session now (0x{c:02x}{d:02x})")),
    }
}

/// What the box answers in a sign-in: its keys, and the place it goes to.
type Said = (Vec<(String, String)>, Option<u8>);

/// A session's place in the sign-in.
const SECURITY: u8 = 0;
const OPERATION: u8 = 1;
const FULL_FEATURE: u8 = 3;

impl Disk {
    /// Signs in and opens the disk.
    pub fn open(target: &Target, sign_in: Option<&SignIn>) -> Result<Self, Fail> {
        let stream = crate::connect(target.address, CONNECT_WITHIN)?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(ANSWER_WITHIN))?;
        stream.set_write_timeout(Some(ANSWER_WITHIN))?;
        let mut disk = Self {
            stream,
            lun: lun(target.lun),
            tag: 0,
            command: 1,
            answer: 0,
            window: 1,
            segment: 8192,
            burst: MAX_BURST,
            first: FIRST_BURST,
            block: 512,
            blocks: 0,
            at_once: MAX_AT_ONCE,
            fenced: false,
        };
        disk.sign_in(target, sign_in)?;
        disk.look()?;
        Ok(disk)
    }

    /// The disk's length, in whole blocks.
    pub fn length(&self) -> u64 {
        self.blocks.saturating_mul(u64::from(self.block))
    }

    /// Acquires a SCSI-3 Persistent Reservation (Write Exclusive) keyed by
    /// `epoch`, preempting any strictly older epoch and refusing with
    /// [`Fail::Fenced`] if a strictly newer epoch already holds the LUN.
    pub fn fence(&mut self, epoch: u64) -> Result<(), Fail> {
        if epoch == 0 {
            return Err(Fail::Refused("fencing epoch must be non-zero".to_owned()));
        }
        let our_key = epoch.to_be_bytes();
        self.pr_out(PR_REGISTER_IGNORE, 0, [0; 8], our_key)?;
        match self.pr_read_reservation()? {
            Some(holder) if holder > epoch => {
                return Err(Fail::Fenced(format!(
                    "epoch {holder} already holds the disk (ours is {epoch})"
                )));
            }
            Some(holder) if holder == epoch => {}
            Some(holder) => {
                self.pr_out(
                    PR_PREEMPT,
                    PR_TYPE_WRITE_EXCLUSIVE,
                    our_key,
                    holder.to_be_bytes(),
                )?;
            }
            None => {
                self.pr_out(PR_RESERVE, PR_TYPE_WRITE_EXCLUSIVE, our_key, [0; 8])?;
            }
        }
        self.fenced = true;
        Ok(())
    }

    fn pr_read_reservation(&mut self) -> Result<Option<u64>, Fail> {
        let cdb = pr_in_cdb(PR_READ_RESERVATION, 24);
        let mut buf = [0u8; 24];
        self.run(&cdb, Move::In(&mut buf))?;
        Ok(parse_pr_reservation(&buf))
    }

    fn pr_out(
        &mut self,
        action: u8,
        scope_type: u8,
        reservation_key: [u8; 8],
        service_action_key: [u8; 8],
    ) -> Result<(), Fail> {
        let cdb = pr_out_cdb(action, scope_type);
        let params = pr_out_params(reservation_key, service_action_key);
        self.run(&cdb, Move::Out(&params))
    }

    // --- messages -----------------------------------------------------------

    fn send(&mut self, head: Head, data: &[u8]) -> Result<(), Fail> {
        let length = u32::try_from(data.len()).unwrap_or(u32::MAX).to_be_bytes();
        // Its first byte would be the length of a header we never add.
        let mut whole = head.at(4, &length).0.to_vec();
        whole.extend_from_slice(data);
        whole.resize(whole.len().saturating_add(filling(data.len())), 0);
        self.stream.write_all(&whole)?;
        Ok(())
    }

    fn receive(&mut self) -> Result<Message, Fail> {
        let mut head = [0u8; HEAD];
        self.stream.read_exact(&mut head)?;
        let mut lengths = In(head.get(4..8).unwrap_or_default());
        let lengths = lengths.u32()?;
        let extra = usize::try_from(lengths >> 24).unwrap_or(usize::MAX);
        let length = usize::try_from(lengths & 0xff_ffff).unwrap_or(usize::MAX);
        if length > MAX_SEGMENT {
            return Err(garbled("a message of a length we take"));
        }
        let mut skipped = vec![0u8; extra.saturating_mul(4)];
        self.stream.read_exact(&mut skipped)?;
        let mut data = vec![0u8; length.saturating_add(filling(length))];
        self.stream.read_exact(&mut data)?;
        data.truncate(length);
        Ok(Message { head, data })
    }

    /// The next message that isn't between the box and us alone.
    fn next(&mut self) -> Result<Message, Fail> {
        loop {
            let m = self.receive()?;
            match m.kind() {
                NOP_IN => {
                    self.numbers(&m);
                    let theirs = m.word(20);
                    if theirs != NO_TAG {
                        // It asks whether we are there.
                        let head = Head::new(NOP_OUT | IMMEDIATE, FINAL)
                            .at(8, m.head.get(8..16).unwrap_or_default())
                            .word(16, NO_TAG)
                            .word(20, theirs)
                            .word(24, self.command)
                            .word(28, self.answer);
                        self.send(head, &[])?;
                    }
                }
                // 0 is sense data of no command; the others end the session.
                ASYNC if m.byte(36) == 0 => {
                    self.answer = m.word(24).wrapping_add(1);
                    self.numbers(&m);
                }
                ASYNC => return Err(Fail::Away("it ends the session".to_owned())),
                REJECT => {
                    let why = format!("it rejects a message (0x{:02x})", m.byte(2));
                    return Err(Fail::Away(why));
                }
                _ => {
                    self.numbers(&m);
                    return Ok(m);
                }
            }
        }
    }

    /// The command numbers that the box takes now.
    fn numbers(&mut self, m: &Message) {
        let (next, last) = (m.word(28), m.word(32));
        // As the RFC has it: one that contradicts itself says nothing.
        if !later(next.wrapping_sub(1), last) && later(last, self.window) {
            self.window = last;
        }
    }

    // --- the sign-in --------------------------------------------------------

    /// One message of the sign-in and all of its answer: its keys, and the
    /// place that both go to.
    fn ask(
        &mut self,
        (session, at, to): ([u8; 6], u8, Option<u8>),
        data: &[u8],
        name: &str,
    ) -> Result<Said, Fail> {
        let mut data = data.to_vec();
        let mut answered = Vec::new();
        loop {
            let to_bits = to.map_or(0, |t| FINAL | t);
            let head = Head::new(LOGIN | IMMEDIATE, (at << 2) | to_bits)
                .at(8, &session)
                .word(24, self.command)
                .word(28, self.answer);
            self.send(head, &data)?;
            let m = self.receive()?;
            if m.kind() != LOGIN_RESPONSE {
                return Err(garbled("an answer to a sign-in"));
            }
            if m.byte(36) != 0 {
                return Err(login_refused(m.byte(36), m.byte(37), name));
            }
            self.answer = m.word(24).wrapping_add(1);
            self.command = m.word(28);
            self.window = m.word(32);
            answered.extend_from_slice(&m.data);
            if answered.len() > MAX_TEXT {
                return Err(garbled("an answer to a sign-in"));
            }
            let flags = m.byte(1);
            // More of the same answer comes for an empty message.
            if flags & 0x40 != 0 {
                data.clear();
                continue;
            }
            let next = (flags & FINAL != 0).then_some(flags & 3);
            return Ok((keys(&answered), next));
        }
    }

    fn sign_in(&mut self, target: &Target, who: Option<&SignIn>) -> Result<(), Fail> {
        let mut number = target.session.unwrap_or_default();
        if target.session.is_none() {
            rustix::rand::getrandom(&mut number, rustix::rand::GetRandomFlags::empty())
                .map_err(std::io::Error::from)?;
        }
        let [a, b, c, d, e] = number;
        let session = [0x80, a, b, c, d, e];
        let method = if who.is_some() { "CHAP" } else { "None" };
        let hello = text(&[
            ("InitiatorName", &target.initiator),
            ("TargetName", &target.name),
            ("SessionType", "Normal"),
            ("AuthMethod", method),
        ]);
        let name = target.name.as_str();
        let (mut said, mut place) = self.ask((session, SECURITY, Some(OPERATION)), &hello, name)?;
        // What it answers with where it asks for more than we offered.
        match (value(&said, "AuthMethod"), who) {
            (Some("CHAP"), Some(who)) => {
                (said, place) = self.challenge(session, who, said, name)?;
            }
            (Some("CHAP"), None) => {
                return Err(Fail::SignIn("it asks for a user and a password".to_owned()));
            }
            (Some("None") | None, _) => {}
            (Some(_), _) => {
                return Err(Fail::SignIn(
                    "it takes no way to sign in of ours".to_owned(),
                ));
            }
        }
        let mut ours = text(&OURS);
        for _ in 0..MAX_ROUNDS {
            self.agree(&said)?;
            if place == Some(FULL_FEATURE) {
                return Ok(());
            }
            (said, place) = self.ask((session, OPERATION, Some(FULL_FEATURE)), &ours, name)?;
            ours.clear();
        }
        Err(garbled("an end to the sign-in"))
    }

    /// Answers the box's challenge with the password.
    fn challenge(
        &mut self,
        session: [u8; 6],
        who: &SignIn,
        said: Vec<(String, String)>,
        name: &str,
    ) -> Result<Said, Fail> {
        // Some boxes send the challenge at once.
        let said = if value(&said, "CHAP_C").is_some() {
            said
        } else {
            self.ask((session, SECURITY, None), &text(&[("CHAP_A", "5")]), name)?
                .0
        };
        if value(&said, "CHAP_A").is_some_and(|a| a != "5") {
            return Err(Fail::SignIn(
                "it signs in with something else than MD5".to_owned(),
            ));
        }
        let id = value(&said, "CHAP_I").and_then(|i| {
            let hex = i.strip_prefix("0x").map(|h| u8::from_str_radix(h, 16));
            hex.unwrap_or_else(|| i.parse()).ok()
        });
        let challenge = value(&said, "CHAP_C").and_then(unwritten);
        let (Some(id), Some(challenge)) = (id, challenge) else {
            return Err(garbled("a challenge"));
        };
        let answer = chap(id, &who.password, &challenge);
        let ours = text(&[("CHAP_N", &who.user), ("CHAP_R", &answer)]);
        self.ask((session, SECURITY, Some(OPERATION)), &ours, name)
    }

    /// Takes what the box says of the session.
    fn agree(&mut self, said: &[(String, String)]) -> Result<(), Fail> {
        let number =
            |key: &str| -> Option<usize> { value(said, key).and_then(|v| v.parse::<usize>().ok()) };
        if let Some(n) = number("MaxRecvDataSegmentLength") {
            self.segment = n.clamp(512, MAX_BURST);
        }
        if let Some(n) = number("MaxBurstLength") {
            self.burst = n.clamp(512, MAX_BURST);
        }
        if let Some(n) = number("FirstBurstLength") {
            self.first = self.first.min(n);
        }
        if value(said, "ImmediateData") == Some("No") {
            self.first = 0;
        }
        for digest in ["HeaderDigest", "DataDigest"] {
            if value(said, digest).is_some_and(|d| d != "None") {
                return Err(Fail::Refused(format!("it asks for a {digest}")));
            }
        }
        Ok(())
    }

    // --- commands -----------------------------------------------------------

    /// One command, and how it ended.
    fn once(&mut self, cdb: &[u8], mut moves: Move<'_>) -> Result<End, Fail> {
        // The box may take no more commands for a moment; it says when.
        while later(self.command, self.window) {
            let m = self.receive_unasked()?;
            self.numbers(&m);
        }
        self.tag = self.tag.wrapping_add(1) & 0x7fff_ffff;
        let tag = self.tag;
        let (flags, length) = match &moves {
            Move::Nothing => (0, 0),
            Move::In(d) => (0x40, d.len()),
            Move::Out(d) => (0x20, d.len()),
        };
        let first = match &moves {
            Move::Out(d) => {
                let n = d.len().min(self.first).min(self.segment);
                d.get(..n).unwrap_or_default()
            }
            _ => &[],
        };
        let head = Head::new(COMMAND, FINAL | flags | 1)
            .at(8, &self.lun)
            .word(16, tag)
            .word(20, u32::try_from(length).unwrap_or(u32::MAX))
            .word(24, self.command)
            .word(28, self.answer)
            .at(32, cdb);
        self.command = self.command.wrapping_add(1);
        self.send(head, first)?;
        let mut got = 0usize;
        loop {
            let m = self.next()?;
            if m.word(16) != tag {
                return Err(garbled("an answer to our command"));
            }
            match (m.kind(), &mut moves) {
                (DATA_IN, Move::In(to)) => {
                    let at = usize::try_from(m.word(40)).unwrap_or(usize::MAX);
                    let end = at.saturating_add(m.data.len());
                    let place = to.get_mut(at..end);
                    let place = place.ok_or_else(|| garbled("the data we asked for"))?;
                    place.copy_from_slice(&m.data);
                    got = got.saturating_add(m.data.len());
                    // The command's end, with its last data.
                    if m.byte(1) & 1 != 0 {
                        self.answer = m.word(24).wrapping_add(1);
                        return ended(m.byte(3), &[], got, &moves);
                    }
                }
                (READY, Move::Out(from)) => {
                    let from = *from;
                    self.ready(&m, tag, from)?;
                }
                (RESPONSE, _) => {
                    self.answer = m.word(24).wrapping_add(1);
                    if m.byte(2) != 0 {
                        return Err(Fail::Away("it gave up a command".to_owned()));
                    }
                    return ended(m.byte(3), &m.data, got, &moves);
                }
                _ => return Err(garbled("an answer to our command")),
            }
        }
    }

    /// A message while no command is under way: only the box's own business.
    fn receive_unasked(&mut self) -> Result<Message, Fail> {
        let head = Head::new(NOP_OUT | IMMEDIATE, FINAL)
            .word(16, 0x8000_0000)
            .word(20, NO_TAG)
            .word(24, self.command)
            .word(28, self.answer);
        std::thread::sleep(BUSY_WAIT);
        self.send(head, &[])?;
        loop {
            let m = self.receive()?;
            if m.kind() == NOP_IN && m.word(16) == 0x8000_0000 {
                self.answer = m.word(24).wrapping_add(1);
                return Ok(m);
            }
            if m.kind() != NOP_IN {
                return Err(garbled("an answer to our question"));
            }
        }
    }

    /// Sends the part of a write that the box is ready for.
    fn ready(&mut self, m: &Message, tag: u32, data: &[u8]) -> Result<(), Fail> {
        let at = usize::try_from(m.word(40)).unwrap_or(usize::MAX);
        let length = usize::try_from(m.word(44)).unwrap_or(usize::MAX);
        let part = data.get(at..at.saturating_add(length));
        let part = part.filter(|p| !p.is_empty() && p.len() <= self.burst);
        let part = part.ok_or_else(|| garbled("a part of our write"))?;
        let (mut offset, mut number) = (at, 0u32);
        let mut pieces = part.chunks(self.segment.min(MAX_SEGMENT)).peekable();
        while let Some(piece) = pieces.next() {
            let last = if pieces.peek().is_none() { FINAL } else { 0 };
            let head = Head::new(DATA_OUT, last)
                .at(8, &self.lun)
                .word(16, tag)
                .word(20, m.word(20))
                .word(28, self.answer)
                .word(36, number)
                .word(40, u32::try_from(offset).unwrap_or(u32::MAX));
            self.send(head, piece)?;
            offset = offset.saturating_add(piece.len());
            number = number.wrapping_add(1);
        }
        Ok(())
    }

    /// A command, asked again while the box is busy.
    fn run(&mut self, cdb: &[u8], mut moves: Move<'_>) -> Result<(), Fail> {
        for _ in 0..BUSY_TRIES {
            let again = match &mut moves {
                Move::Nothing => Move::Nothing,
                Move::In(d) => Move::In(d),
                Move::Out(d) => Move::Out(d),
            };
            match self.once(cdb, again)? {
                // The second is a recovered error: it was done.
                End::Good | End::Check(0 | 1, ..) => return Ok(()),
                End::Busy => std::thread::sleep(BUSY_WAIT),
                End::Check(key, more, detail) => match sense(key, more, detail) {
                    None => {}
                    Some(fail) => return Err(fail),
                },
                End::Conflict => {
                    let why = "another machine holds the disk there".to_owned();
                    return Err(if self.fenced {
                        Fail::Fenced(why)
                    } else {
                        Fail::Refused(why)
                    });
                }
                End::Other(status) => {
                    return Err(Fail::Away(format!(
                        "it ended a command with 0x{status:02x}"
                    )));
                }
            }
        }
        Err(Fail::Away("it is busy".to_owned()))
    }

    /// The first look at the disk: that it is one, and how long.
    fn look(&mut self) -> Result<(), Fail> {
        // The first answers in a new session tell what happened before it.
        for _ in 0..MAX_ROUNDS {
            match self.run(&[0; 6], Move::Nothing) {
                Err(Fail::Forgot) => {}
                Err(e) => return Err(e),
                Ok(()) => break,
            }
        }
        let mut about = [0u8; 36];
        self.run(&[0x12, 0, 0, 0, 36, 0], Move::In(&mut about))?;
        // Kind 0 is a disk that is there; a number with nothing there is 0x7f.
        if about.first() != Some(&0) {
            return Err(Fail::Refused("there is no disk of that number".to_owned()));
        }
        let mut size = [0u8; 32];
        let mut cdb = [0u8; 16];
        let [op, action, .., length, _, _] = &mut cdb;
        (*op, *action, *length) = (0x9e, 0x10, 32);
        self.run(&cdb, Move::In(&mut size))?;
        let mut r = In(&size);
        (self.blocks, self.block) = (r.u64()?.saturating_add(1), r.u32()?);
        if !(512..=4096).contains(&self.block) || !self.block.is_power_of_two() {
            let why = format!("its blocks are {} bytes", self.block);
            return Err(Fail::Refused(why));
        }
        // How much it moves at once, where it says so.
        let mut limits = [0u8; 64];
        if (self.run(&[0x12, 1, 0xb0, 0, 64, 0], Move::In(&mut limits))).is_ok()
            && limits.get(1) == Some(&0xb0)
        {
            let most = In(limits.get(8..12).unwrap_or_default()).u32()?;
            if most != 0 {
                let bytes = most.saturating_mul(self.block);
                self.at_once = self.at_once.min(bytes).max(self.block);
            }
        }
        Ok(())
    }

    /// `READ(16)` (0x88) or `WRITE(16)` (0x8a) of whole blocks.
    fn blocks_of(&self, op: u8, offset: u64, length: usize) -> Vec<u8> {
        let block = u64::from(self.block);
        let count = u32::try_from(length).unwrap_or(u32::MAX);
        let count = count.checked_div(self.block).unwrap_or(0);
        Out::default()
            .bytes(&[op, 0])
            .u64(offset.checked_div(block).unwrap_or(0))
            .u32(count)
            .bytes(&[0, 0])
            .0
    }

    /// How far into a block `n` is.
    fn past_block(&self, n: u64) -> u64 {
        n & u64::from(self.block.wrapping_sub(1))
    }

    fn whole(&self, offset: u64, length: usize) -> bool {
        let length = u64::try_from(length).unwrap_or(u64::MAX);
        self.past_block(offset) == 0 && self.past_block(length) == 0
    }

    /// The whole blocks around a part of the disk, and where it starts in them.
    fn around(&self, offset: u64, length: usize) -> (u64, usize, usize) {
        let lead = self.past_block(offset);
        let start = offset.saturating_sub(lead);
        let lead = usize::try_from(lead).unwrap_or(0);
        let block = usize::try_from(self.block).unwrap_or(4096);
        let end = lead.saturating_add(length);
        (start, lead, end.next_multiple_of(block))
    }

    fn at_once(&self) -> usize {
        usize::try_from(self.at_once).unwrap_or(4096)
    }
}

/// How a command ended, by its status and sense.
fn ended(status: u8, data: &[u8], got: usize, moves: &Move<'_>) -> Result<End, Fail> {
    Ok(match status {
        0 => {
            // Fewer bytes than were asked for would be read as zeros.
            if matches!(moves, Move::In(to) if to.len() != got && to.len() > 64) {
                return Err(garbled("all of the data we asked for"));
            }
            End::Good
        }
        0x02 => {
            let sense = data.get(2..).unwrap_or_default();
            let byte = |at: usize| sense.get(at).copied().unwrap_or(0);
            match byte(0) & 0x7f {
                0x72 | 0x73 => End::Check(byte(1) & 0xf, byte(2), byte(3)),
                _ => End::Check(byte(2) & 0xf, byte(12), byte(13)),
            }
        }
        0x08 | 0x28 => End::Busy,
        0x18 => End::Conflict,
        s => End::Other(s),
    })
}

/// What a check means; `None` is to ask again.
fn sense(key: u8, more: u8, detail: u8) -> Option<Fail> {
    let refused = |why: &str| Some(Fail::Refused(why.to_owned()));
    match (key, more, detail) {
        // It restarted, or was reset: what it held only in memory is gone.
        (6, 0x29, _) => Some(Fail::Forgot),
        // Something else changed; the command itself wasn't done.
        (6, ..) => None,
        (2, ..) => Some(Fail::Away("the disk isn't ready".to_owned())),
        (7, 0x27, 7) => Some(Fail::Full),
        (7, ..) => refused("the disk is read-only"),
        (3 | 4, ..) => refused("an error on its own disk"),
        (5, 0x21, _) => refused("the disk is shorter there than it was"),
        (5, 0x25, _) => refused("there is no disk of that number"),
        _ => refused(&format!("SCSI error {key:x}/{more:02x}/{detail:02x}")),
    }
}

fn after(offset: u64, n: usize) -> u64 {
    offset.saturating_add(u64::try_from(n).unwrap_or(u64::MAX))
}

impl Remote for Disk {
    fn read(&mut self, offset: u64, data: &mut [u8]) -> Result<(), Fail> {
        if !self.whole(offset, data.len()) {
            let (start, lead, length) = self.around(offset, data.len());
            let mut blocks = vec![0u8; length];
            self.read(start, &mut blocks)?;
            let part = blocks.get(lead..lead.saturating_add(data.len()));
            data.copy_from_slice(part.unwrap_or_default());
            return Ok(());
        }
        let mut at = offset;
        for part in data.chunks_mut(self.at_once()) {
            let cdb = self.blocks_of(0x88, at, part.len());
            at = after(at, part.len());
            self.run(&cdb, Move::In(part))?;
        }
        Ok(())
    }

    fn write(&mut self, offset: u64, data: &[u8]) -> Result<(), Fail> {
        if !self.whole(offset, data.len()) {
            // Only this machine writes the disk, and one write at a time.
            let (start, lead, length) = self.around(offset, data.len());
            let mut blocks = vec![0u8; length];
            self.read(start, &mut blocks)?;
            if let Some(part) = blocks.get_mut(lead..lead.saturating_add(data.len())) {
                part.copy_from_slice(data);
            }
            return self.write(start, &blocks);
        }
        let mut at = offset;
        for part in data.chunks(self.at_once()) {
            let cdb = self.blocks_of(0x8a, at, part.len());
            at = after(at, part.len());
            self.run(&cdb, Move::Out(part))?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Fail> {
        // SYNCHRONIZE CACHE(10) of the whole disk.
        match self.run(&[0x35, 0, 0, 0, 0, 0, 0, 0, 0, 0], Move::Nothing) {
            // A disk that keeps nothing in memory needn't know the command.
            Err(Fail::Refused(why)) if why == "SCSI error 5/20/00" => Ok(()),
            done => done,
        }
    }
}

/// SCSI-3 Persistent Reserve opcodes & service actions (SPC-3 §6.11–6.12).
const PR_IN: u8 = 0x5e;
const PR_OUT: u8 = 0x5f;
const PR_READ_RESERVATION: u8 = 0x01;
const PR_RESERVE: u8 = 0x01;
const PR_PREEMPT: u8 = 0x04;
const PR_REGISTER_IGNORE: u8 = 0x06;
/// LU_SCOPE (0x00) | Write Exclusive (0x01): only the reservation holder may
/// write to the LUN; all other initiators receive RESERVATION CONFLICT (0x18).
const PR_TYPE_WRITE_EXCLUSIVE: u8 = 0x01;

fn pr_in_cdb(action: u8, alloc_len: u16) -> [u8; 10] {
    let [hi, lo] = alloc_len.to_be_bytes();
    [PR_IN, action & 0x1f, 0, 0, 0, 0, 0, hi, lo, 0]
}

fn pr_out_cdb(action: u8, scope_type: u8) -> [u8; 10] {
    // Basic parameter list length is always 24 bytes.
    [PR_OUT, action & 0x1f, scope_type, 0, 0, 0, 0, 0, 24, 0]
}

fn pr_out_params(reservation_key: [u8; 8], service_action_key: [u8; 8]) -> [u8; 24] {
    let [r0, r1, r2, r3, r4, r5, r6, r7] = reservation_key;
    let [s0, s1, s2, s3, s4, s5, s6, s7] = service_action_key;
    [
        r0, r1, r2, r3, r4, r5, r6, r7, s0, s1, s2, s3, s4, s5, s6, s7, 0, 0, 0, 0, 0, 0, 0, 0,
    ]
}

fn parse_pr_reservation(buf: &[u8]) -> Option<u64> {
    let add_len = u32::from_be_bytes(buf.get(4..8)?.try_into().ok()?);
    if add_len < 16 {
        return None;
    }
    let key = u64::from_be_bytes(buf.get(8..16)?.try_into().ok()?);
    Some(key)
}

#[cfg(test)]
mod tests;
