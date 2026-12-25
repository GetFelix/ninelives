//! A strict, small JSON reader for an ID token's header and claims and an
//! identity provider's JWKS (RFC 8259), which `nl-people` reads from
//! outside the cluster.
//!
//! Stricter than the grammar where it matters for a token: a key twice in
//! one object is refused, since two readers could take different ones;
//! nesting is bounded; a number with an exponent is refused, and a
//! fraction is cut to its whole part, which is all a NumericDate needs.
//! Nothing here panics or indexes: every step reads one byte from an
//! iterator.

use std::iter::Peekable;
use std::str::Bytes;

/// The longest document read.
pub const MAX_LEN: usize = 16 * 1024;
/// The deepest nesting read.
pub const MAX_DEPTH: usize = 8;

/// A value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// `null`.
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// A number's whole part.
    Int(i64),
    /// A string.
    Str(String),
    /// An array.
    Array(Vec<Value>),
    /// An object, its members in order, each key once.
    Object(Vec<(String, Value)>),
}

/// The document does not read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JsonError;

impl std::fmt::Display for JsonError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("not JSON this reader takes")
    }
}

impl std::error::Error for JsonError {}

impl Value {
    /// The member `key` of an object.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Object(members) => members.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// A string's text.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }

    /// A number's whole part.
    #[must_use]
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Value::Int(n) => Some(*n),
            _ => None,
        }
    }

    /// An array's items.
    #[must_use]
    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(items) => Some(items),
            _ => None,
        }
    }
}

/// Reads one document: a value, with only whitespace around it.
///
/// # Errors
///
/// [`JsonError`].
pub fn parse(text: &str) -> Result<Value, JsonError> {
    if text.len() > MAX_LEN {
        return Err(JsonError);
    }
    let mut r = Reader(text.bytes().peekable());
    let value = r.value(0)?;
    r.space();
    if r.0.next().is_some() {
        return Err(JsonError);
    }
    Ok(value)
}

struct Reader<'a>(Peekable<Bytes<'a>>);

impl Reader<'_> {
    fn space(&mut self) {
        while self
            .0
            .next_if(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
            .is_some()
        {}
    }

    fn take(&mut self, want: u8) -> Result<(), JsonError> {
        match self.0.next() {
            Some(b) if b == want => Ok(()),
            _ => Err(JsonError),
        }
    }

    fn word(&mut self, word: &[u8]) -> Result<(), JsonError> {
        for &b in word {
            self.take(b)?;
        }
        Ok(())
    }

    fn value(&mut self, depth: usize) -> Result<Value, JsonError> {
        if depth > MAX_DEPTH {
            return Err(JsonError);
        }
        let deeper = depth.checked_add(1).ok_or(JsonError)?;
        self.space();
        match self.0.peek().copied() {
            Some(b'n') => self.word(b"null").map(|()| Value::Null),
            Some(b't') => self.word(b"true").map(|()| Value::Bool(true)),
            Some(b'f') => self.word(b"false").map(|()| Value::Bool(false)),
            Some(b'"') => self.string().map(Value::Str),
            Some(b'[') => {
                self.take(b'[')?;
                let mut items = Vec::new();
                self.space();
                if self.0.next_if_eq(&b']').is_some() {
                    return Ok(Value::Array(items));
                }
                loop {
                    items.push(self.value(deeper)?);
                    self.space();
                    match self.0.next() {
                        Some(b',') => {}
                        Some(b']') => return Ok(Value::Array(items)),
                        _ => return Err(JsonError),
                    }
                }
            }
            Some(b'{') => {
                self.take(b'{')?;
                let mut members: Vec<(String, Value)> = Vec::new();
                self.space();
                if self.0.next_if_eq(&b'}').is_some() {
                    return Ok(Value::Object(members));
                }
                loop {
                    self.space();
                    let key = self.string()?;
                    if members.iter().any(|(k, _)| *k == key) {
                        return Err(JsonError);
                    }
                    self.space();
                    self.take(b':')?;
                    let value = self.value(deeper)?;
                    members.push((key, value));
                    self.space();
                    match self.0.next() {
                        Some(b',') => {}
                        Some(b'}') => return Ok(Value::Object(members)),
                        _ => return Err(JsonError),
                    }
                }
            }
            Some(b'-' | b'0'..=b'9') => self.number().map(Value::Int),
            _ => Err(JsonError),
        }
    }

    fn number(&mut self) -> Result<i64, JsonError> {
        let negative = self.0.next_if_eq(&b'-').is_some();
        let mut whole: i64 = 0;
        let first = self.0.next().ok_or(JsonError)?;
        if !first.is_ascii_digit() {
            return Err(JsonError);
        }
        let mut digit = |b: u8| -> Result<(), JsonError> {
            whole = whole
                .checked_mul(10)
                .and_then(|w| w.checked_add(i64::from(b.wrapping_sub(b'0'))))
                .ok_or(JsonError)?;
            Ok(())
        };
        digit(first)?;
        if first != b'0' {
            while let Some(b) = self.0.next_if(u8::is_ascii_digit) {
                digit(b)?;
            }
        }
        if self.0.next_if_eq(&b'.').is_some() {
            if self.0.next_if(u8::is_ascii_digit).is_none() {
                return Err(JsonError);
            }
            while self.0.next_if(u8::is_ascii_digit).is_some() {}
        }
        if self.0.peek().is_some_and(|b| matches!(b, b'e' | b'E')) {
            return Err(JsonError);
        }
        if negative {
            whole.checked_neg().ok_or(JsonError)
        } else {
            Ok(whole)
        }
    }

    fn hex4(&mut self) -> Result<u32, JsonError> {
        let mut n: u32 = 0;
        for _ in 0..4 {
            let b = self.0.next().ok_or(JsonError)?;
            let d = char::from(b).to_digit(16).ok_or(JsonError)?;
            n = n
                .checked_mul(16)
                .and_then(|n| n.checked_add(d))
                .ok_or(JsonError)?;
        }
        Ok(n)
    }

    fn string(&mut self) -> Result<String, JsonError> {
        self.take(b'"')?;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let b = self.0.next().ok_or(JsonError)?;
            match b {
                b'"' => return String::from_utf8(out).map_err(|_| JsonError),
                b'\\' => {
                    let c = match self.0.next().ok_or(JsonError)? {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => self.escaped()?,
                        _ => return Err(JsonError),
                    };
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                }
                0x00..=0x1f => return Err(JsonError),
                _ => out.push(b),
            }
        }
    }

    /// The character after `\u`: one escape, or a surrogate pair of two.
    fn escaped(&mut self) -> Result<char, JsonError> {
        let high = self.hex4()?;
        let code = if (0xd800..0xdc00).contains(&high) {
            self.word(b"\\u")?;
            let low = self.hex4()?;
            if !(0xdc00..0xe000).contains(&low) {
                return Err(JsonError);
            }
            high.checked_sub(0xd800)
                .and_then(|h| h.checked_mul(0x400))
                .and_then(|h| h.checked_add(low.checked_sub(0xdc00)?))
                .and_then(|c| c.checked_add(0x10000))
                .ok_or(JsonError)?
        } else {
            high
        };
        char::from_u32(code).ok_or(JsonError)
    }
}

#[cfg(test)]
mod tests;
