//! A bounded reader for tar, as far as a site needs it: files and directories.
//!
//! It reads the three ways the common programs write a name: in the header,
//! split over its two fields (ustar), and in an entry before the file, for one
//! that is too long (`L` from GNU tar, `x` from the others). Everything else
//! that could change what a file is or where its bytes end is refused. Two
//! readers that disagree about a tar would show a person other files than the
//! browser gets.

/// The unit a tar is made of.
const BLOCK: usize = 512;
/// A path before its file, in an entry of its own.
const MAX_EXTRA: usize = 8 << 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    File,
    Directory,
    /// A link, a device or anything else, and the letter it has.
    Other(u8),
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Member<'a> {
    /// As the tar has it, not checked.
    pub(crate) path: Vec<u8>,
    pub(crate) kind: Kind,
    pub(crate) bytes: &'a [u8],
}

/// What is wrong with the tar, and the byte its entry starts at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Damaged {
    pub(crate) at: usize,
    pub(crate) what: &'static str,
}

/// The entries of `bytes`, in order. It ends after the first error.
pub(crate) struct Members<'a> {
    bytes: &'a [u8],
    at: usize,
    done: bool,
}

impl<'a> Members<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Members<'a> {
        Members {
            bytes,
            at: 0,
            done: false,
        }
    }

    /// The next `len` bytes, and past the padding after them.
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(len)?;
        let taken = self.bytes.get(self.at..end)?;
        self.at = end.checked_next_multiple_of(BLOCK)?;
        Some(taken)
    }

    fn member(&mut self) -> Result<Option<Member<'a>>, Damaged> {
        let mut long: Option<Vec<u8>> = None;
        loop {
            let at = self.at;
            let bad = |what| Err(Damaged { at, what });
            let Some(header) = self.take(BLOCK) else {
                return bad("it ends without its two empty blocks: it was cut off");
            };
            if header.iter().all(|&b| b == 0) {
                if long.is_some() {
                    return bad("a long name has no file after it");
                }
                // One is enough for some programs' tars. What follows is
                // padding, or something nobody should look at.
                let rest = self.bytes.get(self.at..).unwrap_or_default();
                if rest.iter().any(|&b| b != 0) {
                    return bad("it goes on after its end");
                }
                return Ok(None);
            }
            if !checksum_holds(header) {
                return bad("a header's checksum doesn't match");
            }
            let Some(size) = octal(field(header, 124, 12)) else {
                return bad("a size isn't a plain octal number");
            };
            let Some(bytes) = self.take(size) else {
                return bad("a file goes on past the end: it was cut off");
            };
            match field(header, 156, 1) {
                // A name for the file that follows, from GNU tar.
                b"L" => {
                    if long.is_some() || bytes.len() > MAX_EXTRA {
                        return bad("a long name is too long, or there are two");
                    }
                    long = Some(until_zero(bytes).to_vec());
                }
                b"x" => {
                    if bytes.len() > MAX_EXTRA {
                        return bad("the notes before a file are too long");
                    }
                    match pax_path(bytes) {
                        Ok(None) => {}
                        Ok(Some(_)) if long.is_some() => {
                            return bad("a file has two long names");
                        }
                        Ok(Some(path)) => long = Some(path.to_vec()),
                        Err(what) => return bad(what),
                    }
                }
                // Notes for the whole tar, such as the commit that git writes.
                // A name or a size in there would be for every file.
                b"g" => match pax_path(bytes) {
                    Ok(None) => {}
                    Ok(Some(_)) => return bad("a name is given for all files at once"),
                    Err(what) => return bad(what),
                },
                kind => {
                    let kind = match kind {
                        b"0" | b"\0" => Kind::File,
                        // Some readers go past a directory's bytes and others read
                        // them as the next entry.
                        b"5" if size > 0 => return bad("a directory has a size"),
                        b"5" => Kind::Directory,
                        other => Kind::Other(other.first().copied().unwrap_or_default()),
                    };
                    return Ok(Some(Member {
                        path: long.unwrap_or_else(|| name(header)),
                        kind,
                        bytes,
                    }));
                }
            }
        }
    }
}

impl<'a> Iterator for Members<'a> {
    type Item = Result<Member<'a>, Damaged>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let member = self.member();
        self.done = !matches!(member, Ok(Some(_)));
        member.transpose()
    }
}

/// `len` bytes of a header, which is a whole block, so they are there.
fn field(header: &[u8], at: usize, len: usize) -> &[u8] {
    header.get(at..at.saturating_add(len)).unwrap_or_default()
}

fn until_zero(bytes: &[u8]) -> &[u8] {
    bytes.split(|&b| b == 0).next().unwrap_or_default()
}

/// The name in a header: 100 bytes, and before them a prefix of 155 where the
/// header is of the POSIX kind. GNU's has times in the prefix's place.
fn name(header: &[u8]) -> Vec<u8> {
    let name = until_zero(field(header, 0, 100));
    let prefix = until_zero(field(header, 345, 155));
    if field(header, 257, 6) != b"ustar\0" || prefix.is_empty() {
        return name.to_vec();
    }
    [prefix, b"/", name].concat()
}

/// Octal digits, with spaces or zero bytes around them. GNU's binary form is
/// for sizes no site has.
fn octal(field: &[u8]) -> Option<usize> {
    let text = std::str::from_utf8(until_zero(field))
        .ok()?
        .trim_matches(' ');
    let digits = !text.is_empty() && text.bytes().all(|b| matches!(b, b'0'..=b'7'));
    digits.then(|| usize::from_str_radix(text, 8).ok())?
}

/// The sum of the header's bytes, with its own field as spaces.
fn checksum_holds(header: &[u8]) -> bool {
    let sum = header.iter().enumerate().fold(0usize, |sum, (i, &b)| {
        let b = if (148..156).contains(&i) { b' ' } else { b };
        sum.saturating_add(usize::from(b))
    });
    octal(field(header, 148, 8)) == Some(sum)
}

/// The path in pax notes, which are lines of `<length> <key>=<value>\n`. Keys
/// that say where a file's bytes are, or that it is no plain file, are refused.
/// Times, owners and the like don't matter.
fn pax_path(mut notes: &[u8]) -> Result<Option<&[u8]>, &'static str> {
    const BAD: &str = "the notes before a file can't be read";
    let mut path = None;
    while !notes.is_empty() {
        let space = notes.iter().position(|&b| b == b' ').ok_or(BAD)?;
        let len = notes.get(..space).ok_or(BAD)?;
        let len: usize = std::str::from_utf8(len)
            .ok()
            .filter(|len| len.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|len| len.parse().ok())
            .ok_or(BAD)?;
        let line = notes
            .get(space.saturating_add(1)..len)
            .and_then(|line| line.strip_suffix(b"\n"))
            .ok_or(BAD)?;
        notes = notes.get(len..).ok_or(BAD)?;
        let equals = line.iter().position(|&b| b == b'=').ok_or(BAD)?;
        let (key, value) = line.split_at_checked(equals).ok_or(BAD)?;
        let value = value.get(1..).ok_or(BAD)?;
        if key == b"path" {
            path = Some(value);
        } else if key == b"size" || key.starts_with(b"GNU.sparse") {
            return Err("the notes before a file change its size");
        }
    }
    Ok(path)
}
