//! As much of XML as an OVF needs, and nothing that reaches outside the file:
//! a document type is refused, so there are no entities of its own, and no
//! address in it is ever opened.

use std::fmt;

/// The longest document read.
pub(crate) const MAX: usize = 4 << 20;
const MAX_DEPTH: usize = 64;
const MAX_NODES: usize = 100_000;

/// The document isn't read, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Error(pub &'static str);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

/// An element. Names are without their prefix: an OVF's own and VMware's don't
/// collide.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Node {
    pub(crate) name: String,
    attributes: Vec<(String, String)>,
    pub(crate) children: Vec<Node>,
    text: String,
}

impl Node {
    pub(crate) fn get(&self, attribute: &str) -> Option<&str> {
        let found = self.attributes.iter().find(|(name, _)| name == attribute)?;
        Some(&found.1)
    }

    pub(crate) fn all(&self, name: &str) -> impl Iterator<Item = &Node> {
        self.children.iter().filter(move |child| child.name == name)
    }

    pub(crate) fn child(&self, name: &str) -> Option<&Node> {
        self.children.iter().find(|child| child.name == name)
    }

    /// The text of the child with this name, trimmed. `None` for an empty one.
    pub(crate) fn text_of(&self, name: &str) -> Option<&str> {
        Some(self.child(name)?.text.trim()).filter(|text| !text.is_empty())
    }

    /// Itself and everything under it.
    pub(crate) fn walk(&self) -> impl Iterator<Item = &Node> {
        let mut open = vec![self];
        std::iter::from_fn(move || {
            let node = open.pop()?;
            open.extend(node.children.iter().rev());
            Some(node)
        })
    }
}

/// Reads a document. Its root is the result.
pub(crate) fn parse(raw: &[u8]) -> Result<Node, Error> {
    if raw.len() > MAX {
        return Err(Error("it is longer than 4 MiB"));
    }
    let text = std::str::from_utf8(raw).map_err(|_| Error("it isn't in UTF-8"))?;
    let mut rest = text.strip_prefix('\u{feff}').unwrap_or(text);
    let cut = Error("it ends in the middle");
    let mut open: Vec<Node> = Vec::new();
    let mut root = None;
    let mut nodes: usize = 0;
    while !rest.is_empty() {
        let (before, tag) = match rest.find('<') {
            Some(at) => rest.split_at(at),
            None => (rest, ""),
        };
        match open.last_mut() {
            Some(node) => unescape(before, &mut node.text)?,
            None if before.trim().is_empty() => {}
            None => return Err(Error("there is text outside of it")),
        }
        rest = tag;
        if let Some(comment) = tag.strip_prefix("<!--") {
            rest = comment.split_once("-->").ok_or(cut)?.1;
        } else if let Some(data) = tag.strip_prefix("<![CDATA[") {
            let (data, after) = data.split_once("]]>").ok_or(cut)?;
            let node = open.last_mut();
            node.ok_or(Error("there is text outside of it"))?
                .text
                .push_str(data);
            rest = after;
        } else if let Some(instruction) = tag.strip_prefix("<?") {
            rest = instruction.split_once("?>").ok_or(cut)?.1;
        } else if tag.starts_with("<!") {
            return Err(Error("it has a document type, which isn't read"));
        } else if let Some(end) = tag.strip_prefix("</") {
            let (name, after) = end.split_once('>').ok_or(cut)?;
            let node = open.pop().ok_or(Error("an element ends twice"))?;
            if local(name.trim_end())? != node.name {
                return Err(Error("its elements overlap"));
            }
            close(node, &mut open, &mut root)?;
            rest = after;
        } else if let Some(start) = tag.strip_prefix('<') {
            nodes = nodes.saturating_add(1);
            if nodes > MAX_NODES || open.len() >= MAX_DEPTH {
                return Err(Error("it has too many elements"));
            }
            let (node, empty, after) = element(start)?;
            rest = after;
            match empty {
                true => close(node, &mut open, &mut root)?,
                false => open.push(node),
            }
        }
    }
    match (open.is_empty(), root) {
        (true, Some(root)) => Ok(root),
        _ => Err(cut),
    }
}

fn close(node: Node, open: &mut [Node], root: &mut Option<Node>) -> Result<(), Error> {
    match (open.last_mut(), &root) {
        (Some(parent), _) => parent.children.push(node),
        (None, None) => *root = Some(node),
        (None, Some(_)) => return Err(Error("it has two roots")),
    }
    Ok(())
}

/// What follows a `<`: the element, whether it ends at once, and the rest.
fn element(text: &str) -> Result<(Node, bool, &str), Error> {
    let cut = Error("it ends in the middle");
    let end = |c: char| c.is_whitespace() || c == '/' || c == '>';
    let (name, mut rest) = text
        .split_at_checked(text.find(end).ok_or(cut)?)
        .ok_or(cut)?;
    let mut node = Node {
        name: local(name)?.to_owned(),
        ..Node::default()
    };
    loop {
        rest = rest.trim_start();
        if let Some(after) = rest.strip_prefix("/>") {
            return Ok((node, true, after));
        }
        if let Some(after) = rest.strip_prefix('>') {
            return Ok((node, false, after));
        }
        let (name, after) = rest.split_once('=').ok_or(cut)?;
        let after = after.trim_start();
        let quote = after.chars().next().filter(|c| matches!(c, '"' | '\''));
        let quote = quote.ok_or(Error("an attribute has no quotes"))?;
        let after = after.get(1..).ok_or(cut)?;
        let (raw, after) = after.split_once(quote).ok_or(cut)?;
        let mut value = String::new();
        unescape(raw, &mut value)?;
        node.attributes
            .push((local(name.trim_end())?.to_owned(), value));
        rest = after;
    }
}

/// `VmName` of `ovf:VmName`.
fn local(name: &str) -> Result<&str, Error> {
    let fits = |part: &str| {
        !part.is_empty()
            && part
                .chars()
                .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.'))
    };
    let (prefix, name) = match name.split_once(':') {
        Some((prefix, name)) => (Some(prefix), name),
        None => (None, name),
    };
    match prefix.is_none_or(fits) && fits(name) {
        true => Ok(name),
        false => Err(Error("a name in it isn't one")),
    }
}

fn unescape(raw: &str, out: &mut String) -> Result<(), Error> {
    let mut rest = raw;
    while let Some((before, after)) = rest.split_once('&') {
        out.push_str(before);
        let unknown = Error("it uses an entity that it can't have");
        let (name, after) = after.split_once(';').ok_or(unknown)?;
        let number = |digits: &str, radix| {
            let digits = Some(digits).filter(|d| d.len() <= 7 && !d.starts_with('+'))?;
            char::from_u32(u32::from_str_radix(digits, radix).ok()?)
        };
        let c = match name {
            "lt" => Some('<'),
            "gt" => Some('>'),
            "amp" => Some('&'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => match name.strip_prefix("#x") {
                Some(hex) => number(hex, 16),
                None => name.strip_prefix('#').and_then(|d| number(d, 10)),
            },
        };
        out.push(c.ok_or(unknown)?);
        rest = after;
    }
    out.push_str(rest);
    Ok(())
}
