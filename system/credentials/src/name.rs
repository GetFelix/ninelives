//! Full names, `{tenant}/{namespace}/<name>`.

use std::fmt;

use crate::codec::{In, Out, Unreadable};

/// The full name of a credential, or of something that uses one.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Name {
    tenant: String,
    namespace: String,
    name: String,
}

impl Name {
    /// `None` when a part isn't one. A name with a slash would be another.
    pub fn new(tenant: &str, namespace: &str, name: &str) -> Option<Name> {
        [tenant, namespace, name]
            .into_iter()
            .all(is_part)
            .then(|| Name {
                tenant: tenant.to_owned(),
                namespace: namespace.to_owned(),
                name: name.to_owned(),
            })
    }

    pub fn parse(text: &str) -> Option<Name> {
        let (tenant, rest) = text.split_once('/')?;
        let (namespace, name) = rest.split_once('/')?;
        Name::new(tenant, namespace, name)
    }

    /// Whether its last part can name a credential: 1 to 64 bytes of `a-z`,
    /// `0-9` and `-`.
    pub fn is_credential(&self) -> bool {
        self.name.len() <= 64
            && self
                .name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    }

    /// Its last part, which a request has as its key.
    pub fn last(&self) -> &str {
        &self.name
    }

    /// The name `name` in the same tenant and namespace.
    pub fn beside_named(&self, name: &str) -> Option<Name> {
        Name::new(&self.tenant, &self.namespace, name)
    }

    /// Whether both are in the same tenant and namespace.
    pub fn beside(&self, other: &Name) -> bool {
        (&self.tenant, &self.namespace) == (&other.tenant, &other.namespace)
    }

    pub(crate) fn write(&self, out: &mut Out) {
        out.text(&self.tenant)
            .text(&self.namespace)
            .text(&self.name);
    }

    pub(crate) fn read(from: &mut In<'_>) -> Result<Name, Unreadable> {
        let (tenant, namespace, name) = (from.text()?, from.text()?, from.text()?);
        Name::new(tenant, namespace, name).ok_or(Unreadable)
    }

    pub(crate) fn read_credential(from: &mut In<'_>) -> Result<Name, Unreadable> {
        let name = Name::read(from)?;
        Some(name).filter(Name::is_credential).ok_or(Unreadable)
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}/{}", self.tenant, self.namespace, self.name)
    }
}

/// What Felix and felixd allow in a tenant, a namespace and a workload.
fn is_part(part: &str) -> bool {
    (1..=128).contains(&part.len())
        && part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
