//! Who asks: what the person's device signs, and the check of it.

use super::{Does, Request, Signed};
use crate::cert::{Names, Root, SKEW_S, Signer, Untrusted};
use crate::codec::Out;

/// A request whose signature was checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    pub(crate) request: Request,
    pub(crate) by: String,
}

impl Checked {
    pub fn request(&self) -> &Request {
        &self.request
    }

    /// The principal that signed, by Felix's id. The control plane on this
    /// machine is asked what it may do.
    pub fn by(&self) -> &str {
        &self.by
    }
}

impl Request {
    /// What the person signs: all of it, and the time.
    fn message(&self, time_s: u64) -> Vec<u8> {
        let mut out = Out::new(self.kind());
        self.name.write(&mut out);
        out.u32(self.version).u64(time_s);
        match &self.does {
            Does::Set {
                targets,
                sealed,
                note,
            } => {
                targets.write(&mut out);
                out.fixed(sealed).text(note);
            }
            Does::Make { targets, bytes } => {
                targets.write(&mut out);
                out.u8(*bytes);
            }
            Does::End | Does::Delete => {}
        }
        out.done()
    }

    /// Signs it, on the person's device.
    pub fn sign(self, by: &Signer, time_s: u64) -> Option<Signed> {
        let signature = by.sign(&self.message(time_s))?;
        Some(Signed {
            request: self,
            time_s,
            signature,
        })
        .filter(|s| s.request.is_fit())
    }
}

impl Signed {
    /// Checks who signed, with the root of the People CA.
    pub fn check(self, people: &Root, now_s: u64) -> Result<Checked, Untrusted> {
        let message = self.request.message(self.time_s);
        let names = self.signature.check(people, &message, now_s)?;
        let by = Names::principal(&names).ok_or(Untrusted::Name)?.to_owned();
        if self.time_s > now_s.saturating_add(SKEW_S) {
            return Err(Untrusted::Time);
        }
        Ok(Checked {
            request: self.request,
            by,
        })
    }
}
