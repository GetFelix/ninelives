//! What a step asks of `nl-links`: the [`Want`]s, and the key that the answer
//! is sealed to. The answer is the one an image's request gets
//! ([`nl_vm_images::links::Answer`]): the links of each want one after another,
//! and with those for the repository's `config` the repository's key.

use nl_vm_images::links::Malformed;

use super::steps::{MOST, Want};
use crate::format::ChunkId;

/// One ask.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    pub id: [u8; crate::asks::ID],
    /// The X25519 key that the step made for this ask.
    pub key: [u8; 32],
    pub wants: Vec<Want>,
}

fn put(out: &mut Vec<u8>, text: &str) {
    // One that is cut is refused as malformed, or names nothing.
    let n = text.len().min(usize::from(u16::MAX));
    out.extend_from_slice(&u16::try_from(n).unwrap_or(0).to_le_bytes());
    out.extend_from_slice(text.as_bytes().get(..n).unwrap_or_default());
}

struct Fields<'a>(&'a [u8]);

impl Fields<'_> {
    fn array<const N: usize>(&mut self) -> Result<[u8; N], Malformed> {
        let (is, rest) = self.0.split_first_chunk::<N>().ok_or(Malformed)?;
        self.0 = rest;
        Ok(*is)
    }

    fn text(&mut self) -> Result<String, Malformed> {
        let n = usize::from(u16::from_le_bytes(self.array()?));
        let (is, rest) = self.0.split_at_checked(n).ok_or(Malformed)?;
        self.0 = rest;
        String::from_utf8(is.to_vec()).map_err(|_| Malformed)
    }

    fn after(&mut self) -> Result<Option<String>, Malformed> {
        Ok(Some(self.text()?).filter(|after| !after.is_empty()))
    }

    fn want(&mut self) -> Result<Want, Malformed> {
        let [kind] = self.array()?;
        Ok(match kind {
            1 => Want::Config,
            2 => Want::NewConfig,
            3 => Want::Send(ChunkId(self.array()?)),
            4 => Want::Chunk(ChunkId(self.array()?)),
            5 => Want::DropChunk(ChunkId(self.array()?)),
            6 => Want::Manifest {
                vm: self.text()?,
                backup: self.text()?,
            },
            7 => Want::NewManifest {
                vm: self.text()?,
                backup: self.text()?,
            },
            8 => Want::DropManifest {
                vm: self.text()?,
                backup: self.text()?,
            },
            9 => Want::Backups {
                after: self.after()?,
            },
            10 => Want::Chunks {
                after: self.after()?,
            },
            _ => return Err(Malformed),
        })
    }
}

impl Asked {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.id.to_vec();
        out.extend_from_slice(&self.key);
        for want in &self.wants {
            let mut chunk = |kind, id: &ChunkId| {
                out.push(kind);
                out.extend_from_slice(&id.0);
            };
            match want {
                Want::Config => out.push(1),
                Want::NewConfig => out.push(2),
                Want::Send(id) => chunk(3, id),
                Want::Chunk(id) => chunk(4, id),
                Want::DropChunk(id) => chunk(5, id),
                Want::Manifest { vm, backup }
                | Want::NewManifest { vm, backup }
                | Want::DropManifest { vm, backup } => {
                    out.push(match want {
                        Want::Manifest { .. } => 6,
                        Want::NewManifest { .. } => 7,
                        _ => 8,
                    });
                    put(&mut out, vm);
                    put(&mut out, backup);
                }
                Want::Backups { after } | Want::Chunks { after } => {
                    out.push(match want {
                        Want::Backups { .. } => 9,
                        _ => 10,
                    });
                    put(&mut out, after.as_deref().unwrap_or_default());
                }
            }
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Malformed> {
        let mut fields = Fields(bytes);
        let id = fields.array()?;
        let key = fields.array()?;
        let mut wants = Vec::new();
        while !fields.0.is_empty() {
            if wants.len() == MOST {
                return Err(Malformed);
            }
            wants.push(fields.want()?);
        }
        match wants.is_empty() {
            true => Err(Malformed),
            false => Ok(Self { id, key, wants }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all() -> Vec<Want> {
        let id = ChunkId([7; 32]);
        let (vm, backup) = ("web".to_owned(), "b-1".to_owned());
        vec![
            Want::Config,
            Want::NewConfig,
            Want::Send(id),
            Want::Chunk(id),
            Want::DropChunk(id),
            Want::Manifest {
                vm: vm.clone(),
                backup: backup.clone(),
            },
            Want::NewManifest {
                vm: vm.clone(),
                backup: backup.clone(),
            },
            Want::DropManifest { vm, backup },
            Want::Backups { after: None },
            Want::Backups {
                after: Some("page=2".to_owned()),
            },
            Want::Chunks { after: None },
            Want::Chunks {
                after: Some("page=3".to_owned()),
            },
        ]
    }

    #[test]
    fn an_ask_reads_back_and_its_id_is_first() {
        let asked = Asked {
            id: [1; 16],
            key: [2; 32],
            wants: all(),
        };
        let bytes = asked.encode();
        assert_eq!(Asked::decode(&bytes), Ok(asked));
        assert_eq!(crate::asks::id_of(&bytes), Some(&[1; 16]));
        assert!(Asked::decode(&bytes[..bytes.len() - 1]).is_err());
        assert!(Asked::decode(&bytes[..48]).is_err());
        assert!(Asked::decode(&[&bytes[..], &[11]].concat()).is_err());
    }

    #[test]
    fn more_than_an_answer_holds_is_malformed() {
        let mut asked = Asked {
            id: [1; 16],
            key: [2; 32],
            wants: vec![Want::Config; MOST],
        };
        assert!(Asked::decode(&asked.encode()).is_ok());
        asked.wants.push(Want::Config);
        assert_eq!(Asked::decode(&asked.encode()), Err(Malformed));
    }
}
