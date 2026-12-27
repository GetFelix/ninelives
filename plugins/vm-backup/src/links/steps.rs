//! Links for a backup's steps (vm-backup.md, "Keys and credentials"): what a
//! machine may ask of the bucket while a step is its own, and the links.
//!
//! A machine that runs VMs may be taken over by one of them. So a link isn't
//! given for a key of its choosing, but for what the step on the log needs:
//! a backup of one VM never reads or deletes anything of another's, and a
//! machine with no step gets nothing. Two things hold whatever the step is.
//! Nothing that is there is written over, since each `PUT` is signed with
//! `If-None-Match: *`. And only a collection deletes a chunk.

use super::Signer;
use crate::controller::What;
use crate::format::ChunkId;
use crate::s3::{Method, Request};
use nl_vm_images::links::{Answer, Granted, Link};

/// The most asked for at a time, so that an answer is one message of the step's
/// descriptor ([`crate::asks::MAX_MESSAGE`]): up to 200 links of some 400 bytes.
pub const MOST: usize = 100;

/// A step that is under way on a machine, as the log says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// One that the controller gave its go.
    Asked(What),
    /// A volume made from this VM's backup.
    Restore { vm: String, backup: String },
}

/// Something that a step does with the bucket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Want {
    /// Read the repository's `config`.
    Config,
    /// Write it, where there is none.
    NewConfig,
    /// Look whether a chunk is there, and send it if it isn't: two links.
    Send(ChunkId),
    Chunk(ChunkId),
    DropChunk(ChunkId),
    Manifest {
        vm: String,
        backup: String,
    },
    NewManifest {
        vm: String,
        backup: String,
    },
    DropManifest {
        vm: String,
        backup: String,
    },
    /// A page of the backups there are, or of the chunks, from `after`.
    Backups {
        after: Option<String>,
    },
    Chunks {
        after: Option<String>,
    },
}

impl Step {
    /// Whether the step needs `want`.
    pub fn may(&self, want: &Want) -> bool {
        use Want::{
            Backups, Chunk, Chunks, Config, DropChunk, DropManifest, Manifest, NewConfig,
            NewManifest, Send,
        };
        match (self, want) {
            (_, Config) => true,
            (Step::Asked(What::BackUp { .. }), NewConfig | Send(_)) => true,
            (Step::Asked(What::BackUp { vm, backup }), NewManifest { vm: v, backup: b }) => {
                (vm, backup) == (v, b)
            }
            (Step::Asked(What::Prune { vm, backups }), DropManifest { vm: v, backup: b }) => {
                vm == v && backups.contains(b)
            }
            (
                Step::Asked(What::Collect),
                Backups { .. } | Chunks { .. } | Manifest { .. } | DropChunk(_),
            )
            | (Step::Restore { .. }, Chunk(_)) => true,
            (Step::Restore { vm, backup }, Manifest { vm: v, backup: b }) => (vm, backup) == (v, b),
            _ => false,
        }
    }
}

/// Why there are no links.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// The step doesn't need one of them.
    Step,
    /// A name that no backup has, or more than [`MOST`].
    Malformed,
    /// It couldn't be signed.
    Failed,
}

/// A name of a VM or a backup, as a manifest has it. It can't lead out of its
/// place in the bucket.
fn name_ok(name: &str) -> bool {
    crate::workload::vm_name_ok(name) && !name.starts_with('-')
}

impl Signer {
    /// The links for each of `wants`, in order, if `step` needs all of them.
    pub fn for_step(
        &self,
        step: &Step,
        wants: &[Want],
        now: i64,
    ) -> Result<Vec<Vec<Link>>, Refused> {
        if wants.is_empty() || wants.len() > MOST {
            return Err(Refused::Malformed);
        }
        wants
            .iter()
            .map(|want| {
                if !step.may(want) {
                    return Err(Refused::Step);
                }
                let requests = self.requests(want).ok_or(Refused::Malformed)?;
                self.links(&requests, now).ok_or(Refused::Failed)
            })
            .collect()
    }

    /// The answer to an ask of `step`'s: the links of each want one after
    /// another. The repository's key goes with its `config`, which every step
    /// reads first, and with nothing else. A refusal is one word: `step` (it
    /// needs no such thing), `malformed`, `key` (no repository key is stored)
    /// or `failed`.
    pub fn answer_step(&self, step: &Step, wants: &[Want], now: i64) -> Answer {
        let refused = |why: &str| Answer::Refused(why.to_owned());
        let links = match self.for_step(step, wants, now) {
            Ok(links) => links.concat(),
            Err(Refused::Step) => return refused("step"),
            Err(Refused::Malformed) => return refused("malformed"),
            Err(Refused::Failed) => return refused("failed"),
        };
        let first = wants.contains(&Want::Config);
        if first && self.repository_key.is_none() {
            return refused("key");
        }
        Answer::Granted(Granted {
            links,
            key: self.repository_key.filter(|_| first),
            wrapped: None,
        })
    }

    fn requests(&self, want: &Want) -> Option<Vec<Request>> {
        let prefix = &self.prefix;
        let of = |method, key: String| self.request(method, &key, Vec::new());
        let new = |key: String| {
            let mut put = of(Method::Put, key);
            put.headers
                .push(("if-none-match".to_owned(), "*".to_owned()));
            put
        };
        let manifest = |vm: &str, backup: &str| {
            (name_ok(vm) && name_ok(backup)).then(|| format!("{prefix}/backups/{vm}/{backup}"))
        };
        let config = || format!("{prefix}/config");
        Some(match want {
            Want::Config => vec![of(Method::Get, config())],
            Want::NewConfig => vec![new(config())],
            Want::Send(id) => vec![of(Method::Head, id.object(prefix)), new(id.object(prefix))],
            Want::Chunk(id) => vec![of(Method::Get, id.object(prefix))],
            Want::DropChunk(id) => vec![of(Method::Delete, id.object(prefix))],
            Want::Manifest { vm, backup } => vec![of(Method::Get, manifest(vm, backup)?)],
            Want::NewManifest { vm, backup } => vec![new(manifest(vm, backup)?)],
            Want::DropManifest { vm, backup } => vec![of(Method::Delete, manifest(vm, backup)?)],
            Want::Backups { after } => vec![self.page("backups", after.as_deref())],
            Want::Chunks { after } => vec![self.page("chunks", after.as_deref())],
        })
    }

    fn page(&self, of: &str, after: Option<&str>) -> Request {
        Request::list(&self.endpoint, &format!("{}/{of}/", self.prefix), after)
    }
}

#[cfg(test)]
mod tests;
