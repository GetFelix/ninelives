//! `nl-links`'s answers (vm-images.md, "Signed links (`nl-links`)"): who may
//! have which link for an image, and the links themselves, signed with the
//! bucket's key and valid for [`EXPIRES`] seconds. Nothing here opens a
//! connection: the service reads the request and the image's record from
//! Felix, calls [`Signer::answer`], and seals what it returns to the
//! request's key.
//!
//! An image's object is `<prefix>/images/<namespace>/<id>`: the same image
//! uploaded by two namespaces is two objects, under two keys.

#[cfg(all(feature = "host", target_os = "linux"))]
pub mod ask;
#[cfg(all(feature = "host", target_os = "linux"))]
pub mod steps;

use nl_vm_images::Entry;
use nl_vm_images::blocks::{ImageKey, NamespaceKey};
use nl_vm_images::links::{Answer, Granted, Link, PARTS_PER_ANSWER, Request, What};
use nl_vm_images::record::base64;
use ring::rand::SecureRandom;

use crate::s3::{Credentials, EMPTY_SHA256, Endpoint, Method, Request as S3Request, uri_encode};

/// How long a link is good for: long enough for a part of 256 MiB on a
/// slow link, short enough that one copied off a machine soon stops
/// working.
pub const EXPIRES: u32 = 15 * 60;

/// An image's state as its observed entry has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    /// Being uploaded by this principal, which wrote the record.
    Uploading {
        writer: String,
    },
    Uploaded,
    Ready,
    /// Refused by the controller, for a reason of its own.
    Refused,
}

/// What `nl-links` knows of the requester: its principal, from Felix's
/// publisher stamp, and its grants on the image's namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Who {
    pub principal: String,
    /// A compute machine: may read any namespace's images, since machines
    /// run any tenant's VMs and which VM names which image is checked when
    /// the VM's entry is written.
    pub machine: bool,
    /// `image.upload` on the namespace.
    pub upload: bool,
    /// `image.delete` on the namespace.
    pub delete: bool,
}

/// The image's record as Felix has it now: its desired entry, if there is
/// one, and its observed state.
#[derive(Debug, Clone, Copy)]
pub struct Facts<'a> {
    pub entry: Option<&'a Entry>,
    pub state: Option<&'a State>,
}

/// What signs: the bucket, its key, where images live in it, and the
/// cluster's images key, from which each namespace's is derived.
pub struct Signer {
    pub endpoint: Endpoint,
    pub creds: Credentials,
    /// The repository prefix in the bucket, without a trailing `/`.
    pub prefix: String,
    pub images_key: [u8; 32],
    /// The backup repository's key, if there is one yet.
    pub repository_key: Option<[u8; 32]>,
}

fn refused(why: &str) -> Answer {
    Answer::Refused(why.to_owned())
}

/// A namespace the service will put in a key: what Felix's namespaces are,
/// 1 to 63 of `a-z`, `0-9` and `-`, not starting with `-`.
fn namespace_ok(ns: &str) -> bool {
    !ns.is_empty()
        && ns.len() <= 63
        && !ns.starts_with('-')
        && ns
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

impl Signer {
    /// The object's key in the bucket.
    pub fn object(&self, request: &Request) -> String {
        format!(
            "{}/images/{}/{}",
            self.prefix, request.namespace, request.image
        )
    }

    fn request(&self, method: Method, key: &str, query: Vec<(String, String)>) -> S3Request {
        S3Request {
            method,
            path: format!("/{}/{}", self.endpoint.bucket, uri_encode(key, true)),
            query,
            headers: Vec::new(),
            payload_sha256: EMPTY_SHA256.to_owned(),
            length: 0,
        }
    }

    fn link(&self, r: &S3Request, now: i64) -> Option<Link> {
        let url = r.presign(&self.endpoint, &self.creds, now, EXPIRES).ok()?;
        Some(Link {
            method: r.method.as_str().to_owned(),
            url,
        })
    }

    fn links(&self, requests: &[S3Request], now: i64) -> Option<Vec<Link>> {
        requests.iter().map(|r| self.link(r, now)).collect()
    }

    /// The answer to `request` from `who`, given the image's record. A
    /// refusal is one word: `grant` (the requester may not), `state` (not
    /// in a state that allows it), `record` (no record, or one that does
    /// not hold together), `failed` (nl-links could not sign or make a
    /// key).
    pub fn answer(
        &self,
        request: &Request,
        who: &Who,
        facts: Facts<'_>,
        now: i64,
        rng: &dyn SecureRandom,
    ) -> Answer {
        if !namespace_ok(&request.namespace) {
            return refused("record");
        }
        // Every request but a create is for a record that is there and
        // names this image; a delete for one that is gone.
        if facts
            .entry
            .is_some_and(|e| e.id != request.image || e.check().is_err())
        {
            return refused("record");
        }
        let ns_key = match NamespaceKey::derive(&self.images_key, &request.namespace) {
            Ok(k) => k,
            Err(_) => return refused("failed"),
        };
        let key = self.object(request);
        match &request.what {
            What::Read => {
                if !who.machine {
                    return refused("grant");
                }
                let Some(entry) = facts.entry else {
                    return refused("record");
                };
                if !matches!(facts.state, Some(State::Uploaded | State::Ready)) {
                    return refused("state");
                }
                let Ok(image_key) = ns_key.unwrap(&entry.id, &entry.key) else {
                    return refused("record");
                };
                match self.links(&[self.request(Method::Get, &key, Vec::new())], now) {
                    Some(links) => Answer::Granted(Granted {
                        links,
                        key: Some(image_key.0),
                        wrapped: None,
                    }),
                    None => refused("failed"),
                }
            }
            What::Create => {
                if !who.upload {
                    return refused("grant");
                }
                // An upload that stopped goes on from its record, with the
                // key it already has.
                if facts.entry.is_some() || facts.state.is_some() {
                    return refused("state");
                }
                let Ok(image_key) = ImageKey::random(rng) else {
                    return refused("failed");
                };
                let Ok(wrapped) = ns_key.wrap(rng, &request.image, &image_key) else {
                    return refused("failed");
                };
                let mut create = self.request(
                    Method::Post,
                    &key,
                    vec![("uploads".to_owned(), String::new())],
                );
                // Each part then carries its SHA-256, which the store checks.
                create
                    .headers
                    .push(("x-amz-checksum-algorithm".to_owned(), "SHA256".to_owned()));
                match self.links(&[create], now) {
                    Some(links) => Answer::Granted(Granted {
                        links,
                        key: Some(image_key.0),
                        wrapped: Some(wrapped),
                    }),
                    None => refused("failed"),
                }
            }
            What::Upload { upload_id, first } => {
                if !who.upload {
                    return refused("grant");
                }
                let Some(entry) = facts.entry else {
                    return refused("record");
                };
                match facts.state {
                    Some(State::Uploading { writer }) if *writer == who.principal => {}
                    Some(State::Uploading { .. }) => return refused("grant"),
                    _ => return refused("state"),
                }
                // The writer had the key from its `create`; one that stopped
                // and starts again has it from here, since fx keeps it
                // nowhere.
                let Ok(image_key) = ns_key.unwrap(&entry.id, &entry.key) else {
                    return refused("record");
                };
                let parts = u32::try_from(entry.parts.len()).unwrap_or(u32::MAX);
                if *first >= parts {
                    return refused("record");
                }
                let end = first.saturating_add(PARTS_PER_ANSWER).min(parts);
                let id = || ("uploadId".to_owned(), upload_id.clone());
                let mut requests = Vec::new();
                for n in *first..end {
                    let Some(sum) = entry.parts.get(usize::try_from(n).unwrap_or(usize::MAX))
                    else {
                        return refused("record");
                    };
                    let mut put = self.request(
                        Method::Put,
                        &key,
                        vec![
                            ("partNumber".to_owned(), n.saturating_add(1).to_string()),
                            id(),
                        ],
                    );
                    put.headers
                        .push(("x-amz-checksum-sha256".to_owned(), base64(sum)));
                    requests.push(put);
                }
                // The parts the store holds from this batch on, for an upload
                // that starts again: ListParts gives at most 1000 a page.
                requests.push(self.request(
                    Method::Get,
                    &key,
                    vec![
                        ("max-parts".to_owned(), PARTS_PER_ANSWER.to_string()),
                        ("part-number-marker".to_owned(), first.to_string()),
                        id(),
                    ],
                ));
                requests.push(self.request(Method::Post, &key, vec![id()]));
                match self.links(&requests, now) {
                    Some(links) => Answer::Granted(Granted {
                        links,
                        key: Some(image_key.0),
                        wrapped: None,
                    }),
                    None => refused("failed"),
                }
            }
            What::Abort { upload_id } => {
                if !who.upload {
                    return refused("grant");
                }
                match facts.state {
                    Some(State::Uploading { writer }) if *writer == who.principal => {}
                    Some(State::Uploading { .. }) => return refused("grant"),
                    _ => return refused("state"),
                }
                let abort = self.request(
                    Method::Delete,
                    &key,
                    vec![("uploadId".to_owned(), upload_id.clone())],
                );
                match self.links(&[abort], now) {
                    Some(links) => Answer::Granted(Granted {
                        links,
                        key: None,
                        wrapped: None,
                    }),
                    None => refused("failed"),
                }
            }
            What::Delete => {
                if !who.delete {
                    return refused("grant");
                }
                // Only an object whose record is gone: a VM may still name
                // one that has a record.
                if facts.entry.is_some() {
                    return refused("state");
                }
                match self.links(&[self.request(Method::Delete, &key, Vec::new())], now) {
                    Some(links) => Answer::Granted(Granted {
                        links,
                        key: None,
                        wrapped: None,
                    }),
                    None => refused("failed"),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
