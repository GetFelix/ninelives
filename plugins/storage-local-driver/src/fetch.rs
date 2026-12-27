//! Fetching an image onto this machine (vm-images.md, "Fetching onto a
//! machine"): the image's record, a read link from `nl-links`, an empty file
//! in the cache, `nl-backup`'s `image-fetch` into it, and the cache's own
//! check of what came. The record, the link and the step are an
//! [`ImageSource`]'s, so the order and its checks are tested without Felix
//! or a bucket. [`crate::source`] is the real one.
//!
//! The cache keeps a fetched file only if its SHA-256 is the image's id,
//! whatever the step reported, so a source that lies costs a fetch and
//! nothing else.

#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::fmt;
use std::future::Future;
use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex};

use nl_storage_local::images::{ImageError, Pending};
use nl_storage_local::{Store, VolumeId};
use nl_vm_images::ImageId;
use nl_vm_images::links::{Answer, Opener, Request, What};
use nl_vm_images::record::Record;
use ring::rand::SystemRandom;

/// What the fetch reads and runs: each part from outside this process.
pub trait ImageSource: Send + Sync {
    /// The image's record in `namespace`; `None` if there is no such image.
    fn record(
        &self,
        id: &ImageId,
        namespace: &VolumeId,
    ) -> impl Future<Output = anyhow::Result<Option<Record>>> + Send;
    /// `nl-links`'s answer to `request`, a read of the image for its
    /// namespace, still sealed to the request's key: [`read`] opens it.
    fn ask(&self, request: Request) -> impl Future<Output = anyhow::Result<Vec<u8>>> + Send;
    /// Has `nl-backup` do its `image-fetch` with the record, the opened answer and
    /// `out`, the cache's file for the image, as its three descriptors.
    fn fetch(
        &self,
        record: Vec<u8>,
        answer: Vec<u8>,
        out: OwnedFd,
    ) -> impl Future<Output = anyhow::Result<()>> + Send;
}

/// Why a fetch did not leave the image in the cache.
#[derive(Debug)]
pub enum FetchError {
    /// A fetch of the image is under way here already.
    Busy,
    /// No record for the image, or one for another image.
    NoRecord,
    /// `nl-links` refused, with its word for why.
    Refused(String),
    /// The answer did not open, or is not one GET link and a key.
    Answer,
    /// The cache refused or failed: no room, or the file is not the image.
    Cache(ImageError),
    /// The source failed: Felix, or the step.
    Source(anyhow::Error),
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Busy => f.write_str("a fetch of the image is under way"),
            Self::NoRecord => f.write_str("the image has no record"),
            Self::Refused(why) => write!(f, "nl-links refused: {why}"),
            Self::Answer => f.write_str("nl-links's answer is not one read link and a key"),
            Self::Cache(e) => write!(f, "the cache: {e}"),
            Self::Source(e) => write!(f, "{e:#}"),
        }
    }
}

impl std::error::Error for FetchError {}

/// A read request for `image` in `namespace`, with the key that opens its
/// answer.
pub fn read_request(
    image: &ImageId,
    namespace: &VolumeId,
) -> Result<(Request, Opener), FetchError> {
    let rng = SystemRandom::new();
    let opener = Opener::new(&rng).map_err(|_| FetchError::Answer)?;
    let mut request = [0u8; 16];
    ring::rand::SecureRandom::fill(&rng, &mut request).map_err(|_| FetchError::Answer)?;
    Ok((
        Request {
            request,
            what: What::Read,
            namespace: namespace.as_str().to_owned(),
            image: *image,
            key: opener.public(),
        },
        opener,
    ))
}

/// The answer to `request`, opened: one GET link and the image's key, or
/// why not.
pub fn read(request: &Request, opener: Opener, sealed: &[u8]) -> Result<Answer, FetchError> {
    match opener.open(&request.request, sealed) {
        Ok(Answer::Refused(why)) => Err(FetchError::Refused(why)),
        Ok(Answer::Granted(g))
            if g.key.is_some()
                && g.wrapped.is_none()
                && matches!(g.links.as_slice(), [only] if only.method == "GET") =>
        {
            Ok(Answer::Granted(g))
        }
        _ => Err(FetchError::Answer),
    }
}

/// Fetches images into the store's cache, one fetch of an image at a time.
pub struct Fetcher<S> {
    pub store: Arc<Mutex<Store>>,
    pub source: S,
    under_way: Mutex<BTreeSet<ImageId>>,
}

/// Takes the image off the list of fetches under way when the fetch ends,
/// however it ends.
struct UnderWay<'a> {
    list: &'a Mutex<BTreeSet<ImageId>>,
    id: ImageId,
}

impl Drop for UnderWay<'_> {
    fn drop(&mut self) {
        lock(self.list).remove(&self.id);
    }
}

/// The cache's file while the step fills it. It is given up when this is
/// dropped: the loop drops a fetch halfway when the resource's claim is lost,
/// and the file would stay, and every later fetch of the image find it under
/// way, until the service starts again.
struct Filling<'a> {
    store: &'a Mutex<Store>,
    pending: Option<Pending>,
}

impl Filling<'_> {
    fn finish(mut self, namespace: &VolumeId) -> Result<(), ImageError> {
        let pending = self.pending.take().ok_or(ImageError::Missing)?;
        // Without the store: a look at the copies made for a try can't wait
        // until a large image is read (0035).
        match pending.check() {
            Ok(checked) => lock(self.store).images_mut().finish(checked, namespace),
            Err((pending, e)) => {
                self.pending = Some(pending);
                Err(e)
            }
        }
    }
}

impl Drop for Filling<'_> {
    fn drop(&mut self) {
        if let Some(pending) = self.pending.take() {
            // Nothing more to do if it fails: the next start removes it.
            let _ = lock(self.store).images_mut().abandon(pending);
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl<S: ImageSource> Fetcher<S> {
    pub fn new(store: Arc<Mutex<Store>>, source: S) -> Self {
        Self {
            store,
            source,
            under_way: Mutex::new(BTreeSet::new()),
        }
    }

    /// Fetches `id` for `namespace` into the cache: its record, a read link
    /// (which `nl-links` signs only for an image the namespace holds, so
    /// the fetch is the proof the cache keeps), an empty file, the step,
    /// and the cache's check. A file the step left is kept only if the
    /// cache finds it is the image; otherwise it is removed.
    pub async fn fetch(&self, id: &ImageId, namespace: &VolumeId) -> Result<(), FetchError> {
        if !lock(&self.under_way).insert(*id) {
            return Err(FetchError::Busy);
        }
        let _guard = UnderWay {
            list: &self.under_way,
            id: *id,
        };
        let record = self
            .source
            .record(id, namespace)
            .await
            .map_err(FetchError::Source)?
            .filter(|r| r.id == *id)
            .ok_or(FetchError::NoRecord)?;
        let (request, opener) = read_request(id, namespace)?;
        let sealed = self
            .source
            .ask(request.clone())
            .await
            .map_err(FetchError::Source)?;
        let answer = read(&request, opener, &sealed)?;
        let pending = lock(&self.store)
            .images_mut()
            .begin(&record)
            .map_err(FetchError::Cache)?;
        let out = pending.file().try_clone();
        let filling = Filling {
            store: &self.store,
            pending: Some(pending),
        };
        let out = out.map_err(|e| FetchError::Cache(ImageError::Io(e)))?;
        self.source
            .fetch(record.to_text().into_bytes(), answer.encode(), out)
            .await
            .map_err(FetchError::Source)?;
        filling.finish(namespace).map_err(FetchError::Cache)
    }
}
