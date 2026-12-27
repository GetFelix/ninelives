//! Where an image comes from: its record from the library's view and its link
//! from `nl-links`, both over the driver's connection to Felix, and its bytes
//! from `nl-backup`, which is the one on the machine that may reach the
//! bucket.

#[cfg(test)]
mod tests;

use std::io::{self, PipeReader, Write as _};
use std::os::fd::{AsFd as _, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
use felix_client::{AckMode, Client};
use nl_storage_local::VolumeId;
use nl_views::View;
use nl_vm_backup::call::{Outcome, call};
use nl_vm_images::ImageId;
use nl_vm_images::library::controller::ENTRY;
use nl_vm_images::library::{IMAGES, OUT, read_entry};
use nl_vm_images::links::{READ, REPLY, Request, split_reply};
use nl_vm_images::record::Record;

use crate::fetch::ImageSource;

/// How long `nl-links` has to answer. It reads one record and signs, so past
/// this it isn't there, and the driver asks again later.
const ANSWER: Duration = Duration::from_secs(30);

/// How long an image may take to come. A link is good for 15 minutes from when
/// it was signed, but a read that began goes on.
const FETCH: &str = "21600";

/// The library's records and `nl-links`, in the namespace that both are in.
pub struct Links {
    view: View,
}

impl Links {
    pub fn new(client: Arc<Client>, tenant: String, namespace: String) -> Links {
        Links {
            view: View {
                client,
                tenant,
                namespace,
                workload: IMAGES.to_owned(),
                output: OUT.to_owned(),
            },
        }
    }

    async fn record(&self, id: &ImageId, namespace: &VolumeId) -> Result<Option<Record>> {
        let key = format!("{ENTRY}{}/{id}", namespace.as_str());
        match self.view.get(&key).await? {
            Some(entry) => record(&entry).map(Some),
            None => Ok(None),
        }
    }

    async fn ask(&self, request: Request) -> Result<Vec<u8>> {
        let View {
            client,
            tenant,
            namespace,
            ..
        } = &self.view;
        // Before the request goes out, so that the answer can't come first.
        let mut replies = client
            .subscribe(tenant, namespace, REPLY)
            .await
            .with_context(|| format!("follow {REPLY}"))?;
        client
            .publish(
                tenant,
                namespace,
                READ,
                request.encode(),
                AckMode::PerMessage,
            )
            .await
            .with_context(|| format!("append to {READ}"))?;
        let answer = async {
            while let Some(event) = replies.next_event().await? {
                if let Some((id, sealed)) = split_reply(&event.payload)
                    && *id == request.request
                {
                    return Ok(sealed.to_vec());
                }
            }
            bail!("{REPLY} ended")
        };
        match tokio::time::timeout(ANSWER, answer).await {
            Ok(answer) => answer,
            Err(_) => bail!("nl-links did not answer"),
        }
    }
}

/// A fetch's part of an entry of the library's.
fn record(entry: &[u8]) -> Result<Record> {
    let entry = read_entry(entry).map_err(|why| anyhow!("the image's record: {why}"))?;
    Ok(entry.record())
}

/// `nl-backup`'s `image-fetch`, over the socket it serves.
pub struct BackupStep {
    pub socket: PathBuf,
}

impl BackupStep {
    async fn fetch(&self, record: Vec<u8>, answer: Vec<u8>, out: OwnedFd) -> Result<()> {
        let socket = self.socket.clone();
        let done = tokio::task::spawn_blocking(move || step(&socket, record, answer, &out));
        let done = done.await.context("the image's fetch")?;
        let Outcome { status, text } = done.context("nl-backup")?;
        match status {
            0 => Ok(()),
            _ => bail!("nl-backup: {}", text.trim_end()),
        }
    }
}

/// The record and the answer go through pipes, since the answer has the image's
/// key in it and is never in a file.
fn step(socket: &Path, record: Vec<u8>, answer: Vec<u8>, out: &OwnedFd) -> io::Result<Outcome> {
    let (record, answer) = (piped(record)?, piped(answer)?);
    let step = ["--timeout", FETCH, "image-fetch"];
    let fds = ["--record-fd", "3", "--link-fd", "4", "--out-fd", "5"];
    let args: Vec<&str> = step.into_iter().chain(fds).collect();
    call(
        socket,
        &args,
        &[record.as_fd(), answer.as_fd(), out.as_fd()],
    )
}

/// A pipe that `bytes` come out of. A thread writes them, since they may be more
/// than a pipe holds; it ends when nobody has the other end any more.
fn piped(bytes: Vec<u8>) -> io::Result<PipeReader> {
    let (read, mut write) = io::pipe()?;
    std::thread::Builder::new().spawn(move || {
        let _ = write.write_all(&bytes);
    })?;
    Ok(read)
}

/// The machine's [`ImageSource`].
pub struct Source {
    pub links: Links,
    pub step: BackupStep,
}

impl ImageSource for Source {
    async fn record(&self, id: &ImageId, namespace: &VolumeId) -> Result<Option<Record>> {
        self.links.record(id, namespace).await
    }

    async fn ask(&self, request: Request) -> Result<Vec<u8>> {
        self.links.ask(request).await
    }

    async fn fetch(&self, record: Vec<u8>, answer: Vec<u8>, out: OwnedFd) -> Result<()> {
        self.step.fetch(record, answer, out).await
    }
}
