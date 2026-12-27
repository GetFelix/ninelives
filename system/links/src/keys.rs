//! The bucket and the keys, from the cluster's stored passwords and keys
//! (vm-images.md, "Signed links"; credentials.md, "An ask").

use std::sync::Arc;

use anyhow::{Context as _, Result};
use nl_credentials::target::Target;
use nl_machine_felix::Felix;
use nl_machine_felix::credentials::{Asks, Follow, Told};
use nl_machine_felix::log::Trouble;
use nl_vm_backup::links::Signer;
use nl_vm_backup::service;
use tokio::sync::watch;

/// The bucket's key: `<region>:<access key>:<secret key>`, for the target
/// `{"bucket": "https://<host>[:<port>]/<bucket>[/<prefix>]"}`.
pub const BUCKET: &str = "bucket";
/// The cluster's images key: 32 bytes that a core machine drew, for the target
/// `{"cluster": "images-key"}`.
pub const IMAGES_KEY: &str = "images-key";

/// Where everything of ours is in a bucket whose address names no place.
const PREFIX: &str = "ninelives";

/// Which version of the two there is to sign with, and what for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wanted {
    pub bucket: (u32, Target),
    pub images: (u32, Target),
}

/// What to ask for, by what the core machines tell. An error is what somebody
/// has to do first.
pub fn wanted(told: &Told) -> Result<Wanted, String> {
    // The newest: the store takes no other once the old one ended there.
    let mut buckets = told.in_use(BUCKET);
    let (version, targets) = buckets.next_back().ok_or(format!(
        "no key of a bucket is stored: set the credential `{BUCKET}` in `system`"
    ))?;
    let mut targets = targets.iter().filter(|t| matches!(t, Target::Bucket(_)));
    let bucket = match (targets.next(), targets.next()) {
        (Some(target), None) => (version, target.clone()),
        _ => return Err(format!("the credential `{BUCKET}` is not for one bucket")),
    };
    // The oldest: each image's own key is wrapped with it, and no record says
    // with which version.
    let ours = Target::cluster(IMAGES_KEY).ok_or("not a key of the cluster")?;
    let mut keys = told.in_use(IMAGES_KEY);
    let (version, _) = keys
        .find(|(_, targets)| targets.contains(&ours))
        .ok_or(format!(
            "there is no images key: make the credential `{IMAGES_KEY}` in `system`"
        ))?;
    Ok(Wanted {
        bucket,
        images: (version, ours),
    })
}

/// What signs, from the bucket's address and the two values. No error says what
/// is in a value.
pub fn signer(address: &str, key: &[u8], images: &[u8]) -> Result<Signer, String> {
    let rest = address.strip_prefix("https://").unwrap_or_default();
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    // An IPv6 address is in brackets and has colons of its own.
    let (host, port) = match host.rsplit_once(':') {
        Some((host, port)) if !port.ends_with(']') => (host, Some(port)),
        _ => (host, None),
    };
    let (bucket, prefix) = path.split_once('/').unwrap_or((path, PREFIX));
    let shape = format!("`{BUCKET}` is not <region>:<access key>:<secret key>");
    let mut parts = key.splitn(3, |b| *b == b':');
    let (Some(region), Some(access), Some(secret)) = (parts.next(), parts.next(), parts.next())
    else {
        return Err(shape);
    };
    let region = String::from_utf8(region.to_vec()).map_err(|_| shape.clone())?;
    let at = [Some(host), port, Some(&region), Some(bucket), Some(prefix)];
    let (endpoint, prefix) = service::bucket(at.map(|part| part.map(str::to_owned)))
        .map_err(|why| format!("the bucket's address: {why}"))?;
    Ok(Signer {
        endpoint,
        creds: service::Config::credentials(access, secret).map_err(|_| shape)?,
        prefix,
        images_key: images
            .try_into()
            .map_err(|_| format!("`{IMAGES_KEY}` is not 32 bytes long"))?,
    })
}

/// What signs now. `None` until there are keys, and once they were ended.
pub type Now = watch::Receiver<Option<Arc<Signer>>>;

/// Keeps what signs up to date with what is stored, until the connection fails.
/// `has` is what was asked for last, and whether it could be used.
pub async fn follow(
    felix: &Felix,
    asks: &Asks,
    has: &mut Option<(Wanted, bool)>,
    to: &watch::Sender<Option<Arc<Signer>>>,
    trouble: &mut Trouble,
) -> Result<()> {
    let client = Arc::new(felix.connect().await?);
    let mut follow = Follow::begin(&client, felix).await?;
    loop {
        match wanted(follow.told()) {
            Err(why) => {
                // Somebody ended what this machine has.
                *has = None;
                to.send_replace(None);
                trouble.wait(&anyhow::anyhow!(why));
            }
            Ok(wanted) if has.as_ref().is_none_or(|(had, _)| *had != wanted) => {
                let value = async |name, (version, target): &(u32, Target)| {
                    asks.ask(&client, felix, name, *version, target, None).await
                };
                let key = value(BUCKET, &wanted.bucket).await?;
                let images = value(IMAGES_KEY, &wanted.images).await?;
                let Target::Bucket(address) = &wanted.bucket.1 else {
                    anyhow::bail!("not a bucket");
                };
                let signer = signer(address, key.as_bytes(), images.as_bytes());
                // Asking again would get the same, and each value that is given
                // out is on record for good.
                *has = Some((wanted, signer.is_ok()));
                match signer {
                    Ok(signer) => {
                        to.send_replace(Some(Arc::new(signer)));
                        trouble.over();
                    }
                    Err(why) => {
                        trouble.wait(&anyhow::anyhow!(why));
                    }
                }
            }
            Ok(_) if has.as_ref().is_some_and(|(_, used)| *used) => trouble.over(),
            Ok(_) => {}
        }
        follow.more().await.context("the stored keys")?;
    }
}

#[cfg(test)]
mod tests;
