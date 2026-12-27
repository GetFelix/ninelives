//! What the service is started with.

use std::fs::File;
use std::io::Read as _;
use std::path::PathBuf;

use nl_credentials::target::Service;
use nl_machine_felix::credentials::Asks;
use nl_machine_felix::{ENVIRONMENT, Felix, INCARNATION, incarnation};
use nl_vm_backup::links::Signer;
use nl_vm_backup::service::{self, MAX_CONFIG_FILE, MAX_SECRET_FILE};

/// The name of the cluster's issuer, which every principal's hash has in it.
const ISSUER: &str = "NINELIVES_ISSUER_NAME";

pub fn usage() -> String {
    format!(
        "\
usage: nl-links --trust DIR
       nl-links --bucket FILE

  --trust DIR    asks the core machines for the bucket's key, the images key and
                 the backups' key, the credentials `bucket`, `images-key` and
                 `backup-key` in the namespace, and takes the answer that chains
                 to DIR/credentials.pem
  --bucket FILE  for a cluster that stores no keys: where the images are, a name
                 and a value to a line:

    endpoint s3.example.net
    port 9000
    region us-east-1
    bucket ninelives
    prefix cluster-a
    access-key-file /run/ninelives/nl-links/access-key
    secret-key-file /run/ninelives/nl-links/secret-key
    images-key-file /run/ninelives/nl-links/images-key
    backup-key-file /run/ninelives/nl-links/backup-key

port is 443 if not given. The images key and the backups' key are 64 hex digits
each. Without a backups' key nothing is backed up.

From the environment: {ENVIRONMENT}, and {ISSUER}, the
issuer's name, without which no machine gets links for a backup. With --trust
also FELIXD_NODE_ID, the machine's name, and {INCARNATION}, which joining
of the cluster it is by."
    )
}

#[derive(Debug)]
pub struct Config {
    pub keys: Keys,
    pub felix: Felix,
    pub issuer: Option<String>,
}

/// Where the keys come from.
#[derive(Debug)]
pub enum Keys {
    Stored(Asks),
    /// The bucket's file.
    Files(PathBuf),
}

impl Config {
    pub fn from(
        args: impl IntoIterator<Item = String>,
        env: impl Fn(&str) -> Option<String>,
    ) -> Result<Config, String> {
        let (mut trust, mut bucket) = (None, None);
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            let mut value = || args.next().ok_or(format!("{arg} needs a value"));
            match arg.as_str() {
                "--trust" => trust = Some(PathBuf::from(value()?)),
                "--bucket" => bucket = Some(PathBuf::from(value()?)),
                _ => return Err(format!("no argument is called {arg}")),
            }
        }
        let keys = match (trust, bucket) {
            (Some(trust), None) => Keys::Stored(Asks {
                node: env("FELIXD_NODE_ID")
                    .filter(|node| !node.is_empty())
                    .ok_or("FELIXD_NODE_ID is not set")?,
                incarnation: incarnation(&env)?,
                service: Service::Links,
                root: trust.join("credentials.pem"),
            }),
            (None, Some(file)) => Keys::Files(file),
            _ => return Err("it takes either --trust or --bucket".to_owned()),
        };
        let issuer = env(ISSUER).filter(|name| !name.is_empty());
        let felix = Felix::from(env)?;
        // It signs its asks with the certificate.
        if matches!(keys, Keys::Stored(_)) && felix.identity.is_none() {
            return Err("FELIX_CLIENT_CERT_FILE is not set".to_owned());
        }
        Ok(Config {
            keys,
            felix,
            issuer,
        })
    }
}

impl Keys {
    /// The bucket and the keys, from the files at `bucket`. What is wrong with
    /// a key's file is said without what is in it.
    pub fn from_files(bucket: &std::path::Path) -> Result<Signer, String> {
        let text = read(&bucket.display().to_string(), MAX_CONFIG_FILE)?;
        let text = String::from_utf8(text).map_err(|_| "the bucket's file is not UTF-8")?;
        let said = |why: service::UsageError| why.to_string();
        let [
            endpoint,
            port,
            region,
            bucket,
            prefix,
            access,
            secret,
            images,
            backups,
        ] = service::lines(
            &text,
            [
                "endpoint",
                "port",
                "region",
                "bucket",
                "prefix",
                "access-key-file",
                "secret-key-file",
                "images-key-file",
                "backup-key-file",
            ],
        )
        .map_err(said)?;
        let (endpoint, prefix) =
            service::bucket([endpoint, port, region, bucket, prefix]).map_err(said)?;
        let secret_of = |path: Option<String>, name| {
            let path = service::file(path, name).map_err(said)?;
            read(&path, MAX_SECRET_FILE)
        };
        let access = secret_of(access, "absolute access-key-file path")?;
        let secret = secret_of(secret, "absolute secret-key-file path")?;
        let images = secret_of(images, "absolute images-key-file path")?;
        let backups = backups
            .map(|path| secret_of(Some(path), "absolute backup-key-file path"))
            .transpose()?
            .map(|key| service::key_of(&key).ok_or("backup-key-file: not a key of 64 hex digits"))
            .transpose()?;
        Ok(Signer {
            endpoint,
            creds: service::Config::credentials(&access, &secret).map_err(said)?,
            prefix,
            images_key: service::key_of(&images)
                .ok_or("images-key-file: not a key of 64 hex digits")?,
            repository_key: backups,
        })
    }
}

fn read(path: &str, max: usize) -> Result<Vec<u8>, String> {
    let limit = u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1);
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(limit).read_to_end(&mut bytes))
        .map_err(|why| format!("{path}: {why}"))?;
    match bytes.len() > max {
        true => Err(format!("{path}: over {max} bytes")),
        false => Ok(bytes),
    }
}

#[cfg(test)]
mod tests;
