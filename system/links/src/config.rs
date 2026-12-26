//! What the service is started with.

use std::fs::File;
use std::io::Read as _;
use std::path::PathBuf;

use nl_machine_felix::{ENVIRONMENT, Felix};
use nl_vm_backup::links::Signer;
use nl_vm_backup::service::{self, MAX_CONFIG_FILE, MAX_SECRET_FILE};

pub fn usage() -> String {
    format!(
        "\
usage: nl-links --bucket FILE

  --bucket FILE  where the images are, a name and a value to a line:

    endpoint s3.example.net
    port 9000
    region us-east-1
    bucket ninelives
    prefix cluster-a
    access-key-file /run/ninelives/nl-links/access-key
    secret-key-file /run/ninelives/nl-links/secret-key
    images-key-file /run/ninelives/nl-links/images-key

port is 443 if not given. The images key is 64 hex digits.

From the environment: {ENVIRONMENT}."
    )
}

#[derive(Debug)]
pub struct Config {
    pub bucket: PathBuf,
    pub felix: Felix,
}

impl Config {
    pub fn from(
        args: impl IntoIterator<Item = String>,
        env: impl Fn(&str) -> Option<String>,
    ) -> Result<Config, String> {
        let mut bucket = None;
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--bucket" => bucket = Some(args.next().ok_or("--bucket needs a value")?.into()),
                _ => return Err(format!("no argument is called {arg}")),
            }
        }
        Ok(Config {
            bucket: bucket.ok_or("--bucket is not given")?,
            felix: Felix::from(env)?,
        })
    }

    /// The bucket and the keys, from the files. What is wrong with a key's file
    /// is said without what is in it.
    pub fn signer(&self) -> Result<Signer, String> {
        let text = read(&self.bucket.display().to_string(), MAX_CONFIG_FILE)?;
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
        Ok(Signer {
            endpoint,
            creds: service::Config::credentials(&access, &secret).map_err(said)?,
            prefix,
            images_key: service::key_of(&images)
                .ok_or("images-key-file: not a key of 64 hex digits")?,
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
