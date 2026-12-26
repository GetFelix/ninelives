//! Doing one step: its descriptors, the config and the secrets are read, and
//! the bucket is reached. What a step does is [`crate::service`]'s.

use std::fs::File;
use std::io::Read as _;
use std::os::fd::OwnedFd;

use crate::MAX_SPEC;
use crate::https::Tls;
use crate::image::{self, Linked};
use crate::repo::{S3Store, system_now};
use crate::service::{
    self, Command, Config, MAX_CONFIG_FILE, MAX_SECRET_FILE, StepError, Taken, UsageError,
};

fn read_limited(mut file: File, max: usize, what: &str) -> Result<Vec<u8>, UsageError> {
    let mut bytes = Vec::new();
    let limit = u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1);
    (&mut file)
        .take(limit)
        .read_to_end(&mut bytes)
        .map_err(|e| UsageError::Args(format!("{what}: {e}")))?;
    if bytes.len() > max {
        return Err(UsageError::Args(format!("{what}: over {max} bytes")));
    }
    Ok(bytes)
}

fn read_path(path: &str, max: usize) -> Result<Vec<u8>, UsageError> {
    let file = File::open(path).map_err(|e| UsageError::Args(format!("{path}: {e}")))?;
    read_limited(file, max, path)
}

/// Does the step that `command` names and gives its lines. `owned` gives the
/// descriptor of a number, once.
pub fn step(
    command: &Command,
    mut owned: impl FnMut(i32) -> Result<OwnedFd, UsageError>,
) -> Result<Vec<String>, StepError> {
    if let service::Step::ImageFetch {
        record_fd,
        link_fd,
        out_fd,
    } = &command.step
    {
        let record = read_limited(File::from(owned(*record_fd)?), 1 << 20, "record")?;
        let link = read_limited(File::from(owned(*link_fd)?), 8 << 10, "link")?;
        let out = File::from(owned(*out_fd)?);
        return image_fetch(command, &record, &link, &out);
    }
    let taken = match &command.step {
        service::Step::BackUp { spec_fd, disks, .. } => {
            let spec = read_limited(
                File::from(owned(*spec_fd)?),
                MAX_SPEC.saturating_add(1),
                "spec",
            )?;
            let mut out = Vec::with_capacity(disks.len());
            for (serial, fd) in disks {
                out.push((serial.clone(), owned(*fd)?));
            }
            Taken {
                spec: Some(service::spec_text(spec)?),
                disks: out,
            }
        }
        service::Step::RestoreOne { fd, .. } => Taken {
            spec: None,
            disks: vec![(String::new(), owned(*fd)?)],
        },
        service::Step::Restore { disks, .. } => {
            let mut out = Vec::with_capacity(disks.len());
            for (serial, fd) in disks {
                out.push((serial.clone(), owned(*fd)?));
            }
            Taken {
                spec: None,
                disks: out,
            }
        }
        _ => Taken {
            spec: None,
            disks: Vec::new(),
        },
    };

    let text = read_path(&command.config, MAX_CONFIG_FILE)?;
    let text =
        String::from_utf8(text).map_err(|_| UsageError::Args("the config is not UTF-8".into()))?;
    let config = Config::parse(&text)?;
    let credentials = Config::credentials(
        &read_path(&config.access_key_file, MAX_SECRET_FILE)?,
        &read_path(&config.secret_key_file, MAX_SECRET_FILE)?,
    )?;
    let key = service::repository_key(&read_path(&config.repository_key_file, MAX_SECRET_FILE)?)?;
    let tls = Tls::from_pem(&read_path(&config.ca, MAX_CONFIG_FILE.saturating_mul(16))?)
        .map_err(|e| UsageError::Args(format!("{}: {e}", config.ca)))?;
    let store = S3Store {
        endpoint: config.endpoint.clone(),
        credentials,
        tls,
        now: system_now,
    };
    service::run(&store, &config.prefix, &key, command, taken)
}

/// `image-fetch`: the config's endpoint and CA only; no key is read.
fn image_fetch(
    command: &Command,
    record: &[u8],
    link: &[u8],
    out: &File,
) -> Result<Vec<String>, StepError> {
    let until = std::time::Instant::now()
        .checked_add(command.timeout)
        .ok_or_else(|| UsageError::Args("--timeout".into()))?;
    let record = std::str::from_utf8(record)
        .ok()
        .and_then(nl_vm_images::record::Record::from_text)
        .ok_or_else(|| UsageError::Args("the record does not read".into()))?;
    // nl-links's answer to the read, as opened: one GET link and the
    // image's key.
    let granted = match nl_vm_images::links::Answer::decode(link) {
        Ok(nl_vm_images::links::Answer::Granted(g)) => Some(g),
        _ => None,
    };
    let (link, key) = granted
        .and_then(|g| {
            let key = g.key?;
            match g.links.as_slice() {
                [only] if only.method == "GET" && g.wrapped.is_none() => {
                    Some((only.url.clone(), nl_vm_images::blocks::ImageKey(key)))
                }
                _ => None,
            }
        })
        .ok_or_else(|| UsageError::Args("the link descriptor does not read".into()))?;
    let link = link.as_str();
    let text = read_path(&command.config, MAX_CONFIG_FILE)?;
    let text =
        String::from_utf8(text).map_err(|_| UsageError::Args("the config is not UTF-8".into()))?;
    let config = Config::parse(&text)?;
    let tls = Tls::from_pem(&read_path(&config.ca, MAX_CONFIG_FILE.saturating_mul(16))?)
        .map_err(|e| UsageError::Args(format!("{}: {e}", config.ca)))?;
    let target = image::link_target(link, &config.endpoint).map_err(StepError::Image)?;
    let ranges = Linked::new(&tls, &config.endpoint, target, record.object.length);
    let done = image::fetch(&ranges, &record, &key, out, until).map_err(StepError::Image)?;
    Ok(vec![
        format!("read={}", done.read),
        format!("written={}", done.written),
        format!("again={}", done.again),
    ])
}
