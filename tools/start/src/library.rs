//! The cluster's own library, read for starting what is in it (library.md,
//! "The view").
//!
//! Callers pass a reader of the `library` program's namespace, as for
//! [`ninelives_reader::library`]. Entries come back as [`nl_library`] reads
//! them, from the manifest that each value holds.

use felixd_core::output;
use ninelives_reader::cluster::Caches;
use ninelives_reader::library::{self, Entry};
use ninelives_reader::path::StreamRef;
use ninelives_reader::walk::{self, Log, ReadError};
use nl_library::view::{self, Shown};

/// An entry of the view, by its id, or why this build can't use it.
#[derive(Clone, Debug, PartialEq)]
pub struct Listed {
    /// `<publisher>/<name>`.
    pub id: String,
    pub read: Result<Shown, String>,
}

/// Every entry of the cluster's library, by id, each at the version the view
/// has under its own name: the newest that is offered, or, when none is, the
/// newest there is. None at all when no `library` program ever ran.
pub async fn list<C: Log + Caches>(control: &C) -> Result<Vec<Listed>, ReadError> {
    let catalog = library::catalog(control).await?;
    let mut all = Vec::new();
    for (publisher, entries) in &catalog.publishers {
        for (name, entry) in entries {
            let id = library::output_key(publisher, name);
            let read = shown(control, &id, &id, entry).await?;
            all.push(Listed { id, read });
        }
    }
    Ok(all)
}

/// The entry `<publisher>/<name>`, if the cluster's library has it.
pub async fn find<C: Log>(
    control: &C,
    publisher: &str,
    name: &str,
) -> Result<Option<Listed>, ReadError> {
    let Some(entry) = library::one(control, publisher, name).await? else {
        return Ok(None);
    };
    let id = library::output_key(publisher, name);
    let read = shown(control, &id, &id, &entry).await?;
    Ok(Some(Listed { id, read }))
}

/// Version `version` of the entry `<publisher>/<name>`, if the cluster's
/// library has it: the newest under its own name, or an older one under
/// `<name>@<version>` (library.md, "The view").
pub async fn find_version<C: Log>(
    control: &C,
    publisher: &str,
    name: &str,
    version: &str,
) -> Result<Option<Listed>, ReadError> {
    let newest = find(control, publisher, name).await?;
    let is = |listed: &Listed| {
        listed
            .read
            .as_ref()
            .is_ok_and(|shown| shown.entry.version.to_string() == version)
    };
    match newest {
        None => return Ok(None),
        Some(listed) if is(&listed) => return Ok(Some(listed)),
        Some(_) => {}
    }
    let versioned = format!("{name}@{version}");
    let Some(entry) = library::one(control, publisher, &versioned).await? else {
        return Ok(None);
    };
    let id = library::output_key(publisher, name);
    let key = library::output_key(publisher, &versioned);
    let read = shown(control, &key, &id, &entry).await?;
    let read = read.and_then(|shown| match shown.entry.version.to_string() == version {
        true => Ok(shown),
        false => Err(format!(
            "it is version {}, under {version}'s key",
            shown.entry.version
        )),
    });
    Ok(Some(Listed { id, read }))
}

/// Reads one entry, kept under the output key `key`, from the output it was
/// folded from when it is too large for the cache. `id` is the entry's.
async fn shown<C: Log>(
    control: &C,
    key: &str,
    id: &str,
    entry: &Entry,
) -> Result<Result<Shown, String>, ReadError> {
    let value = match &entry.json {
        Some(json) => json.clone(),
        None => {
            let stream = StreamRef::named(&library::stream());
            let end = entry.at.saturating_add(1);
            let records = walk::read(control, &stream, entry.at, end).await?;
            let output = records
                .first()
                .map(|record| output::decode(&record.payload));
            match output {
                Some(Ok(output::Record::Output(_, addressed)))
                    if addressed.key == Some(key.as_bytes()) =>
                {
                    addressed.payload.to_vec()
                }
                _ => return Ok(Err("the record it was read from is not its output".into())),
            }
        }
    };
    Ok(view::read(&value).and_then(|shown| {
        let own = shown.entry.id.to_string();
        match own == id {
            true => Ok(shown),
            false => Err(format!("it is {own}'s, under another name")),
        }
    }))
}

#[cfg(test)]
mod tests;
