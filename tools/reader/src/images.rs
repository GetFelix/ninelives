//! Cluster VM & app images read from the `images` controller's `views` entries
//! (`images/out/image/<namespace>/<name>`, docs/components/vm-images.md).

use felixd_core::names;
use felixd_core::views::{self, Value as ViewValue};
use serde_json::Value;

use crate::cluster::Caches;
use crate::walk::ReadError;

/// The namespace the `images` controller runs in.
pub const NAMESPACE: &str = "system";
const WORKLOAD: &str = "images";
const OUTPUT: &str = "out";
const IMAGE_PREFIX: &str = "image/";

/// One image entry from the cluster image library.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    /// `<namespace>/<name>`, such as `default/debian-13` or `system/nl-runner`.
    pub name: String,
    /// `disk` or `iso`.
    pub kind: String,
    /// Uncompressed virtual size in bytes.
    pub length: u64,
    /// Stored bytes in object storage.
    pub bytes: u64,
    /// `uploaded`, `uploading`, or `refused`.
    pub state: String,
}

impl Image {
    /// Whether the image finished uploading and can back a VM boot disk.
    pub fn uploaded(&self) -> bool {
        self.state == "uploaded"
    }

    /// Whether the image is a bootable disk image (not an ISO).
    pub fn is_disk(&self) -> bool {
        self.kind == "disk"
    }
}

/// Every image listed in the cluster's `images/out` view.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Images {
    pub images: Vec<Image>,
    pub unread: usize,
}

/// Reads every non-deleted image from `views` under `images/out/image/`.
pub async fn list<C: Caches>(control: &C) -> Result<Images, ReadError> {
    let all = control.entries(names::VIEWS).await?;
    let prefix = views::entry_key(WORKLOAD, OUTPUT, IMAGE_PREFIX);
    let mut images = Vec::new();
    let mut unread = 0usize;
    for (key, value) in all.range(prefix.clone()..) {
        let Some(name) = key.strip_prefix(&prefix) else {
            break;
        };
        match views::Entry::decode(value).map(|e| e.value) {
            Ok(ViewValue::Deleted) => {}
            Ok(ViewValue::Payload(payload)) => match parse_image(name, &payload) {
                Some(img) => images.push(img),
                None => unread = unread.saturating_add(1),
            },
            Ok(ViewValue::Elsewhere) | Err(_) => unread = unread.saturating_add(1),
        }
    }
    Ok(Images { images, unread })
}

fn parse_image(name: &str, payload: &[u8]) -> Option<Image> {
    let v: Value = serde_json::from_slice(payload).ok()?;
    let obj = v.as_object()?;
    if obj.get("format")?.as_u64()? != 1 {
        return None;
    }
    let kind = obj.get("kind")?.as_str()?.to_owned();
    let length = obj.get("length")?.as_u64()?;
    let bytes = obj.get("bytes")?.as_u64()?;
    let state = obj.get("state")?.as_str()?.to_owned();
    Some(Image {
        name: name.to_owned(),
        kind,
        length,
        bytes,
        state,
    })
}

#[cfg(test)]
mod tests {
    use felixd_core::views::{Entry, Value as ViewValue};

    use super::*;
    use crate::testing::{MemLog, run};

    #[test]
    fn list_reads_uploaded_and_skips_deleted_images() {
        let mut log = MemLog::default();
        let make = |payload: &[u8]| {
            Entry {
                at: 1,
                value: ViewValue::Payload(payload.to_vec()),
            }
            .encode()
        };
        let del = Entry {
            at: 2,
            value: ViewValue::Deleted,
        }
        .encode();
        log.caches.insert(
            (
                names::VIEWS.to_owned(),
                views::entry_key(WORKLOAD, OUTPUT, "image/default/debian-13"),
            ),
            make(
                br#"{"format":1,"id":"0123","kind":"disk","length":2147483648,"bytes":400000000,"owner":"op","made":12,"state":"uploaded"}"#,
            ),
        );
        log.caches.insert(
            (
                names::VIEWS.to_owned(),
                views::entry_key(WORKLOAD, OUTPUT, "image/system/old"),
            ),
            del,
        );
        log.caches.insert(
            (
                names::VIEWS.to_owned(),
                views::entry_key(WORKLOAD, OUTPUT, "image/default/bad"),
            ),
            make(br#"{"format":2}"#),
        );
        let found = run(list(&log)).unwrap();
        assert_eq!(found.unread, 1);
        assert_eq!(found.images.len(), 1);
        assert_eq!(found.images[0].name, "default/debian-13");
        assert!(found.images[0].uploaded());
        assert!(found.images[0].is_disk());
    }
}
