//! The bodies of the requests about images (vm-images.md, "Requests"), read
//! strictly: a field that this build doesn't know is an error, so that a
//! request never means less than the person asked.

use serde_json::{Map, Value};

use super::{MAX_ENTRY, fields, key, take_entry};
use crate::links::{PARTS_PER_ANSWER, Request, What};
use crate::record::{base64, unbase64};
use crate::{Entry, ImageId, parts};

/// What an upload is known by at the store. It opens nothing without a link.
const MAX_UPLOAD: usize = 1024;

fn object(body: &Value) -> Result<Map<String, Value>, String> {
    body.as_object()
        .cloned()
        .ok_or_else(|| "the body is not an object".to_owned())
}

fn done(rest: &Map<String, Value>) -> Result<(), String> {
    match rest.keys().next() {
        Some(field) => Err(format!("{field:?} is not a field this build knows")),
        None => Ok(()),
    }
}

fn text(body: &mut Map<String, Value>, field: &str) -> Result<String, String> {
    match body.remove(field) {
        Some(Value::String(s)) => Ok(s),
        _ => Err(format!("{field} is not a text")),
    }
}

fn id(body: &mut Map<String, Value>) -> Result<ImageId, String> {
    let id = text(body, "id")?;
    ImageId::parse(&id).ok_or_else(|| "id is not a SHA-256 in lower-case hex".to_owned())
}

fn upload(body: &mut Map<String, Value>) -> Result<String, String> {
    let upload = text(body, "upload")?;
    if upload.is_empty()
        || upload.len() > MAX_UPLOAD
        || !upload.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err("upload is not a store's upload id".to_owned());
    }
    Ok(upload)
}

/// `image/create@1`: the image `name`, whose bytes are on their way.
pub fn create(name: &str, body: &Value) -> Result<(Entry, String), String> {
    if body.to_string().len() > MAX_ENTRY {
        return Err(format!(
            "the image is too large: its checksums and blocks take over {MAX_ENTRY} bytes"
        ));
    }
    let mut body = object(body)?;
    let upload = upload(&mut body)?;
    let entry = take_entry(name, &mut body)?;
    done(&body)?;
    Ok((entry, upload))
}

/// The body of [`create`].
pub fn write_create(entry: &Entry, upload: &str) -> Value {
    let mut body = fields(entry);
    body.insert("upload".to_owned(), upload.into());
    body.into()
}

/// `image/finish@1`: the store has all of the image `id`.
pub fn finish(body: &Value) -> Result<ImageId, String> {
    let mut body = object(body)?;
    let id = id(&mut body)?;
    done(&body)?;
    Ok(id)
}

/// `image/delete@1`.
pub fn delete(body: &Value) -> Result<(), String> {
    done(&object(body)?)
}

/// `image/upload-links@1`: a request to `nl-links` for the links of an upload.
/// `image_key` is the request's key.
pub fn upload_links(image_key: &str, body: &Value) -> Result<Request, String> {
    let mut body = object(body)?;
    let what = match text(&mut body, "what")?.as_str() {
        "create" => What::Create,
        "upload" => {
            let first = match body.remove("first") {
                None => 0,
                Some(first) => first
                    .as_u64()
                    .filter(|f| *f < parts::MAX_PARTS && f.is_multiple_of(PARTS_PER_ANSWER.into()))
                    .and_then(|f| u32::try_from(f).ok())
                    .ok_or("first is not the first of a thousand parts")?,
            };
            What::Upload {
                upload_id: upload(&mut body)?,
                first,
            }
        }
        "abort" => What::Abort {
            upload_id: upload(&mut body)?,
        },
        _ => return Err("what is not create, upload or abort".to_owned()),
    };
    request(image_key, body, what)
}

/// `image/delete-link@1`: a link to delete the object of an image that has no
/// record any more.
pub fn delete_link(image_key: &str, body: &Value) -> Result<Request, String> {
    request(image_key, object(body)?, What::Delete)
}

fn request(image_key: &str, mut body: Map<String, Value>, what: What) -> Result<Request, String> {
    let (namespace, _) = key(image_key).ok_or("the key is not namespace_name")?;
    let image = id(&mut body)?;
    let request = unbase64(&text(&mut body, "request")?).and_then(|b| b.try_into().ok());
    let public = unbase64(&text(&mut body, "key")?).and_then(|b| b.try_into().ok());
    done(&body)?;
    Ok(Request {
        request: request.ok_or("request is not 16 bytes in base64")?,
        what,
        namespace: namespace.to_owned(),
        image,
        key: public.ok_or("key is not 32 bytes in base64")?,
    })
}

/// The body that asks for `request`. A machine's `read` isn't asked for this
/// way, and has none.
pub fn write_links(request: &Request) -> Option<Value> {
    let mut body = Map::new();
    let mut put = |name: &str, value: Value| body.insert(name.to_owned(), value);
    put("id", request.image.to_string().into());
    put("request", base64(&request.request).into());
    put("key", base64(&request.key).into());
    match &request.what {
        What::Read => return None,
        What::Delete => {}
        What::Create => {
            put("what", "create".into());
        }
        What::Upload { upload_id, first } => {
            put("what", "upload".into());
            put("upload", upload_id.as_str().into());
            put("first", (*first).into());
        }
        What::Abort { upload_id } => {
            put("what", "abort".into());
            put("upload", upload_id.as_str().into());
        }
    }
    Some(body.into())
}
