//! `fx stream ls`, `fx stream mount` and `fx stream unmount`: list Felix
//! streams in a namespace and manage native MQTT topic prefix mounts through
//! the Felix control plane HTTP API.
//!
//! Talks only to the Felix control plane (`crate::controlplane`), never to
//! `intake::` or `ninelives-start` (I13).

use std::fmt::Write as _;

use ninelives_reader::path::valid_stream;
use ninelives_reader::settings::NAMESPACE;
use serde_json::{Map, Value, json};

use crate::config::Command;
use crate::controlplane::{CpConn, StreamInfo, Streams};
use crate::render::{escape, escaped};

/// Maximum MQTT topic prefix mount length accepted by Felix (bytes).
pub(crate) const MAX_MOUNT_PREFIX_BYTES: usize = 1024;

const USAGE: &str =
    "give fx stream ls, fx stream mount <stream> <prefix> or fx stream unmount <stream>";

/// What `fx stream` was asked to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Ask {
    /// `fx stream ls`: list streams in the namespace with MQTT mounts and
    /// shard/durability summary.
    Ls,
    /// `fx stream mount <stream> <prefix>`: mount an MQTT topic prefix on a
    /// stream.
    Mount { stream: String, prefix: String },
    /// `fx stream unmount <stream>`: remove the MQTT topic prefix mount from a
    /// stream.
    Unmount { stream: String },
}

/// `fx stream ...`, parsed and locally validated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Given {
    pub(crate) ask: Ask,
    pub(crate) namespace: String,
    pub(crate) json: bool,
    pub(crate) control_plane: CpConn,
}

/// Parses the words and flags after `fx stream`.
pub(crate) fn parse(
    args: &[String],
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Command, String> {
    let mut words: Vec<&str> = Vec::new();
    let mut json = false;
    let mut namespace: Option<String> = None;
    let mut given: Vec<(&str, String)> = Vec::new();
    let mut positional_only = false;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if positional_only {
            words.push(arg.as_str());
            continue;
        }
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--" => positional_only = true,
            "--json" => json = true,
            "--namespace" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "--namespace needs a value".to_owned())?;
                if namespace.replace(value.clone()).is_some() {
                    return Err("--namespace given twice".to_owned());
                }
            }
            flag if flag.starts_with('-') => {
                let Some((flag, _)) = crate::controlplane::SETTINGS
                    .iter()
                    .find(|(f, _)| *f == flag)
                else {
                    return Err(format!(
                        "unknown flag {:?} for fx stream",
                        escape(flag.as_bytes())
                    ));
                };
                let value = iter.next().ok_or_else(|| format!("{flag} needs a value"))?;
                if given.iter().any(|(f, _)| f == flag) {
                    return Err(format!("{flag} given twice"));
                }
                given.push((flag, value.clone()));
            }
            word => words.push(word),
        }
    }
    let ask = match words.as_slice() {
        ["ls" | "list"] => Ask::Ls,
        ["mount", stream, prefix] => {
            let stream = validate_stream_name(stream)?;
            validate_mount_prefix(prefix)?;
            Ask::Mount {
                stream,
                prefix: (*prefix).to_owned(),
            }
        }
        ["unmount", stream] => Ask::Unmount {
            stream: validate_stream_name(stream)?,
        },
        _ => return Err(USAGE.to_owned()),
    };
    let ns_raw = namespace
        .or_else(|| env("FX_NAMESPACE"))
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| NAMESPACE.to_owned());
    let namespace = validate_namespace(&ns_raw)?;
    let control_plane = crate::controlplane::settings(&given, env)?.ok_or_else(|| {
        "fx stream needs the control plane settings: --control-plane (FX_CONTROL_PLANE), \
         --tenant, --token-file and --ca-file, and --cert-file and --key-file when the control \
         plane asks for a certificate; fx cluster token --audience controlplane prints an \
         operator's"
            .to_owned()
    })?;
    Ok(Command::Stream(Box::new(Given {
        ask,
        namespace,
        json,
        control_plane,
    })))
}

/// Validates a stream name before putting it in a control-plane request path.
pub(crate) fn validate_stream_name(name: &str) -> Result<String, String> {
    if name.starts_with("/stream/") {
        return Err(format!(
            "give the stream's name without /stream/, such as {:?}",
            escape(name.trim_start_matches("/stream/").as_bytes())
        ));
    }
    if name.starts_with('.') || !valid_stream(name) {
        return Err(format!(
            "invalid stream name {:?}: a stream name is 1 to 255 characters of A-Z, a-z, 0-9, \
             '.', '_' and '-', and may not start with '.'",
            escape(name.as_bytes())
        ));
    }
    Ok(name.to_owned())
}

/// Validates a namespace name before putting it in a control-plane request path.
pub(crate) fn validate_namespace(ns: &str) -> Result<String, String> {
    if ns.starts_with('.') || !valid_stream(ns) {
        return Err(format!(
            "invalid --namespace {:?}: a namespace is 1 to 255 characters of A-Z, a-z, 0-9, \
             '.', '_' and '-', and may not start with '.'",
            escape(ns.as_bytes())
        ));
    }
    Ok(ns.to_owned())
}

/// Validates an MQTT topic prefix mount locally before sending it to the
/// Felix control plane:
/// - non-empty
/// - at most [`MAX_MOUNT_PREFIX_BYTES`] (1024) bytes
/// - does not start with `$` (reserved for broker system topics such as `$SYS/`)
/// - contains no MQTT wildcards (`+` or `#`)
/// - contains no control characters (including NUL, newline, tab, DEL, C1)
pub(crate) fn validate_mount_prefix(prefix: &str) -> Result<(), String> {
    if prefix.is_empty() {
        return Err("MQTT mount prefix must not be empty".to_owned());
    }
    if prefix.len() > MAX_MOUNT_PREFIX_BYTES {
        return Err(format!(
            "MQTT mount prefix is {} bytes; maximum is {MAX_MOUNT_PREFIX_BYTES} bytes",
            prefix.len()
        ));
    }
    if prefix.starts_with('$') {
        return Err(
            "MQTT mount prefix must not start with '$' (reserved for broker system topics such as \
             $SYS/)"
                .to_owned(),
        );
    }
    if prefix.contains('+') || prefix.contains('#') {
        return Err(
            "MQTT mount prefix must not contain MQTT wildcards '+' or '#': mounts match by literal \
             topic prefix"
                .to_owned(),
        );
    }
    if prefix.chars().any(char::is_control) {
        return Err(
            "MQTT mount prefix must not contain control characters (including NUL, newline, or \
             tab)"
                .to_owned(),
        );
    }
    Ok(())
}

/// Returns a helpful hint when a mount prefix does not end with `/`.
pub(crate) fn mount_prefix_tip(prefix: &str) -> Option<String> {
    if prefix.ends_with('/') {
        return None;
    }
    let shown = escape(prefix.as_bytes());
    Some(format!(
        "tip: mount prefix {shown:?} does not end in '/'; it will also match sibling prefixes \
         such as \"{shown}2/\". Use \"{shown}/\" to match a topic subtree cleanly."
    ))
}

/// Runs `cmd` against `cp` and returns formatted stdout (text or JSON).
pub(crate) fn run(cp: &mut dyn Streams, cmd: &Given) -> Result<String, String> {
    let tenant = cmd.control_plane.tenant.as_str();
    let ns = cmd.namespace.as_str();
    match &cmd.ask {
        Ask::Ls => {
            let mut streams = cp.list_streams(ns)?;
            streams.sort_by(|a, b| a.stream.cmp(&b.stream));
            if cmd.json {
                Ok(ls_json(tenant, ns, &streams) + "\n")
            } else {
                Ok(ls_text(ns, &streams))
            }
        }
        Ask::Mount { stream, prefix } => {
            let updated = cp.set_stream_mount(ns, stream, Some(prefix))?;
            let tip = mount_prefix_tip(prefix);
            if cmd.json {
                Ok(mount_json("stream mount", tenant, ns, &updated, tip.as_deref()) + "\n")
            } else {
                Ok(mount_text(ns, &updated, prefix, tip.as_deref()))
            }
        }
        Ask::Unmount { stream } => {
            let updated = cp.set_stream_mount(ns, stream, None)?;
            if cmd.json {
                Ok(mount_json("stream unmount", tenant, ns, &updated, None) + "\n")
            } else {
                Ok(unmount_text(ns, &updated))
            }
        }
    }
}

fn durability_summary(info: &StreamInfo) -> String {
    let base = if info.durable { "durable" } else { "in-memory" };
    match &info.consistency {
        Some(c) if !c.is_empty() => format!("{base} ({})", escape(c.as_bytes())),
        _ => base.to_owned(),
    }
}

fn stream_value(info: &StreamInfo) -> Value {
    let mut obj = Map::new();
    obj.insert("stream".to_owned(), json!(info.stream));
    obj.insert("mount".to_owned(), json!(info.mount));
    obj.insert("shards".to_owned(), json!(info.shards));
    obj.insert(
        "replication_factor".to_owned(),
        json!(info.replication_factor),
    );
    obj.insert("durable".to_owned(), json!(info.durable));
    if let Some(c) = &info.consistency {
        obj.insert("consistency".to_owned(), json!(c));
    }
    if let Some(d) = &info.delivery {
        obj.insert("delivery".to_owned(), json!(d));
    }
    Value::Object(obj)
}

fn ls_text(namespace: &str, streams: &[StreamInfo]) -> String {
    if streams.is_empty() {
        return format!("no streams in namespace {}\n", escape(namespace.as_bytes()));
    }
    let mut rows: Vec<[String; 5]> = Vec::with_capacity(streams.len().saturating_add(1));
    rows.push([
        "STREAM".to_owned(),
        "MOUNT".to_owned(),
        "SHARDS".to_owned(),
        "COPIES".to_owned(),
        "DURABILITY".to_owned(),
    ]);
    for s in streams {
        let mount = s
            .mount
            .as_deref()
            .map_or_else(|| "-".to_owned(), |m| escape(m.as_bytes()));
        rows.push([
            escape(s.stream.as_bytes()),
            mount,
            s.shards.to_string(),
            s.replication_factor.to_string(),
            durability_summary(s),
        ]);
    }
    let width = |col: usize| {
        rows.iter()
            .filter_map(|row| row.get(col))
            .map(String::len)
            .max()
            .unwrap_or_default()
    };
    let widths = [width(0), width(1), width(2), width(3), width(4)];
    let mut out = String::new();
    for row in &rows {
        let line: Vec<String> = row
            .iter()
            .zip(widths.iter())
            .map(|(cell, w)| format!("{cell:<w$}"))
            .collect();
        out.push_str(line.join("  ").trim_end());
        out.push('\n');
    }
    out
}

fn ls_json(tenant: &str, namespace: &str, streams: &[StreamInfo]) -> String {
    let items: Vec<Value> = streams.iter().map(stream_value).collect();
    escaped(json!({
        "command": "stream ls",
        "tenant": tenant,
        "namespace": namespace,
        "streams": items,
    }))
    .to_string()
}

fn mount_text(namespace: &str, info: &StreamInfo, prefix: &str, tip: Option<&str>) -> String {
    let mount = info.mount.as_deref().unwrap_or(prefix);
    let mut out = String::new();
    let _ = writeln!(
        out,
        "mounted MQTT topic prefix {:?} on stream {} (namespace {})",
        escape(mount.as_bytes()),
        escape(info.stream.as_bytes()),
        escape(namespace.as_bytes()),
    );
    if let Some(tip) = tip {
        let _ = writeln!(out, "{tip}");
    }
    out
}

fn unmount_text(namespace: &str, info: &StreamInfo) -> String {
    format!(
        "unmounted MQTT topic prefix from stream {} (namespace {})\n",
        escape(info.stream.as_bytes()),
        escape(namespace.as_bytes()),
    )
}

fn mount_json(
    command: &str,
    tenant: &str,
    namespace: &str,
    info: &StreamInfo,
    tip: Option<&str>,
) -> String {
    let mut obj = Map::new();
    obj.insert("command".to_owned(), json!(command));
    obj.insert("tenant".to_owned(), json!(tenant));
    obj.insert("namespace".to_owned(), json!(namespace));
    obj.insert("stream".to_owned(), json!(info.stream));
    obj.insert("mount".to_owned(), json!(info.mount));
    obj.insert("shards".to_owned(), json!(info.shards));
    obj.insert(
        "replication_factor".to_owned(),
        json!(info.replication_factor),
    );
    obj.insert("durable".to_owned(), json!(info.durable));
    if let Some(c) = &info.consistency {
        obj.insert("consistency".to_owned(), json!(c));
    }
    if let Some(d) = &info.delivery {
        obj.insert("delivery".to_owned(), json!(d));
    }
    if let Some(tip) = tip {
        obj.insert("tip".to_owned(), json!(tip));
    }
    escaped(Value::Object(obj)).to_string()
}

#[cfg(test)]
mod tests;
