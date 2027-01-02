//! Mutual TLS client and JSON decoder for the `nl-figures` collector read API
//! (`system/figures-service/src/serve.rs`, #339).
//!
//! Connects over TLS 1.3 with a client certificate and key (`mTLS`), decodes
//! machine and per-VM CPU/memory/disk/network time-series responses, and
//! surfaces grant denials (`403 Forbidden`) distinctly from transport errors.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use serde_json::Value;

use crate::http::{self, ParsedUrl, TlsOptions};

/// Default request timeout for collector mTLS reads.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// Error returned by [`CollectorClient`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CollectorError {
    /// The caller's certificate lacked the required grant (`403 Forbidden`).
    Forbidden {
        required_grant: String,
        resource: String,
    },
    /// Machine or VM not found (`404 Not Found`).
    NotFound(String),
    /// Invalid URL, TLS handshake error, or network failure.
    Transport(String),
    /// Malformed or unexpected JSON payload.
    Decode(String),
}

impl std::fmt::Display for CollectorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CollectorError::Forbidden {
                required_grant,
                resource,
            } => write!(f, "forbidden: missing grant {required_grant} on {resource}"),
            CollectorError::NotFound(what) => write!(f, "not found: {what}"),
            CollectorError::Transport(why) => write!(f, "collector transport error: {why}"),
            CollectorError::Decode(why) => write!(f, "collector decode error: {why}"),
        }
    }
}

impl std::error::Error for CollectorError {}

/// One decoded time-series point from the collector read path.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CollectorSample {
    pub at_ms: u64,
    pub span_ms: u64,
    pub cpu: Option<u64>,
    pub mem: Option<u64>,
    pub mem_kib: Option<u64>,
    pub data: Option<u64>,
    pub rd: Option<u64>,
    pub wr: Option<u64>,
    pub rx: Option<u64>,
    pub tx: Option<u64>,
}

/// Summary of one machine returned by `GET /v1/machines`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CollectorMachineNow {
    pub machine: String,
    pub now: CollectorSample,
    pub services: BTreeMap<String, BTreeMap<String, u64>>,
}

/// Summary of one VM returned by `GET /v1/vms`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CollectorVmNow {
    pub vm: String,
    pub machine: Option<String>,
    pub owner: Option<String>,
    pub now: CollectorSample,
}

/// Full time-series response returned by `/v1/machines/<m>/series` or
/// `/v1/vms/<vm>/series`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CollectorSeries {
    pub kind: String,
    pub name: String,
    pub machine: Option<String>,
    pub owner: Option<String>,
    pub now: Option<CollectorSample>,
    pub samples: Vec<CollectorSample>,
    pub services: BTreeMap<String, BTreeMap<String, u64>>,
}

/// Mutual TLS client for the collector read path.
#[derive(Clone, Debug)]
pub struct CollectorClient {
    base: ParsedUrl,
    ca_file: PathBuf,
    cert_file: PathBuf,
    key_file: PathBuf,
    timeout: Duration,
}

impl CollectorClient {
    /// Creates a new mTLS collector client pointing at `https://host:port`.
    pub fn new(
        endpoint: &str,
        ca_file: PathBuf,
        cert_file: PathBuf,
        key_file: PathBuf,
    ) -> Result<CollectorClient, CollectorError> {
        let base = ParsedUrl::parse_control_plane(endpoint).map_err(CollectorError::Transport)?;
        if !base.https {
            return Err(CollectorError::Transport(
                "collector read path requires https:// over mutual TLS".to_owned(),
            ));
        }
        Ok(CollectorClient {
            base,
            ca_file,
            cert_file,
            key_file,
            timeout: DEFAULT_TIMEOUT,
        })
    }

    pub fn with_timeout(mut self, timeout: Duration) -> CollectorClient {
        self.timeout = timeout;
        self
    }

    /// Fetches `GET /v1/machines` over mTLS.
    pub fn machines(&self) -> Result<Vec<CollectorMachineNow>, CollectorError> {
        let val = self.get_json("/v1/machines")?;
        decode_machines(&val)
    }

    /// Fetches `GET /v1/machines/<machine>/series` over mTLS.
    pub fn machine_series(&self, machine: &str) -> Result<CollectorSeries, CollectorError> {
        let val = self.get_json(&format!("/v1/machines/{machine}/series"))?;
        decode_series(&val)
    }

    /// Fetches `GET /v1/vms` over mTLS.
    pub fn vms(&self) -> Result<Vec<CollectorVmNow>, CollectorError> {
        let val = self.get_json("/v1/vms")?;
        decode_vms(&val)
    }

    /// Fetches `GET /v1/vms/<vm>/series` over mTLS.
    pub fn vm_series(&self, vm: &str) -> Result<CollectorSeries, CollectorError> {
        let val = self.get_json(&format!("/v1/vms/{vm}/series"))?;
        decode_series(&val)
    }

    fn get_json(&self, path: &str) -> Result<Value, CollectorError> {
        let url = self.base.with_path(path);
        let tls = TlsOptions {
            ca_file: Some(&self.ca_file),
            identity: Some((&self.cert_file, &self.key_file)),
            tls13_only: true,
        };
        let resp = http::request("GET", &url, None, None, &[], &tls, self.timeout)
            .map_err(CollectorError::Transport)?;
        let val: Value = serde_json::from_slice(&resp.body)
            .map_err(|e| CollectorError::Decode(format!("invalid JSON: {e}")))?;
        match resp.status {
            200 => Ok(val),
            403 => Err(CollectorError::Forbidden {
                required_grant: val
                    .get("required_grant")
                    .and_then(Value::as_str)
                    .unwrap_or("figures.read")
                    .to_owned(),
                resource: val
                    .get("resource")
                    .and_then(Value::as_str)
                    .unwrap_or(path)
                    .to_owned(),
            }),
            404 => Err(CollectorError::NotFound(
                val.get("error")
                    .and_then(Value::as_str)
                    .unwrap_or(path)
                    .to_owned(),
            )),
            code => Err(CollectorError::Transport(format!(
                "collector returned HTTP {code}"
            ))),
        }
    }
}

/// Decodes a `GET /v1/machines` JSON body.
pub fn decode_machines(val: &Value) -> Result<Vec<CollectorMachineNow>, CollectorError> {
    if val.get("format").and_then(Value::as_u64) != Some(1) {
        return Err(CollectorError::Decode("unsupported format".to_owned()));
    }
    let arr = val
        .get("machines")
        .and_then(Value::as_array)
        .ok_or_else(|| CollectorError::Decode("missing machines array".to_owned()))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let machine = item
            .get("machine")
            .and_then(Value::as_str)
            .ok_or_else(|| CollectorError::Decode("missing machine name".to_owned()))?
            .to_owned();
        let now = decode_sample(
            item.get("now")
                .ok_or_else(|| CollectorError::Decode("missing machine now".to_owned()))?,
        )?;
        let services = decode_services(item.get("services"));
        out.push(CollectorMachineNow {
            machine,
            now,
            services,
        });
    }
    Ok(out)
}

/// Decodes a `GET /v1/vms` JSON body.
pub fn decode_vms(val: &Value) -> Result<Vec<CollectorVmNow>, CollectorError> {
    if val.get("format").and_then(Value::as_u64) != Some(1) {
        return Err(CollectorError::Decode("unsupported format".to_owned()));
    }
    let arr = val
        .get("vms")
        .and_then(Value::as_array)
        .ok_or_else(|| CollectorError::Decode("missing vms array".to_owned()))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let vm = item
            .get("vm")
            .and_then(Value::as_str)
            .ok_or_else(|| CollectorError::Decode("missing vm name".to_owned()))?
            .to_owned();
        let now = decode_sample(
            item.get("now")
                .ok_or_else(|| CollectorError::Decode("missing vm now".to_owned()))?,
        )?;
        out.push(CollectorVmNow {
            vm,
            machine: item
                .get("machine")
                .and_then(Value::as_str)
                .map(str::to_owned),
            owner: item.get("owner").and_then(Value::as_str).map(str::to_owned),
            now,
        });
    }
    Ok(out)
}

/// Decodes a `/v1/machines/<m>/series` or `/v1/vms/<vm>/series` JSON body.
pub fn decode_series(val: &Value) -> Result<CollectorSeries, CollectorError> {
    if val.get("format").and_then(Value::as_u64) != Some(1) {
        return Err(CollectorError::Decode("unsupported format".to_owned()));
    }
    let kind = val
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| CollectorError::Decode("missing kind".to_owned()))?
        .to_owned();
    let name = val
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| CollectorError::Decode("missing name".to_owned()))?
        .to_owned();
    let now = match val.get("now") {
        None | Some(Value::Null) => None,
        Some(v) => Some(decode_sample(v)?),
    };
    let arr = val
        .get("samples")
        .and_then(Value::as_array)
        .ok_or_else(|| CollectorError::Decode("missing samples array".to_owned()))?;
    let mut samples = Vec::with_capacity(arr.len());
    for item in arr {
        samples.push(decode_sample(item)?);
    }
    Ok(CollectorSeries {
        kind,
        name,
        machine: val
            .get("machine")
            .and_then(Value::as_str)
            .map(str::to_owned),
        owner: val.get("owner").and_then(Value::as_str).map(str::to_owned),
        now,
        samples,
        services: decode_services(val.get("services")),
    })
}

fn decode_sample(val: &Value) -> Result<CollectorSample, CollectorError> {
    let num = |k: &str| val.get(k).and_then(Value::as_u64);
    Ok(CollectorSample {
        at_ms: num("at_ms").ok_or_else(|| CollectorError::Decode("missing at_ms".to_owned()))?,
        span_ms: num("span_ms").unwrap_or(10_000),
        cpu: num("cpu"),
        mem: num("mem"),
        mem_kib: num("mem_kib"),
        data: num("data"),
        rd: num("rd"),
        wr: num("wr"),
        rx: num("rx"),
        tx: num("tx"),
    })
}

fn decode_services(val: Option<&Value>) -> BTreeMap<String, BTreeMap<String, u64>> {
    let mut out = BTreeMap::new();
    let Some(obj) = val.and_then(Value::as_object) else {
        return out;
    };
    for (svc, metrics) in obj {
        if let Some(map) = metrics.as_object() {
            let parsed: BTreeMap<String, u64> = map
                .iter()
                .filter_map(|(k, v)| Some((k.clone(), v.as_u64()?)))
                .collect();
            out.insert(svc.clone(), parsed);
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn decodes_machine_and_vm_series_payloads() {
        let machines_json = json!({
            "format": 1,
            "machines": [{
                "machine": "worker-1",
                "now": {"at_ms": 1000, "span_ms": 10000, "cpu": 420, "mem": 610, "rd": 1024, "wr": 2048, "rx": 512, "tx": 256},
                "services": {"felixd": {"up": 1, "held": 3}},
            }],
        });
        let machines = decode_machines(&machines_json).expect("decode machines");
        assert_eq!(machines.len(), 1);
        assert_eq!(machines[0].machine, "worker-1");
        assert_eq!(machines[0].now.cpu, Some(420));
        assert_eq!(machines[0].services["felixd"]["held"], 3);

        let vm_series_json = json!({
            "format": 1,
            "kind": "vm",
            "name": "shop",
            "machine": "worker-1",
            "owner": "p:alice",
            "now": {"at_ms": 2000, "span_ms": 10000, "cpu": 310, "mem": 500, "rd": 4096, "wr": 8192, "rx": 1200, "tx": 900},
            "samples": [
                {"at_ms": 1000, "span_ms": 10000, "cpu": 280, "mem": 490, "rd": 2048, "wr": 4096, "rx": 1000, "tx": 800},
                {"at_ms": 2000, "span_ms": 10000, "cpu": 310, "mem": 500, "rd": 4096, "wr": 8192, "rx": 1200, "tx": 900},
            ],
        });
        let series = decode_series(&vm_series_json).expect("decode vm series");
        assert_eq!(series.kind, "vm");
        assert_eq!(series.name, "shop");
        assert_eq!(series.samples.len(), 2);
        assert_eq!(series.samples[1].wr, Some(8192));
        assert_eq!(series.samples[1].rx, Some(1200));

        // Rejects insecure cleartext http:// endpoint.
        let err = CollectorClient::new(
            "http://127.0.0.1:9443",
            PathBuf::from("/ca.pem"),
            PathBuf::from("/c.pem"),
            PathBuf::from("/c.key"),
        )
        .unwrap_err();
        assert!(matches!(err, CollectorError::Transport(_)));
    }
}
