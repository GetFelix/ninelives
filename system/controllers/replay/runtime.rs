//! Runs the controllers' built modules in felixd's runtime, at the release that
//! fx links. A module of each test, since only tests have felixd's runtime as a
//! dependency.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

use felixd_core::guest_names::Given;
use felixd_core::guest_settings::GuestSettings;
use felixd_runtime::{Compiled, Emit, Input, LoadError, Runtime, Stepped};

pub(crate) use felixd_runtime::{Limits, Workload};

/// 2026-12-26 00:00 UTC.
pub(crate) const T: u64 = 1_798_243_200_000;

/// A record that a controller reads.
#[derive(Clone)]
pub(crate) struct Record {
    pub(crate) stream: &'static str,
    pub(crate) at: u64,
    pub(crate) key: String,
    pub(crate) payload: String,
    pub(crate) publisher: Option<String>,
}

/// A name of an output, a key and a value; or why the record wasn't taken.
pub(crate) type Taken = Result<Vec<(String, String, String)>, String>;

/// A workload's module, compiled.
pub(crate) struct Module(Runtime, Compiled);

impl Module {
    /// Builds and compiles the crate `package`.
    pub(crate) fn build(package: &str) -> Self {
        let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
        // A target directory of its own, so this build never waits on the one
        // running the tests.
        let target = std::env::var_os("CARGO_TARGET_DIR")
            .map_or_else(|| workspace.join("target"), PathBuf::from)
            .join("replay-wasm");
        let status = Command::new(env!("CARGO"))
            .current_dir(&workspace)
            .args(["build", "--release", "--quiet", "--locked", "--lib"])
            .args(["--target", "wasm32-unknown-unknown"])
            .args(["-p", package])
            .arg("--target-dir")
            .arg(&target)
            .status()
            .expect("run cargo to build the module");
        assert!(status.success(), "building the module failed");
        let file = format!(
            "wasm32-unknown-unknown/release/{}.wasm",
            package.replace('-', "_")
        );
        let core = std::fs::read(target.join(file)).expect("read the built module");
        let component = wit_component::ComponentEncoder::default()
            .module(&core)
            .expect("a workload module")
            .validate(true)
            .encode()
            .expect("wrap the module as a component");
        let runtime = Runtime::new().unwrap();
        let compiled = runtime.compile(&component).unwrap();
        Self(runtime, compiled)
    }

    pub(crate) fn load(&self, set: &[(&str, &str)]) -> Result<Workload, LoadError> {
        self.load_within(Limits::default(), set)
    }

    pub(crate) fn load_within(
        &self,
        limits: Limits,
        set: &[(&str, &str)],
    ) -> Result<Workload, LoadError> {
        let set = set.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned()));
        let set = GuestSettings::try_from(set.collect::<BTreeMap<_, _>>()).unwrap();
        let given = Given {
            settings: set,
            ..Given::default()
        };
        self.0.instantiate(&self.1, limits, &given)
    }

    /// Another instance, from a snapshot of `workload`.
    pub(crate) fn restarted(&self, workload: &mut Workload, set: &[(&str, &str)]) -> Workload {
        self.restarted_within(Limits::default(), workload, set)
    }

    pub(crate) fn restarted_within(
        &self,
        limits: Limits,
        workload: &mut Workload,
        set: &[(&str, &str)],
    ) -> Workload {
        let chunks = workload.snapshot().unwrap();
        let chunks: Vec<&[u8]> = chunks.iter().map(Vec::as_slice).collect();
        let mut next = self.load_within(limits, set).unwrap();
        next.restore(&chunks).unwrap();
        next
    }
}

/// Steps one record. An error is one that stops the workload.
pub(crate) fn step(workload: &mut Workload, offset: u64, record: &Record) -> Result<Taken, String> {
    let input = Input {
        stream: record.stream,
        incarnation: 0,
        offset,
        timestamp_micros: record.at * 1000,
        key: Some(record.key.as_bytes()),
        payload: record.payload.as_bytes(),
        publisher: record.publisher.as_deref(),
        response: None,
        asker: None,
        step_offset: offset,
    };
    let text = |bytes| String::from_utf8(bytes).unwrap();
    match workload.step(input).map_err(|e| e.to_string())? {
        Stepped::Rejected { code, detail } => {
            assert_eq!(code, 1);
            Ok(Err(detail))
        }
        Stepped::Outputs(all) => Ok(Ok(all
            .into_iter()
            .map(|emit| match emit {
                Emit::Record(o) => (o.name, text(o.key.unwrap()), text(o.payload)),
                Emit::Request(r) => panic!("it asks for {}", r.kind),
            })
            .collect())),
    }
}

/// Steps one record of a workload that goes on.
pub(crate) fn run(workload: &mut Workload, offset: u64, record: &Record) -> Taken {
    step(workload, offset, record).unwrap()
}

/// Numbers below `below` that look like chance and are the same each time.
pub(crate) fn chance() -> impl FnMut(u64) -> u64 {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    move |below| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % below
    }
}
