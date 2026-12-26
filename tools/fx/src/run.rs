//! `fx run`: asks the cluster to run a component as a workload, through
//! intake, as felixd-agent's `admission::request` does for `felixd run`.
//!
//! Admission decides the request under the cluster's policy, and the
//! requester it records is the principal the broker authenticated. fx writes
//! the module's hash-named values and one request, through [`Intake`], and
//! reads the rest (I13).

use anyhow::{Context, Result};
use felixd_core::guest_names::Given;
use felixd_core::guest_settings::GuestSettings;
use felixd_core::spec;
use felixd_runtime::Runtime;
use ninelives_reader::cluster::Caches;
use ninelives_reader::walk::Log;
use ninelives_start::run::{self as shared, Caller, Upload};
use ninelives_start::writes::Intake;

use crate::instance::Instance;
use crate::render::escape;

pub(crate) use ninelives_start::run::{
    Ask, LINKED, REPLICATION_FACTOR, Stopped, Submitted, input_stream,
};
pub(crate) use ninelives_start::{Module, Settled};

const CALLER: Caller = Caller {
    name: "fx run",
    replaces: "which fx run would send as felixd's defaults",
    give: "Give each with --set",
    escape,
};

/// Reads `path` and compiles it as felixd would, before anything is
/// written: a module felixd would refuse is refused here.
pub(crate) fn read_module(path: &str) -> Result<Module> {
    read(path).map(|(module, _)| module)
}

/// As [`read_module`], for `fx run`: runs the module on `settings` too, as
/// each node will and as felixd's own submit does. One that refuses them would
/// be accepted and then fail on every node. Gives the record level a node
/// needs for the module's contract as well.
pub(crate) fn read_configured(path: &str, settings: &GuestSettings) -> Result<(Module, u32)> {
    let (module, contract) = read(path)?;
    let reads = shared::contract_reads(contract, &CALLER).with_context(|| path.to_owned())?;
    let runtime = Runtime::new().map_err(|e| anyhow::anyhow!("start the Wasm host: {e}"))?;
    let Module { hash, bytes } = &module;
    let given = Given::from(settings.clone());
    Instance::new(&runtime, hash, bytes, spec::Limits::default(), &given)
        .map_err(|why| anyhow::anyhow!("{path}: {}", escape(format!("{why:#}").as_bytes())))?;
    Ok((module, reads))
}

/// The module at `path` and the workload contract version it implements.
fn read(path: &str) -> Result<(Module, &'static str)> {
    let len = std::fs::metadata(path)
        .with_context(|| format!("read {path}"))?
        .len();
    if let Some(why) = shared::size_problem(len) {
        anyhow::bail!("{path}: {why}");
    }
    let bytes = std::fs::read(path).with_context(|| format!("read {path}"))?;
    let contract = check(&bytes).with_context(|| format!("{path} is not a module felixd runs"))?;
    Ok((Module::new(bytes), contract))
}

/// Compiles `bytes` as felixd-runtime does before it runs them, and returns
/// the workload contract version they implement.
pub(crate) fn check(bytes: &[u8]) -> Result<&'static str> {
    let runtime = Runtime::new().map_err(|e| anyhow::anyhow!("start the Wasm host: {e}"))?;
    let compiled = runtime.compile(bytes).map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(compiled.contract())
}

/// Asks admission to run `module` as `ask.id`, and waits for it to settle.
pub(crate) async fn run<L: Log + Caches, I: Intake>(
    log: &L,
    intake: &I,
    ask: &Ask,
    module: &Module,
) -> Result<Submitted, Stopped> {
    let mut upload = Upload::default();
    shared::run(log, intake, ask, module, &CALLER, &mut upload).await
}

#[cfg(test)]
mod tests;
