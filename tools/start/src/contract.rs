//! What a module says of itself, read without compiling or running it, for a
//! caller with no Wasm engine. The rule and the words are felixd-runtime's, and
//! a test of fx's holds the two together. What only compiling or running a
//! module finds, such as settings it refuses, is not found here.

use felixd_core::guest_settings::GuestSettings;
use felixd_core::module::{self, CodeError};
use wasmparser::{Encoding, Parser, Payload, Validator, WasmFeatures};

/// The proposals felixd-runtime lets a module use.
const FEATURES: WasmFeatures = WasmFeatures::FLOATS
    .union(WasmFeatures::MUTABLE_GLOBAL)
    .union(WasmFeatures::SIGN_EXTENSION)
    .union(WasmFeatures::SATURATING_FLOAT_TO_INT)
    .union(WasmFeatures::MULTI_VALUE)
    .union(WasmFeatures::BULK_MEMORY)
    .union(WasmFeatures::REFERENCE_TYPES)
    .union(WasmFeatures::SIMD)
    .union(WasmFeatures::COMPONENT_MODEL);

/// Every contract version felixd runs, the newest first, and whether one takes
/// settings.
const VERSIONS: [(&str, bool); 7] = [
    ("0.8.0", true),
    ("0.7.0", true),
    ("0.6.0", true),
    ("0.5.0", true),
    ("0.4.0", false),
    ("0.3.0", false),
    ("0.2.0", false),
];

/// The top-level functions a 0.1 workload exports.
const CONTRACT_01: [&str; 4] = ["step", "snapshot", "restore", "inspect"];

/// The most names a refusal lists.
const NAMED: usize = 8;

/// The names a component imports and exports itself, leaving out those of what
/// is nested in it.
#[derive(Default)]
struct Names {
    imports: Vec<String>,
    exports: Vec<String>,
}

/// The workload contract version component `bytes` implements, or why felixd
/// would not load it.
pub fn read(bytes: &[u8]) -> Result<&'static str, String> {
    module::check_code(bytes).map_err(|why| match why {
        CodeError::Module(why) => invalid(&why),
        why => format!("the module is not compiled: {why}"),
    })?;
    Validator::new_with_features(FEATURES)
        .validate_all(bytes)
        .map_err(|why| invalid(&why.to_string()))?;
    let names = names(bytes).map_err(|why| invalid(&why))?;
    rule(&names.imports, &names.exports)
}

/// Whether a module on `contract` takes settings.
pub fn takes_settings(contract: &str) -> bool {
    VERSIONS
        .iter()
        .any(|(version, takes)| *version == contract && *takes)
}

/// Refuses settings for a module on a contract that has none.
pub fn check_settings(contract: &str, settings: &GuestSettings) -> Result<(), String> {
    if settings.is_empty() || takes_settings(contract) {
        return Ok(());
    }
    Err(format!(
        "the spec has settings, and the module is on workload contract {contract}, which takes \
         none; rebuild it against 0.6"
    ))
}

fn invalid(why: &str) -> String {
    format!("the module is not a valid component: {why}")
}

fn names(bytes: &[u8]) -> Result<Names, String> {
    let mut names = Names::default();
    let mut depth = 0u32;
    for payload in Parser::new(0).parse_all(bytes) {
        match payload.map_err(|why| why.to_string())? {
            Payload::Version { encoding, .. } if depth == 0 && encoding != Encoding::Component => {
                return Err("it is a core module, not a component".to_owned());
            }
            Payload::ModuleSection { .. } | Payload::ComponentSection { .. } => {
                depth = depth.saturating_add(1);
            }
            Payload::End(_) => depth = depth.saturating_sub(1),
            Payload::ComponentImportSection(section) if depth == 0 => {
                for import in section {
                    let import = import.map_err(|why| why.to_string())?;
                    names.imports.push(import.name.full_name().into_owned());
                }
            }
            Payload::ComponentExportSection(section) if depth == 0 => {
                for export in section {
                    let export = export.map_err(|why| why.to_string())?;
                    names.exports.push(export.name.full_name().into_owned());
                }
            }
            _ => {}
        }
    }
    Ok(names)
}

fn interfaces(version: &str) -> [String; 3] {
    ["step", "state", "settings"].map(|name| format!("felixd:workload/{name}@{version}"))
}

fn listed<'a>(names: impl IntoIterator<Item = &'a String>) -> String {
    let names: Vec<&str> = names.into_iter().take(NAMED).map(String::as_str).collect();
    if names.is_empty() {
        "nothing".to_owned()
    } else {
        names.join(", ")
    }
}

/// felixd-runtime's rule for what a component imports and exports.
fn rule(imports: &[String], exports: &[String]) -> Result<&'static str, String> {
    if !imports.is_empty() {
        return Err(format!(
            "the component imports {}, but workloads may import nothing",
            listed(imports)
        ));
    }
    let has = |name: &str| exports.iter().any(|export| export == name);
    let found = VERSIONS.into_iter().find(|(version, takes)| {
        let [step, state, settings] = interfaces(version);
        has(&step) && has(&state) && (!takes || has(&settings))
    });
    if let Some((version, _)) = found {
        return Ok(version);
    }
    let known = |name: &str| {
        VERSIONS.iter().any(|(version, takes)| {
            let [step, state, settings] = interfaces(version);
            name == step || name == state || (*takes && name == settings)
        })
    };
    let newer: Vec<&String> = exports
        .iter()
        .filter(|export| export.starts_with("felixd:workload/") && !known(export))
        .collect();
    Err(if !newer.is_empty() {
        format!(
            "the component is built against a workload contract this build does not know ({}); \
             upgrade felixd, which runs 0.8, 0.7, 0.6, 0.5, 0.4, 0.3 and 0.2",
            listed(newer)
        )
    } else if CONTRACT_01.iter().all(|name| has(name)) {
        "the component is built against felixd:workload@0.1.0, rebuild it against 0.6".to_owned()
    } else {
        format!(
            "the component does not export the step and state interfaces of \
             felixd:workload@0.8.0, 0.7.0, 0.6.0, 0.5.0, 0.4.0, 0.3.0 or 0.2.0; it exports {}",
            listed(exports)
        )
    })
}

#[cfg(test)]
mod tests;
