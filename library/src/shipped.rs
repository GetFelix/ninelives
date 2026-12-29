//! The entries that NineLives itself brings: those in `library/entries/`, as
//! they were when this was built. A release of NineLives is signed, so these
//! need no index. `library/tests/entries.rs` holds that none is left out.

/// Each manifest, in the order of the entries' names.
pub const SHIPPED: [&str; 14] = [
    include_str!("../entries/getfelix/caddy.toml"),
    include_str!("../entries/getfelix/check-records.toml"),
    include_str!("../entries/getfelix/filter-and-route.toml"),
    include_str!("../entries/getfelix/forgejo.toml"),
    include_str!("../entries/getfelix/join-streams.toml"),
    include_str!("../entries/getfelix/latest-value.toml"),
    include_str!("../entries/getfelix/mask-fields.toml"),
    include_str!("../entries/getfelix/only-changes.toml"),
    include_str!("../entries/getfelix/openbao.toml"),
    include_str!("../entries/getfelix/order-check.toml"),
    include_str!("../entries/getfelix/postgres.toml"),
    include_str!("../entries/getfelix/remove-duplicates.toml"),
    include_str!("../entries/getfelix/rolling-summary.toml"),
    include_str!("../entries/getfelix/threshold-alert.toml"),
];

/// The SHA-256 hex digest of each manifest in [`SHIPPED`], in the same order,
/// so the `library` workload does not hash all shipped manifests on every step.
/// `library/tests/entries.rs` checks every hash against [`SHIPPED`].
pub const SHIPPED_HASHES: [&str; 14] = [
    "749a023cef5d5fda7e8a3a101d512e3f7de8a32a31106f8c6664702ec56fe314",
    "f0b31f0ce77abb50bc969500ea129088d57d42f932e71547140f3540c4f7df45",
    "b37f6567606410400d24dc0fa46b0f720fb03c911988f8e69b806ef179913226",
    "95c39c59801160398e13a553ba41e217506169dddcdcc19df11a81638c5319fa",
    "b9ccad4e1d72bb53b65ee624b6ae058b8e7a90e0148934828b1ef6896ac246d9",
    "4cd8fc6fd94331a6ff0473e88a4c0c7986a521080147ebbd5b3d24923da0e212",
    "41dbf41147752ab97d9a39d211bbab099fbf9eb8aeaf13870e43d48eaf3256e2",
    "37bf17a3d5cf329486ca6717d8a95a6e2342fb918bf4f56aa2fb05a29dbda202",
    "980c01761aa81302d5ab9d738277c9f0baaaebfe52043f2771aecfe254d3999a",
    "8dbf89c540f5a9cba03eac96588313ffb4fa77dc49408005c65fdbc43249627a",
    "f3aa2e70f59b6bc24c525a58bf658b55a311e394528fc66b8dfd95587c30303a",
    "c6732a9bd5ba1f1fa5dd0395a7fa7622636327803893f66af519460788c7993f",
    "6cb5971363a8c005814fdccbc7d37b5891e3839080e79735ed62fee5c2524c83",
    "ed0d4333a7c35092cb7b669e2f2354f231c9b323d89bb0434051b58182bee5e3",
];

/// The combined SHA-256 hex digest of [`SHIPPED`] (SHA-256 of the raw digest
/// bytes in order), checked by `library/tests/entries.rs`.
pub const SHIPPED_ALL: &str = "5c11a804df49e7f5b0dbb3173a8df0da8223c5b1b4685468ba3e9403de7cb098";

/// The modules that are built from this repository (`library/programs/`,
/// `scripts/library_modules.sh`), each with its sha256. The others come from
/// felixd's releases.
const MODULES: [(&str, &[u8]); 1] = [(
    "bb583602a61150077a19106541c284b56f3f797bc7fd330067eb836d31017bc3",
    include_bytes!("../modules/order-check.wasm"),
)];

/// The module whose sha256 is `hash`, when NineLives brings it: a client can
/// then put it into a cluster that doesn't have it yet.
#[must_use]
pub fn module(hash: &str) -> Option<&'static [u8]> {
    let found = MODULES.iter().find(|(of, _)| *of == hash);
    found.map(|(_, bytes)| *bytes)
}
