//! The entries that NineLives itself brings: those in `library/entries/`, as
//! they were when this was built. A release of NineLives is signed, so these
//! need no index. `library/tests/entries.rs` holds that none is left out.

/// Each manifest, in the order of the entries' names.
pub const SHIPPED: [&str; 19] = [
    include_str!("../entries/getfelix/caddy.toml"),
    include_str!("../entries/getfelix/calibrate-scale.toml"),
    include_str!("../entries/getfelix/check-records.toml"),
    include_str!("../entries/getfelix/counter-totalizer.toml"),
    include_str!("../entries/getfelix/excursion-budget.toml"),
    include_str!("../entries/getfelix/filter-and-route.toml"),
    include_str!("../entries/getfelix/forgejo.toml"),
    include_str!("../entries/getfelix/join-streams.toml"),
    include_str!("../entries/getfelix/latest-value.toml"),
    include_str!("../entries/getfelix/machine-state.toml"),
    include_str!("../entries/getfelix/mask-fields.toml"),
    include_str!("../entries/getfelix/only-changes.toml"),
    include_str!("../entries/getfelix/openbao.toml"),
    include_str!("../entries/getfelix/order-check.toml"),
    include_str!("../entries/getfelix/postgres.toml"),
    include_str!("../entries/getfelix/remove-duplicates.toml"),
    include_str!("../entries/getfelix/rolling-summary.toml"),
    include_str!("../entries/getfelix/sensor-correlate.toml"),
    include_str!("../entries/getfelix/threshold-alert.toml"),
];

/// The SHA-256 hex digest of each manifest in [`SHIPPED`], in the same order,
/// so the `library` workload does not hash all shipped manifests on every step.
/// `library/tests/entries.rs` checks every hash against [`SHIPPED`].
pub const SHIPPED_HASHES: [&str; 19] = [
    "00be2ea32a6eeb0f3726c38890d4e29c943c4647f0498476fd6f22b26caeb5d5",
    "d5d96cd89de94aed91c6a0014ada4485d20cae21d490c22f03c0f577836f73a1",
    "f0b31f0ce77abb50bc969500ea129088d57d42f932e71547140f3540c4f7df45",
    "d3b770f9a6fe6379824a16592aeae8b55672cf01a1918491ab3a52a997c503bd",
    "9d2164e157c756fae0691ffee7e1762b9bea4108c48feb8eb20dacd419c5aa92",
    "b37f6567606410400d24dc0fa46b0f720fb03c911988f8e69b806ef179913226",
    "d12048807b99e2a84faefc7f001fe7a1f3e17337759a7f444ff04e52112d1f40",
    "b9ccad4e1d72bb53b65ee624b6ae058b8e7a90e0148934828b1ef6896ac246d9",
    "4cd8fc6fd94331a6ff0473e88a4c0c7986a521080147ebbd5b3d24923da0e212",
    "243eae5948f1a588546e6e4e12611b0b86faa138dd8d2a1ac638bfbda30f5e4c",
    "41dbf41147752ab97d9a39d211bbab099fbf9eb8aeaf13870e43d48eaf3256e2",
    "37bf17a3d5cf329486ca6717d8a95a6e2342fb918bf4f56aa2fb05a29dbda202",
    "57b61636fdf6928ad7c253d8f854219a60ffaec06b60136e7db9e6e4b6ef7f1c",
    "8dbf89c540f5a9cba03eac96588313ffb4fa77dc49408005c65fdbc43249627a",
    "fb869231ee65606fe0ea7b3eb11d576814c439d73640cf4fe7c519e8ff406172",
    "c6732a9bd5ba1f1fa5dd0395a7fa7622636327803893f66af519460788c7993f",
    "6cb5971363a8c005814fdccbc7d37b5891e3839080e79735ed62fee5c2524c83",
    "9eda54d6729d4999b1aaaec2ea91c4c54c9243180919af11196176bd29970742",
    "ed0d4333a7c35092cb7b669e2f2354f231c9b323d89bb0434051b58182bee5e3",
];

/// The combined SHA-256 hex digest of [`SHIPPED`] (SHA-256 of the raw digest
/// bytes in order), checked by `library/tests/entries.rs`.
pub const SHIPPED_ALL: &str = "48115b06a74ab1a6049fee8e79e23b21f0843afed9135d36011648298be259b4";

/// The modules that are built from this repository (`library/programs/`,
/// `scripts/library_modules.sh`), each with its sha256. The others come from
/// felixd's releases.
pub const MODULES: [(&str, &[u8]); 6] = [
    (
        "f4fb1386560f1b69410eb8cd5cc07dedbfb1ec14bdb69005fe79ca08af7d3cb1",
        include_bytes!("../modules/calibrate-scale.wasm"),
    ),
    (
        "8a30f64e414fa8124c7c10ce8964c2502d90e541fb69d0d22afc1efd86a61e6f",
        include_bytes!("../modules/counter-totalizer.wasm"),
    ),
    (
        "01f13a6cb5bbd30f6106d46366348a9489f5876ef5776fe44e79b3fd642ec290",
        include_bytes!("../modules/excursion-budget.wasm"),
    ),
    (
        "2dd3bfd4793bf3aa05f4e68ee9ae2e3ec05a1bccc4ffd4a0b03cf53b8c8900be",
        include_bytes!("../modules/machine-state.wasm"),
    ),
    (
        "bb583602a61150077a19106541c284b56f3f797bc7fd330067eb836d31017bc3",
        include_bytes!("../modules/order-check.wasm"),
    ),
    (
        "16e0e2ce0572c22f0de580d776d64333a126a2866acb1fc227f34fe2eba52cc6",
        include_bytes!("../modules/sensor-correlate.wasm"),
    ),
];

/// The module whose sha256 is `hash`, when NineLives brings it: a client can
/// then put it into a cluster that doesn't have it yet.
#[must_use]
pub fn module(hash: &str) -> Option<&'static [u8]> {
    let found = MODULES.iter().find(|(of, _)| *of == hash);
    found.map(|(_, bytes)| *bytes)
}

include!(concat!(env!("OUT_DIR"), "/shipped_entries.rs"));

/// Returns the pre-parsed [`Entry`](crate::entry::Entry) and precomputed
/// SHA-256 hex digest if `text` is one of [`SHIPPED`], avoiding runtime TOML
/// parsing inside the Wasm `library` workload.
pub(crate) fn prebuilt_for(text: &str) -> Option<(crate::entry::Entry, &'static str)> {
    let idx = SHIPPED
        .iter()
        .position(|shipped| std::ptr::eq(*shipped, text) || *shipped == text)?;
    let entry = prebuilt(idx)?;
    let hash = *SHIPPED_HASHES.get(idx)?;
    Some((entry, hash))
}
