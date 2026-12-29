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
