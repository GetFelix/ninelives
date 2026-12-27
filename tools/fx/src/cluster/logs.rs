//! What NineLives' own services keep in `system` beside the programs' streams
//! and views: `fx cluster init` makes it, since no service may make a stream
//! there (vm-console.md says why).

/// Which stream or cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum What {
    Stream(Kept),
    Cache,
}

/// How long a stream's records are kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kept {
    /// On disk, for good.
    ForGood,
    /// On disk, for this many seconds.
    Seconds(u64),
    /// In one storage machine's memory, for this many seconds.
    InMemory(u64),
}

/// Kept as their documents say: credentials.md, "On the log", and
/// vm-images.md, "The bucket and its links".
pub(crate) const OF_SERVICES: [(&str, What); 8] = [
    ("plg.credentials.says", What::Stream(Kept::Seconds(7 * DAY))),
    ("plg.credentials.out", What::Stream(Kept::ForGood)),
    ("plg.credentials.ask", What::Stream(Kept::Seconds(HOUR))),
    ("plg.credentials.answer", What::Stream(Kept::Seconds(HOUR))),
    ("credentials", What::Cache),
    (
        "plg.vm.images.links.read",
        What::Stream(Kept::Seconds(HOUR)),
    ),
    (
        "plg.vm.images.links.reply",
        What::Stream(Kept::InMemory(60)),
    ),
    // Which rules each VM is held to (vm-rules.md).
    ("plg.vm-rules.held", What::Stream(Kept::Seconds(7 * DAY))),
];

const HOUR: u64 = 3600;
const DAY: u64 = 24 * HOUR;
