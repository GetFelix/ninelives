//! The component around `felixd_core::admission::step`: felixd's workload
//! contract 0.5, as felixd's own `admission` has it, so that a cluster can go
//! from that module to this one and keep its state. wit-bindgen's bindings and
//! exports, and the snapshot layout's link section, are the crate's only
//! `unsafe` (decision 0005).

wit_bindgen::generate!({
    path: "wit/0.5",
    world: "workload",
});

use std::cell::{Cell, RefCell};

use exports::felixd::workload::settings::{self, Setting};
use exports::felixd::workload::state;
use exports::felixd::workload::step::{self, Addressed, Input, InputBody, Output, StepError};
use felixd_core::admission::Owners;

// The layout of its snapshots, which is that of felixd's admission.
// SAFETY: the static only places these bytes in a custom section of the
// module, which nothing executes; felixd reads it as JSON.
#[used]
#[unsafe(link_section = "felixd.snapshot")]
static SNAPSHOT_LAYOUT: [u8; 49] = *br#"{"format":"felixd.admission.owners/1","reads":[]}"#;

/// The most a snapshot chunk holds. The host refuses one over 4 MiB.
const CHUNK: usize = 1 << 20;

thread_local! {
    static OWNERS: RefCell<Owners> = RefCell::new(Owners::default());
    /// The encoded state a snapshot is being taken of, or a restore read.
    static ENCODED: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    /// How many chunks the restore under way reads, and how many it has.
    static RESTORING: Cell<(u32, u32)> = const { Cell::new((0, 0)) };
    /// The principals whose copies of the tenant's rules and revocations on
    /// `sys.intake` admission takes, from the `copiers` setting.
    static COPIERS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    /// Admission's own namespace, from the `namespace` setting.
    static HOME: RefCell<Option<String>> = const { RefCell::new(None) };
    /// Static tenant trust-class rules, from the optional `trust` setting.
    static TRUST: RefCell<crate::TrustPolicy> = RefCell::new(crate::TrustPolicy::default());
}

/// Stops the workload. A trap is how a component refuses what the host hands
/// it in `restore`, which returns nothing; felixd fails the workload and says
/// where.
#[allow(clippy::panic)]
fn trap(why: &str) -> ! {
    panic!("admission: {why}")
}

struct Component;

impl step::Guest for Component {
    fn step(input: Input) -> Result<Vec<Output>, StepError> {
        let InputBody::Record(record) = input.body else {
            return Err(StepError::Poison(
                "admission takes no effect responses".to_owned(),
            ));
        };
        // The publisher is what the broker authenticated. Nothing inside the
        // payload says who asked.
        let decisions = COPIERS.with_borrow(|copiers| {
            HOME.with_borrow(|home| {
                TRUST.with_borrow(|trust| {
                    OWNERS.with_borrow_mut(|owners| {
                        crate::step_with(
                            owners,
                            input.offset,
                            input.timestamp_micros,
                            record.publisher.as_deref(),
                            &record.payload,
                            copiers,
                            home.as_deref(),
                            trust,
                        )
                    })
                })
            })
        });
        let written = decisions.into_iter().map(|decision| {
            Output::Record(Addressed {
                name: "out".to_owned(),
                key: (!decision.id.is_empty()).then(|| decision.id.clone().into_bytes()),
                payload: decision.encode(),
            })
        });
        Ok(written.collect())
    }
}

impl settings::Guest for Component {
    /// `copiers`: the principals, separated by commas, whose copies of the
    /// tenant's rules and revocations admission takes. Without it, none:
    /// every typed request is refused as holding no grant.
    /// `namespace`: admission's own, which `felixd init` sets, so that a
    /// request naming it is known as one for here before any copy of the
    /// tenant's rules arrives.
    /// `trust`: optional JSON object mapping each subject (`everyone`,
    /// `ns.<namespace>`, or an exact principal) to one or more exclusive
    /// isolation labels (`tenant=*`, `trust=*`, `dedicated=*`).
    fn configure(settings: Vec<Setting>) -> Result<(), String> {
        let mut copiers = Vec::new();
        let mut home = None;
        let mut trust = crate::TrustPolicy::default();
        for setting in settings {
            match setting.name.as_str() {
                "copiers" => {
                    let named = setting.value.split(',').map(str::trim);
                    copiers = named.filter(|p| !p.is_empty()).map(str::to_owned).collect();
                }
                "namespace" => home = Some(setting.value.trim().to_owned()),
                "trust" => {
                    trust = crate::TrustPolicy::parse_setting(&setting.value)
                        .map_err(|why| format!("invalid trust setting: {why}"))?;
                }
                other => return Err(format!("admission takes no setting {other:?}")),
            }
        }
        COPIERS.set(copiers);
        HOME.set(home.filter(|h| !h.is_empty()));
        TRUST.set(trust);
        Ok(())
    }
}

impl state::Guest for Component {
    fn snapshot() -> u32 {
        let encoded = OWNERS.with_borrow(Owners::encode);
        let chunks = encoded.len().div_ceil(CHUNK).max(1);
        ENCODED.set(encoded);
        u32::try_from(chunks).unwrap_or_else(|_| trap("the state doesn't fit in chunks"))
    }

    fn snapshot_chunk(index: u32) -> Vec<u8> {
        ENCODED.with_borrow(|encoded| {
            let index = usize::try_from(index).unwrap_or(usize::MAX);
            encoded
                .chunks(CHUNK)
                .nth(index)
                .unwrap_or_default()
                .to_vec()
        })
    }

    fn restore(chunks: u32) {
        ENCODED.set(Vec::new());
        RESTORING.set((chunks, 0));
        if chunks == 0 {
            OWNERS.set(Owners::default());
        }
    }

    fn restore_chunk(index: u32, chunk: Vec<u8>) {
        let (chunks, had) = RESTORING.get();
        if index != had {
            trap("the chunks of a snapshot come in order");
        }
        let had = had.saturating_add(1);
        RESTORING.set((chunks, had));
        ENCODED.with_borrow_mut(|encoded| encoded.extend_from_slice(&chunk));
        if had < chunks {
            return;
        }
        match Owners::decode(&ENCODED.take()) {
            Ok(owners) => OWNERS.set(owners),
            Err(error) => trap(&format!("the snapshot doesn't read: {error}")),
        }
    }

    fn inspect() -> String {
        OWNERS.with_borrow(|owners| String::from_utf8_lossy(&owners.encode()).into_owned())
    }
}

export!(Component);
