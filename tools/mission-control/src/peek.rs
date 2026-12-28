//! The newest record under each name a program writes, read once when a page
//! needs it: what a reader of its output would be given.

use dioxus::prelude::*;

use crate::connect;

/// What was found.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum Peek {
    /// The newest of each name, the newest first. None when it has written
    /// nothing, or nothing lately.
    Found(Vec<Written>),
    #[cfg_attr(not(all(feature = "desktop", unix)), allow(dead_code))]
    Failed(String),
}

/// One output record.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub(crate) struct Written {
    /// The name it was written under.
    pub(crate) name: String,
    /// As `fx why` takes it. Nothing for one from the library's example.
    pub(crate) at: String,
    pub(crate) time: String,
    /// The start of it, as text.
    pub(crate) record: String,
    /// There is more of it than this.
    pub(crate) cut: bool,
}

/// The newest records of the program `of` names, read again when that changes.
/// Nothing while they are being read.
pub(crate) fn use_peek(of: Option<String>) -> Option<Peek> {
    let on = use_context::<connect::First>().cluster;
    let found = use_resource(use_reactive((&of,), move |(of,)| {
        let on = on.peek().clone();
        async move {
            let id = of?;
            let peek = match on {
                Some(on) => peek(on, id.clone()).await,
                None => Peek::Found(sample(&id)),
            };
            Some((id, peek))
        }
    }));
    let found = found.read();
    // Until the next answer comes this holds the one before.
    let (id, peek) = found.as_ref()?.as_ref()?;
    (Some(id) == of.as_ref()).then(|| peek.clone())
}

#[cfg(all(feature = "desktop", unix))]
use crate::peeking::peek;

/// Never called: only the desktop build has a cluster.
#[cfg(not(all(feature = "desktop", unix)))]
async fn peek(_: connect::Form, _: String) -> Peek {
    Peek::Found(Vec::new())
}

/// The sample's.
pub(crate) fn sample(id: &str) -> Vec<Written> {
    let one = |name: &str, at: u64, time: &str, record: &str| Written {
        name: name.to_string(),
        at: format!("/proc/{id}@{at}"),
        time: time.to_string(),
        record: record.to_string(),
        cut: false,
    };
    match id {
        "temp-stats" => vec![one(
            "out",
            20_511,
            "14:04:58",
            r#"{"zone":"line-4/zone-2","mean_c":74.1,"window_s":60}"#,
        )],
        "temp-alerts" => vec![one(
            "out",
            9_412,
            "14:04:58",
            r#"{"zone":"line-4/zone-2","temp_c":74.1,"over_limit_s":184,"level":"warn","vision_check":"ok"}"#,
        )],
        "orders-fold" => vec![one(
            "summary",
            18_200,
            "14:04:41",
            r#"{"key":"web","from":"2026-12-22T14:00:00Z","to":"2026-12-22T14:05:00Z","count":42,"mean":61.4,"min":3.5,"max":420}"#,
        )],
        "billing-fold" => vec![one(
            "latest",
            3_311,
            "14:04:41",
            r#"{"key":"web","count":42,"mean":61.4}"#,
        )],
        // Two names, so there is something to pick.
        "ingest-sensors" => vec![
            one(
                "readings",
                771_040,
                "14:04:59",
                r#"{"sensor":"line-4/zone-2/t1","temp_c":73.9}"#,
            ),
            one(
                "errors",
                770_318,
                "14:01:12",
                r#"{"sensor":"line-2/zone-1/t3","error":"no answer"}"#,
            ),
        ],
        _ => Vec::new(),
    }
}
