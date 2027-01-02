//! Prints what following a cluster finds, one line each time it changes. For
//! scripts/mission_control_live.py, which breaks a cluster and reads this. It
//! takes the settings fx does.

use std::collections::BTreeMap;
use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use ninelives_reader::follow::{News, follow};
use ninelives_reader::names::{self, Names, Target};
use ninelives_reader::requests::Answer;
use ninelives_reader::settings;

fn main() {
    let conn = match settings::conn(&|s| std::env::var(s.var()).ok()) {
        Ok(conn) => conn,
        Err(faults) => {
            for (setting, fault) in faults {
                eprintln!("{}: {fault:?}", setting.var());
            }
            std::process::exit(2);
        }
    };
    let mut last = BTreeMap::new();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    let runtime = match runtime {
        Ok(runtime) => runtime,
        Err(why) => {
            eprintln!("{why}");
            std::process::exit(2);
        }
    };
    runtime.block_on(follow(&conn, |news| {
        let (kind, line) = say(news);
        if last.insert(kind, line.clone()).as_ref() == Some(&line) {
            return;
        }
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        let at = now.map_or(0.0, |d| d.as_secs_f64());
        println!("{at:.1} {kind} {line}");
        // A script that reads this has to see it now.
        let _ = std::io::stdout().flush();
    }));
}

/// The news without what changes all the time: how far each stream is.
fn say(news: News) -> (&'static str, String) {
    match news {
        News::Cluster(Ok(look)) => {
            let now = SystemTime::now().duration_since(UNIX_EPOCH);
            let micros = now.map_or(0, |d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX));
            let workloads: Vec<String> = look
                .workloads
                .iter()
                .map(|w| {
                    let holder = match &w.holder {
                        Ok(held) => held.as_ref().map_or("none", |l| l.owner.as_str()),
                        Err(_) => "?",
                    };
                    let state = match &w.found {
                        Ok(at) => at.state.to_string(),
                        Err(why) => format!("unread {why:?}"),
                    };
                    let behind = match &w.found {
                        Ok(at) if at.behind.is_none() => " behind=?",
                        _ => "",
                    };
                    // An input that data is expected on and does not come.
                    let late = match &w.found {
                        Ok(at) if at.expected.iter().any(|e| e.stands(micros).late()) => " no-data",
                        _ => "",
                    };
                    format!("{}@{holder}:{state}{behind}{late}", w.id)
                })
                .collect();
            let nodes = match look.nodes {
                Ok(nodes) => nodes.into_keys().collect::<Vec<_>>().join(","),
                Err(why) => format!("unread {why:?}"),
            };
            (
                "cluster",
                format!("nodes=[{nodes}] {}", workloads.join(" ")),
            )
        }
        News::Cluster(Err(why)) => ("cluster", format!("unread {why:?}")),
        News::Requests(Ok(asked)) => {
            let all: Vec<String> = asked
                .iter()
                .map(|a| {
                    let id = a.what.as_ref().map_or("?", |(id, _)| id.as_str());
                    let answer = match &a.answer {
                        Answer::Refused { reason, .. } => format!("refused({reason})"),
                        answer => format!("{answer:?}"),
                    };
                    format!("{id}:{answer}:{}", a.by.as_deref().unwrap_or("?"))
                })
                .collect();
            ("requests", all.join(" "))
        }
        News::Requests(Err(why)) => ("requests", format!("unread {why:?}")),
        News::Names { own, found } => {
            let line = match found {
                Ok(Names::NotRunning) => "not running".to_owned(),
                Ok(Names::Read(read)) => {
                    let all: Vec<String> = names::seen(&read.tree, own.as_deref())
                        .into_iter()
                        .map(|(path, bound)| format!("{path}={}", target(&bound.entry.target)))
                        .collect();
                    format!("[{}]", all.join(" "))
                }
                Err(why) => format!("unread {why}"),
            };
            ("names", line)
        }
        News::Resources(kind, found) => {
            let line = match found {
                Ok(all) => all.resources.into_keys().collect::<Vec<_>>().join(" "),
                Err(why) => format!("unread {why:?}"),
            };
            (kind.dir, format!("[{line}]"))
        }
        News::Volumes(found) => {
            let line = match found {
                Ok(all) => all.volumes.into_keys().collect::<Vec<_>>().join(" "),
                Err(why) => format!("unread {why:?}"),
            };
            ("vol", format!("[{line}]"))
        }
        News::Networks(found) => {
            let line = match found {
                Ok(all) => all.networks.into_keys().collect::<Vec<_>>().join(" "),
                Err(why) => format!("unread {why:?}"),
            };
            ("net", format!("[{line}]"))
        }
        News::Apps(found) => {
            let line = match found {
                Ok(all) => all.apps.into_keys().collect::<Vec<_>>().join(" "),
                Err(why) => format!("unread {why:?}"),
            };
            ("app", format!("[{line}]"))
        }
        News::Images(found) => {
            let line = match found {
                Ok(all) => all
                    .images
                    .into_iter()
                    .map(|i| i.name)
                    .collect::<Vec<_>>()
                    .join(" "),
                Err(why) => format!("unread {why:?}"),
            };
            ("img", format!("[{line}]"))
        }
        News::Slow => ("cluster", "slow".to_owned()),
        News::Lost(why) => ("cluster", format!("lost {why}")),
    }
}

/// A target as `fx bind` takes it.
fn target(of: &Target) -> String {
    match of {
        Target::Stream { stream } => format!("stream:{stream}"),
        Target::Workload { workload } => format!("workload:{workload}"),
        Target::Cache { cache, key } => format!("cache:{cache}/{key}"),
    }
}
