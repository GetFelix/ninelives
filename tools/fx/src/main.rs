//! `fx`: asks a NineLives cluster's log why a record exists, what a
//! workload held after an input, what another module would have decided and
//! what a path in the name service's tree names and holds, says what of a
//! Proxmox backup would come over, asks its admission to run a module and its name service to bind a name, and reads
//! the issuer's registry as an operator.
//!
//! A client run by a person on their own computer, with their own
//! credentials (decision 0011). The design is docs/components/fx.md.

#![deny(unsafe_code)]

mod alert;
mod app;
mod approvals;
mod at;
mod backup;
mod bind;
mod cat;
mod cluster;
mod computed;
mod config;
mod controlplane;
mod credential;
mod drain;
mod expect;
mod grants;
mod ha;
mod image;
mod import;
mod instance;
mod intake;
mod issuer;
mod library;
mod ls;
mod machine;
mod people;
mod quota;
mod render;
mod replace;
mod run;
mod stop;
mod storage;
mod stream;
mod tokens;
mod try_update;
mod typed;
mod undo;
mod vm;
mod web;
mod whatif;

use std::io::Write;
use std::process::ExitCode;

use config::Command;
use ninelives_reader::{conn, felix, formats, names, path, walk};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let env = |var: &str| std::env::var(var).ok();
    let command = match config::parse(&args, &env) {
        Ok(command) => command,
        Err(error) => return fail(&error),
    };
    run(command)
}

/// Does what `command` asks.
fn run(command: Command) -> ExitCode {
    match command {
        Command::Help => out(config::USAGE, ExitCode::SUCCESS),
        Command::Version => out(
            &format!(
                "fx {} (felixd {} record formats; fx at replays as felixd {})\n",
                env!("CARGO_PKG_VERSION"),
                formats::releases(),
                at::LINKED
            ),
            ExitCode::SUCCESS,
        ),
        Command::Import(ask) => vm_import(&ask),
        Command::Issuer {
            ask,
            json,
            yes,
            conn,
            control_plane,
        } => {
            // What the new node may do that no other may, written before its
            // token: a grant with no token is no use to anyone, a token with
            // no grant joins a machine whose broker cannot manage its node,
            // or whose drivers cannot claim it.
            let node_grants = match &ask {
                issuer::Ask::MakeToken { role, node, .. } => {
                    let tenant = control_plane.as_deref().map(|c| c.tenant.as_str());
                    match controlplane::NodeGrant::for_token(*role, &conn.name, tenant, node) {
                        Ok(grants) => grants,
                        Err(error) => return fail(&error),
                    }
                }
                _ => Vec::new(),
            };
            if ask.writes() && !yes {
                let mut text = issuer::preview(&ask, &conn);
                if !node_grants.is_empty() {
                    text.push_str(&controlplane::preview_grant(
                        &node_grants,
                        control_plane.as_deref(),
                    ));
                }
                if let issuer::Ask::RemoveOperator(name) = &ask {
                    text.push_str(&cluster::preview_revoke(
                        &conn.name,
                        name,
                        control_plane.as_deref(),
                    ));
                }
                return out(&text, ExitCode::SUCCESS);
            }
            if let issuer::Ask::RemoveOperator(name) = &ask {
                return remove_operator(&conn, name, control_plane.as_deref(), json);
            }
            let mut link = match issuer::Tls::new(&conn) {
                Ok(link) => link,
                Err(error) => return fail(&error),
            };
            let mut granted = false;
            if !node_grants.is_empty() {
                let Some(cp) = control_plane.as_deref() else {
                    return fail(
                        "a token needs its node's grant at the control plane: give \
                         --control-plane and its settings; no token was made",
                    );
                };
                let mut grants = match controlplane::Https::new(cp) {
                    Ok(grants) => grants,
                    Err(error) => return fail(&error),
                };
                for node_grant in &node_grants {
                    if let Err(error) = controlplane::grant(&mut grants, node_grant) {
                        return fail(&format!("{error}; no token was made"));
                    }
                }
                granted = true;
            }
            match issuer::run(&mut link, &ask) {
                Ok(got) => {
                    let text = if json {
                        let mut j = issuer::json_of(&ask, &got);
                        if granted {
                            j = controlplane::with_grant_json(&j);
                        }
                        j.push('\n');
                        j
                    } else {
                        let mut t = String::new();
                        if granted {
                            t.push_str(&controlplane::grant_text(&node_grants));
                        }
                        t.push_str(&issuer::text(&ask, &got));
                        t
                    };
                    out(&text, ExitCode::SUCCESS)
                }
                Err(issuer::Fail::Answered(outcome)) => {
                    stopped("issuer", &issuer::answered(&ask, outcome), json)
                }
                Err(issuer::Fail::Error(error)) => fail(&error),
            }
        }
        Command::Cluster(c) => cluster_command(&c),
        Command::Grant(g) => grant_command(&g),
        Command::Stream(s) => stream_command(&s),
        Command::Why { record, json, conn } => {
            let (bare, offset) = record
                .split_once('@')
                .map_or((record.as_str(), None), |(p, o)| (p, Some(o)));
            if let Some(Ok(computed::Asked::App(app))) = computed::asked(bare)
                && let Some(target) = app_program(&conn, &app, json)
            {
                return match target {
                    Ok(target) => {
                        let record =
                            offset.map_or_else(|| target.clone(), |o| format!("{target}@{o}"));
                        run(Command::Why { record, json, conn })
                    }
                    Err(code) => code,
                };
            }
            if let Some(asked) = record.split_once('@').and_then(|(p, _)| computed::asked(p)) {
                let top = asked.map_or_else(|_| String::new(), |p| p.top().to_owned());
                return fail(&format!(
                    "fx why: a computed path names what is there now, so it takes no @<offset>; \
                     give fx why /{top}/<name>, or the record's own path, such as \
                     /proc/<id>@<offset>"
                ));
            }
            if let Some(asked) = computed::asked(&record) {
                return computed_why(asked, json, &conn);
            }
            let start = match path::parse_at(&record) {
                Ok(at) => at,
                Err(error) => return fail(&error.to_string()),
            };
            if let Err(error) = conn::check_files(&conn) {
                return fail(&error);
            }
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => return fail(&format!("start: {error}")),
            };
            runtime.block_on(async {
                let felix = match felix::Felix::connect(&conn).await {
                    Ok(felix) => felix,
                    Err(error) => return fail(&format!("{error:#}")),
                };
                let walk = walk::why(&felix, start, walk::Limits::default()).await;
                let text = if json {
                    let mut j = render::json(&walk);
                    j.push('\n');
                    j
                } else {
                    render::text(&walk)
                };
                let code = if walk.end.complete() {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(1)
                };
                out(&text, code)
            })
        }
        Command::Ls { path, json, conn } => {
            if let Some(Ok(computed::Asked::App(app))) = computed::asked(&path)
                && let Some(target) = app_program(&conn, &app, json)
            {
                return match target {
                    Ok(path) => run(Command::Ls { path, json, conn }),
                    Err(code) => code,
                };
            }
            if let Some(asked) = computed::asked(&path) {
                return computed_ls(asked, json, &conn);
            }
            let ask = match ls::parse(&path) {
                Ok(ask) => ask,
                Err(error) => return fail(&error),
            };
            // fx's own paths and the computed ones are answered before
            // connecting: they work with no name service, or no cluster.
            if let Some(answer) = ls::unread(&ask) {
                return listed(answer, json);
            }
            if let Err(error) = conn::check_files(&conn) {
                return fail(&error);
            }
            let principal = match std::fs::read_to_string(&conn.token_file) {
                Ok(token) => names::principal(&token),
                Err(error) => {
                    return fail(&format!("{}: {error}", conn.token_file.display()));
                }
            };
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => return fail(&format!("start: {error}")),
            };
            runtime.block_on(async {
                let felix = match felix::Felix::connect(&conn).await {
                    Ok(felix) => felix,
                    Err(error) => return fail(&format!("{error:#}")),
                };
                let viewer = ls::Viewer::of(principal);
                listed(ls::ls(&felix, viewer, &ask).await, json)
            })
        }
        Command::Cat {
            path,
            last,
            json,
            conn,
        } => {
            if let Some(Ok(computed::Asked::App(app))) = computed::asked(&path)
                && let Some(target) = app_program(&conn, &app, json)
            {
                return match target {
                    Ok(path) => run(Command::Cat {
                        path,
                        last,
                        json,
                        conn,
                    }),
                    Err(code) => code,
                };
            }
            if let Some(asked) = computed::asked(&path) {
                return computed_cat(asked, last, json, &conn);
            }
            // Checked before connecting, so a path that names no one thing
            // costs nothing.
            if let Err(error) = cat::check(&path) {
                return fail(&format!("fx cat: {error}"));
            }
            if let Err(error) = conn::check_files(&conn) {
                return fail(&error);
            }
            let principal = match std::fs::read_to_string(&conn.token_file) {
                Ok(token) => names::principal(&token),
                Err(error) => {
                    return fail(&format!("{}: {error}", conn.token_file.display()));
                }
            };
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => return fail(&format!("start: {error}")),
            };
            runtime.block_on(async {
                let felix = match felix::Felix::connect(&conn).await {
                    Ok(felix) => felix,
                    Err(error) => return fail(&format!("{error:#}")),
                };
                match cat::cat(&felix, ls::Viewer::of(principal), &path, last).await {
                    Ok(catted) => {
                        let text = if json {
                            let mut j = cat::json(&catted);
                            j.push('\n');
                            j
                        } else {
                            cat::text(&catted)
                        };
                        out(&text, ExitCode::SUCCESS)
                    }
                    Err(why) => stopped("cat", &why, json),
                }
            })
        }
        Command::Bind {
            path,
            target,
            root,
            wait,
            json,
            conn,
        } => {
            let command = if target.is_some() { "bind" } else { "unbind" };
            // What the name service rejects from anyone is refused before
            // connecting, so nothing is written for it.
            let request = match bind::request(&path, target.as_deref(), root) {
                Ok(request) => request,
                Err(error) => return fail(&format!("fx {command}: {error}")),
            };
            if let Err(error) = conn::check_files(&conn) {
                return fail(&error);
            }
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => return fail(&format!("start: {error}")),
            };
            runtime.block_on(async {
                let client = match felix::client(&conn).await {
                    Ok(client) => client,
                    Err(error) => return fail(&format!("{error:#}")),
                };
                let felix = felix::Felix::over(client.clone(), &conn);
                let submitter = intake::Submitter::over(client, &conn);
                let ask = bind::Ask { request, wait };
                match bind::send(&felix, &submitter, &ask).await {
                    Ok(sent) => {
                        let text = if json {
                            let mut j = bind::json(&sent);
                            j.push('\n');
                            j
                        } else {
                            bind::text(&sent)
                        };
                        let code = match sent.settled {
                            bind::Settled::Accepted => ExitCode::SUCCESS,
                            bind::Settled::Rejected { .. } => ExitCode::from(1),
                        };
                        out(&text, code)
                    }
                    Err(bind::Stopped::Unasked(error)) => fail(&format!("fx {command}: {error:#}")),
                    Err(bind::Stopped::NotRunning(why)) => {
                        request_stopped(command, &format!("{why:#}"), None, json)
                    }
                    Err(bind::Stopped::MayHaveAsked { asked_at, why }) => {
                        request_stopped(command, &format!("{why:#}"), Some(asked_at), json)
                    }
                    Err(bind::Stopped::Unsettled { request, why }) => {
                        request_stopped(command, &format!("{why:#}"), Some(request), json)
                    }
                }
            })
        }
        Command::At {
            position,
            path,
            from_start,
            max_inputs,
            json,
            conn,
        } => {
            let target = match at::parse_position(&position) {
                Ok(target) => target,
                Err(error) => return fail(&error.to_string()),
            };
            if let Some(Ok(computed::Asked::App(app))) = computed::asked(&path)
                && let Some(program) = app_program(&conn, &app, json)
            {
                return match program {
                    Ok(path) => run(Command::At {
                        position,
                        path,
                        from_start,
                        max_inputs,
                        json,
                        conn,
                    }),
                    Err(code) => code,
                };
            }
            if let Some(asked) = computed::asked(&path) {
                return computed_at(asked, target, json, &conn);
            }
            let id = match at::parse_workload(&path) {
                Ok(id) => id,
                Err(error) => return fail(&error.to_string()),
            };
            if let Err(error) = conn::check_files(&conn) {
                return fail(&error);
            }
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => return fail(&format!("start: {error}")),
            };
            runtime.block_on(async {
                let felix = match felix::Felix::connect(&conn).await {
                    Ok(felix) => felix,
                    Err(error) => return fail(&format!("{error:#}")),
                };
                let options = at::Options {
                    target,
                    from_start,
                    max_inputs,
                };
                match at::at(&felix, &id, options).await {
                    Ok(replayed) => {
                        let text = if json {
                            let mut j = render::at_json(&replayed);
                            j.push('\n');
                            j
                        } else {
                            render::at_text(&replayed)
                        };
                        out(&text, ExitCode::SUCCESS)
                    }
                    Err(error) => stopped("at", &format!("{error:#}"), json),
                }
            })
        }
        Command::WhatIf {
            module,
            set,
            output,
            path,
            from,
            to,
            calls,
            max_inputs,
            json,
            conn,
        } => {
            let position = |given: Option<String>| match given {
                None => Ok(None),
                Some(text) => at::parse_position(&text).map(Some),
            };
            let from = match position(from) {
                Ok(from) => from.unwrap_or(at::Target::Offset(0)),
                Err(error) => return fail(&format!("--from: {error}")),
            };
            let to = match position(to) {
                Ok(to) => to,
                Err(error) => return fail(&format!("--to: {error}")),
            };
            let id = match at::parse_workload(&path) {
                Ok(id) => id,
                Err(error) => return fail(&error.to_string()),
            };
            // A file is read before connecting, so a wrong path costs nothing.
            let file = match module.as_deref().filter(|given| !whatif::is_hash(given)) {
                None => None,
                Some(path) => match whatif::read_file(path) {
                    Ok(file) => Some(file),
                    Err(error) => return fail(&format!("{error:#}")),
                },
            };
            if let Err(error) = conn::check_files(&conn) {
                return fail(&error);
            }
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => return fail(&format!("start: {error}")),
            };
            runtime.block_on(async {
                let felix = match felix::Felix::connect(&conn).await {
                    Ok(felix) => felix,
                    Err(error) => return fail(&format!("{error:#}")),
                };
                let candidate = match file {
                    Some(file) => file,
                    None => match whatif::candidate(&felix, &id, module.as_deref()).await {
                        Ok(candidate) => candidate,
                        Err(error) => return stopped("what-if", &format!("{error:#}"), json),
                    },
                };
                let options = whatif::Options {
                    from,
                    to,
                    max_inputs,
                    calls,
                };
                let candidate = whatif::Candidate { set, ..candidate };
                match whatif::what_if(&felix, &id, candidate, options).await {
                    Ok(mut compared) => {
                        if let Some(output) = &output {
                            whatif::only(&mut compared, output);
                        }
                        let module = module.as_deref().unwrap_or("its own");
                        let text = if json {
                            let mut j = render::whatif_json(&compared, module);
                            j.push('\n');
                            j
                        } else {
                            render::whatif_text(&compared, module)
                        };
                        out(&text, ExitCode::SUCCESS)
                    }
                    Err(error) => stopped("what-if", &format!("{error:#}"), json),
                }
            })
        }
        Command::Replace(ask) => {
            if let Some(with) = &ask.run {
                let mut link = match issuer::Tls::new(&with.conn) {
                    Ok(link) => link,
                    Err(error) => return fail(&error),
                };
                let mut wait = |delay: std::time::Duration| {
                    let _ = writeln!(
                        std::io::stderr().lock(),
                        "fx: step 3, waiting {} s for assertions issued before the revocation to expire",
                        delay.as_secs()
                    );
                    std::thread::sleep(delay);
                };
                let mut cp = match with.control_plane.as_ref().map(controlplane::Https::new) {
                    Some(Ok(cp)) => Some(cp),
                    Some(Err(error)) => return fail(&error),
                    None => None,
                };
                let control_plane =
                    cp.as_mut()
                        .map(|cp| -> (&str, &mut dyn controlplane::ControlPlane) {
                            (with.conn.name.as_str(), cp)
                        });
                let report = replace::run::run_with_hook(
                    &ask,
                    with.cut_off,
                    &mut link,
                    control_plane,
                    &mut wait,
                    None,
                );
                let text = if ask.json {
                    replace::run::json(&ask, &report)
                } else {
                    replace::run::text(&ask, &report)
                };
                return out(&text, ExitCode::from(report.exit));
            }
            let steps = replace::plan(&ask);
            let text = if ask.json {
                replace::json(&ask, &steps)
            } else {
                replace::text(&ask, &steps)
            };
            out(&text, ExitCode::SUCCESS)
        }
        Command::NodeDrain(drain) => node_drain(&drain),
        Command::Library(ask) => match ask {
            library::Ask::List { json, conn } => {
                let shelf = match conn {
                    None => library::shipped(None),
                    Some(conn) => match in_library(&conn, async |c| library::list(c).await) {
                        Ok(shelf) => shelf,
                        Err(why) => library::shipped(Some(why)),
                    },
                };
                let text = match json {
                    true => library::list_json(&shelf) + "\n",
                    false => library::list_text(&shelf),
                };
                out(&text, ExitCode::SUCCESS)
            }
            library::Ask::Show { id, json, conn } => {
                let kept = match conn {
                    None => library::find(&id, None),
                    Some(conn) => in_library(&conn, async |c| library::entry(c, &id, false).await)
                        .unwrap_or_else(|why| library::find(&id, Some(why))),
                };
                match kept {
                    Ok(kept) => {
                        let text = match json {
                            true => library::show_json(&kept) + "\n",
                            false => library::show_text(&kept),
                        };
                        out(&text, ExitCode::SUCCESS)
                    }
                    Err(why) => fail(&why),
                }
            }
            library::Ask::Start(ask) => library_start(&ask),
        },
        Command::Typed(given) => typed_request(&given),
        Command::Image(given) => image_library(&given),
        Command::VmDescribe(ask) => vm_describe(&ask),
        Command::VmFirewallList(ask) => vm_firewall_list(&ask),
        Command::VmHa(ask) => vm_ha(&ask),
        Command::App(given) => app_command(&given),
        Command::Web(given) => web_command(&given),
        Command::Credential(given) => credential_command(&given),
        Command::RecoveryKey(given) => recovery_key(&given),
        Command::QuotaList(ask) => quota_list(&ask),
        Command::AlertList(ask) => alert_list(&ask),
        Command::Expect(ask) => expect_command(&ask),
        Command::VolumeSnapshots(ask) => volume_snapshots(&ask),
        Command::BackupList(list) => backup_list(&list),
        Command::BackupRestore(ask) => backup_restore(&ask),
        Command::StorageList(ask) => storage_list(&ask),
        Command::MachineLabels(ask) => machine_labels(&ask),
        Command::Undo(given) => undo_command(&given),
        Command::Waiting(ask) => {
            if let Err(error) = conn::check_files(&ask.conn) {
                return fail(&error);
            }
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => return fail(&format!("start: {error}")),
            };
            runtime.block_on(async {
                let felix = match felix::Felix::connect(&ask.conn).await {
                    Ok(felix) => felix,
                    Err(error) => return fail(&format!("{error:#}")),
                };
                match ninelives_reader::approvals::waiting(&felix, ask.app.as_deref()).await {
                    Ok(list) => {
                        let text = if ask.json {
                            let mut j = approvals::waiting_json(&list);
                            j.push('\n');
                            j
                        } else {
                            approvals::waiting_text(&list)
                        };
                        out(&text, ExitCode::SUCCESS)
                    }
                    Err(error) => {
                        let why = format!("{:#}", ninelives_reader::error::said(error));
                        stopped("waiting", &why, ask.json)
                    }
                }
            })
        }
        Command::Say(ask) => {
            if let Err(error) = conn::check_files(&ask.conn) {
                return fail(&error);
            }
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => return fail(&format!("start: {error}")),
            };
            runtime.block_on(async {
                let client = match felix::client(&ask.conn).await {
                    Ok(client) => client,
                    Err(error) => return fail(&format!("{error:#}")),
                };
                let felix = felix::Felix::over(client.clone(), &ask.conn);
                let submitter = intake::Submitter::over(client, &ask.conn);
                match approvals::send_say(&felix, &submitter, &ask).await {
                    Ok(ans) => {
                        let text = if ask.json {
                            let mut j = approvals::say_json(&ans);
                            j.push('\n');
                            j
                        } else {
                            approvals::say_text(&ans)
                        };
                        let code = match ans.outcome {
                            approvals::SayOutcome::Accepted { .. } => ExitCode::SUCCESS,
                            approvals::SayOutcome::Refused { .. } => ExitCode::from(1),
                        };
                        out(&text, code)
                    }
                    Err(approvals::Stopped::Unasked(error)) => fail(&format!("fx say: {error:#}")),
                    Err(approvals::Stopped::MayHaveAsked { asked_at, why }) => {
                        request_stopped("say", &format!("{why:#}"), Some(asked_at), ask.json)
                    }
                    Err(approvals::Stopped::Unsettled { request, why }) => {
                        request_stopped("say", &format!("{why:#}"), Some(request), ask.json)
                    }
                }
            })
        }
        Command::Try(ask) => {
            if let Err(error) = conn::check_files(&ask.conn) {
                return fail(&error);
            }
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => return fail(&format!("start: {error}")),
            };
            runtime.block_on(async {
                let felix = match felix::Felix::connect(&ask.conn).await {
                    Ok(felix) => felix,
                    Err(error) => return fail(&format!("{error:#}")),
                };
                let control = felix.beside(ninelives_reader::apps::NAMESPACE);
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX))
                    .unwrap_or(0);
                match try_update::run_try(&control, &felix, &ask, now).await {
                    Ok(report) => {
                        let text = if ask.json {
                            let mut j = try_update::try_json(&report);
                            j.push('\n');
                            j
                        } else {
                            try_update::try_text(&report)
                        };
                        out(&text, ExitCode::SUCCESS)
                    }
                    Err(error) => stopped("try", &format!("{error:#}"), ask.json),
                }
            })
        }
        Command::Run {
            module,
            path,
            inputs,
            settings,
            copies,
            wait,
            json,
            conn,
        } => {
            let id = match at::parse_workload(&path) {
                Ok(id) => id,
                Err(error) => return fail(&format!("--as: {error}")),
            };
            let mut streams = Vec::new();
            for input in &inputs {
                match run::input_stream(input) {
                    Ok(stream) => streams.push(stream),
                    Err(why) => return fail(&format!("--in {input}: {why}")),
                }
            }
            // Read, compiled and run on its settings before connecting, so
            // nothing is written for a module felixd would refuse.
            let (file, reads) = match run::read_configured(&module, &settings) {
                Ok(read) => read,
                Err(error) => return fail(&format!("{error:#}")),
            };
            if let Err(error) = conn::check_files(&conn) {
                return fail(&error);
            }
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => return fail(&format!("start: {error}")),
            };
            runtime.block_on(async {
                let (felix, intake) = match ninelives_start::connect(&conn).await {
                    Ok(connected) => connected,
                    Err(error) => return fail(&format!("{error:#}")),
                };
                let mut ask = run::Ask::new(id, streams, settings, reads, wait);
                ask.copies = copies;
                match run::run(&felix, &intake, &ask, &file).await {
                    Ok(submitted) => {
                        let text = if json {
                            let mut j = render::run_json(&submitted);
                            j.push('\n');
                            j
                        } else {
                            render::run_text(&submitted)
                        };
                        let code = match submitted.settled {
                            run::Settled::Accepted { .. } => ExitCode::SUCCESS,
                            run::Settled::Rejected { .. } => ExitCode::from(1),
                        };
                        out(&text, code)
                    }
                    Err(run::Stopped::Unasked(error)) => fail(&format!("fx run: {error:#}")),
                    Err(run::Stopped::NoAdmission(why)) => {
                        request_stopped("run", &format!("{why:#}"), None, json)
                    }
                    Err(run::Stopped::MayHaveAsked { asked_at, why }) => {
                        request_stopped("run", &format!("{why:#}"), Some(asked_at), json)
                    }
                    Err(run::Stopped::Unsettled { request, why }) => request_stopped(
                        "run",
                        &format!("the request at sys.intake:{request}: {why:#}"),
                        Some(request),
                        json,
                    ),
                }
            })
        }
        Command::Stop {
            path,
            wait,
            json,
            conn,
        } => workload_state(&path, wait, json, &conn, WorkloadAction::Stop),
        Command::Start {
            path,
            wait,
            json,
            conn,
        } => workload_state(&path, wait, json, &conn, WorkloadAction::Start),
        Command::Rm {
            path,
            wait,
            json,
            conn,
        } => workload_state(&path, wait, json, &conn, WorkloadAction::Remove),
    }
}

#[derive(Clone, Copy)]
enum WorkloadAction {
    Stop,
    Start,
    Remove,
}

/// Stops, restarts, or removes a workload through admission (`fx stop`, `fx start`, `fx rm`).
fn workload_state(
    path: &str,
    wait: std::time::Duration,
    json: bool,
    conn: &conn::Conn,
    action: WorkloadAction,
) -> ExitCode {
    let command = match action {
        WorkloadAction::Stop => "stop",
        WorkloadAction::Start => "start",
        WorkloadAction::Remove => "rm",
    };
    let id = match at::parse_workload(path) {
        Ok(id) => id,
        Err(_) => return fail("give the workload as /proc/<id>, such as /proc/stats"),
    };
    if let Err(error) = conn::check_files(conn) {
        return fail(&error);
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => return fail(&format!("start: {error}")),
    };
    runtime.block_on(async {
        let (felix, intake) = match ninelives_start::connect(conn).await {
            Ok(connected) => connected,
            Err(error) => return fail(&format!("{error:#}")),
        };
        let result = match action {
            WorkloadAction::Stop => stop::stop(&felix, &intake, &id, wait).await,
            WorkloadAction::Start => stop::start(&felix, &intake, &id, wait).await,
            WorkloadAction::Remove => stop::remove(&felix, &intake, &id, wait).await,
        };
        match result {
            Ok(answer) => {
                let text = match (action, json) {
                    (WorkloadAction::Stop, true) => stop::json(&id, &answer) + "\n",
                    (WorkloadAction::Stop, false) => stop::text(&id, &answer),
                    (WorkloadAction::Start, true) => stop::start_json(&id, &answer) + "\n",
                    (WorkloadAction::Start, false) => stop::start_text(&id, &answer),
                    (WorkloadAction::Remove, true) => stop::remove_json(&id, &answer) + "\n",
                    (WorkloadAction::Remove, false) => stop::remove_text(&id, &answer),
                };
                let rejected = matches!(
                    answer,
                    stop::Answer::Asked {
                        settled: run::Settled::Rejected { .. },
                        ..
                    }
                );
                out(&text, ExitCode::from(u8::from(rejected)))
            }
            Err(stop::Stopped::Unasked(error)) => fail(&format!("fx {command}: {error:#}")),
            Err(stop::Stopped::MayHaveAsked { asked_at, why }) => {
                request_stopped(command, &format!("{why:#}"), Some(asked_at), json)
            }
            Err(stop::Stopped::Unsettled { request, why }) => request_stopped(
                command,
                &format!("the request at sys.intake:{request}: {why:#}"),
                Some(request),
                json,
            ),
        }
    })
}

/// Runs `go` on a connection to the cluster, on a runtime of its own.
fn connected<F, Fut>(conn: &conn::Conn, go: F) -> ExitCode
where
    F: FnOnce(felix::Felix) -> Fut,
    Fut: std::future::Future<Output = ExitCode>,
{
    if let Err(error) = conn::check_files(conn) {
        return fail(&error);
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => return fail(&format!("start: {error}")),
    };
    runtime.block_on(async {
        match felix::Felix::connect(conn).await {
            Ok(felix) => go(felix).await,
            Err(error) => fail(&format!("{error:#}")),
        }
    })
}

/// A reader of the namespace a computed path's `desired` entries and their
/// history are kept in (names.md, "Where a kind's records are"), over the
/// same connection.
fn control(felix: &felix::Felix, path: &computed::Asked) -> felix::Felix {
    felix.beside(path.control().unwrap_or(felix.namespace()))
}

/// The namespace where compute/storage drivers publish `observed` entries when
/// `fx` is connected to `system`. Matches mission-control's `workers_ns`.
fn driver_namespace(connected: &str, path: &computed::Asked) -> Option<&'static str> {
    let uses_drivers = matches!(
        path,
        computed::Asked::Resource(computed::Path {
            dir: computed::Dir::Kind(_),
            ..
        }) | computed::Asked::Vol(_)
    );
    (uses_drivers && connected == ninelives_reader::resources::SYSTEM).then_some("default")
}

/// The path an app's program is, which fx reads in its place, with the line
/// that says so on stderr. `None` for a path under `/app` that names no
/// program; an exit code when it can't be found.
fn app_program(
    conn: &conn::Conn,
    path: &computed::apps::Path,
    json: bool,
) -> Option<Result<String, ExitCode>> {
    if !matches!(path.below, Some(computed::apps::Below::Program { .. })) {
        return None;
    }
    let found = std::cell::RefCell::new(None);
    let slot = &found;
    let code = connected(conn, |felix| async move {
        let target = computed::apps::followed(&felix, path).await;
        slot.replace(target);
        ExitCode::SUCCESS
    });
    let found = found.into_inner();
    match found {
        Some(Ok(target)) => {
            let line = format!(
                "{} is {}\n",
                render::escape(path.text.as_bytes()),
                render::escape(target.as_bytes())
            );
            let _ = std::io::stderr().write_all(line.as_bytes());
            Some(Ok(target))
        }
        Some(Err(why)) => Some(Err(stopped("read", &why, json))),
        // The connection failed, and said so.
        None => Some(Err(code)),
    }
}

/// Count items in a listing that carry a live `observed` entry.
fn observed_count(listing: &computed::Listing) -> usize {
    listing
        .items
        .iter()
        .filter(|item| match item {
            computed::Item::Resource { says, .. } => !says.contains("not observed yet"),
            computed::Item::File {
                points: computed::Points::Cache { cache, there, .. },
                ..
            } => *cache == felixd_core::names::OBSERVED && *there,
            _ => false,
        })
        .count()
}

/// Whether a listing read from `system` has any resource or state file missing
/// an `observed` entry (which may live in `"default"` on a multi-namespace cluster).
fn has_unobserved(listing: &computed::Listing) -> bool {
    listing.items.iter().any(|item| match item {
        computed::Item::Resource { says, .. } => says.contains("not observed yet"),
        computed::Item::File {
            points: computed::Points::Cache { cache, there, .. },
            ..
        } => *cache == felixd_core::names::OBSERVED && !*there,
        _ => false,
    })
}

/// `fx ls` on one of #505's computed paths.
fn computed_ls(asked: Result<computed::Asked, String>, json: bool, conn: &conn::Conn) -> ExitCode {
    let path = match asked {
        Ok(path) => path,
        Err(error) => return fail(&format!("fx ls: {error}")),
    };
    connected(conn, |felix| async move {
        let control = control(&felix, &path);
        let primary = computed::ls_any(&felix, &control, &path).await;
        let result = match (primary, driver_namespace(felix.namespace(), &path)) {
            (Ok(listing), Some(ns)) if has_unobserved(&listing) => {
                let drivers = felix.beside(ns);
                match computed::ls_any(&drivers, &control, &path).await {
                    Ok(alt) if observed_count(&alt) > observed_count(&listing) => Ok(alt),
                    _ => Ok(listing),
                }
            }
            (Err(_), Some(ns)) => {
                let drivers = felix.beside(ns);
                computed::ls_any(&drivers, &control, &path).await
            }
            (other, _) => other,
        };
        match result {
            Ok(listing) => {
                let text = if json {
                    let mut j = computed::json(&listing);
                    j.push('\n');
                    j
                } else {
                    computed::text(&listing)
                };
                out(&text, ExitCode::SUCCESS)
            }
            Err(why) => stopped("ls", &why, json),
        }
    })
}

/// `fx cat` on one of #505's computed paths.
fn computed_cat(
    asked: Result<computed::Asked, String>,
    last: u64,
    json: bool,
    conn: &conn::Conn,
) -> ExitCode {
    let path = match asked {
        Ok(computed::Asked::Resource(path)) if path.file.is_none() => {
            let dir = path.name.as_deref().map_or_else(
                || format!("/{}/", path.dir.top()),
                |n| format!("/{}/{n}/", path.dir.top()),
            );
            return fail(&format!(
                "fx cat: {dir} is a directory; fx ls lists it, and fx cat shows one name under a \
                 resource, such as /{}/<name>/state",
                path.dir.top()
            ));
        }
        Ok(path) => path,
        Err(error) => return fail(&format!("fx cat: {error}")),
    };
    connected(conn, |felix| async move {
        let control = control(&felix, &path);
        let primary = computed::cat_any(&felix, &control, &path, last).await;
        let result = match (primary, driver_namespace(felix.namespace(), &path)) {
            (Err(primary_err), Some(ns)) => {
                let drivers = felix.beside(ns);
                match computed::cat_any(&drivers, &control, &path, last).await {
                    Ok(catted) => Ok(catted),
                    Err(_) => Err(primary_err),
                }
            }
            (other, _) => other,
        };
        match result {
            Ok(catted) => {
                let text = if json {
                    let mut j = cat::json(&catted);
                    j.push('\n');
                    j
                } else {
                    cat::text(&catted)
                };
                out(&text, ExitCode::SUCCESS)
            }
            Err(why) => stopped("cat", &why, json),
        }
    })
}

/// `fx at` on one of #505's computed paths.
fn computed_at(
    asked: Result<computed::Asked, String>,
    target: at::Target,
    json: bool,
    conn: &conn::Conn,
) -> ExitCode {
    let path = match asked {
        Ok(path) => path,
        Err(error) => return fail(&format!("fx at: {error}")),
    };
    connected(conn, |felix| async move {
        let control = control(&felix, &path);
        match computed::at_any(&felix, &control, &path, target).await {
            Ok(then) => {
                let text = if json {
                    let mut j = computed::at_json(&then);
                    j.push('\n');
                    j
                } else {
                    computed::at_text(&then)
                };
                out(&text, ExitCode::SUCCESS)
            }
            Err(error) => stopped("at", &format!("{error:#}"), json),
        }
    })
}

/// `fx why` on one of #505's computed paths: the walk from the record that
/// set it.
fn computed_why(asked: Result<computed::Asked, String>, json: bool, conn: &conn::Conn) -> ExitCode {
    let path = match asked {
        Ok(path) => path,
        Err(error) => return fail(&format!("fx why: {error}")),
    };
    connected(conn, |felix| async move {
        let control = control(&felix, &path);
        let (lead, start) = match computed::why_any(&felix, &control, &path).await {
            Ok(found) => found,
            Err(why) => return stopped("why", &why, json),
        };
        // The record is on the control namespace's stream, and so is all it
        // came from.
        let walk = walk::why(&control, start, walk::Limits::default()).await;
        let text = if json {
            let mut j = render::json(&walk);
            if let Ok(serde_json::Value::Object(mut map)) = serde_json::from_str(&j) {
                map.insert(
                    "path".to_owned(),
                    serde_json::json!(render::escape(path.text().as_bytes())),
                );
                map.insert(
                    "from".to_owned(),
                    serde_json::json!(render::escape(lead.as_bytes())),
                );
                j = serde_json::Value::Object(map).to_string();
            }
            j.push('\n');
            j
        } else {
            format!("{lead}\n{}", render::text(&walk))
        };
        let code = if walk.end.complete() {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(1)
        };
        out(&text, code)
    })
}

/// Prints what `fx ls` found, or why it found nothing, with exit status 1.
fn listed(answer: Result<ls::Listing, String>, json: bool) -> ExitCode {
    match answer {
        Ok(listing) => {
            let text = if json {
                let mut j = ls::json(&listing);
                j.push('\n');
                j
            } else {
                ls::text(&listing)
            };
            out(&text, ExitCode::SUCCESS)
        }
        Err(why) => stopped("ls", &why, json),
    }
}

/// What `read` gives of the cluster's own library, or why there is no
/// connection to read it on.
fn in_library<T>(
    conn: &conn::Conn,
    read: impl AsyncFnOnce(&felix::Felix) -> T,
) -> Result<T, String> {
    conn::check_files(conn)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("start: {error}"))?;
    runtime.block_on(async {
        let felix = felix::Felix::connect(conn).await;
        let felix = felix.map_err(|error| format!("the cluster can't be read: {error:#}"))?;
        Ok(read(&felix.beside(ninelives_reader::library::NAMESPACE)).await)
    })
}

/// `fx library start`: starts an entry under a new name.
fn library_start(ask: &library::StartAsk) -> ExitCode {
    // What needs no cluster is refused before connecting.
    let given = library::given(ask).map(|kept| library::prepare(ask, kept?));
    let given = match given.transpose() {
        Ok(given) => given,
        Err(wrong) => return refused(&wrong, ExitCode::from(2)),
    };
    if let Err(error) = conn::check_files(&ask.conn) {
        return fail(&error);
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => return fail(&format!("start: {error}")),
    };
    let (command, json) = ("library start", ask.json);
    runtime.block_on(async {
        let (felix, intake) = match ninelives_start::connect(&ask.conn).await {
            Ok(connected) => connected,
            Err(error) => return fail(&format!("{error:#}")),
        };
        let prepared = match given {
            Some(prepared) => prepared,
            None => {
                let control = felix.beside(ninelives_reader::library::NAMESPACE);
                let kept = library::entry(&control, &ask.id, true).await;
                let kept = kept.map_err(|why| vec![why]);
                match kept.and_then(|kept| library::prepare(ask, kept)) {
                    Ok(prepared) => prepared,
                    Err(wrong) => return refused(&wrong, ExitCode::from(2)),
                }
            }
        };
        use library::{NotStarted, Stopped};
        match library::start(&felix, &intake, ask, &prepared).await {
            Ok(started) => {
                let text = if json {
                    let mut j = library::started_json(ask, prepared.kept(), &started);
                    j.push('\n');
                    j
                } else {
                    library::started_text(ask, prepared.kept(), &started)
                };
                let code = match started.settled {
                    run::Settled::Accepted { .. } => ExitCode::SUCCESS,
                    run::Settled::Rejected { .. } => ExitCode::from(1),
                };
                out(&text, code)
            }
            Err(NotStarted::Form(problems)) => {
                let wrong: Vec<String> = problems.iter().map(library::by_flag).collect();
                refused(&wrong, ExitCode::from(2))
            }
            Err(NotStarted::NotReady(reasons)) if json => {
                let mut j = library::not_ready_json(&reasons);
                j.push('\n');
                out(&j, ExitCode::from(1))
            }
            Err(NotStarted::NotReady(reasons)) => {
                let wrong: Vec<String> = reasons.iter().map(ToString::to_string).collect();
                refused(&wrong, ExitCode::from(1))
            }
            Err(NotStarted::Stopped(stopped)) => match stopped {
                Stopped::Unasked(error) => fail(&format!("fx {command}: {error:#}")),
                Stopped::MayHaveAsked { asked_at, why } => {
                    request_stopped(command, &format!("{why:#}"), Some(asked_at), json)
                }
                Stopped::Unsettled { request, why } => request_stopped(
                    command,
                    &format!("the request at sys.intake:{request}: {why:#}"),
                    Some(request),
                    json,
                ),
            },
        }
    })
}

/// Prints everything that keeps an entry from starting, one a line, escaped.
fn refused(wrong: &[String], code: ExitCode) -> ExitCode {
    let mut stderr = std::io::stderr().lock();
    let _ = writeln!(
        stderr,
        "fx library start: it can't be started, and nothing was written:"
    );
    for why in wrong {
        let _ = writeln!(stderr, "  {}", render::escape(why.as_bytes()));
    }
    code
}

/// Prints why `fx run`, `fx library start`, `fx bind` or `fx unbind` stopped
/// with nothing settled, escaped, with exit status 1. `request` is the offset it asked
/// at, on `sys.intake` or `sys.names.in`, if it got that far, so a script can
/// look for the decision rather than ask twice.
/// `fx node drain`: live-migrates eligible VMs off a machine via typed requests.
fn node_drain(drain: &drain::Drain) -> ExitCode {
    if let Err(error) = conn::check_files(&drain.conn) {
        return fail(&error);
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => return fail(&format!("drain: {error}")),
    };
    runtime.block_on(async {
        let (felix, intake) = match ninelives_start::connect(&drain.conn).await {
            Ok(connected) => connected,
            Err(error) => return fail(&format!("{error:#}")),
        };
        let control = typed::control(&felix);
        match drain::run(&control, &intake, drain).await {
            Ok((text, code)) => out(&text, ExitCode::from(code)),
            Err(error) => stopped("node drain", &format!("{error:#}"), drain.json),
        }
    })
}

/// `fx volume` and `fx network`: one typed request, decided and answered in
/// `system`.
fn typed_request(given: &typed::Given) -> ExitCode {
    let command = given.ask.command();
    if let Err(error) = conn::check_files(&given.conn) {
        return fail(&error);
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => return fail(&format!("start: {error}")),
    };
    runtime.block_on(async {
        let (felix, intake) = match ninelives_start::connect(&given.conn).await {
            Ok(connected) => connected,
            Err(error) => return fail(&format!("{error:#}")),
        };
        let control = typed::control(&felix);
        match typed::send(&control, &intake, &given.ask, given.wait).await {
            Ok(done) => {
                let text = if given.json {
                    typed::json(&done) + "\n"
                } else {
                    typed::text(&done)
                };
                out(&text, ExitCode::from(done.code()))
            }
            Err(typed::Stopped::Unasked(error)) => fail(&format!("fx {command}: {error:#}")),
            Err(typed::Stopped::MayHaveAsked { asked_at, why }) => {
                request_stopped(command, &format!("{why:#}"), Some(asked_at), given.json)
            }
            Err(typed::Stopped::Unsettled { request, why }) => {
                request_stopped(command, &format!("{why:#}"), Some(request), given.json)
            }
        }
    })
}

/// `fx image`: the library's images, read and asked for in `system` (or
/// flattened locally offline for `fx image flatten`).
fn image_library(given: &image::Given) -> ExitCode {
    if let image::Ask::Flatten(ref flat) = given.ask {
        return match image::flatten(flat) {
            Ok(done) => out(
                &(image::flattened(flat, &done, given.json) + "\n"),
                ExitCode::SUCCESS,
            ),
            Err(error) => stopped("image flatten", &error, given.json),
        };
    }
    if let Err(error) = conn::check_files(&given.conn) {
        return fail(&error);
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => return fail(&format!("start: {error}")),
    };
    let word = given.ask.word();
    let say: image::Say = std::sync::Arc::new(|line: &str| {
        let _ = writeln!(std::io::stderr(), "{line}");
    });
    let done =
        runtime.block_on(async {
            let connected = ninelives_start::connect(&given.conn).await;
            let (felix, intake) = connected.map_err(|e| format!("{e:#}"))?;
            let control = typed::control(&felix);
            let cluster = image::Cluster {
                control: &control,
                intake: &intake,
                wait: given.wait,
            };
            match &given.ask {
                image::Ask::Upload(upload) => image::upload(&cluster, upload, &say)
                    .await
                    .map(|done| image::uploaded(&done, given.json)),
                image::Ask::List => image::list(&control)
                    .await
                    .map(|(images, unread)| match given.json {
                        true => image::listed_json(&images, unread),
                        false => image::listed(&images, unread).trim_end().to_owned(),
                    }),
                image::Ask::Delete { name, store_ca } => {
                    image::delete(&cluster, name, store_ca.as_deref())
                        .await
                        .map(|id| image::deleted(name, id, given.json))
                }
                image::Ask::Flatten(_) => Err("unreachable".to_owned()),
            }
        });
    match done {
        Ok(text) => out(&(text + "\n"), ExitCode::SUCCESS),
        Err(error) => stopped(&format!("image {word}"), &error, given.json),
    }
}

/// `fx app`: an app's typed request, sent and decided in `system`, and for
/// an update how far `apps` carries it out; or, for `describe`, the app read.
fn app_command(given: &app::Given) -> ExitCode {
    let command = given.ask.command();
    // An entry from a file or this fx is refused before connecting.
    let early = match app::early(&given.ask).transpose() {
        Ok(early) => early,
        Err(wrong) => return not_sent(command, &wrong, ExitCode::from(2)),
    };
    if let Err(error) = conn::check_files(&given.conn) {
        return fail(&error);
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => return fail(&format!("start: {error}")),
    };
    let json = given.json;
    runtime.block_on(async {
        if let app::Ask::Describe { app: name } = &given.ask {
            let felix = match felix::Felix::connect(&given.conn).await {
                Ok(felix) => felix,
                Err(error) => return fail(&format!("{error:#}")),
            };
            let control = typed::control(&felix);
            return match app::describe(&control, name).await {
                Ok(described) if json => {
                    out(&(app::described_json(&described) + "\n"), ExitCode::SUCCESS)
                }
                Ok(described) => out(&app::described_text(&described), ExitCode::SUCCESS),
                Err(why) => stopped(command, &why, json),
            };
        }
        let (felix, intake) = match ninelives_start::connect(&given.conn).await {
            Ok(connected) => connected,
            Err(error) => return fail(&format!("{error:#}")),
        };
        let control = typed::control(&felix);
        let mut prepared = match app::prepare(&control, &given.ask, early).await {
            Ok(prepared) => prepared,
            Err(app::NotSent::Form(wrong)) => return not_sent(command, &wrong, ExitCode::from(2)),
            Err(app::NotSent::NotReady(wrong)) => {
                return not_sent(command, &wrong, ExitCode::from(1));
            }
            Err(app::NotSent::Read(why)) => return fail(&format!("fx {command}: {why}")),
        };
        match app::ready(&control, &mut prepared).await {
            Ok(()) => {}
            Err(app::NotSent::NotReady(wrong)) => {
                return not_sent(command, &wrong, ExitCode::from(1));
            }
            Err(app::NotSent::Form(wrong)) => return not_sent(command, &wrong, ExitCode::from(2)),
            Err(app::NotSent::Read(why)) => return fail(&format!("fx {command}: {why}")),
        }
        let (sent, settled) = match app::send(&control, &intake, &prepared, given.wait).await {
            Ok(sent) => sent,
            Err(typed::Stopped::Unasked(error)) => {
                return fail(&format!("fx {command}: {error:#}"));
            }
            Err(typed::Stopped::MayHaveAsked { asked_at, why }) => {
                return request_stopped(command, &format!("{why:#}"), Some(asked_at), json);
            }
            Err(typed::Stopped::Unsettled { request, why }) => {
                return request_stopped(command, &format!("{why:#}"), Some(request), json);
            }
        };
        let follows = matches!(given.ask, app::Ask::Update { .. }) && app::granted(&settled);
        let mut done = app::Done {
            prepared,
            sent,
            settled,
            states: Vec::new(),
            followed: app::Followed::Not,
        };
        if !json {
            let _ = out(&app::head(&done), ExitCode::SUCCESS);
        }
        if follows {
            let mut states = Vec::new();
            let mut seen = |progress: &ninelives_reader::apps::Progress| {
                if !json {
                    let _ = out(&app::line(progress), ExitCode::SUCCESS);
                }
                states.push(progress.clone());
            };
            let key = done.prepared.request.key.clone();
            done.followed =
                app::follow(&control, &key, sent, given.follow, app::POLL, &mut seen).await;
            done.states = states;
        }
        let code = ExitCode::from(done.code());
        match json {
            true => out(&(app::json(&done) + "\n"), code),
            false => out(&app::end(&done), code),
        }
    })
}

/// Prints everything that keeps `fx <command>` from sending, one a line,
/// escaped.
fn not_sent(command: &str, wrong: &[String], code: ExitCode) -> ExitCode {
    let mut stderr = std::io::stderr().lock();
    let _ = writeln!(stderr, "fx {command}: nothing was sent:");
    for why in wrong {
        let _ = writeln!(stderr, "  {}", render::escape(why.as_bytes()));
    }
    code
}

/// `fx credential`: a value sealed here and sent, or another request for one,
/// decided in `system` and then taken by the core machines; or, for `ls`, what
/// they tell of them.
fn credential_command(given: &credential::Given) -> ExitCode {
    let command = given.ask.command();
    let failed = |why: &str| fail(&format!("fx {command}: {why}"));
    // Everything on this device comes first, and the value last of it, so
    // that nobody types one for nothing.
    let root = match &given.ask {
        credential::Ask::Set { root, .. } => match credential::root(root) {
            Ok(root) => Some(root),
            Err(error) => return failed(&error),
        },
        _ => None,
    };
    if let Err(error) = conn::check_files(&given.conn) {
        return fail(&error);
    }
    let signer = match &given.ask {
        credential::Ask::List => None,
        _ => match credential::signer(&given.conn) {
            Ok(signer) => Some(signer),
            Err(error) => return failed(&error),
        },
    };
    let value = match &given.ask {
        credential::Ask::Set { name, .. } => match credential::value(name) {
            Ok(value) => Some(value),
            Err(error) => return failed(&error),
        },
        _ => None,
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => return fail(&format!("start: {error}")),
    };
    let json = given.json;
    runtime.block_on(async {
        let sends = credential::sends(&given.ask, value);
        let (Some((name, ask)), Some(signer)) = (sends, &signer) else {
            let felix = match felix::Felix::connect(&given.conn).await {
                Ok(felix) => felix,
                Err(error) => return fail(&format!("{error:#}")),
            };
            let control = typed::control(&felix);
            let tenant = &given.conn.tenant;
            return match ninelives_reader::credentials::Credentials::read(&control, tenant).await {
                Ok(all) if json => out(&(credential::list_json(&all) + "\n"), ExitCode::SUCCESS),
                Ok(all) => out(&credential::list_text(&all), ExitCode::SUCCESS),
                Err(why) => stopped(
                    command,
                    &format!("{:#}", ninelives_reader::error::said(why)),
                    json,
                ),
            };
        };
        let (felix, intake) = match ninelives_start::connect(&given.conn).await {
            Ok(connected) => connected,
            Err(error) => return fail(&format!("{error:#}")),
        };
        let control = typed::control(&felix);
        let person = credential::person(&given.conn, signer, root.as_ref(), tokens::now());
        let sent =
            ninelives_start::credential::send(&control, &intake, &person, name, ask, given.wait);
        match sent.await {
            Ok(sent) => {
                let text = match json {
                    true => credential::json(&given.ask, name, &sent) + "\n",
                    false => credential::text(&given.ask, name, &sent, given.wait),
                };
                out(&text, ExitCode::from(credential::code(&sent)))
            }
            Err(typed::Stopped::Unasked(error)) => failed(&format!("{error:#}")),
            Err(typed::Stopped::MayHaveAsked { asked_at, why }) => {
                request_stopped(command, &format!("{why:#}"), Some(asked_at), json)
            }
            Err(typed::Stopped::Unsettled { request, why }) => {
                request_stopped(command, &format!("{why:#}"), Some(request), json)
            }
        }
    })
}

/// `fx credential recovery-key`: made here, shown once, and its public half
/// named in the tenant's rules.
fn recovery_key(given: &credential::RecoveryKey) -> ExitCode {
    let conn = &given.control_plane;
    if !given.yes {
        return out(&credential::recovery_preview(conn), ExitCode::SUCCESS);
    }
    let mut show = |text: &str| {
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(text.as_bytes())?;
        stdout.flush()
    };
    let made = controlplane::Https::new(conn)
        .and_then(|mut cp| credential::recovery_key(&conn.tenant, &mut cp, &mut show));
    match made {
        Ok(()) => out(
            "Every credential is sealed to it from now on, those there are within a few minutes.\n",
            ExitCode::SUCCESS,
        ),
        Err(why) => fail(&format!("fx credential recovery-key: {why}")),
    }
}

/// `fx vm describe`: a VM's description as a reconfigure names it, read in
/// the namespace admission runs in.
fn vm_ha(ask: &ha::Ask) -> ExitCode {
    if let Err(error) = conn::check_files(&ask.conn) {
        return fail(&error);
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => return fail(&format!("start: {error}")),
    };
    runtime.block_on(async {
        let felix = match felix::Felix::connect(&ask.conn).await {
            Ok(felix) => felix,
            Err(error) => return fail(&format!("{error:#}")),
        };
        let control = typed::control(&felix);
        match ha::run(&control, ask).await {
            Ok(outcome) => {
                let code = if ask.strict && !outcome.ready() {
                    ExitCode::FAILURE
                } else {
                    ExitCode::SUCCESS
                };
                out(&ha::render(&outcome, ask.json), code)
            }
            Err(error) => fail(&format!("{error:#}")),
        }
    })
}

fn vm_import(ask: &import::Ask) -> ExitCode {
    if ask.dry_run {
        return match import::run(ask) {
            Ok((plan, text)) => out(&text, ExitCode::from(u8::from(!plan.possible()))),
            Err(error) => fail(&error),
        };
    }
    let Some(conn_cfg) = ask.conn.as_deref() else {
        return fail("fx vm import: missing cluster connection settings");
    };
    if let Err(error) = conn::check_files(conn_cfg) {
        return fail(&error);
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => return fail(&format!("start: {error}")),
    };
    let say: image::Say = std::sync::Arc::new(|line: &str| {
        let _ = writeln!(std::io::stderr(), "{line}");
    });
    let done = runtime.block_on(async {
        let (felix, intake) = ninelives_start::connect(conn_cfg)
            .await
            .map_err(|e| format!("{e:#}"))?;
        let control = typed::control(&felix);
        let cluster = image::Cluster {
            control: &control,
            intake: &intake,
            wait: ask.wait,
        };
        import::submit(&cluster, ask, &say).await
    });
    match done {
        Ok(outcome) => {
            let code = ExitCode::from(outcome.code());
            let text = import::format_outcome(&outcome, ask.json);
            out(&text, code)
        }
        Err(error) => stopped("vm import", &error, ask.json),
    }
}

/// Prints a VM's latest accepted description and provenance summary.
fn vm_describe(ask: &vm::Describe) -> ExitCode {
    if let Err(error) = conn::check_files(&ask.conn) {
        return fail(&error);
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => return fail(&format!("start: {error}")),
    };
    runtime.block_on(async {
        let felix = match felix::Felix::connect(&ask.conn).await {
            Ok(felix) => felix,
            Err(error) => return fail(&format!("{error:#}")),
        };
        let control = typed::control(&felix);
        match typed::describe(&control, &ask.name).await {
            Ok((body, decision, seen)) => {
                if !ask.json {
                    let mut stderr = std::io::stderr().lock();
                    let _ = writeln!(
                        stderr,
                        "{} as granted at wl.admission.out:{decision} in {}; send it back \
                         changed with fx vm reconfigure {} -f <file> --if {seen}",
                        ask.name,
                        typed::CONTROL,
                        ask.name
                    );
                    if let Some(prov) = ninelives_reader::vms::provenance(&body) {
                        let _ = writeln!(stderr, "{}", render::escape(prov.summary().as_bytes()));
                    }
                }
                let text = vm::described(&ask.name, &body, decision, seen, ask.json);
                out(&text, ExitCode::SUCCESS)
            }
            Err(error) => stopped("vm describe", &error, ask.json),
        }
    })
}

fn vm_firewall_list(ask: &vm::FirewallList) -> ExitCode {
    if let Err(error) = conn::check_files(&ask.conn) {
        return fail(&error);
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => return fail(&format!("start: {error}")),
    };
    runtime.block_on(async {
        let felix = match felix::Felix::connect(&ask.conn).await {
            Ok(felix) => felix,
            Err(error) => return fail(&format!("{error:#}")),
        };
        let control = typed::control(&felix);
        match typed::describe(&control, &ask.name).await {
            Ok((body, decision, seen)) => {
                let text = vm::firewall_listed(
                    &ask.name,
                    &body,
                    decision,
                    seen,
                    ask.nic.as_ref(),
                    ask.json,
                );
                out(&text, ExitCode::SUCCESS)
            }
            Err(error) => stopped("vm firewall list", &error, ask.json),
        }
    })
}

/// `fx machine labels`: a machine's labels as vm-placement keeps them, read in
/// the namespace it runs in.
fn machine_labels(ask: &machine::Show) -> ExitCode {
    if let Err(error) = conn::check_files(&ask.conn) {
        return fail(&error);
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => return fail(&format!("start: {error}")),
    };
    runtime.block_on(async {
        let felix = match felix::Felix::connect(&ask.conn).await {
            Ok(felix) => felix,
            Err(error) => return fail(&format!("{error:#}")),
        };
        let control = typed::control(&felix);
        let read = ninelives_reader::labels::one(&control, &ask.name).await;
        let shown = read
            .map_err(|e| {
                format!(
                    "read in {}: {:#}",
                    typed::CONTROL,
                    ninelives_reader::error::said(e)
                )
            })
            .and_then(|one| machine::shown(&ask.name, &one, ask.json));
        match shown {
            Ok(text) => out(&text, ExitCode::SUCCESS),
            Err(error) => stopped("machine labels", &error, ask.json),
        }
    })
}

/// `fx storage list`: what vm-placement keeps, read in the namespace it runs in.
fn storage_list(ask: &storage::List) -> ExitCode {
    if let Err(error) = conn::check_files(&ask.conn) {
        return fail(&error);
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => return fail(&format!("start: {error}")),
    };
    runtime.block_on(async {
        let felix = match felix::Felix::connect(&ask.conn).await {
            Ok(felix) => felix,
            Err(error) => return fail(&format!("{error:#}")),
        };
        let control = typed::control(&felix);
        match ninelives_reader::storage::Boxes::read(&control).await {
            Ok(found) => {
                let text = if ask.json {
                    storage::json(&found) + "\n"
                } else {
                    storage::text(&found)
                };
                out(&text, ExitCode::SUCCESS)
            }
            Err(error) => {
                let error = ninelives_reader::error::said(error);
                let why = format!("read in {}: {error:#}", typed::CONTROL);
                stopped("storage list", &why, ask.json)
            }
        }
    })
}

/// `fx web ls`: list open `/web/<host>` addresses (read-only; `open` and `close`
/// go through `typed_request` per I13).
fn web_command(given: &web::List) -> ExitCode {
    connected(&given.conn, |felix| async move {
        let control = typed::control(&felix);
        match ninelives_reader::web::read(&control).await {
            Ok(found) => {
                let text = if given.json {
                    web::list_json(&found) + "\n"
                } else {
                    web::list_text(&found)
                };
                out(&text, ExitCode::SUCCESS)
            }
            Err(error) => {
                let error = ninelives_reader::error::said(error);
                let why = format!("read in {}: {error:#}", typed::CONTROL);
                stopped("web ls", &why, given.json)
            }
        }
    })
}

/// `fx quota ls`: what the controllers count, read in the namespace they run in.
fn quota_list(ask: &quota::List) -> ExitCode {
    if let Err(error) = conn::check_files(&ask.conn) {
        return fail(&error);
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => return fail(&format!("start: {error}")),
    };
    runtime.block_on(async {
        let felix = match felix::Felix::connect(&ask.conn).await {
            Ok(felix) => felix,
            Err(error) => return fail(&format!("{error:#}")),
        };
        let control = typed::control(&felix);
        match ninelives_reader::quotas::Counted::read(&control).await {
            Ok(found) => {
                let text = if ask.json {
                    quota::json(&found) + "\n"
                } else {
                    quota::text(&found)
                };
                out(&text, ExitCode::SUCCESS)
            }
            Err(error) => {
                let error = ninelives_reader::error::said(error);
                let why = format!("read in {}: {error:#}", typed::CONTROL);
                stopped("quota ls", &why, ask.json)
            }
        }
    })
}

/// `fx alert rules|targets`: reads configured alert rules and notification
/// targets from admission's decisions in `system`.
fn alert_list(ask: &alert::List) -> ExitCode {
    let command = ask.kind.command_name();
    if let Err(error) = conn::check_files(&ask.conn) {
        return fail(&error);
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => return fail(&format!("start: {error}")),
    };
    runtime.block_on(async {
        let felix = match felix::Felix::connect(&ask.conn).await {
            Ok(felix) => felix,
            Err(error) => return fail(&format!("{error:#}")),
        };
        let control = typed::control(&felix);
        let cfg = match ninelives_reader::alerts::read_config(&control).await {
            Ok(cfg) => cfg,
            Err(error) => {
                let error = ninelives_reader::error::said(error);
                let why = format!("read in {}: {error:#}", typed::CONTROL);
                return stopped(command, &why, ask.json);
            }
        };
        let text = match ask.kind {
            alert::ListKind::Rules => {
                let firing = ninelives_reader::figures::read_firing_alerts(&control)
                    .await
                    .unwrap_or_default();
                if ask.json {
                    alert::rules_json(&cfg, &firing) + "\n"
                } else {
                    alert::rules_text(&cfg, &firing)
                }
            }
            alert::ListKind::Targets => {
                if ask.json {
                    alert::targets_json(&cfg) + "\n"
                } else {
                    alert::targets_text(&cfg)
                }
            }
        };
        out(&text, ExitCode::SUCCESS)
    })
}

/// `fx expect`: how often data should reach a workload's inputs, shown or
/// changed.
fn expect_command(ask: &expect::Given) -> ExitCode {
    if let Err(error) = conn::check_files(&ask.conn) {
        return fail(&error);
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => return fail(&format!("start: {error}")),
    };
    runtime.block_on(async {
        let Some((input, pace)) = ask.change else {
            let felix = match felix::Felix::connect(&ask.conn).await {
                Ok(felix) => felix,
                Err(error) => return fail(&format!("{error:#}")),
            };
            return match expect::read(&felix, &ask.id).await {
                Ok(found) => out(&expect::shown(&ask.id, &found, ask.json), ExitCode::SUCCESS),
                Err(why) => stopped("expect", &why, ask.json),
            };
        };
        let (felix, intake) = match ninelives_start::connect(&ask.conn).await {
            Ok(connected) => connected,
            Err(error) => return fail(&format!("{error:#}")),
        };
        let asked = expect::expect(&felix, &intake, &ask.id, input, pace, ask.wait);
        match asked.await {
            Ok(answer) => {
                let rejected = matches!(
                    answer,
                    stop::Answer::Asked {
                        settled: run::Settled::Rejected { .. },
                        ..
                    }
                );
                let text = expect::answered(&ask.id, input, pace, &answer, ask.json);
                out(&text, ExitCode::from(u8::from(rejected)))
            }
            Err(stop::Stopped::Unasked(error)) => fail(&format!("fx expect: {error:#}")),
            Err(stop::Stopped::MayHaveAsked { asked_at, why }) => {
                request_stopped("expect", &format!("{why:#}"), Some(asked_at), ask.json)
            }
            Err(stop::Stopped::Unsettled { request, why }) => request_stopped(
                "expect",
                &format!("the request at sys.intake:{request}: {why:#}"),
                Some(request),
                ask.json,
            ),
        }
    })
}

/// `fx volume snapshots`: a volume's snapshots, from `vm-placement`'s record
/// of it in the namespace it runs in.
fn volume_snapshots(ask: &typed::Snapshots) -> ExitCode {
    if let Err(error) = conn::check_files(&ask.conn) {
        return fail(&error);
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => return fail(&format!("start: {error}")),
    };
    runtime.block_on(async {
        let felix = match felix::Felix::connect(&ask.conn).await {
            Ok(felix) => felix,
            Err(error) => return fail(&format!("{error:#}")),
        };
        let control = typed::control(&felix);
        match typed::snapshots(&control, &ask.volume).await {
            Ok((volume, at)) => {
                let text = if ask.json {
                    typed::snapshots_json(&ask.volume, &volume, at) + "\n"
                } else {
                    typed::snapshots_text(&ask.volume, &volume, at)
                };
                out(&text, ExitCode::SUCCESS)
            }
            Err(error) => stopped("volume snapshots", &error, ask.json),
        }
    })
}

/// `fx backup list`: the backup controller's records, read in the namespace
/// it runs in.
fn backup_list(list: &backup::List) -> ExitCode {
    if let Err(error) = conn::check_files(&list.conn) {
        return fail(&error);
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => return fail(&format!("start: {error}")),
    };
    runtime.block_on(async {
        let felix = match felix::Felix::connect(&list.conn).await {
            Ok(felix) => felix,
            Err(error) => return fail(&format!("{error:#}")),
        };
        let control = typed::control(&felix);
        match backup::read(&control).await {
            Ok(read) => {
                let text = match list.json {
                    true => backup::json(&read, list),
                    false => backup::text(&read, list),
                };
                out(&text, ExitCode::SUCCESS)
            }
            Err(error) => stopped("backup list", &error, list.json),
        }
    })
}

fn backup_restore(ask: &backup::Restore) -> ExitCode {
    if let Err(error) = conn::check_files(&ask.conn) {
        return fail(&error);
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => return fail(&format!("start: {error}")),
    };
    runtime.block_on(async {
        if ask.dry_run {
            let felix = match felix::Felix::connect(&ask.conn).await {
                Ok(felix) => felix,
                Err(error) => return fail(&format!("{error:#}")),
            };
            let control = typed::control(&felix);
            return match backup::plan_from_log(&control, ask).await {
                Ok(plan) => {
                    let text = if ask.json {
                        backup::restore_json(&plan, true, None)
                    } else {
                        backup::restore_preview_text(&plan, true)
                    };
                    out(&text, ExitCode::SUCCESS)
                }
                Err(error) => stopped("backup restore", &error, ask.json),
            };
        }
        let (felix, intake) = match ninelives_start::connect(&ask.conn).await {
            Ok(connected) => connected,
            Err(error) => return fail(&format!("{error:#}")),
        };
        let control = typed::control(&felix);
        let plan = match backup::plan_from_log(&control, ask).await {
            Ok(plan) => plan,
            Err(error) => return stopped("backup restore", &error, ask.json),
        };
        match backup::execute_restore(&control, &intake, &plan, ask.wait).await {
            Ok(done) => {
                let ok = done.len() == plan.steps.len() && done.iter().all(|s| s.ok);
                let text = if ask.json {
                    backup::restore_json(&plan, false, Some(&done))
                } else {
                    backup::restore_done_text(&plan, &done)
                };
                out(
                    &text,
                    if ok {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(1)
                    },
                )
            }
            Err(error) => stopped("backup restore", &error, ask.json),
        }
    })
}

fn undo_command(given: &undo::Given) -> ExitCode {
    if let Err(error) = conn::check_files(&given.conn) {
        return fail(&error);
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => return fail(&format!("start: {error}")),
    };
    runtime.block_on(async {
        if given.dry_run {
            let felix = match felix::Felix::connect(&given.conn).await {
                Ok(felix) => felix,
                Err(error) => return fail(&format!("{error:#}")),
            };
            let control = typed::control(&felix);
            return match undo::dry_run(&control, given).await {
                Ok(shown) => {
                    let text = match given.json {
                        true => undo::json(&shown),
                        false => undo::text(&shown),
                    };
                    out(&text, ExitCode::SUCCESS)
                }
                Err(error) => stopped("undo", &format!("{error:#}"), given.json),
            };
        }
        let (felix, intake) = match ninelives_start::connect(&given.conn).await {
            Ok(connected) => connected,
            Err(error) => return fail(&format!("{error:#}")),
        };
        let control = typed::control(&felix);
        let shown = match undo::dry_run(&control, given).await {
            Ok(shown) => shown,
            Err(error) => return stopped("undo", &format!("{error:#}"), given.json),
        };
        if shown.request.is_none() || shown.refused.is_some() {
            let text = match given.json {
                true => undo::json(&shown),
                false => undo::text(&shown),
            };
            let code = if shown.nothing.is_some() && shown.refused.is_none() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            };
            return out(&text, code);
        }
        match undo::send(&control, &intake, &shown, given.wait).await {
            Ok(sent) => {
                let text = match given.json {
                    true => undo::sent_json(&shown, &sent),
                    false => undo::sent_text(&shown, &sent, given.wait),
                };
                let code = if undo::ok(&sent) {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(1)
                };
                out(&text, code)
            }
            Err(typed::Stopped::Unasked(error)) => {
                stopped("undo", &format!("{error:#}"), given.json)
            }
            Err(typed::Stopped::MayHaveAsked { asked_at, why }) => {
                request_stopped("undo", &format!("{why:#}"), Some(asked_at), given.json)
            }
            Err(typed::Stopped::Unsettled { request, why }) => {
                request_stopped("undo", &format!("{why:#}"), Some(request), given.json)
            }
        }
    })
}

fn request_stopped(command: &str, why: &str, request: Option<u64>, json: bool) -> ExitCode {
    if json {
        let mut j = render::run_stopped_json(why, request);
        j.push('\n');
        return out(&j, ExitCode::from(1));
    }
    stopped(command, why, false)
}

/// Prints why `fx <command>` stopped, escaped, and exits 1.
fn stopped(command: &str, error: &str, json: bool) -> ExitCode {
    if json {
        let mut j = render::stopped_json(error);
        j.push('\n');
        let code = out(&j, ExitCode::from(1));
        return code;
    }
    let mut stderr = std::io::stderr().lock();
    let _ = writeln!(
        stderr,
        "fx {command}: stopped: {}",
        render::escape(error.as_bytes())
    );
    ExitCode::from(1)
}

fn out(text: &str, code: ExitCode) -> ExitCode {
    let mut stdout = std::io::stdout().lock();
    if stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
        .is_err()
    {
        return ExitCode::from(2);
    }
    code
}

/// `fx issuer remove-operator --yes`: the issuer, `nl-people`, then Felix.
fn remove_operator(
    conn: &issuer::IssuerConn,
    name: &str,
    control_plane: Option<&controlplane::CpConn>,
    json: bool,
) -> ExitCode {
    let Some(cp) = control_plane else {
        return fail(
            "removing an operator also revokes their Felix principal: give --control-plane and \
             its settings; nothing was sent",
        );
    };
    let mut link = match issuer::Tls::new(conn) {
        Ok(link) => link,
        Err(error) => return fail(&error),
    };
    let mut people = match people::Tls::new(conn) {
        Ok(people) => people,
        Err(error) => return fail(&error),
    };
    let mut cp = match controlplane::Https::new(cp) {
        Ok(cp) => cp,
        Err(error) => return fail(&error),
    };
    let removed = cluster::remove_operator(&mut link, &mut people, &mut cp, &conn.name, name);
    let (text, code) = cluster::removed_text(name, &removed);
    let text = if json {
        let mut j = serde_json::json!({ "done": text.trim_end(), "exit": code }).to_string();
        j.push('\n');
        j
    } else {
        text
    };
    out(&text, ExitCode::from(code))
}

/// `fx grant`, `fx grant list` and `fx revoke`: a preview without
/// `--yes`, which reads and sends nothing; otherwise the tenant's rules read,
/// and one added or removed.
fn grant_command(g: &grants::Grants) -> ExitCode {
    if !g.yes && !matches!(g.ask, grants::Ask::List(_)) {
        return out(&grants::preview(g), ExitCode::SUCCESS);
    }
    let mut cp = match controlplane::Https::new(&g.control_plane) {
        Ok(cp) => cp,
        Err(error) => return fail(&error),
    };
    match grants::run(&mut cp, g) {
        Ok((grants::Ended::Done, text)) => out(&text, ExitCode::SUCCESS),
        Ok((grants::Ended::NotHeld, text)) => out(&text, ExitCode::from(1)),
        Err(error) => fail(&error),
    }
}

/// `fx stream ls`, `fx stream mount` and `fx stream unmount`: stream listing
/// and native MQTT topic prefix mounts via the Felix control plane HTTP API.
fn stream_command(s: &stream::Given) -> ExitCode {
    let mut cp = match controlplane::Https::new(&s.control_plane) {
        Ok(cp) => cp,
        Err(error) => return fail(&error),
    };
    match stream::run(&mut cp, s) {
        Ok(text) => out(&text, ExitCode::SUCCESS),
        Err(error) => fail(&error),
    }
}

/// `fx cluster token` and `fx cluster init`.
fn cluster_command(c: &cluster::Cluster) -> ExitCode {
    if let cluster::Ask::Init(init) = &c.ask
        && !init.yes
    {
        return match cluster::preview(c, init) {
            Ok(text) => out(
                &format!("{text}Nothing was sent or run. Run it again with --yes to do it.\n"),
                ExitCode::SUCCESS,
            ),
            Err(error) => fail(&error),
        };
    }
    let store = match tokens::Store::open(&c.token_dir, &c.control_plane.tenant) {
        Ok(store) => store,
        Err(error) => return fail(&error),
    };
    let mut link = match issuer::Tls::new(&c.issuer) {
        Ok(link) => link,
        Err(error) => return fail(&error),
    };
    // The operator's client certificate from nl-people, before anything
    // connects to Felix: the control plane takes no connection without it.
    let certificate = match people::Tls::new(&c.issuer).and_then(|mut people| {
        let spki = people::operator_spki(&c.issuer)?;
        people::ensure(&store, &mut people, &spki, tokens::now())
    }) {
        Ok((path, got)) => {
            if got == people::Got::Certified && !c.json {
                let _ = writeln!(
                    std::io::stderr().lock(),
                    "fx: a new client certificate from nl-people, good for an hour"
                );
            }
            path
        }
        Err(error) => return fail(&error),
    };
    let c = &cluster::Cluster {
        control_plane: cluster::with_certificate(c, certificate.clone()),
        ..c.clone()
    };
    let mut felix = match controlplane::Https::new(&c.control_plane) {
        Ok(cp) => cp,
        Err(error) => return fail(&error),
    };
    match &c.ask {
        cluster::Ask::Token(audience) => {
            match tokens::ensure(&store, *audience, &mut link, &mut felix, tokens::now()) {
                Ok((path, got)) => {
                    let how = match got {
                        tokens::Got::Held => "held",
                        tokens::Got::Refreshed => "refreshed",
                        tokens::Got::Exchanged => "exchanged",
                    };
                    let text = if c.json {
                        let mut j = serde_json::json!({
                            "token_file": path.to_string_lossy(),
                            "cert_file": certificate.to_string_lossy(),
                            "key_file": c.issuer.key_file.to_string_lossy(),
                            "audience": audience.felix(),
                            "got": how,
                        })
                        .to_string();
                        j.push('\n');
                        j
                    } else {
                        let mut stderr = std::io::stderr().lock();
                        if got == tokens::Got::Exchanged {
                            let _ = writeln!(
                                stderr,
                                "fx: a new Felix token chain, from an issuer assertion"
                            );
                        }
                        // The token file alone on stdout, as before; the
                        // certificate to present it with, on stderr.
                        let _ = writeln!(
                            stderr,
                            "fx: present it with --cert-file {} --key-file {}",
                            certificate.display(),
                            c.issuer.key_file.display()
                        );
                        format!("{}\n", path.display())
                    };
                    out(&text, ExitCode::SUCCESS)
                }
                Err(error) => fail(&error),
            }
        }
        cluster::Ask::Init(init) => {
            let mut open = |token: &std::path::Path| {
                let conn = controlplane::CpConn {
                    token_file: Some(token.to_owned()),
                    ..c.control_plane.clone()
                };
                let cp = controlplane::Https::new(&conn)?;
                Ok(Box::new(cp) as Box<dyn controlplane::Setup>)
            };
            let ended = cluster::init(
                c,
                init,
                &cluster::Kept {
                    store: &store,
                    now: &tokens::now,
                },
                &mut link,
                &mut felix,
                &mut open,
                &mut cluster::Process,
            );
            let ended = match ended {
                Ok(ended) => ended,
                Err(error) => return fail(&error),
            };
            match ended.exit {
                cluster::Exit::Code(0) if init.programs.is_some() => out(
                    "the namespace, its caches and grants and admission are in place, and \
                     admission accepted the programs\n",
                    ExitCode::SUCCESS,
                ),
                cluster::Exit::Code(0) => out(
                    "felixd init finished: the namespace, its caches and grants and admission's spec are in place\n",
                    ExitCode::SUCCESS,
                ),
                cluster::Exit::Code(n) => stopped(
                    "cluster init",
                    &format!("{} exited with {n}", ended.last),
                    c.json,
                ),
                cluster::Exit::Signal => stopped(
                    "cluster init",
                    &format!("{} was killed by a signal", ended.last),
                    c.json,
                ),
            }
        }
    }
}

/// Prints an error, escaped, and exits 2.
fn fail(error: &str) -> ExitCode {
    let mut stderr = std::io::stderr().lock();
    let _ = writeln!(stderr, "fx: {}", render::escape(error.as_bytes()));
    ExitCode::from(2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn driver_namespace_falls_back_to_default_for_vm_and_vol_in_system() {
        let vm = computed::asked("/vm").unwrap().unwrap();
        let vm_state = computed::asked("/vm/web-1/state").unwrap().unwrap();
        let vol = computed::asked("/vol").unwrap().unwrap();
        let node = computed::asked("/node").unwrap().unwrap();
        let app = computed::asked("/app").unwrap().unwrap();

        assert_eq!(driver_namespace("system", &vm), Some("default"));
        assert_eq!(driver_namespace("system", &vm_state), Some("default"));
        assert_eq!(driver_namespace("system", &vol), Some("default"));
        assert_eq!(driver_namespace("system", &node), None);
        assert_eq!(driver_namespace("system", &app), None);
        assert_eq!(driver_namespace("default", &vm), None);
        assert_eq!(driver_namespace("staging", &vm), None);
    }
}
