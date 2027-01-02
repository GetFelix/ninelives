//! The only code in fx itself that writes to Felix, and only `fx bind` and
//! `fx unbind` reach it (I13).
//!
//! It has one write method: a conditional publish on `sys.names.in`. What
//! `fx run` and `fx library start` write is in `ninelives-start`, which
//! mission control uses too. Tests fail if this file calls anything else that
//! writes, or if another command names either.

use std::sync::Arc;
use std::time::Duration;

use felix_client::Client;
use nl_names::REQUESTS;

use ninelives_reader::conn::Conn;
use ninelives_start::writes::{Published, WriteError, within};

/// The write of `fx bind` and `fx unbind`, and nothing else.
pub(crate) trait NameRequests {
    /// Publishes `payload` on `sys.names.in` if its next offset is
    /// `expected`: a request to the name service.
    async fn publish_name_request(
        &self,
        payload: Vec<u8>,
        expected: u64,
    ) -> Result<Published, WriteError>;
}

/// The write of `fx say`, and nothing else: publishes one `getfelix:approvals/say@1`
/// call record to an approvals workload's input stream.
pub(crate) trait ApprovalAnswers {
    async fn publish_approval_say(
        &self,
        stream: &str,
        payload: Vec<u8>,
        expected: u64,
    ) -> Result<Published, WriteError>;
}

/// [`NameRequests`] and [`ApprovalAnswers`] on Felix, as the user.
pub(crate) struct Submitter {
    client: Arc<Client>,
    tenant: String,
    namespace: String,
    system: String,
    timeout: Duration,
}

impl Submitter {
    /// Writes through `client`, a connection [`ninelives_reader::felix::client`] made.
    pub(crate) fn over(client: Arc<Client>, conn: &Conn) -> Submitter {
        Submitter {
            client,
            tenant: conn.tenant.clone(),
            namespace: conn.namespace.clone(),
            system: format!("{}.sys", conn.namespace),
            timeout: conn.timeout,
        }
    }
}

impl NameRequests for Submitter {
    async fn publish_name_request(
        &self,
        payload: Vec<u8>,
        expected: u64,
    ) -> Result<Published, WriteError> {
        let publish = self.client.publish_if(
            &self.tenant,
            &self.system,
            REQUESTS,
            None,
            vec![payload],
            expected,
        );
        within(self.timeout, publish).await.map(Published::from)
    }
}

impl ApprovalAnswers for Submitter {
    async fn publish_approval_say(
        &self,
        stream: &str,
        payload: Vec<u8>,
        expected: u64,
    ) -> Result<Published, WriteError> {
        let publish = self.client.publish_if(
            &self.tenant,
            &self.namespace,
            stream,
            None,
            vec![payload],
            expected,
        );
        within(self.timeout, publish).await.map(Published::from)
    }
}

#[cfg(test)]
mod tests {
    /// The code of a source file, without its tests.
    fn code(source: &str) -> String {
        source
            .split("#[cfg(test)]")
            .next()
            .unwrap()
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect()
    }

    #[test]
    fn i13_fx_itself_writes_only_a_names_request_or_approval_answer() {
        let code = code(include_str!("intake.rs"));
        let calls: Vec<&str> = code
            .match_indices("self.client.")
            .map(|(i, _)| {
                let rest = &code[i + "self.client.".len()..];
                &rest[..rest.find('(').unwrap()]
            })
            .collect();
        assert_eq!(calls, ["publish_if", "publish_if"]);
        assert_eq!(code.matches("client.").count(), calls.len());
        assert!(code.contains("&self.system,REQUESTS,None,vec![payload],expected,"));
        assert!(code.contains("&self.namespace,stream,None,vec![payload],expected,"));
        assert_eq!(nl_names::REQUESTS, "sys.names.in");
        // A conditional publish of one record, never an append.
        for other in [
            "publish(",
            "publish_batch",
            "commit",
            "cache_put",
            "cache_delete",
            "trim",
            "lease",
        ] {
            assert!(!code.contains(other), "intake.rs names {other}");
        }
    }

    /// Every source file under `dir`, by its path from `src`, but the tests.
    fn sources(dir: &std::path::Path, under: &str, found: &mut Vec<(String, String)>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if path.is_dir() {
                sources(&path, &format!("{under}{name}/"), found);
            } else if name.ends_with(".rs") && name != "tests.rs" {
                let source = std::fs::read_to_string(&path).unwrap();
                found.push((format!("{under}{name}"), code(&source)));
            }
        }
    }

    #[test]
    fn i13_only_run_stop_library_start_bind_say_and_typed_requests_reach_the_writes() {
        // What names a way to write, and the one file here that may.
        let names = [
            ("felix_client", "intake.rs"),
            ("NameRequests", "bind.rs"),
            ("publish_name_request", "bind.rs"),
            ("ApprovalAnswers", "approvals.rs"),
            ("publish_approval_say", "approvals.rs"),
            ("Submitter", "main.rs"),
            ("felix::client(", "main.rs"),
            ("ninelives_start::connect(", "main.rs"),
            ("Intake", "run.rs"),
            ("ninelives_start::ask(", "run.rs"),
            ("ninelives_start::stop", "stop.rs"),
            ("ninelives_start::start(", ""),
            ("ninelives_start::start_checked(", "library.rs"),
            // Only `ninelives-start` itself calls these.
            ("put_module", ""),
            ("publish_request", ""),
        ];
        let mut found = Vec::new();
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        sources(&src, "", &mut found);
        assert!(found.len() > 15, "{}", found.len());
        for (file, code) in &found {
            // controlplane.rs reads the same CA file, which writes nothing.
            let code = code.replace("felix_client::root_store_from_pem_file(", "");
            for (name, may) in names {
                let itself = file == "intake.rs" && !name.contains("ninelives_start");
                if itself || file == may || (name == "Intake" && file == "library.rs") {
                    continue;
                }
                assert!(!code.contains(name), "{file} names {name}");
            }
            // Nor another part of that crate that asks.
            let asks = [
                "approvals.rs",
                "ask.rs",
                "backup.rs",
                "bind.rs",
                "run.rs",
                "stop.rs",
                "expect.rs",
                "library.rs",
                "image.rs",
                "intake.rs",
                "main.rs",
                "typed.rs",
                "credential.rs",
                "app.rs",
                "drain.rs",
                "import.rs",
                "undo.rs",
            ];
            if !asks.contains(&file.as_str()) {
                assert!(!code.contains("ninelives_start"), "{file} names it");
            }
        }
        // main.rs makes a writer for these commands alone: fx run, fx stop,
        // fx expect, fx library start, fx node drain, the typed requests,
        // fx image, fx credential, fx app, fx vm import, fx backup restore,
        // fx undo, fx bind, and fx say. Note `fx try` and `fx waiting` are
        // strictly read-only (U1).
        let main = code(include_str!("main.rs"));
        assert_eq!(main.matches("ninelives_start").count(), 13);
        assert_eq!(main.matches("ninelives_start::connect(").count(), 12);
        assert_eq!(main.matches("Submitter::over").count(), 2);
        assert_eq!(main.matches("felix::client(").count(), 2);
        let part = |start: &str, end: &str| {
            let rest = &main[main.find(start).unwrap() + start.len()..];
            rest[..rest.find(end).unwrap_or(rest.len())].to_owned()
        };
        assert!(part("Command::Run{", "Command::").contains("ninelives_start::connect("));
        assert!(part("fnworkload_state(", "///").contains("ninelives_start::connect("));
        assert_eq!(main.matches("workload_state(").count(), 4);
        assert!(part("Command::Stop{", "Command::").contains("workload_state("));
        assert!(part("Command::Start{", "Command::").contains("workload_state("));
        assert!(part("Command::Rm{", "///").contains("workload_state("));
        assert!(part("fnexpect_command(", "///").contains("ninelives_start::connect("));
        assert_eq!(main.matches("expect_command(").count(), 2);
        let bind = part("Command::Bind{", "Command::");
        assert!(bind.contains("Submitter::over") && bind.contains("felix::client("));
        let say = part("Command::Say(", "Command::");
        assert!(say.contains("Submitter::over") && say.contains("felix::client("));
        assert!(part("fnlibrary_start(", "///").contains("ninelives_start::connect("));
        // And for fx node drain, which issues typed vm/migrate requests.
        assert!(part("fnnode_drain(", "///").contains("ninelives_start::connect("));
        assert_eq!(main.matches("node_drain(").count(), 2);
        // And for fx volume, fx network and fx vm, whose one write is a typed request.
        assert!(part("fntyped_request(", "///").contains("ninelives_start::connect("));
        assert_eq!(main.matches("typed_request(").count(), 2);
        // fx image's too, each about one image.
        assert!(part("fnimage_library(", "///").contains("ninelives_start::connect("));
        assert_eq!(main.matches("image_library(").count(), 2);
        // And for fx vm import, which uploads images and submits vm/create@1.
        assert!(part("fnvm_import(", "///").contains("ninelives_start::connect("));
        assert_eq!(main.matches("vm_import(").count(), 2);
        // And for fx credential: a sealed value in the cache, and a typed request.
        let credential = part("fncredential_command(", "///");
        assert!(credential.contains("ninelives_start::connect("));
        assert!(credential.contains("ninelives_start::credential::send("));
        // And for fx backup restore: typed volume/create and vm/* requests.
        assert!(part("fnbackup_restore(", "///").contains("ninelives_start::connect("));
        assert_eq!(main.matches("backup_restore(").count(), 2);
        assert_eq!(main.matches("credential_command(").count(), 2);
        // And for fx app, whose one write is a typed request about an app.
        assert!(part("fnapp_command(", "///").contains("ninelives_start::connect("));
        assert_eq!(main.matches("app_command(").count(), 2);
        // And for live fx undo, which submits the single undo typed request.
        assert!(
            part("fnundo_command(", "fnrequest_stopped(").contains("ninelives_start::connect(")
        );
        assert_eq!(main.matches("undo_command(").count(), 2);
        // Defined once, and called once: by the library command that starts.
        assert_eq!(main.matches("library_start(").count(), 2);
        assert!(part("Command::Library(", "Command::").contains("Ask::Start(ask)=>library_start("));
    }
}
