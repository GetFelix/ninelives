//! A cluster, read as the person using the app. In the desktop build only.

use std::io::Write;
use std::path::{Path, PathBuf};

use ninelives_reader::conn::Conn;
use ninelives_reader::felix::Felix;
use ninelives_reader::settings::{self, Fault, Setting};

use crate::connect::{Check, FIELDS, Form};
use crate::follow::cut;

/// The form with what is known: the environment, or else what the last check
/// that passed left.
pub(crate) fn settings() -> Form {
    let kept = kept_at()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .unwrap_or_default();
    let mut form = Form::of(|var| {
        std::env::var(var)
            .ok()
            .filter(|v| !v.is_empty())
            .or_else(|| kept_value(&kept, var))
    });
    // With every setting known, there is nothing to ask first.
    form.begin = form.complete();
    form
}

/// The settings that name a file.
const PATHS: [Setting; 4] = [
    Setting::TokenFile,
    Setting::CaFile,
    Setting::CertFile,
    Setting::KeyFile,
];

/// The settings with every path whole, so they mean the same the next time,
/// wherever the app is started from. `~/` is the home directory, as in a
/// shell.
fn whole(form: &Form, home: Option<&Path>, here: Option<&Path>) -> Form {
    let mut out = form.clone();
    for (field, value) in FIELDS.iter().zip(out.values.iter_mut()) {
        let text = value.trim();
        if text.is_empty() || !PATHS.iter().any(|p| p.var() == field.var) {
            continue;
        }
        let base = match text.strip_prefix("~/") {
            Some(rest) => home.map(|h| h.join(rest)),
            // An absolute path replaces the directory it is joined to.
            None => here.map(|h| h.join(text)),
        };
        if let Some(path) = base.as_deref().and_then(Path::to_str) {
            *value = path.to_string();
        }
    }
    out
}

/// The form with its paths whole, from this home and working directory.
fn here(form: &Form) -> Form {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let here = std::env::current_dir().ok();
    whole(form, home.as_deref(), here.as_deref())
}

/// The connection the form's settings describe.
pub(crate) fn conn(form: &Form) -> Result<Conn, Vec<(Setting, Fault)>> {
    let form = here(form);
    settings::conn(&|s: Setting| form.get(s.var()))
}

/// Connects and reads once.
pub(crate) async fn check(form: &Form) -> Check {
    let form = &here(form);
    let conn = match conn(form) {
        Ok(conn) => conn,
        Err(faults) => {
            return Check::Failed(faults.into_iter().map(|(s, f)| (s.var(), say(f))).collect());
        }
    };
    if let Err(faults) = Felix::check(&conn).await {
        // Partly the broker's own words.
        return Check::Failed(
            faults
                .into_iter()
                .map(|(s, why)| (s.var(), cut(&why, 1_000)))
                .collect(),
        );
    }
    let read = format!(
        "Your token may read tenant {}, namespace {}.",
        conn.tenant, conn.namespace
    );
    let (said, kept) = match kept_at().map(|p| keep(&p, form)) {
        Some(Ok(())) => (read, true),
        Some(Err(why)) => (
            format!("{read} The settings could not be kept: {why}."),
            false,
        ),
        None => (
            format!("{read} The settings were not kept: there is no home directory."),
            false,
        ),
    };
    Check::Passed { said, kept }
}

fn say(fault: Fault) -> String {
    match fault {
        Fault::Missing => "This is required.".to_string(),
        Fault::Apart => "A certificate and its key go together. This one is missing.".to_string(),
        Fault::Bad(why) => format!("This cannot be used: {why}."),
    }
}

/// Where the settings are kept, beside other programs' in this system's place.
fn kept_at() -> Option<PathBuf> {
    let set = |var: &str| {
        std::env::var_os(var)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    let base = if cfg!(target_os = "macos") {
        set("HOME")?.join("Library/Application Support")
    } else {
        set("XDG_CONFIG_HOME").or_else(|| Some(set("HOME")?.join(".config")))?
    };
    Some(base.join("ninelives/mission-control.env"))
}

/// One `VARIABLE=value` a line.
fn kept_value(kept: &str, var: &str) -> Option<String> {
    kept.lines()
        .find_map(|l| l.strip_prefix(var)?.strip_prefix('='))
        .map(str::to_string)
}

/// Keeps the settings for the next start: names and paths, no secret. Written
/// beside the old file and moved over it, so a crash leaves one or the other.
fn keep(path: &Path, form: &Form) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let new = path.with_extension("new");
    let mut file = std::fs::File::create(&new)?;
    for field in FIELDS {
        if let Some(value) = form.get(field.var).filter(|v| !v.contains(['\n', '\r'])) {
            writeln!(file, "{}={value}", field.var)?;
        }
    }
    file.sync_all()?;
    std::fs::rename(&new, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_form_has_the_readers_settings_in_order() {
        let form: Vec<&str> = FIELDS.iter().map(|f| f.var).collect();
        let reader: Vec<&str> = Setting::ALL.iter().map(|s| s.var()).collect();
        assert_eq!(form, reader);
    }

    #[test]
    fn what_the_form_calls_required_is_what_the_reader_misses() {
        let missed: Vec<&str> = settings::conn(&|_| None)
            .err()
            .unwrap_or_default()
            .iter()
            .map(|(s, _)| s.var())
            .collect();
        for f in FIELDS {
            assert_eq!(missed.contains(&f.var), f.required, "{}", f.var);
        }
    }

    #[test]
    fn a_path_is_made_whole_and_nothing_else_is() {
        let form = Form::of(|var| {
            Some(
                match var {
                    "FX_TOKEN_FILE" => "~/felix/token",
                    "FX_CA_FILE" => "ca.pem",
                    "FX_CERT_FILE" => "/etc/cert.pem",
                    "FX_TENANT" => "acme",
                    _ => return None,
                }
                .to_string(),
            )
        });
        let got = whole(
            &form,
            Some(Path::new("/home/sam")),
            Some(Path::new("/work")),
        );
        assert_eq!(
            got.get("FX_TOKEN_FILE").as_deref(),
            Some("/home/sam/felix/token")
        );
        assert_eq!(got.get("FX_CA_FILE").as_deref(), Some("/work/ca.pem"));
        assert_eq!(got.get("FX_CERT_FILE").as_deref(), Some("/etc/cert.pem"));
        assert_eq!(got.get("FX_TENANT").as_deref(), Some("acme"));
        assert_eq!(got.get("FX_KEY_FILE"), None);
    }

    #[test]
    fn settings_come_back_as_they_were_kept() {
        let dir = std::env::temp_dir().join(format!("mission-control-{}", std::process::id()));
        let path = dir.join("a/mission-control.env");
        let form = Form::of(|var| (var != "FX_KEY_FILE").then(|| format!("{var} = x")));
        keep(&path, &form).unwrap();
        let kept = std::fs::read_to_string(&path).unwrap();
        let again = Form::of(|var| kept_value(&kept, var));
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(again, form);
    }
}
