//! A cluster, read as the person using the app. In the desktop build only.

use std::io::Write;
use std::path::{Path, PathBuf};

use ninelives_reader::felix::Felix;
use ninelives_reader::settings::{self, Fault, Setting};

use crate::connect::{Check, FIELDS, Form};

/// The form with what is known: the environment, or else what the last check
/// that passed left.
pub(crate) fn settings() -> Form {
    let kept = kept_at()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .unwrap_or_default();
    Form::of(|var| {
        std::env::var(var)
            .ok()
            .filter(|v| !v.is_empty())
            .or_else(|| kept_value(&kept, var))
    })
}

/// Connects and reads once.
pub(crate) async fn check(form: &Form) -> Check {
    let conn = match settings::conn(&|s: Setting| form.get(s.var())) {
        Ok(conn) => conn,
        Err(faults) => {
            return Check::Failed(faults.into_iter().map(|(s, f)| (s.var(), say(f))).collect());
        }
    };
    if let Err(faults) = Felix::check(&conn).await {
        return Check::Failed(faults.into_iter().map(|(s, why)| (s.var(), why)).collect());
    }
    let read = format!(
        "Your token may read tenant {}, namespace {}.",
        conn.tenant, conn.namespace
    );
    Check::Passed(match kept_at().map(|p| keep(&p, form)) {
        Some(Ok(())) => read,
        Some(Err(why)) => format!("{read} The settings could not be kept: {why}."),
        None => format!("{read} The settings were not kept: there is no home directory."),
    })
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
