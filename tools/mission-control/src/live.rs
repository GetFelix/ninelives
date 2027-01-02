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

/// Private state path (`0700` dir, `0600` file) for the short-lived Felix
/// broker access token obtained via OIDC PKCE exchange.
pub(crate) fn oidc_token_path(tenant: &str) -> Option<PathBuf> {
    let set = |var: &str| {
        std::env::var_os(var)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    let base = if cfg!(target_os = "macos") {
        set("HOME")?.join("Library/Caches")
    } else {
        set("XDG_STATE_HOME").or_else(|| Some(set("HOME")?.join(".local/state")))?
    };
    let safe_tenant: String = tenant
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let dir_name = if safe_tenant.is_empty() || safe_tenant.starts_with('.') {
        "default".to_string()
    } else {
        safe_tenant
    };
    Some(
        base.join("ninelives-mission-control")
            .join("oidc")
            .join(dir_name)
            .join("broker.jwt"),
    )
}

/// Reads optional OIDC sign-in defaults from environment variables on desktop.
pub(crate) fn oidc_defaults(form: &Form) -> crate::connect::OidcDraft {
    let env = |var: &str| {
        std::env::var(var)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_default()
    };
    let groups_claim = env("FX_OIDC_GROUPS_CLAIM");
    crate::connect::OidcDraft {
        issuer_url: env("FX_OIDC_ISSUER"),
        client_id: env("FX_OIDC_CLIENT_ID"),
        control_plane: env("FX_CONTROL_PLANE"),
        tenant: form.get("FX_TENANT").unwrap_or_else(|| env("FX_TENANT")),
        groups_claim: if groups_claim.is_empty() {
            "groups".to_string()
        } else {
            groups_claim
        },
    }
}

/// One `VARIABLE=value` a line, tolerating an optional leading `export ` and
/// surrounding single or double quotes.
fn kept_value(kept: &str, var: &str) -> Option<String> {
    kept.lines().find_map(|line| {
        let trimmed = line.trim();
        let body = trimmed.strip_prefix("export ").unwrap_or(trimmed).trim();
        let raw = body.strip_prefix(var)?.strip_prefix('=')?.trim();
        let unquoted = raw
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
            .unwrap_or(raw);
        (!unquoted.is_empty()).then(|| unquoted.to_string())
    })
}

/// Auto-discovers local NineLives dev clusters (`$NINELIVES_DEV` /
/// `~/.ninelives-dev`) and saved `fx` / Mission Control config files on the
/// local machine. Desktop-only (I2: web builds never inspect host paths).
pub(crate) fn discover_clusters() -> Vec<crate::connect::DiscoveredCluster> {
    let dev_dir = std::env::var_os("NINELIVES_DEV")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".ninelives-dev"))
        });

    let mut configs = Vec::new();
    if let Some(p) = kept_at() {
        configs.push(p);
    }
    let xdg = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|h| h.join(".config"))
        });
    if let Some(base) = xdg {
        for rel in ["ninelives/fx.env", "fx/env", "fx/config.env"] {
            let candidate = base.join(rel);
            if !configs.contains(&candidate) {
                configs.push(candidate);
            }
        }
    }
    discover_in(dev_dir.as_deref(), &configs)
}

fn discover_in(
    dev_dir: Option<&Path>,
    config_files: &[PathBuf],
) -> Vec<crate::connect::DiscoveredCluster> {
    let mut found: Vec<crate::connect::DiscoveredCluster> = Vec::new();

    if let Some(root) = dev_dir {
        let op = root.join("operator");
        let ca = op.join("cluster.pem");
        let token = op.join("tokens").join("dev-cluster").join("broker.jwt");
        if ca.is_file() && token.is_file() {
            let cert = op.join("tokens").join("dev-cluster").join("operator.pem");
            let key = op.join("operator-key.pem");
            let has_mtls = cert.is_file() && key.is_file();
            let switch_up = root.join("run").join("switch.sock").exists();
            let ca_s = ca.to_string_lossy().into_owned();
            let tok_s = token.to_string_lossy().into_owned();
            let cert_s = has_mtls.then(|| cert.to_string_lossy().into_owned());
            let key_s = has_mtls.then(|| key.to_string_lossy().into_owned());
            let form = Form::of(|var| match var {
                "FX_BROKERS" => Some("10.77.0.21:5000".to_string()),
                "FX_SERVER_NAME" => Some("broker.issuer.dev-cluster.internal".to_string()),
                "FX_TENANT" => Some("dev-cluster".to_string()),
                "FX_NAMESPACE" => Some("system".to_string()),
                "FX_TOKEN_FILE" => Some(tok_s.clone()),
                "FX_CA_FILE" => Some(ca_s.clone()),
                "FX_CERT_FILE" => cert_s.clone(),
                "FX_KEY_FILE" => key_s.clone(),
                _ => None,
            });
            found.push(crate::connect::DiscoveredCluster {
                title: "Local Dev Cluster".to_string(),
                badge: if switch_up {
                    "Local Dev Cluster · Ready to connect".to_string()
                } else {
                    "Local Dev Cluster · Configured".to_string()
                },
                ready: switch_up,
                source: root.to_string_lossy().into_owned(),
                summary: "10.77.0.21:5000 · dev-cluster / system".to_string(),
                form,
            });
        }
    }

    for path in config_files {
        let Ok(raw) = std::fs::read_to_string(path) else {
            continue;
        };
        let form = Form::of(|var| kept_value(&raw, var));
        if !form.complete() {
            continue;
        }
        let brokers = form.get("FX_BROKERS").unwrap_or_default();
        let tenant = form.get("FX_TENANT").unwrap_or_default();
        let namespace = form
            .get("FX_NAMESPACE")
            .unwrap_or_else(|| "default".to_string());
        let dup = found.iter().any(|c| {
            c.form.get("FX_BROKERS").as_deref() == Some(brokers.as_str())
                && c.form.get("FX_TENANT").as_deref() == Some(tenant.as_str())
        });
        if dup {
            continue;
        }
        let server = form
            .get("FX_SERVER_NAME")
            .unwrap_or_else(|| "Saved cluster".to_string());
        found.push(crate::connect::DiscoveredCluster {
            title: server,
            badge: "Saved Cluster · Ready to connect".to_string(),
            ready: true,
            source: path.to_string_lossy().into_owned(),
            summary: format!("{brokers} · {tenant} / {namespace}"),
            form,
        });
    }

    found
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

    #[test]
    fn discovers_local_dev_cluster_and_fx_config_files() {
        let dir =
            std::env::temp_dir().join(format!("mission-control-discover-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let dev = dir.join("ninelives-dev");
        let tokens = dev.join("operator/tokens/dev-cluster");
        std::fs::create_dir_all(&tokens).unwrap();
        std::fs::create_dir_all(dev.join("run")).unwrap();
        std::fs::write(dev.join("operator/cluster.pem"), "ca").unwrap();
        std::fs::write(tokens.join("broker.jwt"), "tok").unwrap();
        std::fs::write(dev.join("run/switch.sock"), "").unwrap();

        let env_file = dir.join("fx.env");
        std::fs::write(
            &env_file,
            "export FX_BROKERS=\"10.0.0.11:5000\"\nFX_SERVER_NAME=lab-west\nFX_TENANT=getfelix\nFX_TOKEN_FILE=/tmp/tok\nFX_CA_FILE=/tmp/ca.pem\n",
        )
        .unwrap();

        let found = discover_in(Some(&dev), &[env_file]);
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(found.len(), 2);
        let first = found.first().unwrap();
        assert_eq!(first.badge, "Local Dev Cluster · Ready to connect");
        assert!(first.ready);
        assert_eq!(
            first.form.get("FX_BROKERS").as_deref(),
            Some("10.77.0.21:5000")
        );
        assert_eq!(first.form.get("FX_TENANT").as_deref(), Some("dev-cluster"));

        let second = found.get(1).unwrap();
        assert_eq!(second.title, "lab-west");
        assert_eq!(second.badge, "Saved Cluster · Ready to connect");
        assert_eq!(
            second.form.get("FX_BROKERS").as_deref(),
            Some("10.0.0.11:5000")
        );
    }
}
