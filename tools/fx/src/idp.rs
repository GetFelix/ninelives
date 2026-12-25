//! `fx idp add|keys|remove|list`: which identity providers a tenant's
//! people sign in with (sign-in.md, "Registering an IdP").
//!
//! An operator runs them from their own device. `add` and `keys` read the
//! provider's discovery document and key set over HTTPS here ([`web`]),
//! show each key's `kid` and SHA-256 (its RFC 7638 thumbprint), and with
//! `--yes` write both sides: Felix's `idp-issuers` with the operator's own
//! control-plane token, then Trust IdP or Keys at `nl-people`. `remove`
//! sends Untrust to `nl-people` first, so no new certificate is signed, then
//! deletes the issuer in Felix, which revokes every principal in the
//! tenant. `list` reads `nl-people`'s registry; Felix cannot list a
//! tenant's issuers yet.
//!
//! The key set both sides get is the same text: the provider's signing
//! keys that `nl-people` can check (EC P-256, RSA of 2048 bits or more),
//! each re-encoded with only its required members, `kid` and `use`.
//!
//! [`web`]: crate::web

use std::fmt::Write as _;

use ninelives_join::wire::admin::{
    Answer, Command, MAX_IDP_KEYS, MAX_KID, MAX_TWO_FACTOR_VALUE, MAX_TWO_FACTOR_VALUES, Outcome,
    Row, TrustIdp, TwoFactorRule, valid_client_id, valid_idp_issuer,
};
use ring::digest::{SHA256, digest};
use serde_json::{Value, json};

use crate::controlplane::CpConn;
use crate::issuer::{IssuerConn, base64url, hex};
use crate::render::escape;
use crate::web::{Url, Web};

/// The longest `exp - iat` Felix and `nl-people` take from a provider:
/// one hour (sign-in.md, "Registering an IdP").
pub(crate) const MAX_LIFETIME: u32 = 3600;
/// The longest refresh chain Felix starts from a provider's token: the
/// 12-hour session (sign-in.md, choice 2).
pub(crate) const REFRESH_TTL: u64 = 43_200;

/// fx's own settings for `fx idp`, beside the issuer's and the control
/// plane's.
pub(crate) const SETTINGS: [(&str, &str); 1] = [("--token-dir", "FX_TOKEN_DIR")];

/// What `fx idp` was asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Ask {
    /// Trust a provider for the tenant.
    Add {
        idp: String,
        client_id: String,
        groups_claim: Option<String>,
        two_factor: TwoFactorRule,
        yes: bool,
    },
    /// Replace a trusted provider's keys with the ones it publishes now.
    Keys {
        idp: String,
        groups_claim: Option<String>,
        yes: bool,
    },
    /// Stop trusting a provider.
    Remove { idp: String, yes: bool },
    /// Every provider `nl-people` trusts.
    List,
}

/// `fx idp`, parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IdpCommand {
    pub(crate) ask: Ask,
    pub(crate) issuer: IssuerConn,
    /// The control plane, for Felix's side, with no token file until the
    /// operator's own is made; `None` for `list`, which needs none.
    pub(crate) control_plane: Option<CpConn>,
    pub(crate) token_dir: std::path::PathBuf,
    pub(crate) json: bool,
}

/// Reads a two-factor rule: `amr:<v>[,<v>...]`, `acr:<v>[,<v>...]` or
/// `enforced-by-idp`.
pub(crate) fn two_factor(text: &str) -> Result<TwoFactorRule, String> {
    let bad = || {
        format!(
            "--two-factor is amr:<values>, acr:<values> or enforced-by-idp, not {:?}",
            escape(text.as_bytes())
        )
    };
    if text == "enforced-by-idp" {
        return Ok(TwoFactorRule::EnforcedByIdp);
    }
    let (kind, list) = text.split_once(':').ok_or_else(bad)?;
    let values: Vec<String> = list.split(',').map(str::to_owned).collect();
    if values.is_empty()
        || values.len() > MAX_TWO_FACTOR_VALUES
        || values.iter().any(|v| {
            v.is_empty()
                || v.len() > MAX_TWO_FACTOR_VALUE
                || !v.bytes().all(|b| b.is_ascii_graphic())
        })
    {
        return Err(bad());
    }
    match kind {
        "amr" => Ok(TwoFactorRule::Amr(values)),
        "acr" => Ok(TwoFactorRule::Acr(values)),
        _ => Err(bad()),
    }
}

fn rule_text(rule: &TwoFactorRule) -> String {
    match rule {
        TwoFactorRule::Amr(v) => format!("amr:{}", v.join(",")),
        TwoFactorRule::Acr(v) => format!("acr:{}", v.join(",")),
        TwoFactorRule::EnforcedByIdp => "enforced-by-idp".to_owned(),
    }
}

/// An identity provider's issuer as fx takes one: what `nl-people`'s
/// registry and Felix both take, an `https` URL without a fragment.
pub(crate) fn idp_issuer(text: &str) -> Result<String, String> {
    if valid_idp_issuer(text.as_bytes()) && Url::parse(text).is_ok() {
        Ok(text.to_owned())
    } else {
        Err(format!(
            "--idp {:?} is not an identity provider's issuer: an https URL, as its tokens' iss",
            escape(text.as_bytes())
        ))
    }
}

/// Parses the words after `fx idp`.
pub(crate) fn parse(
    args: &[String],
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<IdpCommand, String> {
    let mut args = args.iter();
    let what = args.next().map(String::as_str);
    let mut yes = false;
    let mut json = false;
    let mut own: Vec<(&str, String)> = Vec::new();
    let mut given: Vec<(&str, String)> = Vec::new();
    let own_flags = ["--idp", "--client-id", "--groups-claim", "--two-factor"];
    let settings = || {
        crate::config::ISSUER_SETTINGS
            .iter()
            .chain(crate::controlplane::SETTINGS.iter())
            .chain(SETTINGS.iter())
            .map(|(f, _)| *f)
            .filter(|f| *f != "--token-file")
    };
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--yes" => yes = true,
            "--json" => json = true,
            flag if own_flags.contains(&flag) || settings().any(|f| f == flag) => {
                let v = args.next().ok_or_else(|| format!("{flag} needs a value"))?;
                let list = if own_flags.contains(&flag) {
                    &mut own
                } else {
                    &mut given
                };
                let flag = own_flags
                    .iter()
                    .copied()
                    .chain(settings())
                    .find(|f| *f == flag)
                    .unwrap_or_default();
                if list.iter().any(|(f, _)| *f == flag) {
                    return Err(format!("{flag} given twice"));
                }
                list.push((flag, v.clone()));
            }
            "--token-file" => {
                return Err(
                    "fx idp uses your own operator token: give --token-dir, not --token-file"
                        .to_owned(),
                );
            }
            other => {
                return Err(format!(
                    "unknown word {:?} for fx idp",
                    escape(other.as_bytes())
                ));
            }
        }
    }
    let mine = |flag: &str| own.iter().find(|(f, _)| *f == flag).map(|(_, v)| v.clone());
    let need = |flag: &str| mine(flag).ok_or_else(|| format!("{flag} is required"));
    let only = |allowed: &[&str]| -> Result<(), String> {
        match own.iter().find(|(f, _)| !allowed.contains(f)) {
            Some((f, _)) => Err(format!("{f} is not for this fx idp command")),
            None => Ok(()),
        }
    };
    let ask = match what {
        Some("add") => {
            let client_id = need("--client-id")?;
            if !valid_client_id(client_id.as_bytes()) {
                return Err("--client-id is 1 to 255 visible characters".to_owned());
            }
            Ask::Add {
                idp: idp_issuer(&need("--idp")?)?,
                client_id,
                groups_claim: groups_claim(mine("--groups-claim"))?,
                two_factor: two_factor(&need("--two-factor")?)?,
                yes,
            }
        }
        Some("keys") => {
            only(&["--idp", "--groups-claim"])?;
            Ask::Keys {
                idp: idp_issuer(&need("--idp")?)?,
                groups_claim: groups_claim(mine("--groups-claim"))?,
                yes,
            }
        }
        Some("remove") => {
            only(&["--idp"])?;
            Ask::Remove {
                idp: idp_issuer(&need("--idp")?)?,
                yes,
            }
        }
        Some("list") => {
            only(&[])?;
            if yes {
                return Err("fx idp list changes nothing: it takes no --yes".to_owned());
            }
            Ask::List
        }
        _ => {
            return Err("give fx idp add, keys, remove or list".to_owned());
        }
    };
    let issuer = crate::config::issuer_conn(&given, env)?;
    crate::controlplane::spelled(&issuer.name)?;
    let get = |flag: &str, var: &str| {
        given
            .iter()
            .find(|(f, _)| *f == flag)
            .map(|(_, v)| v.clone())
            .or_else(|| env(var))
            .filter(|v| !v.is_empty())
    };
    let control_plane = if ask == Ask::List {
        None
    } else {
        Some(crate::controlplane::for_operator(&given, env)?)
    };
    let token_dir = match get("--token-dir", "FX_TOKEN_DIR") {
        Some(dir) => std::path::PathBuf::from(dir),
        None => crate::tokens::default_dir(env)
            .ok_or("--token-dir is required: neither XDG_STATE_HOME nor HOME is set")?,
    };
    if !token_dir.is_absolute() {
        return Err("--token-dir is an absolute path".to_owned());
    }
    Ok(IdpCommand {
        ask,
        issuer,
        control_plane,
        token_dir,
        json,
    })
}

fn groups_claim(claim: Option<String>) -> Result<Option<String>, String> {
    match claim {
        Some(c)
            if c.is_empty()
                || c.len() > 128
                || !c
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.:/".contains(&b)) =>
        {
            Err("--groups-claim is a claim's name, such as groups or roles".to_owned())
        }
        other => Ok(other),
    }
}

/// What a provider's discovery document says, as fx uses it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Discovery {
    pub(crate) authorization_endpoint: String,
    pub(crate) token_endpoint: String,
    pub(crate) jwks_uri: String,
}

/// Reads `<issuer>/.well-known/openid-configuration`: its `issuer` must be
/// the one asked for, exactly, and each endpoint an `https` URL.
pub(crate) fn discover(web: &mut dyn Web, issuer: &str) -> Result<Discovery, String> {
    let url = format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    );
    let body = web.get(&url)?;
    let doc: Value = serde_json::from_slice(&body)
        .map_err(|_| "the identity provider's discovery document is not JSON".to_owned())?;
    if doc.get("issuer").and_then(Value::as_str) != Some(issuer) {
        return Err(format!(
            "the discovery document at {} is for another issuer: --idp must be its iss exactly",
            escape(url.as_bytes())
        ));
    }
    let endpoint = |name: &str| -> Result<String, String> {
        let text = doc
            .get(name)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("the discovery document has no {name}"))?;
        Url::parse(text).map_err(|e| format!("its {name}: {e}"))?;
        Ok(text.to_owned())
    };
    if let Some(methods) = doc
        .get("code_challenge_methods_supported")
        .and_then(Value::as_array)
        && !methods.iter().any(|m| m.as_str() == Some("S256"))
    {
        return Err("the identity provider does not take PKCE's S256".to_owned());
    }
    Ok(Discovery {
        authorization_endpoint: endpoint("authorization_endpoint")?,
        token_endpoint: endpoint("token_endpoint")?,
        jwks_uri: endpoint("jwks_uri")?,
    })
}

/// One signing key as both sides get it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Key {
    pub(crate) kid: String,
    /// `EC P-256` or `RSA <bits>`.
    pub(crate) kind: String,
    /// Its RFC 7638 thumbprint.
    pub(crate) thumbprint: [u8; 32],
    /// Its JWK, required members, `kid` and `use` only.
    pub(crate) jwk: Value,
}

/// The provider's signing keys `nl-people` can check, re-encoded: a key
/// marked for another use, or of another type or curve, is left out; one
/// without a `kid`, a `kid` twice, or none left is refused.
pub(crate) fn keys(jwks: &[u8]) -> Result<Vec<Key>, String> {
    let doc: Value =
        serde_json::from_slice(jwks).map_err(|_| "the key set is not JSON".to_owned())?;
    let list = doc
        .get("keys")
        .and_then(Value::as_array)
        .ok_or("the key set has no keys")?;
    let mut out: Vec<Key> = Vec::new();
    for k in list {
        let text = |name: &str| k.get(name).and_then(Value::as_str);
        if text("use").is_some_and(|u| u != "sig") {
            continue;
        }
        let decoded = |name: &str| -> Result<Vec<u8>, String> {
            text(name)
                .and_then(base64url_decode)
                .ok_or_else(|| format!("a key's {name} does not read"))
        };
        let (kind, members, jwk_rest) = match (text("kty"), text("crv")) {
            (Some("EC"), Some("P-256")) => {
                let (x, y) = (decoded("x")?, decoded("y")?);
                if x.len() != 32 || y.len() != 32 {
                    return Err("an EC key's x or y is not 32 bytes".to_owned());
                }
                let (x, y) = (base64url(&x), base64url(&y));
                (
                    "EC P-256".to_owned(),
                    format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#),
                    json!({"kty": "EC", "crv": "P-256", "x": x, "y": y}),
                )
            }
            (Some("RSA"), _) => {
                let (n, e) = (decoded("n")?, decoded("e")?);
                let bits = n.iter().skip_while(|b| **b == 0).count().saturating_mul(8);
                if bits < 2048 {
                    return Err("an RSA key has fewer than 2048 bits".to_owned());
                }
                let (n, e) = (base64url(&n), base64url(&e));
                (
                    format!("RSA {bits}"),
                    format!(r#"{{"e":"{e}","kty":"RSA","n":"{n}"}}"#),
                    json!({"kty": "RSA", "n": n, "e": e}),
                )
            }
            _ => continue,
        };
        let kid = text("kid")
            .filter(|k| (1..=MAX_KID).contains(&k.len()) && k.bytes().all(|b| b.is_ascii_graphic()))
            .ok_or("a signing key has no kid fx can carry")?
            .to_owned();
        if out.iter().any(|o| o.kid == kid) {
            return Err(format!(
                "the key set has kid {:?} twice",
                escape(kid.as_bytes())
            ));
        }
        let mut jwk = jwk_rest;
        if let Some(map) = jwk.as_object_mut() {
            map.insert("kid".to_owned(), Value::from(kid.clone()));
            map.insert("use".to_owned(), Value::from("sig"));
        }
        let thumbprint: [u8; 32] = digest(&SHA256, members.as_bytes())
            .as_ref()
            .try_into()
            .map_err(|_| "a thumbprint is not 32 bytes".to_owned())?;
        out.push(Key {
            kid,
            kind,
            thumbprint,
            jwk,
        });
    }
    if out.is_empty() {
        return Err("the key set holds no EC P-256 or RSA signing key".to_owned());
    }
    if out.len() > MAX_IDP_KEYS {
        return Err(format!(
            "the key set holds more than {MAX_IDP_KEYS} signing keys"
        ));
    }
    Ok(out)
}

/// The key set both sides get, as JSON text.
pub(crate) fn key_set(keys: &[Key]) -> String {
    json!({ "keys": keys.iter().map(|k| k.jwk.clone()).collect::<Vec<_>>() }).to_string()
}

/// Felix's issuer config for the tenant (sign-in.md, "Registering an
/// IdP"): the client id as the one audience, the keys inline, tokens of at
/// most `lifetime` seconds, 12-hour refresh chains, `sub` as the subject
/// and the groups claim if there is one.
pub(crate) fn felix_config(
    idp: &str,
    client_id: &str,
    keys: &[Key],
    lifetime: u32,
    groups_claim: Option<&str>,
) -> Value {
    json!({
        "issuer": idp,
        "audiences": [client_id],
        "jwks": { "keys": keys.iter().map(|k| k.jwk.clone()).collect::<Vec<_>>() },
        "max_token_lifetime_seconds": lifetime,
        "refresh_ttl_seconds": REFRESH_TTL,
        "claim_mappings": { "subject_claim": "sub", "groups_claim": groups_claim },
    })
}

/// Felix's `idp-issuers` calls fx makes. Tests use a fake.
pub(crate) trait Issuers {
    /// Creates or replaces the issuer's config in the tenant.
    fn upsert_issuer(&mut self, config: &Value) -> Result<(), String>;
    /// Deletes the issuer in the tenant: whether there was one.
    fn delete_issuer(&mut self, issuer: &str) -> Result<bool, String>;
}

/// `nl-people`'s registry, as far as fx goes: one Admin command.
pub(crate) trait Registry {
    fn ask(&mut self, command: &Command) -> Result<Answer, String>;
}

impl<P: crate::people::People> Registry for P {
    fn ask(&mut self, command: &Command) -> Result<Answer, String> {
        crate::people::People::ask(self, command)
    }
}

/// `nl-people`'s rows.
pub(crate) fn list(registry: &mut dyn Registry) -> Result<Vec<Row>, String> {
    let answer = registry.ask(&Command::Idps)?;
    match (answer.outcome, answer.page) {
        (Outcome::Done, Some(page)) => Ok(page.rows),
        (Outcome::Done, None) => Ok(Vec::new()),
        (outcome, _) => Err(format!("nl-people answered {outcome:?} to IdPs")),
    }
}

fn row_for<'a>(
    rows: &'a [Row],
    tenant: &str,
    idp: &str,
) -> Option<&'a ninelives_join::wire::admin::IdpRow> {
    rows.iter().find_map(|r| match r {
        Row::Idp(row) if row.tenant == tenant && row.issuer == idp => Some(&**row),
        _ => None,
    })
}

fn key_lines(out: &mut String, keys: &[Key]) {
    for k in keys {
        let _ = writeln!(
            out,
            "  kid {}  {}  SHA-256 {}",
            escape(k.kid.as_bytes()),
            k.kind,
            hex(&k.thumbprint)
        );
    }
}

/// The keys a provider publishes now, read through its discovery document.
pub(crate) fn published(web: &mut dyn Web, idp: &str) -> Result<Vec<Key>, String> {
    let found = discover(web, idp)?;
    keys(&web.get(&found.jwks_uri)?)
}

/// `fx idp add`'s preview: what it read and what it would write.
pub(crate) fn add_preview(
    tenant: &str,
    idp: &str,
    client_id: &str,
    groups_claim: Option<&str>,
    rule: &TwoFactorRule,
    keys: &[Key],
) -> String {
    let mut out = format!(
        "Trust {} for tenant {} with client id {}:\n",
        escape(idp.as_bytes()),
        escape(tenant.as_bytes()),
        escape(client_id.as_bytes())
    );
    key_lines(&mut out, keys);
    let _ = writeln!(
        out,
        "Groups from claim {}; second factor {}; tokens of at most {MAX_LIFETIME} s; sessions of \
         at most 12 hours.",
        groups_claim.map_or_else(
            || "(none: grants by person only)".to_owned(),
            |g| escape(g.as_bytes())
        ),
        escape(rule_text(rule).as_bytes()),
    );
    out.push_str(
        "Compare each kid and SHA-256 with what the identity provider shows. The client id must be \
         registered for NineLives alone: another app holding it could choose the nonce, and so \
         the key a certificate is signed for.\n\
         It writes Felix's issuer for the tenant, then Trust IdP at nl-people.\n",
    );
    out
}

/// `fx idp add --yes`: Felix, then `nl-people`.
pub(crate) fn add(
    felix: &mut dyn Issuers,
    registry: &mut dyn Registry,
    tenant: &str,
    trust: &TrustIdp,
    keys: &[Key],
    groups_claim: Option<&str>,
) -> Result<String, String> {
    felix.upsert_issuer(&felix_config(
        &trust.issuer,
        &trust.client_id,
        keys,
        trust.max_lifetime,
        groups_claim,
    ))?;
    let answer = registry
        .ask(&Command::TrustIdp(Box::new(trust.clone())))
        .map_err(|e| format!("Felix trusts the issuer now, but nl-people: {e}; run it again"))?;
    match answer.outcome {
        Outcome::Done => Ok(format!(
            "{} is trusted for tenant {}, in Felix and at nl-people\n",
            escape(trust.issuer.as_bytes()),
            escape(tenant.as_bytes())
        )),
        _ => Err(
            "Felix trusts the issuer now, but nl-people refused Trust IdP: it already trusts it \
             for this tenant otherwise (fx idp list), or the key set or issuer is not one it takes"
                .to_owned(),
        ),
    }
}

/// `fx idp keys`: the keys `nl-people` holds, the keys published now, and
/// which would go. With `yes`, Felix then `nl-people`.
pub(crate) fn rotate(
    felix: Option<&mut dyn Issuers>,
    registry: &mut dyn Registry,
    tenant: &str,
    idp: &str,
    keys: &[Key],
    groups_claim: Option<&str>,
) -> Result<String, String> {
    let rows = list(registry)?;
    let held = row_for(&rows, tenant, idp).ok_or_else(|| {
        format!(
            "nl-people does not trust {} for tenant {}: fx idp add first",
            escape(idp.as_bytes()),
            escape(tenant.as_bytes())
        )
    })?;
    let mut out = format!("Keys of {} now:\n", escape(idp.as_bytes()));
    key_lines(&mut out, keys);
    let gone: Vec<&(_, String)> = held
        .keys
        .iter()
        .filter(|(t, _)| !keys.iter().any(|k| k.thumbprint == *t))
        .collect();
    for (t, kid) in &gone {
        let _ = writeln!(
            out,
            "  goes: kid {}  SHA-256 {}",
            escape(kid.as_bytes()),
            hex(t)
        );
    }
    if !gone.is_empty() {
        out.push_str(
            "Taking a key out revokes every principal in the tenant in Felix: everyone signs in \
             again.\n",
        );
    }
    let Some(felix) = felix else {
        return Ok(out);
    };
    let config = felix_config(idp, &held.client_id, keys, held.max_lifetime, groups_claim);
    felix.upsert_issuer(&config)?;
    let answer = registry.ask(&Command::IdpKeys {
        tenant: tenant.to_owned(),
        issuer: idp.to_owned(),
        jwks: key_set(keys),
    })?;
    if answer.outcome != Outcome::Done {
        return Err(format!(
            "Felix has the new keys, but nl-people answered {:?} to Keys; run it again",
            answer.outcome
        ));
    }
    out.push_str("Felix and nl-people hold these keys now.\n");
    Ok(out)
}

/// `fx idp remove --yes`: Untrust at `nl-people`, so no new certificate is
/// signed, then Felix's delete, which revokes the tenant's principals.
pub(crate) fn remove(
    felix: &mut dyn Issuers,
    registry: &mut dyn Registry,
    tenant: &str,
    idp: &str,
) -> Result<String, String> {
    let shown = escape(idp.as_bytes());
    let people = registry.ask(&Command::Untrust {
        tenant: tenant.to_owned(),
        issuer: idp.to_owned(),
    })?;
    let at_people = match people.outcome {
        Outcome::Done => "removed at nl-people",
        Outcome::NotFound => "not trusted at nl-people",
        Outcome::Refused => return Err("nl-people refused Untrust".to_owned()),
    };
    let found = felix
        .delete_issuer(idp)
        .map_err(|e| format!("{shown} is {at_people}, but Felix: {e}; run it again"))?;
    let in_felix = if found {
        "removed in Felix, which ended every session in the tenant"
    } else {
        "not trusted in Felix"
    };
    Ok(format!("{shown}: {at_people}; {in_felix}\n"))
}

/// `fx idp list`, as text.
pub(crate) fn list_text(rows: &[Row]) -> String {
    let mut out = String::new();
    for r in rows {
        let Row::Idp(row) = r else { continue };
        let _ = writeln!(
            out,
            "{} {}  client {}  {}  tokens {} s  set by {} at {}",
            escape(row.tenant.as_bytes()),
            escape(row.issuer.as_bytes()),
            escape(row.client_id.as_bytes()),
            escape(rule_text(&row.two_factor).as_bytes()),
            row.max_lifetime,
            escape(row.operator.as_bytes()),
            crate::issuer::millis(row.time),
        );
        for (t, kid) in &row.keys {
            let _ = writeln!(out, "  kid {}  SHA-256 {}", escape(kid.as_bytes()), hex(t));
        }
        let _ = writeln!(
            out,
            "  people sign in with: fx login --idp {} --client-id {} --tenant {}",
            escape(row.issuer.as_bytes()),
            escape(row.client_id.as_bytes()),
            escape(row.tenant.as_bytes()),
        );
    }
    if out.is_empty() {
        out.push_str("nl-people trusts no identity provider\n");
    }
    out
}

/// `fx idp list --json`: one object.
pub(crate) fn list_json(rows: &[Row]) -> String {
    let list: Vec<Value> = rows
        .iter()
        .filter_map(|r| match r {
            Row::Idp(row) => Some(json!({
                "tenant": row.tenant,
                "issuer": row.issuer,
                "client_id": row.client_id,
                "two_factor": rule_text(&row.two_factor),
                "max_token_lifetime_seconds": row.max_lifetime,
                "keys": row.keys.iter().map(|(t, kid)| json!({"kid": kid, "sha256": hex(t)})).collect::<Vec<_>>(),
                "operator": row.operator,
                "time": crate::issuer::millis(row.time),
            })),
            _ => None,
        })
        .collect();
    let mut text = json!({ "idps": list }).to_string();
    text.push('\n');
    text
}

/// Base64url without padding, strictly: one spelling for each value.
pub(crate) fn base64url_decode(text: &str) -> Option<Vec<u8>> {
    let value = |c: u8| -> Option<u32> {
        let v = match c {
            b'A'..=b'Z' => c.checked_sub(b'A')?,
            b'a'..=b'z' => c.checked_sub(b'a')?.checked_add(26)?,
            b'0'..=b'9' => c.checked_sub(b'0')?.checked_add(52)?,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        Some(u32::from(v))
    };
    let mut out = Vec::with_capacity(text.len());
    for chunk in text.as_bytes().chunks(4) {
        let mut acc: u32 = 0;
        for &c in chunk {
            acc = acc.checked_shl(6)? | value(c)?;
        }
        let [_, b1, b2, b3] = match chunk.len() {
            4 => acc.to_be_bytes(),
            3 if acc & 0x3 == 0 => acc.checked_shr(2)?.checked_shl(8)?.to_be_bytes(),
            2 if acc & 0xf == 0 => acc.checked_shr(4)?.checked_shl(16)?.to_be_bytes(),
            _ => return None,
        };
        out.extend([b1, b2, b3].into_iter().take(chunk.len().checked_sub(1)?));
    }
    Some(out)
}

#[cfg(test)]
pub(crate) mod tests;
