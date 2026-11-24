// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `open` is the plane's migration (IF 7.2, round 31; MIGRATE-ON-BOOT r41): every load path (boot, reload, admin
//! install) judges the settings bag here, converts an older `agents:` section to the canonical settings, and hands
//! the core config the older shape held back through `Open::settled`:
//!
//! - an agent's `url`, its `cert_spki`/`mtls` pin, its client identity and its leased `upstream_credential` become
//!   core-owned fields inside `agents.<agent>` (the connector enforces the pin, core leases the credential);
//! - a `jws_issuer_key` root (and any approved fingerprint) becomes `CORE_CFG(TRUST_APPROVAL, <agent>, ...)`, which
//!   core uses only to answer the plane's `TRUST(TRUST_VERIFY)` intent;
//! - the plane keeps member names, the pin mechanism word, the two cadence strings and attached hooks.
//!
//! The marker is `format`: absent = the 1.5.x shape (flat section, or wrapped in `agents:`); `2` = current (one
//! read, the canonical bag returned to core as CONFIG); anything newer is refused R_VERSION, text starting NEWER.

use std::collections::BTreeMap;

use busbar_plugin_abi::fail::{refused, Fail};
use serde::Deserialize;
use sonic_rs::{json, JsonValueTrait, Value};

/// The settings format this plugin writes and reads as current.
pub(crate) const FORMAT: u64 = 2;

/// Where core writes its top-level `public_url` in the bag (D_PUBLIC_URL_PATH `/public_url`).
const PUBLIC_URL: &str = "public_url";

/// One registration as the plane itself keeps it (everything else lives in core's `upstreams:`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AgentCfg {
    #[serde(default)]
    pub browser_origins: Vec<String>,
    /// The pin mechanism word: `jws_issuer_key`, `cert_spki`, `mtls` or `unpinned`.
    pub pin: Mechanism,
    /// `<n><s|m|h|d>`: the longest a card verification is reused.
    #[serde(default)]
    pub reverify_ttl: Option<String>,
    /// How long after a drift a clean answer is disbelieved.
    #[serde(default)]
    pub recovery_backoff: Option<String>,
    /// Hooks attached to this agent.
    #[serde(default)]
    pub hooks: Vec<String>,
}

/// The authenticity root a registration names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Mechanism {
    JwsIssuerKey,
    CertSpki,
    Mtls,
    Unpinned,
}

impl Mechanism {
    fn token(self) -> &'static str {
        match self {
            Mechanism::JwsIssuerKey => "jws_issuer_key",
            Mechanism::CertSpki => "cert_spki",
            Mechanism::Mtls => "mtls",
            Mechanism::Unpinned => "unpinned",
        }
    }
}

/// What judging a bag produced.
#[derive(Debug)]
pub(crate) struct Settled {
    /// Normalized CONFIG, including an unchanged canonical bag.
    pub config: Option<Vec<u8>>,
    /// Always empty: registration dial facts are returned inside CONFIG.
    pub upstreams: Vec<(String, Vec<u8>)>,
    /// `(agent, approval JSON)` for `CORE_CFG(TRUST_APPROVAL)`.
    pub approvals: Vec<(String, Vec<u8>)>,
    /// The registrations the instance serves.
    pub agents: BTreeMap<String, AgentCfg>,
    /// The section-level hook names (attached by core; kept so the bag round-trips).
    pub hooks: Vec<String>,
    /// Core's `public_url`, as bound (None when the bag held none).
    pub public_url: Option<String>,
    /// `agents.push.ca`: the `$trust` handle core bound the operator CA to (D_TRUST_PATH `/push/ca`), which a
    /// delivery to a caller's webhook is pinned to; None = the public roots.
    pub push_ca: Option<u32>,
}

/// The canonical shape (format 2).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Current {
    format: u64,
    /// Written by core at D_PUBLIC_URL_PATH.
    #[serde(default)]
    public_url: Option<String>,
    #[serde(default)]
    hooks: Vec<String>,
    #[serde(default)]
    push: Option<PushCfg>,
    #[serde(default)]
    agents: BTreeMap<String, AgentCfg>,
}

/// The reserved `agents.push` block: the operator CA busbar's deliveries to callers' webhooks are pinned to.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PushCfg {
    ca: TrustRef,
}

/// A D_TRUST_PATH position as core's binder leaves it: `{"$trust": n}`; the PEM never reaches the plane.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustRef {
    #[serde(rename = "$trust")]
    handle: u32,
}

/// `agents.push`, judged: its CA's handle.
fn push_ca(value: &Value) -> Result<u32, Fail> {
    sonic_rs::from_value::<PushCfg>(value)
        .map(|push| push.ca.handle)
        .map_err(|e| {
            config_error(format!(
                "agents.push must be `{{ca: <PEM>}}`, the operator CA busbar's push deliveries trust in place of \
                 the public roots: {e}"
            ))
        })
}

/// 1.5.x: one `agents.<name>` entry.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OldAgent {
    /// Core owns `url` and lifts it off the bag before the plane reads it, so it may be absent here.
    #[serde(default)]
    url: Option<String>,
    pin: OldPin,
    #[serde(default)]
    client_identity: Option<Value>,
    #[serde(default)]
    allow_private: Option<bool>,
    #[serde(default)]
    reverify_ttl: Option<String>,
    #[serde(default)]
    recovery_backoff: Option<String>,
    #[serde(default)]
    upstream_credentials: Option<String>,
    #[serde(default)]
    upstream_credential: Option<OldCredential>,
    #[serde(default)]
    egress_scopes: Vec<String>,
    #[serde(default)]
    hooks: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OldPin {
    mechanism: Mechanism,
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    fingerprint: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OldCredential {
    secret: Value,
    #[serde(default)]
    placement: Placement,
    lease_ttl_ms: u64,
}

/// `bearer` or `{header: <name>}` (also the spelled-out `{bearer: ...}`).
#[derive(Deserialize, Default)]
#[serde(untagged)]
enum Placement {
    #[default]
    Absent,
    Word(String),
    Header {
        header: String,
    },
    Bearer {
        bearer: Value,
    },
}

/// The `upstream_credentials: passthrough` refusal, written once for the section and per-agent paths.
const REFUSE_PASSTHROUGH: &str =
    "`upstream_credentials: passthrough` is refused on the `agents:` plane. busbar delegates AS ITSELF: the caller's \
     key authenticated them to busbar and means nothing to a third-party agent, so forwarding it would hand that \
     agent a working busbar credential belonging to someone else. Use `own` with an `upstream_credential:` handle.";

fn config_error(text: String) -> Fail {
    Fail::refused_because(refused::R_CONFIG, text)
}

/// Whether `name` is usable as one path segment of `/agents/{name}` (and a core config key).
fn check_name(name: &str) -> Result<(), Fail> {
    let ok = !name.is_empty()
        && name != "."
        && name != ".."
        && name.len() <= 64
        && name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        });
    if ok {
        Ok(())
    } else {
        Err(config_error(format!(
            "agents: the name '{}' is not a path segment (lowercase letters, digits, '.', '_', '-'; 1-64 bytes; not '.' or '..')",
            name.escape_debug()
        )))
    }
}

/// Judge `bag` (any shape this plugin supports) and convert it.
///
/// # Errors
/// R_CONFIG naming the field; R_VERSION (NEWER...) for a `format` above [`FORMAT`], R_VERSION for a marker this
/// plugin does not know.
// The SDK ladder requires consecutive from -> from+1 rungs. Format 1 never shipped and
// is refused here; preserving this gap also preserves current-bag normalization.
pub(crate) fn settle(bag: &[u8]) -> Result<Settled, Fail> {
    let trimmed = bag.trim_ascii();
    let top: BTreeMap<String, Value> = if trimmed.is_empty() || trimmed == b"null" {
        BTreeMap::new()
    } else {
        sonic_rs::from_slice(trimmed).map_err(|e| {
            config_error(format!(
                "the a2a plane's settings must be one JSON object: {e}"
            ))
        })?
    };
    if let Some(format) = top.get("format") {
        return current(trimmed, format.as_u64());
    }
    older(top)
}

fn current(bag: &[u8], format: Option<u64>) -> Result<Settled, Fail> {
    match format {
        Some(FORMAT) => {}
        Some(newer) if newer > FORMAT => {
            return Err(Fail::refused_because(
                refused::R_VERSION,
                format!(
                    "NEWER: the a2a plane's settings are format {newer}; this plugin reads up to format {FORMAT}"
                ),
            ));
        }
        _ => {
            return Err(Fail::refused_because(
                refused::R_VERSION,
                "the a2a plane's settings carry a `format` this plugin does not know",
            ));
        }
    }
    let current: Current = sonic_rs::from_slice(bag)
        .map_err(|e| config_error(format!("the a2a plane's settings: {e}")))?;
    for (name, agent) in &current.agents {
        check_name(name)?;
        let mut seen = std::collections::BTreeSet::new();
        for origin in &agent.browser_origins {
            let authority = busbar_contract::net::url_authority(origin);
            if !matches!(authority.scheme, Some("http" | "https"))
                || authority.userinfo.is_some()
                || !authority.tail.is_empty()
                || authority.host_port.ends_with(':')
                || !authority
                    .host_port
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-_[]:".contains(&b))
                || busbar_contract::net::parse_url(origin).is_err()
                || !seen.insert(origin)
            {
                return Err(config_error(format!("agents.{name}.browser_origins must contain distinct, exact HTTP or HTTPS origins")));
            }
        }
    }
    debug_assert_eq!(current.format, FORMAT);
    Ok(Settled {
        config: Some(bag.to_vec()),
        upstreams: Vec::new(),
        approvals: Vec::new(),
        agents: current.agents,
        hooks: current.hooks,
        public_url: current.public_url,
        push_ca: current.push.map(|push| push.ca.handle),
    })
}

fn older(mut top: BTreeMap<String, Value>) -> Result<Settled, Fail> {
    // Core writes its `public_url` at D_PUBLIC_URL_PATH into every bag before `check` and `open` (IF round 14), a
    // 1.5.x bag included: that member is core's value, never an agent, and the canonical settings never carry it.
    let public_url = top
        .remove(PUBLIC_URL)
        .and_then(|v| v.as_str().map(str::to_owned));
    // Core may lift `url` out of either shape. A flat entry named `agents` has a pin with a `mechanism`.
    // In a wrapped section an entry named `pin` has its own nested `pin`.
    let wrapped = top.len() == 1
        && top.get("agents").is_some_and(|inner| {
            inner.is_object()
                && inner
                    .get("pin")
                    .is_none_or(|pin| pin.get("mechanism").is_none() && pin.get("pin").is_some())
        });
    let section: BTreeMap<String, Value> = if wrapped {
        sonic_rs::from_value(&top["agents"])
            .map_err(|e| config_error(format!("agents: the section must be an object: {e}")))?
    } else {
        top
    };
    let mut hooks: Vec<String> = Vec::new();
    let mut push: Option<(&Value, u32)> = None;
    let mut agents = BTreeMap::new();
    let upstreams = Vec::new();
    let mut definitions = BTreeMap::new();
    let mut approvals = Vec::new();

    for (name, value) in &section {
        match name.as_str() {
            "hooks" => {
                hooks = sonic_rs::from_value(value).map_err(|e| {
                    config_error(format!("agents.hooks must be a list of names: {e}"))
                })?;
            }
            "upstream_credentials" => match value.as_str() {
                Some("own") => {}
                Some("passthrough") => return Err(config_error(REFUSE_PASSTHROUGH.to_owned())),
                _ => {
                    return Err(config_error(
                        "agents.upstream_credentials must be `own`".to_owned(),
                    ));
                }
            },
            // Reserved beside `hooks`: busbar's push deliveries' operator CA, never an agent.
            "push" => push = Some((value, push_ca(value)?)),
            // Pools are core's top-level `pools:`; the host used to inject them here.
            "pools" => {}
            _ => {
                check_name(name)?;
                if let Some(private) = value.get("allow_private") {
                    if !private.is_boolean() {
                        return Err(config_error(format!(
                            "agents.{name}.allow_private must be a boolean"
                        )));
                    }
                }
                let old: OldAgent = sonic_rs::from_value(value)
                    .map_err(|e| config_error(format!("agents.{name}: {e}")))?;
                let (agent, upstream, approval) = convert(name, old)?;
                agents.insert(name.clone(), agent);
                definitions.insert(name.clone(), upstream);

                if let Some(approval) = approval {
                    approvals.push((name.clone(), approval));
                }
            }
        }
    }
    let config = {
        Some(canonical(
            &hooks,
            push.map(|(value, _)| value),
            &agents,
            &definitions,
        )?)
    };
    Ok(Settled {
        config,
        upstreams,
        approvals,
        agents,
        hooks,
        public_url,
        push_ca: push.map(|(_, handle)| handle),
    })
}

/// The canonical bag for these registrations.
fn canonical(
    hooks: &[String],
    push: Option<&Value>,
    agents: &BTreeMap<String, AgentCfg>,
    definitions: &BTreeMap<String, Vec<u8>>,
) -> Result<Vec<u8>, Fail> {
    let mut members = BTreeMap::new();
    for (name, agent) in agents {
        let mut one = BTreeMap::new();
        one.insert("pin".to_owned(), json!(agent.pin.token()));
        if let Some(ttl) = &agent.reverify_ttl {
            one.insert("reverify_ttl".to_owned(), json!(ttl));
        }
        if let Some(backoff) = &agent.recovery_backoff {
            one.insert("recovery_backoff".to_owned(), json!(backoff));
        }
        if !agent.hooks.is_empty() {
            one.insert("hooks".to_owned(), json!(&agent.hooks));
        }
        if let Some(definition) = definitions.get(name) {
            let definition: BTreeMap<String, Value> = sonic_rs::from_slice(definition)
                .map_err(|_| config_error(format!("agents.{name}: invalid converted upstream")))?;
            one.extend(definition);
        }
        members.insert(name.clone(), one);
    }
    let mut bag = BTreeMap::new();
    bag.insert("format".to_owned(), json!(FORMAT));
    if !hooks.is_empty() {
        bag.insert("hooks".to_owned(), json!(hooks));
    }
    if let Some(push) = push {
        bag.insert("push".to_owned(), push.clone());
    }
    bag.insert("agents".to_owned(), json!(&members));
    to_bytes(&bag)
}

fn to_bytes<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, Fail> {
    sonic_rs::to_vec(value).map_err(|e| {
        Fail::failed_because(
            busbar_plugin_abi::fail::failed::F_INTERNAL,
            format!("the a2a plane could not write its settings: {e}"),
        )
    })
}

type Converted = (AgentCfg, Vec<u8>, Option<Vec<u8>>);

// Serialize the frozen approval shape directly: a dynamic JSON object can reorder
// the root's fields, changing the settled bytes pinned by the migration golden.
#[derive(serde::Serialize)]
struct SignedApproval<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    fingerprint: Option<&'a str>,
    root: ApprovalRoot<'a>,
}

#[derive(serde::Serialize)]
struct ApprovalRoot<'a> {
    mechanism: &'a str,
    key: &'a str,
}

/// One 1.5.x registration: the plane's part, core's UpstreamDef and, for a signed root, core's approval.
fn convert(name: &str, old: OldAgent) -> Result<Converted, Fail> {
    if !old.egress_scopes.is_empty() {
        return Err(config_error(format!(
            "agents.{name}.egress_scopes is not enforced by this build, so a non-empty list is refused rather than \
             silently ignored"
        )));
    }
    if old.upstream_credentials.as_deref() == Some("passthrough") {
        return Err(config_error(format!("agents.{name}: {REFUSE_PASSTHROUGH}")));
    }
    let key = old
        .pin
        .key
        .as_deref()
        .map(str::trim)
        .filter(|k| !k.is_empty());
    let mechanism = old.pin.mechanism;
    match (mechanism, key) {
        (Mechanism::JwsIssuerKey, None) => {
            return Err(config_error(format!(
                "agents.{name}: `pin.mechanism: jws_issuer_key` carries no `pin.key:`; a registration that claims a \
                 signed root and has nothing to verify with has no root"
            )));
        }
        (Mechanism::CertSpki | Mechanism::Mtls, None) => {
            return Err(config_error(format!(
                "agents.{name}: `pin.mechanism: {}` carries no `pin.key:`; it binds the card endpoint's certificate \
                 and there is no SubjectPublicKeyInfo hash to bind it to",
                mechanism.token()
            )));
        }
        (Mechanism::Unpinned, Some(_)) => {
            return Err(config_error(format!(
                "agents.{name}: `pin.mechanism: unpinned` carries `pin.key:`. `unpinned` means there is no \
                 authenticity root; key material that is never verified against reads to an operator as protection \
                 that does not exist"
            )));
        }
        _ => {}
    }
    if mechanism == Mechanism::Mtls && old.client_identity.is_none() {
        return Err(config_error(format!(
            "agents.{name}: `pin.mechanism: mtls` needs `client_identity:`; the endpoint is served behind mutual TLS \
             and a registration with nothing to present cannot complete the handshake"
        )));
    }
    if old
        .client_identity
        .as_ref()
        .is_some_and(|identity| identity.get("cert").is_some() || identity.get("key").is_some())
    {
        return Err(config_error(format!("agents.{name}.client_identity: combine the certificate and private key PEM into one secret reference for canonical tls.client_identity")));
    }
    let mut def = BTreeMap::new();
    if let Some(private) = old.allow_private {
        def.insert("allow_private".to_owned(), json!(private));
    }
    if let Some(credentials) = &old.upstream_credentials {
        def.insert("upstream_credentials".to_owned(), json!(credentials));
    }

    if let Some(url) = &old.url {
        def.insert("url".to_owned(), json!(url));
    }
    let mut tls = BTreeMap::new();
    if let (Mechanism::CertSpki | Mechanism::Mtls, Some(key)) = (mechanism, key) {
        tls.insert("pin_spki".to_owned(), json!([key]));
    }
    if let Some(identity) = &old.client_identity {
        tls.insert("client_identity".to_owned(), identity.clone());
    }
    if !tls.is_empty() {
        def.insert("tls".to_owned(), json!(&tls));
    }
    if let Some(credential) = &old.upstream_credential {
        def.insert("auth".to_owned(), auth(name, credential)?);
    }
    let approval = match (mechanism, key) {
        (Mechanism::JwsIssuerKey, Some(key)) => Some(to_bytes(&SignedApproval {
            fingerprint: old.pin.fingerprint.as_deref(),
            root: ApprovalRoot {
                mechanism: mechanism.token(),
                key,
            },
        })?),
        _ => old
            .pin
            .fingerprint
            .as_ref()
            .map(|fp| to_bytes(&json!({"fingerprint": fp})).unwrap_or_default()),
    };
    let agent = AgentCfg {
        browser_origins: Vec::new(),
        pin: mechanism,
        reverify_ttl: old.reverify_ttl,
        recovery_backoff: old.recovery_backoff,
        hooks: old.hooks,
    };
    Ok((agent, to_bytes(&def)?, approval))
}

/// IF 12.18 round 21: `upstreams.<a>.auth` in core's vocabulary; `cache_max_s` = ceil(lease_ttl_ms / 1000).
fn auth(name: &str, credential: &OldCredential) -> Result<Value, Fail> {
    let cache = credential.lease_ttl_ms.div_ceil(1000);
    let value = match &credential.placement {
        Placement::Header { header } => {
            json!({"api_key": {"header": header, "secret": &credential.secret}, "cache_max_s": cache})
        }
        Placement::Word(word) if word != "bearer" => {
            return Err(config_error(format!(
                "agents.{name}.upstream_credential.placement: the string form must be `bearer`"
            )));
        }
        Placement::Bearer { .. } | Placement::Word(_) | Placement::Absent => {
            json!({"bearer": &credential.secret, "cache_max_s": cache})
        }
    };
    Ok(value)
}

#[cfg(test)]
#[path = "tests/ladder_goldens.rs"]
mod ladder_goldens;
