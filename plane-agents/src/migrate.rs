// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `open` judges the plane's settings bag (IF 7.2, round 31; MIGRATE-ON-BOOT r41) on every load path (boot,
//! reload, admin install). Core consumes a registration's connection (`url`, `tls`, `auth`, ...) before the plane
//! reads the bag; the plane keeps member names, the pin mechanism word, the two cadence strings and attached hooks.
//!
//! The marker is `format`: `2` = current (one read, the bag written back as it is); anything newer is refused
//! R_VERSION, text starting NEWER, and nothing is written. An unmarked bag holding nothing but core's `public_url`
//! settles to the canonical empty bag; any other unmarked bag is refused R_VERSION (no busbar release wrote one).

use std::collections::BTreeMap;

use busbar_plugin_sdk::fail::{refused, Fail};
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
    /// The resolved provider protocol word (`a2a` or `ag-ui`). This plane states
    /// D_REGISTRATION_DEFAULT_PROTOCOL, so core lends the word into every registration's lifecycle settings
    /// (the entry's `protocol`, else the inline default). It is read as the agent's [`Protocol`]: absent is
    /// `a2a`, any other word refuses the config.
    #[serde(default)]
    pub protocol: Option<String>,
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

/// The protocol a registration's agent speaks, read from its lent `protocol` word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Protocol {
    /// A2A: a card, then JSON-RPC, REST or gRPC.
    A2a,
    /// AG-UI: a run posted as RunAgentInput and answered as an SSE event stream; the agent publishes no card.
    AgUi,
}

impl Protocol {
    /// The protocol `word` names for the agent `name`; absent is [`Protocol::A2a`].
    ///
    /// # Errors
    /// R_CONFIG naming the agent for a word this plane does not serve.
    pub(crate) fn of(name: &str, word: Option<&str>) -> Result<Protocol, Fail> {
        match word {
            None | Some("a2a") => Ok(Protocol::A2a),
            Some("ag-ui") => Ok(Protocol::AgUi),
            Some(other) => Err(config_error(format!(
                "agents.{name}.protocol `{}` is not a protocol this plane serves (a2a, ag-ui)",
                other.escape_debug()
            ))),
        }
    }
}

/// What judging a bag produced.
#[derive(Debug)]
pub(crate) struct Settled {
    /// Normalized CONFIG, including an unchanged canonical bag.
    pub config: Option<Vec<u8>>,
    /// The registrations the instance serves.
    pub agents: BTreeMap<String, AgentCfg>,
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
    /// The section-level hook names: core attaches them; the plane reads none (they round-trip in CONFIG, the bag
    /// as written), so the shape is checked and the value is not kept.
    #[serde(default, rename = "hooks")]
    _hooks: Vec<String>,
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

/// Judge `bag` and return its settings.
///
/// # Errors
/// R_CONFIG naming the field; R_VERSION (NEWER...) for a `format` above [`FORMAT`]; R_VERSION for a marker this
/// plugin does not know, and for an unmarked bag that names anything but core's `public_url`.
// Format 2 is the only shape a busbar release wrote for this plane. Format 1 never shipped and is refused; an
// unmarked bag is refused unless it holds nothing (or only core's `public_url`), which settles to the canonical
// empty bag.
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
    unmarked(top)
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
            let authority = busbar_plugin_sdk::net::url_authority(origin);
            if !matches!(authority.scheme, Some("http" | "https"))
                || authority.userinfo.is_some()
                || !authority.tail.is_empty()
                || authority.host_port.ends_with(':')
                || !authority
                    .host_port
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-_[]:".contains(&b))
                || busbar_plugin_sdk::net::parse_url(origin).is_err()
                || !seen.insert(origin)
            {
                return Err(config_error(format!("agents.{name}.browser_origins must contain distinct, exact HTTP or HTTPS origins")));
            }
        }
    }
    debug_assert_eq!(current.format, FORMAT);
    Ok(Settled {
        config: Some(bag.to_vec()),
        agents: current.agents,
        public_url: current.public_url,
        push_ca: current.push.map(|push| push.ca.handle),
    })
}

/// A bag with no `format` marker. Core writes its `public_url` at D_PUBLIC_URL_PATH into every bag before `check`
/// and `open` (IF round 14), so a deployment that writes no section still hands the plane `{"public_url": ...}`
/// (or nothing at all): that settles to the canonical bag with no registration, and never carries core's member.
/// Any other member is a shape no busbar release wrote, refused R_VERSION with nothing written.
fn unmarked(mut top: BTreeMap<String, Value>) -> Result<Settled, Fail> {
    let public_url = top
        .remove(PUBLIC_URL)
        .and_then(|v| v.as_str().map(str::to_owned));
    if let Some(member) = top.keys().next() {
        return Err(Fail::refused_because(
            refused::R_VERSION,
            format!(
                "the a2a plane's settings carry no `format` marker but name `{}`; write the section in format \
                 {FORMAT}: `format: {FORMAT}` with each registration under `agents:`",
                member.escape_debug()
            ),
        ));
    }
    let mut bag = BTreeMap::new();
    bag.insert("format".to_owned(), json!(FORMAT));
    bag.insert("agents".to_owned(), json!({}));
    Ok(Settled {
        config: Some(to_bytes(&bag)?),
        agents: BTreeMap::new(),
        public_url,
        push_ca: None,
    })
}

fn to_bytes<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, Fail> {
    sonic_rs::to_vec(value).map_err(|e| {
        Fail::failed_because(
            busbar_plugin_sdk::fail::failed::F_INTERNAL,
            format!("the a2a plane could not write its settings: {e}"),
        )
    })
}
