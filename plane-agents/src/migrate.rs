// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plane lifecycle settings validation and normalization (format 2).
//! Newer formats fail with `R_VERSION` (`NEWER:`); unmarked bags settle to empty only if they carry at most core's `public_url`.

use std::collections::BTreeMap;

use busbar_plugin_sdk::fail::{refused, Fail};
use serde::Deserialize;
use sonic_rs::{json, JsonValueTrait, Value};

pub(crate) const FORMAT: u64 = 2;

const PUBLIC_URL: &str = "public_url";

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AgentCfg {
    #[serde(default)]
    pub browser_origins: Vec<String>,
    pub pin: Mechanism,
    #[serde(default)]
    pub reverify_ttl: Option<String>,
    #[serde(default)]
    pub recovery_backoff: Option<String>,
    #[serde(default)]
    pub hooks: Vec<String>,
    #[serde(default)]
    pub protocol: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Mechanism {
    JwsIssuerKey,
    CertSpki,
    Mtls,
    Unpinned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Protocol {
    A2a,
    AgUi,
}

impl Protocol {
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

#[derive(Debug)]
pub(crate) struct Settled {
    pub config: Option<Vec<u8>>,
    pub agents: BTreeMap<String, AgentCfg>,
    pub public_url: Option<String>,
    // `$trust` handle for `agents.push.ca`; `None` uses public roots.
    pub push_ca: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Current {
    format: u64,
    #[serde(default)]
    public_url: Option<String>,
    // Core attaches section-level hooks; validated here so `deny_unknown_fields` passes and CONFIG round-trips.
    #[serde(default, rename = "hooks")]
    _hooks: Vec<String>,
    #[serde(default)]
    push: Option<PushCfg>,
    #[serde(default)]
    agents: BTreeMap<String, AgentCfg>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PushCfg {
    ca: TrustRef,
}

// Core's binder replaces PEMs at `trust_path` with `{"$trust": handle}`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustRef {
    #[serde(rename = "$trust")]
    handle: u32,
}

fn config_error(text: String) -> Fail {
    Fail::refused_because(refused::R_CONFIG, text)
}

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

// Core injects `public_url` into even an empty section before `check`/`open`; strip it from the emitted bag.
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
