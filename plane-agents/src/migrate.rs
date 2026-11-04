// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plane lifecycle settings validation and normalization.
//! Newer formats fail with `R_VERSION` (`NEWER:`); `format: 2` is accepted when present.

use std::collections::BTreeMap;

use busbar_plugin_sdk::fail::{refused, Fail};
use busbar_plugin_sdk::json::{self, json, Value};
use serde::Deserialize;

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

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Mechanism {
    /// The default, so that a pin nobody set still demands a signature core's root verifies.
    #[default]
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

fn default_format() -> u64 {
    FORMAT
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Current {
    #[serde(default = "default_format")]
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
        json::parse(trimmed).map_err(|e| {
            config_error(format!(
                "the a2a plane's settings must be one JSON object: {e}"
            ))
        })?
    };
    if let Some(format) = top.get("format") {
        return current(trimmed, format.as_u64());
    }
    if top.keys().all(|k| k == PUBLIC_URL) {
        return empty_section(top);
    }
    current(trimmed, Some(FORMAT))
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
    let mut current: Current =
        json::parse(bag).map_err(|e| config_error(format!("the a2a plane's settings: {e}")))?;
    for (name, agent) in &mut current.agents {
        check_name(name)?;
        let mut seen = std::collections::BTreeSet::new();
        let mut origins = Vec::with_capacity(agent.browser_origins.len());
        for origin in &agent.browser_origins {
            let Some(serialized) = serialized_origin(origin).filter(|_| seen.insert(origin)) else {
                return Err(config_error(format!("agents.{name}.browser_origins must contain distinct, exact HTTP or HTTPS origins")));
            };
            if !origins.contains(&serialized) {
                origins.push(serialized);
            }
        }
        agent.browser_origins = origins;
    }
    debug_assert_eq!(current.format, FORMAT);
    Ok(Settled {
        config: Some(bag.to_vec()),
        agents: current.agents,
        public_url: current.public_url,
        push_ca: current.push.map(|push| push.ca.handle),
    })
}

// An origin as a browser's `Origin` header spells it: lowercase, the default port left out, IPv6 in its short form.
fn serialized_origin(origin: &str) -> Option<String> {
    let authority = busbar_plugin_sdk::net::url_authority(origin);
    let scheme = authority
        .scheme
        .filter(|scheme| matches!(*scheme, "http" | "https"))?;
    let exact = authority.userinfo.is_none()
        && authority.tail.is_empty()
        && !authority.host_port.ends_with(':')
        && authority
            .host_port
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-_[]:".contains(&b));
    if !exact || busbar_plugin_sdk::net::parse_url(origin).is_err() {
        return None;
    }
    let host_port = authority.host_port.to_ascii_lowercase();
    // Past the brackets, a `:` can only open the port.
    let host_end = host_port.rfind(']').map_or(0, |at| at + 1);
    let (host, port) = match host_port[host_end..].find(':') {
        Some(at) => (
            &host_port[..host_end + at],
            host_port[host_end + at + 1..].parse::<u16>().ok(),
        ),
        None => (host_port.as_str(), None),
    };
    let host = match host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
    {
        Some(inner) => format!("[{}]", inner.parse::<std::net::Ipv6Addr>().ok()?),
        None => host.to_owned(),
    };
    let default = if scheme == "https" { 443 } else { 80 };
    Some(match port.filter(|port| *port != default) {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    })
}

// Core injects `public_url` into even an empty section before `check`/`open`; strip it from the emitted bag.
fn empty_section(mut top: BTreeMap<String, Value>) -> Result<Settled, Fail> {
    let public_url = top
        .remove(PUBLIC_URL)
        .and_then(|v| v.as_str().map(str::to_owned));
    let mut bag = BTreeMap::new();
    bag.insert("agents".to_owned(), json!({}));
    Ok(Settled {
        config: Some(to_bytes(&bag)?),
        agents: BTreeMap::new(),
        public_url,
        push_ca: None,
    })
}

fn to_bytes<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, Fail> {
    json::to_vec(value).map_err(|e| {
        Fail::failed_because(
            busbar_plugin_sdk::fail::failed::F_INTERNAL,
            format!("the a2a plane could not write its settings: {e}"),
        )
    })
}
