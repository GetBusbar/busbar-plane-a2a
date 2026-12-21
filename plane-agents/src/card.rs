// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Busbar's own public agent card (`/.well-known/agent-card.json`, A2A v1.0 §8.2) and RFC 9728 protected-resource metadata.
//! Derived solely from core's `public_url`; never names fronted agents, backend URLs, or auth schemes.

pub(crate) const INPUT_MODES: [&str; 2] = ["text/plain", "application/json"];
const MOUNT: &str = "/a2a";
const PROTOCOL_VERSION: &str = "1.0";
pub(crate) const GATEWAY_SKILL: &str = "busbar-gateway";
// A2A v1.0 §8.6.
pub(crate) const CACHE_CONTROL: &str = "public, max-age=3600";

fn origin(public_url: &str) -> Option<(&str, &str)> {
    let (scheme, rest) = public_url.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let authority = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    if authority.is_empty() || authority.starts_with(':') {
        return None;
    }
    Some((scheme, authority))
}

fn grpc_address(scheme: &str, authority: &str) -> String {
    let after_host = authority
        .rfind(']')
        .map_or(authority, |at| &authority[at..]);
    if after_host.contains(':') {
        return authority.to_owned();
    }
    let port = if scheme.eq_ignore_ascii_case("https") {
        443
    } else {
        80
    };
    format!("{authority}:{port}")
}

// RFC 9728 §3.1 protected-resource metadata path for the `/a2a` mount.
pub(crate) const RESOURCE_METADATA_PATH: &str = "/.well-known/oauth-protected-resource/a2a";

pub(crate) fn protected_resource(public_url: &str) -> Option<Vec<u8>> {
    origin(public_url)?;
    let resource = format!("{}{MOUNT}", public_url.trim_end_matches('/'));
    let document = busbar_plugin_sdk::json::json!({
        "resource": resource.as_str(),
        "bearer_methods_supported": ["header"],
    });
    busbar_plugin_sdk::json::to_vec(&document).ok()
}

pub(crate) fn agents_at(public_url: &str) -> Option<String> {
    let (scheme, authority) = origin(public_url)?;
    Some(format!(
        "{}://{authority}{MOUNT}/agents/",
        scheme.to_ascii_lowercase()
    ))
}

// Coexists v0.3 HTTP discovery fields with v1.0 `supportedInterfaces` (gRPC is advertised in v1.0 only).
pub(crate) fn own(public_url: &str) -> Option<Vec<u8>> {
    let (scheme, authority) = origin(public_url)?;
    let http = format!("{}://{authority}{MOUNT}", scheme.to_ascii_lowercase());
    let grpc = grpc_address(scheme, authority);
    let card = busbar_plugin_sdk::json::json!({
        "name": "busbar",
        "description": "An A2A gateway. Callers reach the agents busbar fronts through this endpoint; \
                        busbar authorises, meters and records every task. The agents are not listed on \
                        this public card.",
        "version": env!("CARGO_PKG_VERSION"),
        "protocolVersion": "0.3.0",
        "url": http.as_str(),
        "preferredTransport": "JSONRPC",
        "additionalInterfaces": [
            { "url": http.as_str(), "transport": "JSONRPC" },
            { "url": http.as_str(), "transport": "HTTP+JSON" },
        ],
        "supportedInterfaces": [
            { "url": http.as_str(), "protocolBinding": "JSONRPC", "protocolVersion": PROTOCOL_VERSION },
            { "url": http.as_str(), "protocolBinding": "HTTP+JSON", "protocolVersion": PROTOCOL_VERSION },
            { "url": grpc.as_str(), "protocolBinding": "GRPC", "protocolVersion": PROTOCOL_VERSION },
        ],
        "capabilities": {
            "streaming": true,
            "pushNotifications": scheme.eq_ignore_ascii_case("https"),
            "extendedAgentCard": false,
        },
        "defaultInputModes": INPUT_MODES,
        "defaultOutputModes": ["text/plain", "application/json"],
        // A2A requires at least one skill; advertises the gateway itself without listing fronted agents.
        "skills": [{
            "id": GATEWAY_SKILL,
            "name": "A2A gateway",
            "description": "Relays A2A tasks to the agents busbar fronts for the authorised caller, \
                            metering and recording every task.",
            "tags": ["gateway", "a2a"],
        }],
    });
    busbar_plugin_sdk::json::to_vec(&card).ok()
}
