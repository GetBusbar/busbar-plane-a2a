// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! BUSBAR'S OWN AGENT CARD, served unauthenticated at `/.well-known/agent-card.json` (A2A v1.0 section 8.2): the
//! A2A interfaces this plane serves at its mount, every address built from core's `public_url` and from nothing
//! else. It is protocol content only: it names no fronted agent (an unauthenticated path cannot ask who is asking)
//! and never an agent's own address, and it carries no security scheme, because how a caller authenticates is
//! core's configuration, never this plane's. A fronted agent's own card is never relayed as the agent sent it: it
//! is served rewritten to busbar's address ([`agents_at`], [`crate::fronted`]).

/// Media types accepted by the gateway skill on its published interfaces.
pub(crate) const INPUT_MODES: [&str; 2] = ["text/plain", "application/json"];

/// The path every HTTP binding is published at, under `public_url`'s origin (the plane's `/a2a` routes).
const MOUNT: &str = "/a2a";

/// The A2A protocol version the published interfaces state: the card is written in v1.0's shape
/// (`supportedInterfaces`), and gRPC is v1.0's `lf.a2a.v1` service only.
const PROTOCOL_VERSION: &str = "1.0";

/// The id of the gateway's own skill, the one skill busbar's card states (A2A requires a non-empty `skills`). It names
/// no fronted agent.
pub(crate) const GATEWAY_SKILL: &str = "busbar-gateway";

/// The `cache-control` the card is served with (A2A v1.0 section 8.6).
pub(crate) const CACHE_CONTROL: &str = "public, max-age=3600";

/// `public_url`'s scheme and authority (`host[:port]`, any userinfo dropped); `None` when it is not an
/// absolute `http` or `https` URL with a host. Its path, query and fragment are not the mount's and are dropped.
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

/// The address a gRPC client is given: the authority with its port, the scheme's default when none is written.
fn grpc_address(scheme: &str, authority: &str) -> String {
    // An IPv6 literal's colons are inside its brackets; a port follows the closing one.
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

/// The protected-resource metadata path (RFC 9728 §3.1): the well-known segment, then the mount.
pub(crate) const RESOURCE_METADATA_PATH: &str = "/.well-known/oauth-protected-resource/a2a";

/// The RFC 9728 protected-resource document for `public_url`: the resource is `<public_url>/a2a`, derived and
/// never configured, so the audience a caller reads here and the one core checks cannot be edited apart. `None`
/// when `public_url` is not an absolute http(s) URL.
pub(crate) fn protected_resource(public_url: &str) -> Option<Vec<u8>> {
    origin(public_url)?;
    let resource = format!("{}{MOUNT}", public_url.trim_end_matches('/'));
    let document = sonic_rs::json!({
        "resource": resource.as_str(),
        "bearer_methods_supported": ["header"],
    });
    sonic_rs::to_vec(&document).ok()
}

/// Where the fronted agents are served under `public_url`, `<origin>/a2a/agents/`, each agent's name following: the
/// address a fronted agent's rewritten card names ([`crate::fronted`]). `None` when `public_url` is not an absolute
/// http(s) URL.
pub(crate) fn agents_at(public_url: &str) -> Option<String> {
    let (scheme, authority) = origin(public_url)?;
    Some(format!(
        "{}://{authority}{MOUNT}/agents/",
        scheme.to_ascii_lowercase()
    ))
}

/// The card's bytes for `public_url`; `None` when `public_url` is not an absolute http(s) URL.
/// The 0.3 HTTP discovery fields coexist with 1.0's versioned interfaces. The legacy declaration does not
/// advertise gRPC: this plane serves only the 1.0 gRPC service, not 0.3's service.
pub(crate) fn own(public_url: &str) -> Option<Vec<u8>> {
    let (scheme, authority) = origin(public_url)?;
    let http = format!("{}://{authority}{MOUNT}", scheme.to_ascii_lowercase());
    let grpc = grpc_address(scheme, authority);
    let card = sonic_rs::json!({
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
        // A2A requires at least one skill. This is the gateway's own: relaying a task to a fronted agent the
        // caller is authorised for. It names no fronted agent.
        "skills": [{
            "id": GATEWAY_SKILL,
            "name": "A2A gateway",
            "description": "Relays A2A tasks to the agents busbar fronts for the authorised caller, \
                            metering and recording every task.",
            "tags": ["gateway", "a2a"],
        }],
    });
    sonic_rs::to_vec(&card).ok()
}
