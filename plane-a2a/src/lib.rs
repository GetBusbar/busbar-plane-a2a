// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE A2A PLANE for busbar's `kind: plane` plugin family, on the MIN-3 plugin interface (`busbar_plugin_abi`,
//! IF section 8.6): the agent-to-agent protocol, spelled two ways (v0.3 and v1.0) over its JSON-RPC and HTTP+JSON
//! bindings.
//!
//! A plane maps one protocol. It reports facts, wants and intents; it never routes, retries, authenticates,
//! holds a credential, delivers a push, owns a socket or keeps state across replicas: core does. So this crate
//! holds no door, no task store, no relay and no lease: it names the agent a request is for (`FORWARD` + the
//! `W_UPSTREAM` want), asks core whether the caller holds the agent's grant (`ENTITLE`), records which agent
//! created a task (`STORE`, scoped to the caller) and finds it again (`LOOKUP`), encodes the one upstream request
//! per attempt, says what each attempt's answer was (`ATTEMPT`), and relays the answer. An agent's url, pin and
//! credential are core config (`upstreams:`), handed over once by [`migrate`] as `CORE_CFG(UPSTREAM)`.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]
#![deny(missing_docs)]

use std::collections::BTreeMap;

use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::host::Host;
use busbar_plugin_abi::need::ChainBytes;
use busbar_plugin_abi::plane::{self, tag, REQUIRED};
use busbar_plugin_abi::plugin::{Describe, Endpoints, Open};
use busbar_plugin_abi::records::{core_cfg, settled, Full, Out};

mod attempt;
mod grpc;
mod grpc_model;
mod health;
mod json;
mod wkt;

mod migrate;
mod proto;
mod push;
mod session;
mod task;
mod wire;

#[cfg(test)]
#[path = "tests/adversarial_tests.rs"]
mod adversarial_tests;
#[cfg(test)]
#[path = "tests/attempt_tests.rs"]
mod attempt_tests;
#[cfg(test)]
#[path = "tests/migrate_tests.rs"]
mod migrate_tests;
#[cfg(test)]
#[path = "tests/proto_tests.rs"]
mod proto_tests;
#[cfg(test)]
#[path = "tests/public_url_tests.rs"]
mod public_url_tests;
#[cfg(test)]
#[path = "tests/task_tests.rs"]
mod task_tests;

/// D_SCHEMA: the settings, current shape (`format` 2) and every older shape `open` converts (flat `agents:`
/// section or wrapped in `agents:`), so core validates a returned CONFIG against it too.
pub const SETTINGS_SCHEMA: &str = include_str!("settings.schema.json");

/// The error numbers this plugin's refusals and log lines may carry (D_ERRORS), strictly ascending. Their docs
/// are `docs/diagnostics.json`.
pub const ERRORS: &[u16] = &[
    2030, 7003, 7013, 7018, 7020, 7021, 7023, 7024, 7025, 7031, 7032, 7040, 7041, 7042, 7044, 7045,
    7046, 7050, 7104,
];

/// D_ADMIN_OPENAPI: the OpenAPI fragment of the admin verbs, keyed by their patterns.
pub(crate) const ADMIN_OPENAPI: &str = include_str!("admin_openapi.json");

/// The billable class of the request body bytes an agent was sent.
pub(crate) const CLASS_REQUEST_BYTES: &str = "a2a.request_bytes";
/// The billable class of the response bytes an agent answered with.
pub(crate) const CLASS_RESPONSE_BYTES: &str = "a2a.response_bytes";

/// The routes this plane serves: id, method bits, auth mask, path pattern. Core owns the listener, the path
/// claims and the authentication; the plane only names what it takes.
pub(crate) mod route {
    /// `RouteRec.methods`: the kept encoding of core's route table (the abi names no method bits).
    pub(crate) const GET: u32 = 1;
    pub(crate) const POST: u32 = 1 << 2;

    /// The root card, for a deployment with one agent.
    pub(crate) const CARD_ROOT: u32 = 1;
    /// One agent's card at the protocol's discovery path under its endpoint.
    pub(crate) const CARD: u32 = 2;
    /// One agent's JSON-RPC endpoint.
    pub(crate) const AGENT_RPC: u32 = 3;
    /// One agent's HTTP+JSON endpoint.
    pub(crate) const AGENT_REST: u32 = 4;
    /// The mount's JSON-RPC endpoint.
    pub(crate) const ROOT_RPC: u32 = 5;
    /// The mount's HTTP+JSON endpoint.
    pub(crate) const ROOT_REST: u32 = 6;
    /// The admin verb `health` (ROUTE_ADMIN; id apart from the data routes and from the `connect` verb's).
    pub(crate) const ADMIN_HEALTH: u32 = 8;
    pub(crate) const GRPC: u32 = 10;

    /// The admin verbs: `(id, methods, pattern)`, each ROUTE_ADMIN with auth exactly AUTH_OPERATOR, the pattern
    /// relative to the instance's admin ops mount.
    pub(crate) const ADMIN: &[(u32, u32, &str)] = &[(ADMIN_HEALTH, GET, "/health")];

    /// `(id, methods, auth, pattern)`.
    pub(crate) const TABLE: &[(u32, u32, u32, &str)] = &[
        (
            GRPC,
            POST,
            super::plane::AUTH_PRINCIPAL,
            "/lf.a2a.v1.A2AService/{*method}",
        ),
        (
            CARD_ROOT,
            GET,
            super::plane::AUTH_PUBLIC,
            "/.well-known/agent-card.json",
        ),
        (
            CARD,
            GET,
            super::plane::AUTH_PUBLIC,
            "/agents/{agent_id}/.well-known/agent-card.json",
        ),
        (
            AGENT_RPC,
            POST,
            super::plane::AUTH_PRINCIPAL,
            "/agents/{agent_id}",
        ),
        (
            AGENT_REST,
            GET | POST,
            super::plane::AUTH_PRINCIPAL,
            "/agents/{agent_id}/{*rest}",
        ),
        (ROOT_RPC, POST, super::plane::AUTH_PRINCIPAL, "/a2a"),
        (
            ROOT_REST,
            GET | POST,
            super::plane::AUTH_PRINCIPAL,
            "/a2a/{*rest}",
        ),
    ];
}

/// The A2A plane: the registrations it serves (names and pin words; urls, pins and credentials are core's).
#[derive(Debug)]
pub struct A2a {
    pub(crate) agents: BTreeMap<String, migrate::AgentCfg>,
    /// What an older bag converted to, written back by `settled` (None = the bag was canonical).
    converted: Option<Converted>,
}

#[derive(Debug)]
struct Converted {
    config: Vec<u8>,
    upstreams: Vec<(String, Vec<u8>)>,
    approvals: Vec<(String, Vec<u8>)>,
}

impl Open for A2a {
    /// The bag is judged and, if older, converted on every load path (boot, reload, admin install).
    async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        let s = config.with(migrate::settle)?;
        let converted = s.config.map(|config| Converted {
            config,
            upstreams: s.upstreams,
            approvals: s.approvals,
        });
        Ok(A2a {
            agents: s.agents,
            converted,
        })
    }

    /// Core's canonical settings and the core config an older bag held (round 31).
    fn settled(&self, w: &mut Out<'_>) -> Result<(), Full> {
        let Some(c) = &self.converted else {
            return Ok(());
        };
        settled::config(w, &c.config)?;
        for (name, def) in &c.upstreams {
            settled::core_cfg(w, core_cfg::UPSTREAM, name, def)?;
        }
        for (name, approval) in &c.approvals {
            settled::core_cfg(w, core_cfg::TRUST_APPROVAL, name, approval)?;
        }
        Ok(())
    }

    /// Judge the bag. No endpoint is stated: the plane opens and fetches nothing itself (an agent's url is core's
    /// `upstreams:` entry and core's connector dials it).
    fn check(_h: &Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        migrate::settle(config).map(|_| ())
    }

    fn describe(d: &mut Describe<'_>) {
        d.methods(REQUIRED | plane::M_RENDER)
            .schema(SETTINGS_SCHEMA)
            .public_url_path("/public_url")
            .errors(ERRORS);
        // Positions an older bag holds a secret reference at: the leased credential and the client identity.
        for pointer in [
            "/agents/*/upstream_credential/secret",
            "/agents/*/client_identity/cert",
            "/agents/*/client_identity/key",
        ] {
            d.secret_path(pointer);
        }
        for (id, methods, auth, pattern) in route::TABLE {
            d.item(
                plane::tag::D_ROUTE,
                &wire::route_body(*id, *methods, 0, *auth, pattern),
            );
        }
        for (id, methods, pattern) in route::ADMIN {
            d.item(
                plane::tag::D_ROUTE,
                &wire::route_body(
                    *id,
                    *methods,
                    plane::ROUTE_ADMIN,
                    plane::AUTH_OPERATOR,
                    pattern,
                ),
            );
        }
        d.item(tag::D_ADMIN_OPENAPI, ADMIN_OPENAPI.as_bytes());
        for class in [CLASS_REQUEST_BYTES, CLASS_RESPONSE_BYTES] {
            d.item(
                tag::D_USAGE_CLASS,
                &wire::usage_class_body(plane::UNIT_BYTES, class),
            );
        }
    }
}

busbar_plugin_abi::plugin!(Plane, A2a, former_names: "a2a");
