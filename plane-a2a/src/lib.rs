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
//! credential are core config inside declared registrations, consumed by core before plane check/open.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]
#![deny(missing_docs)]

use std::collections::BTreeSet;

use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::host::Host;
use busbar_plugin_abi::need::ChainBytes;
use busbar_plugin_abi::plane::{self, tag, REQUIRED};
use busbar_plugin_abi::plugin::{Describe, Endpoints, Open};
use busbar_plugin_abi::records::{core_cfg, settled, Full, Out};

mod attempt;
mod card;
mod card_verify;
mod connect;
mod grpc;
mod grpc_model;
mod health;
mod json;
mod wkt;

mod migrate;
mod projection;
mod proto;
mod push;
mod route_record;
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
#[path = "tests/card_tests.rs"]
mod card_tests;
#[cfg(test)]
#[path = "tests/describe_terms.rs"]
mod describe_terms;
#[cfg(test)]
#[path = "tests/migrate_tests.rs"]
mod migrate_tests;
#[cfg(test)]
#[path = "tests/no_approve_route.rs"]
mod no_approve_route;
#[cfg(test)]
#[path = "tests/projection_tests.rs"]
mod projection_tests;
#[cfg(test)]
#[path = "tests/proto_tests.rs"]
mod proto_tests;
#[cfg(test)]
#[path = "tests/public_url_tests.rs"]
mod public_url_tests;
#[cfg(test)]
#[path = "tests/settings_schema.rs"]
mod settings_schema_tests;
#[cfg(test)]
#[path = "tests/task_tests.rs"]
mod task_tests;

/// D_SCHEMA: stripped lifecycle settings, older conversion inputs and an explicit raw authored
/// entry point. Core splits converted CONFIG before validating its lifecycle shape.
pub const SETTINGS_SCHEMA: &str = include_str!("settings.schema.json");

/// The error numbers this plugin's refusals and log lines may carry (D_ERRORS), strictly ascending. Their docs
/// are `docs/diagnostics.json`.
pub const ERRORS: &[u16] = &[
    2030, 7003, 7013, 7018, 7020, 7021, 7023, 7024, 7025, 7031, 7032, 7040, 7041, 7042, 7044, 7045,
    7046, 7050, 7104,
];

/// D_ADMIN_OPENAPI: the OpenAPI fragment of the admin verbs, keyed by their patterns.
pub(crate) const ADMIN_OPENAPI: &str = include_str!("admin_openapi.json");

/// D_ROOT_TERM: the one root config key this plane owns; core hands the whole `agents:` block to it.
pub(crate) const ROOT_TERM: &str = "agents";

/// The billable class of the request body bytes an agent was sent.
pub(crate) const CLASS_REQUEST_BYTES: &str = "a2a.request_bytes";
/// The billable class of the response bytes an agent answered with.
pub(crate) const CLASS_RESPONSE_BYTES: &str = "a2a.response_bytes";

/// The routes this plane serves: id, method bits, auth mask, path pattern. Core owns the listener, the path
/// claims and the authentication; the plane only names what it takes.
pub(crate) mod route {
    /// `RouteRec.methods`: the kept encoding of core's route table (the abi names no method bits).
    use crate::route_record::Admission;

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
    /// The admin verb `connect`: fetch one agent's card, sight it, report its fingerprint.
    pub(crate) const ADMIN_CONNECT: u32 = 9;
    pub(crate) const GRPC: u32 = 10;

    /// The admin verbs: `(id, methods, pattern)`, each ROUTE_ADMIN with auth exactly AUTH_OPERATOR, the pattern
    /// relative to the instance's admin ops mount.
    pub(crate) const ADMIN: &[(u32, u32, &str)] = &[
        (ADMIN_HEALTH, GET, "/health"),
        (ADMIN_CONNECT, POST, "/agents/{name}/connect"),
    ];

    /// The caller class a route's auth mask states: a public route admits anyone, every other route a
    /// credential holder.
    pub(crate) const fn caller_class(auth: u32) -> u32 {
        if auth == super::plane::AUTH_PUBLIC {
            super::plane::CALLER_ANYONE
        } else {
            super::plane::CALLER_HOLDER
        }
    }

    /// The scope kind an agent's name is judged under: a key granted `agent: [billing]` reaches
    /// that agent and no other (`docs/a2a.md`).
    pub(crate) const KIND_AGENT: &str = "agent";

    /// A call to an agent: core's walk judges the agent's name against the key under `agent`, a
    /// unit is opened, and the tasks it creates are the caller's own, so the route is not served
    /// to a subject its callers share.
    const CALL: Admission = Admission::walk(KIND_AGENT).distinct();

    /// Every route's record, by id: the data routes and the admin verbs. A card is public and
    /// an admin verb is the operator's: scope none, money none.
    pub(crate) const ADMISSIONS: &[(u32, Admission)] = &[
        (GRPC, CALL),
        (CARD_ROOT, Admission::free()),
        (CARD, Admission::free()),
        (AGENT_RPC, CALL),
        (AGENT_REST, CALL),
        (ROOT_RPC, CALL),
        (ROOT_REST, CALL),
        (ADMIN_HEALTH, Admission::free()),
        (ADMIN_CONNECT, Admission::free()),
    ];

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

/// The A2A plane: the names of the registrations it serves (urls, pins and credentials are core's).
#[derive(Debug)]
pub struct A2a {
    pub(crate) agents: BTreeSet<String>,
    /// Busbar's own agent card for `/.well-known/agent-card.json`, built once from core's `public_url`; `None`
    /// when core bound no usable `public_url` (the card route then stays 404).
    pub(crate) card: Option<Vec<u8>>,
    /// Normalized settings written back by `settled`, including an unchanged canonical bag.
    converted: Option<Converted>,
}

#[derive(Debug)]
struct Converted {
    config: Vec<u8>,

    approvals: Vec<(String, Vec<u8>)>,
}

impl Open for A2a {
    /// The bag is judged and, if older, converted on every load path (boot, reload, admin install).
    async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        let s = config.with(migrate::settle)?;
        debug_assert!(s.upstreams.is_empty());
        let converted = s.config.map(|config| Converted {
            config,

            approvals: s.approvals,
        });
        Ok(A2a {
            agents: s.agents.into_keys().collect(),
            card: s.public_url.as_deref().and_then(card::own),
            converted,
        })
    }

    /// Core's canonical settings and the core config an older bag held (round 31).
    fn settled(&self, w: &mut Out<'_>) -> Result<(), Full> {
        let Some(c) = &self.converted else {
            return Ok(());
        };
        settled::config(w, &c.config)?;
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
        d.methods(REQUIRED | plane::M_REWRITE | plane::M_RENDER)
            .schema(SETTINGS_SCHEMA)
            .public_url_path("/public_url")
            .errors(ERRORS);
        d.upstream_path("/agents/*");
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
        // Every route states its record, so none can be mounted unadmitted.
        for (id, admission) in route::ADMISSIONS {
            d.item(route_record::D_ROUTE_ADMISSION, &admission.item(*id));
            if let Some(challenge) = admission.challenge_item(*id) {
                d.item(route_record::D_ROUTE_CHALLENGE, &challenge);
            }
        }
        // The caller class of every route: core binds auth to a route from its own config; the plane states
        // only who the route admits.
        for (id, _, auth, _) in route::TABLE {
            d.item(
                tag::D_ROUTE_CALLER,
                &wire::route_caller_body(*id, route::caller_class(*auth)),
            );
        }
        for (id, ..) in route::ADMIN {
            d.item(
                tag::D_ROUTE_CALLER,
                &wire::route_caller_body(*id, plane::CALLER_HOLDER),
            );
        }
        d.item(tag::D_ROOT_TERM, ROOT_TERM.as_bytes());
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

#[cfg(test)]
#[path = "tests/route_record_tests.rs"]
mod route_record_tests;
