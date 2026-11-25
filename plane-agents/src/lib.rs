// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A2A and AG-UI protocol plane plugin (`busbar_plugin_sdk`): JSON-RPC, HTTP+JSON (0.3/1.0), and gRPC (1.0).
//! Translates protocol frames and emits core intents (`FORWARD`, `ENTITLE`, `STORE`, `LOOKUP`, `ATTEMPT`); core owns routing, auth, TLS, retries, and state.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]
#![deny(missing_docs)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, RwLock};

use busbar_plugin_sdk::fail::{refused, Fail};
use busbar_plugin_sdk::plane::{self, REQUIRED};
use busbar_plugin_sdk::typed::plane::{Items, MX_COUNTER};
use busbar_plugin_sdk::typed::{Ctx, Describe, Endpoints, Full, Plugin, Settled};

// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod attempt;
mod canonical;
mod card;
mod card_verify;
mod cold;
mod connect;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod content;
mod dialect;
pub use dialect::{RunExchange, RunFrame, RunStream, RunSubmission, StreamError, RUN_PROTOCOL};
mod fronted;
mod grpc;
mod grpc_bound;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod grpc_model;
mod health;
mod ir;
mod json;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod ledger;
mod leg;
mod list;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod wkt;

// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod output;

mod migrate;
mod projection;
mod proto;
mod push;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod route_record;
mod session;
mod task;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod wire;

#[cfg(test)]
#[path = "tests/admin_approve_route.rs"]
mod admin_approve_route;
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
#[path = "tests/fronted_tests.rs"]
mod fronted_tests;
#[cfg(test)]
#[path = "../../testing/settings/integer_token.rs"]
mod integer_token;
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

/// JSON Schema for this plane's lifecycle and authored settings.
pub const SETTINGS_SCHEMA: &str = include_str!("settings.schema.json");

/// Client request header names this plane reads (never credential carriers).
pub const HEAD_READ: &[&str] = &[
    "a2a-extensions",
    "a2a-version",
    "content-type",
    "origin",
    "x-a2a-extensions",
    push::TOKEN_FIELD,
];

/// Strictly ascending diagnostic error codes emitted by this plugin.
pub const ERRORS: &[u16] = &[7045, 7046, 7050];

pub(crate) const ADMIN_OPENAPI: &str = include_str!("admin_openapi.json");
pub(crate) const ROOT_TERM: &str = "agents";
pub(crate) const GROUP_PATH: &str = "/pools/*";

pub(crate) const METRIC_WORDS: &[(&str, &str)] = &[
    ("member_set_label", "pool"),
    ("member_label", "agent"),
    ("noun.member_set", "pool"),
    ("noun.member_sets", "pools"),
    ("noun.member", "agent"),
    ("noun.members", "agents"),
];
pub(crate) const MOUNT: &str = "/a2a";

pub(crate) const CLASS_REQUEST_BYTES: &str = "a2a.request_bytes";
pub(crate) const CLASS_RESPONSE_BYTES: &str = "a2a.response_bytes";
// Billed once when an upstream submission answer first names a fresh task.
pub(crate) const CLASS_TASKS: &str = "tasks";
pub(crate) const LEDGER_THINGS: [&str; 3] =
    [CLASS_REQUEST_BYTES, CLASS_RESPONSE_BYTES, CLASS_TASKS];

pub(crate) mod route {
    use crate::dialect::BrowserLine;
    use crate::route_record::Admission;

    pub(crate) const GET: u32 = 1;
    pub(crate) const POST: u32 = 1 << 2;
    pub(crate) const DELETE: u32 = 1 << 5;

    pub(crate) const CARD_ROOT: u32 = 1;
    pub(crate) const CARD: u32 = 2;
    pub(crate) const AGENT_RPC: u32 = 3;
    pub(crate) const AGENT_REST: u32 = 4;
    pub(crate) const ROOT_RPC: u32 = 5;
    pub(crate) const ROOT_REST: u32 = 6;
    pub(crate) const ADMIN_HEALTH: u32 = 8;
    pub(crate) const ADMIN_CONNECT: u32 = 9;
    pub(crate) const GRPC: u32 = 10;
    // Public: agents authenticate push callbacks with Busbar's per-task token, not a caller key.
    pub(crate) const PUSH_IN: u32 = 11;
    pub(crate) const AGENT_CARD: u32 = 12;

    pub(crate) const fn is_card(route: u32) -> bool {
        matches!(route, CARD_ROOT | CARD | AGENT_CARD)
    }

    pub(crate) const fn is_json_rpc(route: u32) -> bool {
        matches!(route, AGENT_RPC | ROOT_RPC)
    }
    // Public per RFC 9728: callers fetch protected-resource metadata before holding a valid token.
    pub(crate) const RESOURCE_METADATA: u32 = 13;

    pub(crate) const ADMIN: &[(u32, u32, &str)] = &[
        (ADMIN_HEALTH, GET, "/health"),
        (ADMIN_CONNECT, POST, "/agents/{name}/connect"),
    ];

    pub(crate) const HOLDER: u32 = super::plane::CALLER_HOLDER;
    // Never CALLER_ANYONE: public routes must ignore foreign/stale credentials rather than reject them.
    pub(crate) const PUBLIC: u32 = super::plane::CALLER_PUBLIC;

    pub(crate) const KIND_AGENT: &str = "agent";

    // Distinct caller scope: created tasks are caller-owned and must not be shared across subjects.
    const CALL: Admission = Admission::walk(KIND_AGENT).distinct();

    // Must open a unit so core allows FORWARD to fetch the fronted agent's card (no-money routes get no upstream).
    pub(crate) const FRONTED_CARD_READ: Admission = Admission::walk(KIND_AGENT);

    pub(crate) const ADMISSIONS: &[(u32, Admission)] = &[
        (BrowserLine::RUN_ID, CALL),
        (BrowserLine::CHAT_ID, CALL),
        (GRPC, CALL),
        (CARD_ROOT, Admission::free()),
        (CARD, FRONTED_CARD_READ),
        (AGENT_CARD, FRONTED_CARD_READ),
        (AGENT_RPC, CALL),
        (AGENT_REST, CALL),
        (ROOT_RPC, CALL),
        (ROOT_REST, CALL),
        (ADMIN_HEALTH, Admission::free()),
        (ADMIN_CONNECT, Admission::free()),
        (PUSH_IN, Admission::free()),
        (RESOURCE_METADATA, Admission::free()),
    ];

    // Core matches the most specific route first, so POST/GET on `/a2a/agents/{agent_id}` win over `/a2a/{*rest}`.
    pub(crate) const TABLE: &[(u32, u32, u32, &str)] = &[
        (BrowserLine::RUN_ID, POST, HOLDER, BrowserLine::RUN_ROUTE),
        (BrowserLine::CHAT_ID, POST, HOLDER, BrowserLine::CHAT_ROUTE),
        (GRPC, POST, HOLDER, "/lf.a2a.v1.A2AService/{*method}"),
        (CARD_ROOT, GET, PUBLIC, "/.well-known/agent-card.json"),
        (
            CARD,
            GET,
            HOLDER,
            "/a2a/agents/{agent_id}/.well-known/agent-card.json",
        ),
        (AGENT_CARD, GET, HOLDER, "/a2a/agents/{agent_id}"),
        (AGENT_RPC, POST, HOLDER, "/a2a/agents/{agent_id}"),
        (
            AGENT_REST,
            GET | POST | DELETE,
            HOLDER,
            "/a2a/agents/{agent_id}/{*rest}",
        ),
        (ROOT_RPC, POST, HOLDER, "/a2a"),
        (PUSH_IN, POST, PUBLIC, crate::push::CALLBACK_PATH),
        (ROOT_REST, GET | POST | DELETE, HOLDER, "/a2a/{*rest}"),
        (
            RESOURCE_METADATA,
            GET,
            PUBLIC,
            crate::card::RESOURCE_METADATA_PATH,
        ),
    ];
}

const REVERIFY_DEFAULT_NS: u64 = 5_000_000_000;

#[derive(Debug, Default)]
struct VerifiedCard {
    at: u64,
    legs: u64,
    paths: Option<Arc<leg::Paths>>,
}

#[derive(Debug)]
pub(crate) struct Agent {
    pub(crate) browser_origins: Vec<String>,
    pub(crate) pin: migrate::Mechanism,
    pub(crate) protocol: migrate::Protocol,
    /// `reverify_ttl` in nanoseconds; 0 re-verifies before every call.
    pub(crate) reverify_ns: u64,
    verified: RwLock<VerifiedCard>,
    pub(crate) pushes: push::Book,
}

impl Agent {
    fn of(name: &str, cfg: &migrate::AgentCfg) -> Result<Agent, Fail> {
        let protocol = migrate::Protocol::of(name, cfg.protocol.as_deref())?;
        // Fail closed: AG-UI agents publish no card, so only connection pinning (`cert_spki`/`mtls`) is valid.
        if protocol == migrate::Protocol::AgUi
            && matches!(
                cfg.pin,
                migrate::Mechanism::JwsIssuerKey | migrate::Mechanism::Unpinned
            )
        {
            return Err(Fail::refused_because(
                refused::R_CONFIG,
                format!(
                    "agents.{name}: an ag-ui agent has no card; pin its connection with cert_spki or mtls"
                ),
            ));
        }
        let reverify_ns = match cfg.reverify_ttl.as_deref() {
            None => REVERIFY_DEFAULT_NS,
            Some(text) => duration_ns(text).ok_or_else(|| {
                Fail::refused_because(
                    refused::R_CONFIG,
                    format!(
                        "agents.{name}.reverify_ttl `{text}` is not a duration `<n><s|m|h|d>` this build can hold"
                    ),
                )
            })?,
        };
        Ok(Agent {
            browser_origins: cfg.browser_origins.clone(),
            pin: cfg.pin,
            protocol,
            reverify_ns,
            verified: RwLock::default(),
            pushes: push::Book::default(),
        })
    }
}

fn duration_ns(text: &str) -> Option<u64> {
    let (digits, unit_s) = match text.as_bytes().last()? {
        b's' => (&text[..text.len() - 1], 1),
        b'm' => (&text[..text.len() - 1], 60),
        b'h' => (&text[..text.len() - 1], 3_600),
        b'd' => (&text[..text.len() - 1], 86_400),
        _ => (text, 1),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits
        .parse::<u64>()
        .ok()?
        .checked_mul(unit_s)?
        .checked_mul(1_000_000_000)
}

pub(crate) fn registrations(
    agents: &BTreeMap<String, migrate::AgentCfg>,
) -> Result<BTreeMap<String, Agent>, Fail> {
    let mut out = BTreeMap::new();
    for (name, cfg) in agents {
        out.insert(name.clone(), Agent::of(name, cfg)?);
    }
    Ok(out)
}

#[derive(Debug)]
pub(crate) struct Published {
    pub(crate) card: Vec<u8>,
    pub(crate) etag: String,
    // `None` unless `public_url` is `https`; non-HTTPS holds push configs without registering a callback.
    pub(crate) callback: Option<String>,
    pub(crate) agents_at: String,
}

impl Published {
    fn at(
        url: Option<&str>,
        hash: impl FnOnce(&[u8]) -> Result<[u8; 32], Fail>,
    ) -> Result<Option<Self>, Fail> {
        let Some((url, card)) = url.and_then(|u| Some((u, card::own(u)?))) else {
            return Ok(None);
        };
        let Some(agents_at) = card::agents_at(url) else {
            return Ok(None);
        };
        let etag = format!("\"{}\"", connect::hex(&hash(&card)?));
        Ok(Some(Self {
            card,
            etag,
            callback: push::callback_at(url),
            agents_at,
        }))
    }
}

/// A2A protocol plane plugin instance.
#[derive(Debug)]
pub struct A2a {
    pub(crate) agents: BTreeMap<String, Agent>,
    push_lookups: push::Lookups,
    push_budgets: Mutex<push::Budgets>,
    // Serializes push registration installation across per-agent books.
    push_installs: Mutex<()>,
    pub(crate) card: Option<Published>,
    pub(crate) resource_metadata: Option<Vec<u8>>,
    converted: Option<Vec<u8>>,
    // `$trust` handle for `agents.push.ca`; `None` uses public roots.
    pub(crate) push_ca: Option<u32>,
}

impl Plugin for A2a {
    const SCHEMA: &'static str = SETTINGS_SCHEMA;

    fn open(cx: Ctx<'static>, config: &[u8]) -> Result<Self, Fail> {
        let s = migrate::settle(config)?;
        Ok(A2a {
            agents: registrations(&s.agents)?,
            push_lookups: push::Lookups::default(),
            push_budgets: Mutex::default(),
            push_installs: Mutex::default(),
            card: Published::at(s.public_url.as_deref(), |card| {
                connect::sha256(cx.services(), card)
            })?,
            resource_metadata: s.public_url.as_deref().and_then(card::protected_resource),
            converted: s.config,
            push_ca: s.push_ca,
        })
    }

    fn settled(&self, w: &mut Settled<'_, '_>) -> Result<(), Full> {
        let Some(config) = &self.converted else {
            return Ok(());
        };
        w.config(config)
    }

    fn check_settled(
        _cx: Ctx<'static>,
        config: &[u8],
        w: &mut Settled<'_, '_>,
    ) -> Result<(), Full> {
        let converted = migrate::settle(config).map_err(|_| Full)?;
        if let Some(bag) = converted.config {
            w.config(&bag)?;
        }
        Ok(())
    }

    fn check(_cx: Ctx<'static>, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        registrations(&migrate::settle(config)?.agents).map(|_| ())
    }

    fn describe(d: &mut Describe<'_>) {
        content::describe(d);
        d.metric(
            push::REFUSED_METRIC,
            MX_COUNTER,
            "push_callbacks_refused_total",
            "Pushes to busbar's callback endpoint refused 401: no held registration matches the presented token",
            &[],
        );
        d.stated_formats([2, 0], [0, 0], true, false);

        d.session_ceiling_s(task::STREAM_CEILING_S);
        d.retain_max(task::FINISHED_MAX);
        d.single_ask();
        // M_PROBE enables core's trust-book sighting probe without enabling active health probes (no FB_PROBES).
        d.methods(REQUIRED | plane::M_REWRITE | plane::M_RENDER | plane::M_PROBE)
            .facts(plane::FB_TRIP_ONLY)
            .schema(SETTINGS_SCHEMA)
            .public_url_path("/public_url")
            .errors(ERRORS);
        d.upstream_path("/agents/*");
        for name in HEAD_READ {
            plane::head_read(d, name);
        }
        // The members `RunSubmission` projects beside `messages`; a hook may mask any of them.
        for key in [
            "messages",
            "context",
            "forwardedProps",
            "resume",
            "state",
            "tools",
        ] {
            plane::rewrite_key(d, key);
        }
        plane::held_push(d);
        d.group_path(GROUP_PATH);
        for &(slot, word) in METRIC_WORDS {
            d.metric_label(slot, word);
        }
        d.provider_protocol(UPSTREAM_DIALECT);
        d.provider_protocol(AG_UI_DIALECT);
        d.registration_default_protocol(UPSTREAM_DIALECT);
        d.trust_path("/push/ca");
        for (id, methods, _, pattern) in route::TABLE {
            d.route_decl(*id, *methods, 0, pattern);
        }
        for (id, methods, pattern) in route::ADMIN {
            d.route_decl(*id, *methods, plane::ROUTE_ADMIN, pattern);
        }
        for (id, admission) in route::ADMISSIONS {
            let (scope, money, callers, kind) = admission.words();
            d.route_admission(*id, scope, money, callers, kind);
        }
        for (id, _, class, _) in route::TABLE {
            d.route_caller(*id, *class);
        }
        for (id, ..) in route::ADMIN {
            d.route_caller(*id, route::HOLDER);
        }
        d.mount(MOUNT);
        d.root_term(ROOT_TERM);
        d.admin_openapi(ADMIN_OPENAPI);
        for thing in LEDGER_THINGS {
            d.ledger(thing);
        }
    }
}

pub(crate) const UPSTREAM_DIALECT: &str = "a2a";
pub(crate) const AG_UI_DIALECT: &str = "ag-ui";

busbar_plugin_sdk::typed_plugin!(Plane, A2a, former_names: "agents,a2a,busbar-plane-a2a");

#[cfg(test)]
#[path = "tests/sunk.rs"]
mod sunk;

#[cfg(test)]
#[path = "tests/route_record_tests.rs"]
mod route_record_tests;

#[cfg(test)]
#[path = "tests/head_read.rs"]
mod head_read;
