// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE A2A PLANE for busbar's `kind: plane` plugin family, on the MIN-3 plugin interface (`busbar_plugin_abi`,
//! IF section 8.6): the agent-to-agent protocol, spelled two ways (v0.3 and v1.0) over its JSON-RPC and HTTP+JSON
//! bindings.
//!
//! A plane maps one protocol. It reports facts, wants and intents; it never routes, retries, authenticates,
//! dials a push, owns a socket or keeps state across replicas: core does. The one secret it holds is a caller's
//! push-callback credential, in this instance's memory for the task's life, handed only to core's PUSH
//! (`push.rs`); an upstream credential is never the plane's. So this crate
//! holds no door, no task store, no relay and no lease: it names the agent a request is for (`FORWARD` + the
//! `W_UPSTREAM` want), asks core whether the caller holds the agent's grant (`ENTITLE`), records which agent
//! created a task (`STORE`, scoped to the caller) and finds it again (`LOOKUP`), encodes the one upstream request
//! per attempt, says what each attempt's answer was (`ATTEMPT`), and relays the answer. An agent's url, pin and
//! credential are core config inside declared registrations, consumed by core before plane check/open.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]
#![deny(missing_docs)]

use std::collections::BTreeMap;
use std::sync::atomic::AtomicU64;

use busbar_plugin_abi::fail::{refused, Fail};
use busbar_plugin_abi::host::Host;
use busbar_plugin_abi::need::ChainBytes;
use busbar_plugin_abi::plane::{self, tag, REQUIRED};
use busbar_plugin_abi::plugin::{Describe, Endpoints, Open};
use busbar_plugin_abi::records::{core_cfg, settled, Full, Out, Writer as _};

mod attempt;
mod card;
mod card_verify;
mod connect;
mod content;
mod dialect;
pub use dialect::{RunExchange, RunFrame, RunStream, RunSubmission, StreamError, RUN_PROTOCOL};
mod fronted;
mod grpc;
mod grpc_model;
mod health;
mod ir;
mod json;
mod leg;
mod list;
mod wkt;

mod output;

mod migrate;
mod projection;
mod proto;
mod push;
mod route_record;
mod session;
mod task;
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
#[path = "tests/migrate_tests.rs"]
mod migrate_tests;
#[cfg(test)]
#[path = "tests/no_approve_route.rs"]
mod no_approve_route;
#[cfg(test)]
#[path = "tests/output_boundary.rs"]
mod output_boundary;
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

/// D_GROUP_PATH: where this plane's member sets sit in its block, `agents.pools.<name>`. Disjoint from the
/// `/agents/*` member path.
pub(crate) const GROUP_PATH: &str = "/pools/*";

/// D_METRIC_LABEL: the `(slot, word)` pairs this plane states: the label keys core publishes a member set and
/// a member under, and the nouns it speaks them in.
pub(crate) const METRIC_WORDS: &[(&str, &str)] = &[
    ("member_set_label", "pool"),
    ("member_label", "agent"),
    ("noun.member_set", "pool"),
    ("noun.member_sets", "pools"),
    ("noun.member", "agent"),
    ("noun.members", "agents"),
];
/// D_MOUNT: the path below core's `public_url` at which this plane instance is one protected resource.
pub(crate) const MOUNT: &str = "/a2a";

/// The billable class of the request body bytes an agent was sent.
pub(crate) const CLASS_REQUEST_BYTES: &str = "a2a.request_bytes";
/// The billable class of the response bytes an agent answered with.
pub(crate) const CLASS_RESPONSE_BYTES: &str = "a2a.response_bytes";

/// The routes this plane serves: id, method bits, auth mask, path pattern. Core owns the listener, the path
/// claims and the authentication; the plane only names what it takes.
pub(crate) mod route {
    /// `RouteRec.methods`: the kept encoding of core's route table (the abi names no method bits).
    use crate::dialect::BrowserLine;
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
    /// Busbar's own push callback endpoint (docs/a2a.md "Busbar's callback endpoint"): the agent presents the
    /// per-task token busbar registered with it; no busbar key is taken, so the route is public and moves no money.
    pub(crate) const PUSH_IN: u32 = 11;
    /// One agent's card at its endpoint itself, `GET /a2a/agents/{agent_id}` (docs/a2a.md "The three bindings").
    pub(crate) const AGENT_CARD: u32 = 12;

    /// The routes that ask for an agent card: busbar's own, and one fronted agent's at either of its two paths.
    pub(crate) const fn is_card(route: u32) -> bool {
        matches!(route, CARD_ROOT | CARD | AGENT_CARD)
    }

    /// The routes whose body is a JSON-RPC request: the mount's endpoint and one agent's (docs/a2a.md).
    pub(crate) const fn is_json_rpc(route: u32) -> bool {
        matches!(route, AGENT_RPC | ROOT_RPC)
    }
    /// The RFC 9728 protected-resource metadata naming this plane's resource, `<public_url>/a2a` (docs/a2a.md
    /// "The audience"): public by definition, since a caller who needs it has no token yet.
    pub(crate) const RESOURCE_METADATA: u32 = 13;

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
    /// to a subject its callers share. Its 401 names the metadata of the resource the caller's
    /// credential must be bound to (RFC 9728 §5.1), and core binds the route to that resource.
    const CALL: Admission = Admission::walk(KIND_AGENT)
        .distinct()
        .challenged(crate::card::CHALLENGE);

    /// A read of one fronted agent's card (docs/a2a.md "The three bindings": `chain`): judged under
    /// `agent` exactly as a call to that agent is, but it moves no money and creates nothing a
    /// caller owns, so its callers share it. On the wire this is the record a listing states
    /// (scope walk, money none). Its 401 names the same resource metadata as a call's.
    const CARD_READ: Admission = Admission::listing(KIND_AGENT).challenged(crate::card::CHALLENGE);

    /// Every route's record, by id: the data routes and the admin verbs. Busbar's own card is public
    /// and an admin verb is the operator's: scope none, money none.
    pub(crate) const ADMISSIONS: &[(u32, Admission)] = &[
        (BrowserLine::RUN_ID, CALL),
        (BrowserLine::CHAT_ID, CALL),
        (GRPC, CALL),
        (CARD_ROOT, Admission::free()),
        (CARD, CARD_READ),
        (AGENT_CARD, CARD_READ),
        (AGENT_RPC, CALL),
        (AGENT_REST, CALL),
        (ROOT_RPC, CALL),
        (ROOT_REST, CALL),
        (ADMIN_HEALTH, Admission::free()),
        (ADMIN_CONNECT, Admission::free()),
        (PUSH_IN, Admission::free()),
        (RESOURCE_METADATA, Admission::free()),
    ];

    /// `(id, methods, auth, pattern)`. One agent's endpoint is `/a2a/agents/{agent_id}` under the mount (docs/a2a.md
    /// "The three bindings, and what is mounted"); core puts a request on the most specific route that matches it,
    /// so `POST` there is the agent's JSON-RPC endpoint and `GET` its card, never a row of `/a2a/{*rest}`. A
    /// pattern matches its `/` spelling too.
    pub(crate) const TABLE: &[(u32, u32, u32, &str)] = &[
        (
            BrowserLine::RUN_ID,
            POST,
            super::plane::AUTH_PRINCIPAL,
            BrowserLine::RUN_ROUTE,
        ),
        (
            BrowserLine::CHAT_ID,
            POST,
            super::plane::AUTH_PRINCIPAL,
            BrowserLine::CHAT_ROUTE,
        ),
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
            super::plane::AUTH_PRINCIPAL,
            "/a2a/agents/{agent_id}/.well-known/agent-card.json",
        ),
        (
            AGENT_CARD,
            GET,
            super::plane::AUTH_PRINCIPAL,
            "/a2a/agents/{agent_id}",
        ),
        (
            AGENT_RPC,
            POST,
            super::plane::AUTH_PRINCIPAL,
            "/a2a/agents/{agent_id}",
        ),
        (
            AGENT_REST,
            GET | POST,
            super::plane::AUTH_PRINCIPAL,
            "/a2a/agents/{agent_id}/{*rest}",
        ),
        (ROOT_RPC, POST, super::plane::AUTH_PRINCIPAL, "/a2a"),
        (
            PUSH_IN,
            POST,
            super::plane::AUTH_PUBLIC,
            crate::push::CALLBACK_PATH,
        ),
        (
            ROOT_REST,
            GET | POST,
            super::plane::AUTH_PRINCIPAL,
            "/a2a/{*rest}",
        ),
        (
            RESOURCE_METADATA,
            GET,
            super::plane::AUTH_PUBLIC,
            crate::card::RESOURCE_METADATA_PATH,
        ),
    ];
}

/// `reverify_ttl` when a registration names none (docs/a2a.md: default `5s`), in nanoseconds.
const REVERIFY_DEFAULT_NS: u64 = 5_000_000_000;

/// One registration as the plane serves it: what its card must prove, how long one verification of the card is
/// reused on the delegation path, and when this instance last verified it. Its url, pin key and credential are
/// core's.
#[derive(Debug)]
pub(crate) struct Agent {
    pub(crate) browser_origins: Vec<String>,
    /// The pin mechanism: what the card must prove before it is sighted.
    pub(crate) pin: migrate::Mechanism,
    /// `reverify_ttl` in nanoseconds; 0 = the card is looked at before every call.
    pub(crate) reverify_ns: u64,
    /// The monotonic reading (`h.mono_ns`) of the call or probe whose look last verified the card and was
    /// served; 0 = never (a reading of 0 is a failed clock read and is never recorded).
    pub(crate) verified: AtomicU64,
    /// The interfaces the card the last look verified declares (`leg::declared`; 0 = no card read yet): the leg a
    /// call that reuses that verification goes out on.
    pub(crate) legs: AtomicU64,
    /// The push callbacks callers registered for this agent's tasks, in this instance's memory ([`push::Book`]).
    pub(crate) pushes: push::Book,
}

impl Agent {
    /// The registration `name` as `cfg` states it; an unreadable `reverify_ttl` refuses the config.
    fn of(name: &str, cfg: &migrate::AgentCfg) -> Result<Agent, Fail> {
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
            reverify_ns,
            verified: AtomicU64::new(0),
            legs: AtomicU64::new(0),
            pushes: push::Book::default(),
        })
    }
}

/// `<n><s|m|h|d>` (a bare `<n>` is seconds) in nanoseconds; `None` when it is not one or does not fit.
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

/// The registrations a settled bag names, each with its pin and re-verification cadence.
pub(crate) fn registrations(
    agents: &BTreeMap<String, migrate::AgentCfg>,
) -> Result<BTreeMap<String, Agent>, Fail> {
    let mut out = BTreeMap::new();
    for (name, cfg) in agents {
        out.insert(name.clone(), Agent::of(name, cfg)?);
    }
    Ok(out)
}

/// What busbar publishes at core's `public_url`, built once at open.
#[derive(Debug)]
pub(crate) struct Published {
    /// Busbar's own agent card for `/.well-known/agent-card.json`.
    pub(crate) card: Vec<u8>,
    /// `<public_url origin>/a2a/push`, the callback busbar registers with an agent; `None` unless `public_url` is
    /// `https` (busbar then registers no callback of its own, and a push config is held but never delivered).
    pub(crate) callback: Option<String>,
    /// `<public_url origin>/a2a/agents/`: a fronted agent's busbar address is this and its name.
    pub(crate) agents_at: String,
}

/// The A2A plane: the registrations it serves, by name (urls, pin keys and credentials are core's).
#[derive(Debug)]
pub struct A2a {
    pub(crate) agents: BTreeMap<String, Agent>,
    /// What busbar publishes at core's `public_url`: its own agent card and, for an `https` one, its push callback;
    /// `None` when core bound no usable `public_url` (the card route then stays 404).
    pub(crate) card: Option<Published>,
    /// The RFC 9728 document naming this plane's resource, built once from core's `public_url`; `None` when core
    /// bound no usable `public_url` (the metadata route then answers 404, and no credential route is mounted).
    pub(crate) resource_metadata: Option<Vec<u8>>,
    /// Normalized settings written back by `settled`, including an unchanged canonical bag.
    converted: Option<Converted>,
    /// `agents.push.ca` as core bound it (its `$trust` handle): every delivery to a caller's webhook names it
    /// (PUSH_TRUST), so core trusts only that CA for it; None = the public roots.
    pub(crate) push_ca: Option<u32>,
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
            agents: registrations(&s.agents)?,
            card: s.public_url.as_deref().and_then(|url| {
                Some(Published {
                    card: card::own(url)?,
                    callback: push::callback_at(url),
                    agents_at: card::agents_at(url)?,
                })
            }),
            resource_metadata: s.public_url.as_deref().and_then(card::protected_resource),
            converted,
            push_ca: s.push_ca,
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
    fn check_settled(_h: &Host, config: &[u8], w: &mut Out<'_>) -> Result<(), Full> {
        let converted = migrate::settle(config).map_err(|_| Full)?;
        if let Some(bag) = converted.config {
            settled::config(w, &bag)?;
            for (name, approval) in converted.approvals {
                settled::core_cfg(w, core_cfg::TRUST_APPROVAL, &name, &approval)?;
            }
        }
        Ok(())
    }

    fn check(_h: &Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        registrations(&migrate::settle(config)?.agents).map(|_| ())
    }

    /// `D_SESSION_CEILING_S` is [`task::STREAM_CEILING_S`]: core ends a streamed answer that runs past it, and
    /// the plane ends the stream and its task (`session::cut`).
    fn describe(d: &mut Describe<'_>) {
        content::describe(d);
        d.formats(busbar_plugin_abi::records::FormatsRec {
            settings: 2,
            settings_oldest: 0,
            data: 0,
            data_oldest: 0,
            flags: busbar_plugin_abi::records::FMT_CHECK_SETTLES,
            _r: 0,
        });

        d.item(
            tag::D_SESSION_CEILING_S,
            &task::STREAM_CEILING_S.to_le_bytes(),
        );
        // Finished tasks are stored `LK_RETAIN`; core keeps this many and deletes the oldest-written past it.
        d.item(tag::D_RETAIN_MAX, &task::FINISHED_MAX.to_le_bytes());
        // M_PROBE: core's sighting probe (TGT_SIGHT) of an agent the trust book says is due. No FB_PROBES:
        // the plane runs no health probe.
        d.methods(REQUIRED | plane::M_REWRITE | plane::M_RENDER | plane::M_PROBE)
            .facts(plane::FB_TRIP_ONLY)
            .schema(SETTINGS_SCHEMA)
            .public_url_path("/public_url")
            .errors(ERRORS);
        d.upstream_path("/agents/*");
        // Where this plane's member sets sit in its `agents:` block (`agents.pools.<name>.members`), and the
        // words it names them and its members by. Disjoint from the member path above.
        d.item_text(tag::D_GROUP_PATH, GROUP_PATH);
        for &(slot, word) in METRIC_WORDS {
            d.item_nested(tag::D_METRIC_LABEL, |n| {
                n.put_text(tag::ML_SLOT, slot)?;
                n.put_text(tag::ML_WORD, word)
            });
        }
        // The upstream dialect words: a `providers:` entry with `protocol: a2a` or `protocol: ag-ui` is this plane's. The three bindings are negotiated from the
        // agent's card and stay the plane's business; the plane names no auth concept (the entry's `auth` is
        // core's), so no credential presentation row is declared.
        d.item_text(plane::tag::D_DIALECT, UPSTREAM_DIALECT);
        d.item_text(plane::tag::D_DIALECT, AG_UI_DIALECT);
        // An inline registration stating no protocol is an A2A agent (the plane declares two words now, so core
        // would otherwise have to guess). A named registration takes its provider's protocol; core passes the
        // resolved protocol in the registration's lifecycle settings.
        d.item_text(plane::tag::D_REGISTRATION_DEFAULT_DIALECT, UPSTREAM_DIALECT);
        // `agents.push.ca`: the operator CA push deliveries are pinned to. Core binds the PEM (`{"$trust": n}`).
        d.trust_path("/push/ca");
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
        d.item_text(plane::tag::D_MOUNT, MOUNT);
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

/// `D_DIALECT`: the one upstream dialect word this plane declares, the `protocol` of a library entry it owns.
pub(crate) const UPSTREAM_DIALECT: &str = "a2a";

/// `D_DIALECT`: the AG-UI upstream dialect word, the `protocol` of a library entry naming an AG-UI agent.
pub(crate) const AG_UI_DIALECT: &str = "ag-ui";

// Alias first, then the 1.6-dev alias and identity this plane had before the noun rename: a
// plugins: row naming either still loads (the "sqlite,busbar-store-sqlite-plugin" pattern).
busbar_plugin_abi::plugin!(Plane, A2a, former_names: "agents,a2a,busbar-plane-a2a");

#[cfg(test)]
#[path = "tests/route_record_tests.rs"]
mod route_record_tests;
