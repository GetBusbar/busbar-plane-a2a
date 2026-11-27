// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE A2A PLANE for busbar's `kind: plane` plugin family, on the MIN-3 plugin interface (`busbar_plugin_abi`,
//! IF section 8.6): A2A 0.3 and 1.0 over JSON-RPC and HTTP+JSON, and A2A 1.0 over gRPC.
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
use std::sync::Mutex;

use busbar_plugin_abi::fail::{refused, Fail};
use busbar_plugin_abi::host::Host;
use busbar_plugin_abi::need::ChainBytes;
use busbar_plugin_abi::plane::{self, tag, REQUIRED};
use busbar_plugin_abi::plugin::{Describe, Endpoints, Open};
use busbar_plugin_abi::records::{settled, Full, Out, Writer as _};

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
mod ledger;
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
#[path = "../../testing/settings/integer_token.rs"]
mod integer_token;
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

/// D_SCHEMA: stripped lifecycle settings, the unmarked bag `open` judges (and refuses unless it holds only
/// core's `public_url`) and an explicit raw authored entry point. Core splits CONFIG before validating its
/// lifecycle shape.
pub const SETTINGS_SCHEMA: &str = include_str!("settings.schema.json");

/// The client head fields this plane reads (D_HEAD_READ). Core lends a plane no client head field it did not
/// state, and never a credential carrier: `content-type` types the request, `a2a-version` and `a2a-extensions`
/// are the protocol's own, `origin` is the browser-origin check, and `x-a2a-notification-token` is the protocol's own
/// field an agent presents busbar's per-task push token in at `/a2a/push` (no auth kind carries it).
pub const HEAD_READ: &[&str] = &[
    "a2a-extensions",
    "a2a-version",
    "content-type",
    "origin",
    push::TOKEN_FIELD,
];

/// The error numbers this plugin's refusals and log lines may carry (D_ERRORS), strictly ascending. Their docs
/// are `docs/diagnostics.json`; retired rows there stay documented but are not declared.
pub const ERRORS: &[u16] = &[7045, 7046, 7050];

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
/// The billable class of the tasks the plane accepted: one for each fresh task an agent opened through a
/// submission (SendMessage or SendStreamingMessage), stated once when the agent's answer first names it. A
/// message continuing a task, an answer that names no task and a submission refused before it reached the
/// agent make none.
pub(crate) const CLASS_TASKS: &str = "tasks";
/// The usage classes this plane ledgers (D_USAGE_CLASS), each with its physical unit: its unit set. Each is a
/// unit in the one list, priced, limited and budgeted under its own name; the plane declares no sum. None states
/// a finite `expected_units`: a submission makes a task only when the agent's answer names a fresh one, so a
/// request's count is not known in advance.
pub(crate) const USAGE_CLASSES: [(u32, &str); 3] = [
    (plane::UNIT_BYTES, CLASS_REQUEST_BYTES),
    (plane::UNIT_BYTES, CLASS_RESPONSE_BYTES),
    (plane::UNIT_COUNT, CLASS_TASKS),
];

/// The routes this plane serves: id, method bits, caller class, path pattern. Core owns the listener, the path
/// claims and the authentication; the plane only names what it takes.
pub(crate) mod route {
    /// `RouteRec.methods`: the kept encoding of core's route table (the abi names no method bits).
    use crate::dialect::BrowserLine;
    use crate::route_record::Admission;

    pub(crate) const GET: u32 = 1;
    pub(crate) const POST: u32 = 1 << 2;
    pub(crate) const DELETE: u32 = 1 << 5;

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

    /// The admin verbs: `(id, methods, pattern)`, each ROUTE_ADMIN with caller class HOLDER (core runs its admin
    /// chain because the route is ROUTE_ADMIN), the pattern relative to the instance's admin ops mount.
    pub(crate) const ADMIN: &[(u32, u32, &str)] = &[
        (ADMIN_HEALTH, GET, "/health"),
        (ADMIN_CONNECT, POST, "/agents/{name}/connect"),
    ];

    /// A credential holder: core verifies the caller before the plane sees a byte (D_ROUTE_CALLER).
    pub(crate) const HOLDER: u32 = super::plane::CALLER_HOLDER;
    /// Public: core reads no credential on the route and ignores a presented one (busbar's own card, the push
    /// callback whose agent presents its own bearer for the plane to judge, the RFC 9728 document a caller with a
    /// stale token reads). Never ANYONE: that class verifies a presented credential and refuses a foreign one.
    pub(crate) const PUBLIC: u32 = super::plane::CALLER_PUBLIC;

    /// The scope kind an agent's name is judged under: a key granted `agent: [billing]` reaches
    /// that agent and no other (`docs/a2a.md`).
    pub(crate) const KIND_AGENT: &str = "agent";

    /// A call to an agent: core's walk judges the agent's name against the key under `agent`, a
    /// unit is opened, and the tasks it creates are the caller's own, so the route is not served
    /// to a subject its callers share. Its 401 is core's: it names the metadata of the resource the
    /// plane's mount is (`D_MOUNT`, RFC 9728 §5.1), the resource core binds the route to.
    const CALL: Admission = Admission::walk(KIND_AGENT).distinct();

    /// A read of one fronted agent's card (docs/a2a.md "The three bindings": `chain`): judged under
    /// `agent` exactly as a call to that agent is, but it moves no money and creates nothing a
    /// caller owns, so its callers share it. On the wire this is the record a listing states
    /// (scope walk, money none). Its 401 is core's, naming the same resource metadata as a call's.
    const CARD_READ: Admission = Admission::listing(KIND_AGENT);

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

    /// `(id, methods, caller class, pattern)`. One agent's endpoint is `/a2a/agents/{agent_id}` under the mount
    /// (docs/a2a.md "The three bindings, and what is mounted"); core puts a request on the most specific route that
    /// matches it, so `POST` there is the agent's JSON-RPC endpoint and `GET` its card, never a row of
    /// `/a2a/{*rest}`. A pattern matches its `/` spelling too.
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

/// `reverify_ttl` when a registration names none (docs/a2a.md: default `5s`), in nanoseconds.
const REVERIFY_DEFAULT_NS: u64 = 5_000_000_000;

/// The monotonic clock reading and the declared interfaces from one verified card.
#[derive(Debug, Default)]
struct VerifiedCard {
    at: u64,
    legs: u64,
}

/// One registration as the plane serves it: what its card must prove, how long one verification of the card is
/// reused on the delegation path, and when this instance last verified it. Its url, pin key and credential are
/// core's.
#[derive(Debug)]
pub(crate) struct Agent {
    pub(crate) browser_origins: Vec<String>,
    /// The pin mechanism: what the card must prove before it is sighted.
    pub(crate) pin: migrate::Mechanism,
    /// The protocol the agent speaks (the registration's lent `protocol` word).
    pub(crate) protocol: migrate::Protocol,
    /// `reverify_ttl` in nanoseconds; 0 = the card is looked at before every call.
    pub(crate) reverify_ns: u64,
    /// Last verified card, published together so later calls reuse the interfaces from that sighting.
    verified: Mutex<VerifiedCard>,
    /// The push callbacks callers registered for this agent's tasks, in this instance's memory ([`push::Book`]).
    pub(crate) pushes: push::Book,
}

impl Agent {
    /// The registration `name` as `cfg` states it; an unreadable `reverify_ttl`, a protocol word this plane does
    /// not serve, or an ag-ui agent whose connection is not pinned refuses the config.
    fn of(name: &str, cfg: &migrate::AgentCfg) -> Result<Agent, Fail> {
        let protocol = migrate::Protocol::of(name, cfg.protocol.as_deref())?;
        // An ag-ui agent publishes no card, so only its connection can pin it: `jws_issuer_key` would name a card
        // signer for a card that does not exist, and `unpinned` would serve it on config alone. Fail closed.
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
            verified: Mutex::default(),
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
    push_lookups: push::Lookups,
    /// Authenticated per-task push windows, shared across this instance's agent books.
    push_budgets: Mutex<push::Budgets>,
    /// Serializes registration installation across the instance's agent books.
    push_installs: Mutex<()>,
    /// What busbar publishes at core's `public_url`: its own agent card and, for an `https` one, its push callback;
    /// `None` when core bound no usable `public_url` (the card route then stays 404).
    pub(crate) card: Option<Published>,
    /// The RFC 9728 document naming this plane's resource, built once from core's `public_url`; `None` when core
    /// bound no usable `public_url` (the metadata route then answers 404, and no credential route is mounted).
    pub(crate) resource_metadata: Option<Vec<u8>>,
    /// Normalized settings written back by `settled`, including an unchanged canonical bag.
    converted: Option<Vec<u8>>,
    /// `agents.push.ca` as core bound it (its `$trust` handle): every held PUSH target a set states names it
    /// (PUSH_TRUST), so core trusts only that CA for its deliveries; None = the public roots.
    pub(crate) push_ca: Option<u32>,
}

impl Open for A2a {
    /// The bag is judged on every load path (boot, reload, admin install).
    async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        let s = config.with(migrate::settle)?;
        Ok(A2a {
            agents: registrations(&s.agents)?,
            push_lookups: push::Lookups::default(),
            push_budgets: Mutex::default(),
            push_installs: Mutex::default(),
            card: s.public_url.as_deref().and_then(|url| {
                Some(Published {
                    card: card::own(url)?,
                    callback: push::callback_at(url),
                    agents_at: card::agents_at(url)?,
                })
            }),
            resource_metadata: s.public_url.as_deref().and_then(card::protected_resource),
            converted: s.config,
            push_ca: s.push_ca,
        })
    }

    /// The canonical settings, written back as CONFIG (round 31).
    fn settled(&self, w: &mut Out<'_>) -> Result<(), Full> {
        let Some(config) = &self.converted else {
            return Ok(());
        };
        settled::config(w, config)
    }

    /// Judge the bag. No endpoint is stated: the plane opens and fetches nothing itself (an agent's url is core's
    /// `upstreams:` entry and core's connector dials it).
    fn check_settled(_h: &Host, config: &[u8], w: &mut Out<'_>) -> Result<(), Full> {
        let converted = migrate::settle(config).map_err(|_| Full)?;
        if let Some(bag) = converted.config {
            settled::config(w, &bag)?;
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
        d.metric(
            push::REFUSED_METRIC,
            busbar_plugin_abi::records::metric::MX_COUNTER,
            "push_callbacks_refused_total",
            "Pushes to busbar's callback endpoint refused 401: no held registration matches the presented token",
            &[],
        );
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
        for name in HEAD_READ {
            plane::head_read(d, name);
        }
        // D_REWRITE_KEY (SECURITY, PT2b F13G): a hook's REWRITE is read for its `messages` alone
        // (`projection::rewritten`, `session::rewrite_run`); core hands this plane no REWRITE carrying any other key.
        plane::rewrite_key(d, "messages");
        // INTERFACE-MOVE row 9 (DATA-PUSH-HELD-TARGET): a push-config set states a held PUSH target and the agent's
        // callback pushes by its reference (`push`); core assembles held push for this instance only on this item.
        plane::held_push(d);
        // Where this plane's member sets sit in its `agents:` block (`agents.pools.<name>.members`), and the
        // words it names them and its members by. Disjoint from the member path above.
        d.item_text(tag::D_GROUP_PATH, GROUP_PATH);
        for &(slot, word) in METRIC_WORDS {
            d.item_nested(tag::D_METRIC_LABEL, |n| {
                n.put_text(tag::ML_SLOT, slot)?;
                n.put_text(tag::ML_WORD, word)
            });
        }
        // The provider protocol words: a `providers:` entry with `protocol: a2a` or `protocol: ag-ui` is this plane's.
        // The three bindings are negotiated from the agent's card and stay the plane's business; the plane names no
        // auth concept (the entry's `auth` is core's, and an agent registration never needs an outbound binding
        // filled by the plane).
        d.item_text(plane::tag::D_PROVIDER_PROTOCOL, UPSTREAM_DIALECT);
        d.item_text(plane::tag::D_PROVIDER_PROTOCOL, AG_UI_DIALECT);
        // An inline registration stating no protocol is an A2A agent (the plane declares two words now, so core
        // would otherwise have to guess). A named registration takes its provider's protocol; core passes the
        // resolved protocol in the registration's lifecycle settings.
        d.item_text(
            plane::tag::D_REGISTRATION_DEFAULT_PROTOCOL,
            UPSTREAM_DIALECT,
        );
        // `agents.push.ca`: the operator CA push deliveries are pinned to. Core binds the PEM (`{"$trust": n}`).
        d.trust_path("/push/ca");
        // No route states a mask: its caller class (D_ROUTE_CALLER, below) is the whole statement of who it admits.
        for (id, methods, _, pattern) in route::TABLE {
            d.item(
                plane::tag::D_ROUTE,
                &wire::route_body(*id, *methods, 0, 0, pattern),
            );
        }
        // An admin verb states no mask: HOLDER on a ROUTE_ADMIN route is the operator's (core's admin chain).
        for (id, methods, pattern) in route::ADMIN {
            d.item(
                plane::tag::D_ROUTE,
                &wire::route_body(*id, *methods, plane::ROUTE_ADMIN, 0, pattern),
            );
        }
        // Every route states its record, so none can be mounted unadmitted.
        for (id, admission) in route::ADMISSIONS {
            d.item(route_record::D_ROUTE_ADMISSION, &admission.item(*id));
        }
        // The caller class of every route: core binds auth to a route from its own config; the plane states
        // only who the route admits.
        for (id, _, class, _) in route::TABLE {
            d.item(tag::D_ROUTE_CALLER, &wire::route_caller_body(*id, *class));
        }
        for (id, ..) in route::ADMIN {
            d.item(
                tag::D_ROUTE_CALLER,
                &wire::route_caller_body(*id, route::HOLDER),
            );
        }
        d.item_text(plane::tag::D_MOUNT, MOUNT);
        d.item(tag::D_ROOT_TERM, ROOT_TERM.as_bytes());
        d.item(tag::D_ADMIN_OPENAPI, ADMIN_OPENAPI.as_bytes());
        for (unit, class) in USAGE_CLASSES {
            d.item(tag::D_USAGE_CLASS, &wire::usage_class_body(unit, class));
        }
    }
}

/// `D_PROVIDER_PROTOCOL`: the provider-entry `protocol` word this plane serves, the `protocol` of a library entry it
/// owns.
pub(crate) const UPSTREAM_DIALECT: &str = "a2a";

/// `D_PROVIDER_PROTOCOL`: the AG-UI `protocol` word, the `protocol` of a library entry naming an AG-UI agent.
pub(crate) const AG_UI_DIALECT: &str = "ag-ui";

// Alias first, then the 1.6-dev alias and identity this plane had before the noun rename: a
// plugins: row naming either still loads (the "sqlite,busbar-store-sqlite-plugin" pattern).
busbar_plugin_abi::plugin!(Plane, A2a, former_names: "agents,a2a,busbar-plane-a2a");

#[cfg(test)]
#[path = "tests/route_record_tests.rs"]
mod route_record_tests;
