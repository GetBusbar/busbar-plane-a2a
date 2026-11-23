// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The kind's conformance (IF section 14, through `busbar-plugin-test` only, no unsafe): the plane suite over the
//! plugin's own static and, in CI, its release cdylib through admit (`BUSBAR_PLUGIN_CDYLIB`); the migrate suite
//! (round 31: `open` is the migration, keyed on the plane's own `format` marker); and C-ERRORS' plane arm.

use busbar_plugin_abi::fail::refused;
use busbar_plugin_test::errors;
use busbar_plugin_test::fake_needs::FakeNeeds;
use busbar_plugin_test::suites::harness::{InstanceLimits, OpenPurpose};
use busbar_plugin_test::suites::{self, MigrateCase, MigrateExpect, PlaneCase, PlaneIn};

/// The canonical bag: one registration, in the current shape. Core writes `public_url` at D_PUBLIC_URL_PATH.
const CANONICAL: &[u8] =
    br#"{"format": 2, "public_url": null, "agents": {"vendor": {"pin": "cert_spki"}}}"#;

/// What an operator wrote in 1.5.x: `agents:` entries carrying url, pin and a leased credential.
const OLDER: &[u8] = br#"{"vendor": {"url": "https://agent.example.com/a2a",
    "pin": {"mechanism": "cert_spki", "key": "sha256:AAAA"}}}"#;

#[test]
fn the_plane_suite() {
    suites::plane(
        &busbar_plane_agents::PLUGIN,
        CANONICAL,
        FakeNeeds::new(),
        &[],
    );
}

#[test]
fn a_canonical_bag_opens_with_nothing_to_write_back() {
    suites::migrate_case(
        &busbar_plane_agents::PLUGIN,
        MigrateCase {
            bag: CANONICAL,
            purpose: OpenPurpose::Canonical,
            limits: InstanceLimits::default(),
        },
        FakeNeeds::new(),
        MigrateExpect::Settled {
            config: None,
            core_cfg: &[],
        },
    );
}

#[test]
fn an_older_bag_converts_and_hands_its_urls_to_core() {
    suites::migrate(
        &busbar_plane_agents::PLUGIN,
        OLDER,
        FakeNeeds::new(),
        MigrateExpect::Settled {
            config: Some(
                br#"{"format": 2, "agents": {"vendor": {"pin": "cert_spki", "url": "https://agent.example.com/a2a", "tls": {"pin_spki": ["sha256:AAAA"]}}}}"#,
            ),
            core_cfg: &[],
        },
    );
}

#[test]
fn settings_newer_than_the_plugin_are_refused() {
    suites::migrate(
        &busbar_plane_agents::PLUGIN,
        br#"{"format": 3, "agents": {}}"#,
        FakeNeeds::new(),
        MigrateExpect::Refused(refused::R_VERSION),
    );
}

#[test]
fn the_declared_error_numbers_are_the_diagnostics_file() {
    let file = errors::diagnostics(
        include_bytes!("../../docs/diagnostics.json"),
        "busbar-plane-agents",
    )
    .expect("docs/diagnostics.json is well formed");
    assert_eq!(file, busbar_plane_agents::ERRORS);
}

// ------------------------------------------------------------------------------------------------
// The hostile-client cases of the former Python battery (#17) that the plane answers itself, end to end through
// the port on the safe test host: the status the client sees. Route ids are the plane's route table
// (`busbar_plane_agents` lib.rs `route`).
// ------------------------------------------------------------------------------------------------

/// `route::AGENT_REST`: `/a2a/agents/{agent_id}/{*rest}`.
const AGENT_REST: u32 = 4;
/// `route::ROOT_RPC`: `/a2a`.
const ROOT_RPC: u32 = 5;
/// `route::ROOT_REST`: `/a2a/{*rest}`.
const ROOT_REST: u32 = 6;

/// The verified subject of a request, as core's auth answer states it: one `ID_SUBJECT` record.
const SUBJECT: &[u8] = &[
    0x50, 0, 0, 0, 5, 0, 0, 0, b'a', b'l', b'i', b'c', b'e', 0, 0, 0,
];

fn case<'a>(
    route: u32,
    method: &'a str,
    path: &'a str,
    body: &'a [u8],
    expect_status: u16,
) -> PlaneCase<'a> {
    PlaneCase {
        req: PlaneIn {
            route,
            flags: 0,
            auth: 1,
            method,
            path,
            query: "",
            headers: &[],
            identity: SUBJECT,
            request_id: 1,
            carrier: 0,
            work: "",
            ticket_record: &[],
        },
        body,
        upstream: &[],
        lookups: &[],
        expect_status,
    }
}

/// What the plane answers on its own, before any agent is dialled:
/// - `adv.malformed_json`, `adv.empty_body`, `adv.wrong_jsonrpc_envelope`: JSON-RPC carries its protocol errors
///   (-32700, -32600, -32601) with the status A2A section 5.4 binds to each (docs/a2a.md "The error vocabulary":
///   400, 400, 404), never a 5xx;
/// - `BIND-EQUIV-001`: a route the HTTP+JSON binding does not have is 404;
/// - an agent the deployment does not register is 404 on HTTP+JSON;
/// - `h2-verify-refusal`: a caller without the agent's grant is refused 403 on HTTP+JSON, before any FORWARD.
#[test]
fn the_plane_answers_hostile_requests_itself() {
    suites::plane(
        &busbar_plane_agents::PLUGIN,
        CANONICAL,
        FakeNeeds::new(),
        &[
            case(ROOT_RPC, "POST", "/a2a", b"{not json", 400),
            case(ROOT_RPC, "POST", "/a2a", b"", 400),
            case(ROOT_RPC, "POST", "/a2a", b"[]", 400),
            case(
                ROOT_RPC,
                "POST",
                "/a2a",
                br#"{"jsonrpc":"2.0","id":1,"method":"tasks/launch","params":{}}"#,
                404,
            ),
            case(
                ROOT_RPC,
                "POST",
                "/a2a",
                br#"{"jsonrpc":"2.0","id":1,"method":"sendMessage","params":{}}"#,
                404,
            ),
            case(ROOT_REST, "GET", "/a2a/nothing", b"", 404),
            case(ROOT_REST, "DELETE", "/a2a/tasks/t1", b"", 404),
            case(
                AGENT_REST,
                "POST",
                "/a2a/agents/nobody/message:send",
                br#"{"message":{"messageId":"m1","parts":[]}}"#,
                404,
            ),
            case(
                ROOT_REST,
                "POST",
                "/a2a/message:send",
                br#"{"message":{"messageId":"m1","parts":[]}}"#,
                403,
            ),
        ],
    );
}

/// `route::CARD_ROOT`: `/.well-known/agent-card.json`.
const CARD_ROOT: u32 = 1;
/// `route::CARD`: `/a2a/agents/{agent_id}/.well-known/agent-card.json`.
const CARD: u32 = 2;

/// A message whose inline push config carries the caller's callback URL and credential.
const INLINE_PUSH: &[u8] = br#"{"message":{"messageId":"m1","role":"user","parts":[]},
    "configuration":{"pushNotificationConfig":{"url":"https://hooks.example.com/a2a/cb",
    "authentication":{"schemes":["Bearer"],"credentials":"caller-secret"}}}}"#;

/// What the plane never relays, end to end through the port, for a caller holding the agent's grant:
/// - #20: both card routes are 404 and the extended card is refused (400), never the agent's own card;
/// - #19: a message carrying a push callback is judged by core and refused (400), never forwarded with the
///   caller's URL and credential. The same message without one goes on to the trust gate (TRUST, which this
///   generic driver does not serve) and is relayed: `native_relay` proves that relay through the gate, on both
///   bindings (e.g. `auth_required_task_and_its_explanation_survive_both_bindings`).
#[test]
fn the_plane_never_relays_a_card_or_a_client_set_push_callback() {
    let mut needs = FakeNeeds::new();
    needs.grant("alice", "agent:vendor");
    suites::plane(
        &busbar_plane_agents::PLUGIN,
        CANONICAL,
        needs,
        &[
            case(CARD_ROOT, "GET", "/.well-known/agent-card.json", b"", 404),
            case(
                CARD,
                "GET",
                "/a2a/agents/vendor/.well-known/agent-card.json",
                b"",
                404,
            ),
            case(
                AGENT_REST,
                "GET",
                "/a2a/agents/vendor/extendedAgentCard",
                b"",
                400,
            ),
            case(
                AGENT_REST,
                "POST",
                "/a2a/agents/vendor/message:send",
                INLINE_PUSH,
                400,
            ),
        ],
    );
}

/// The canonical bag with core's `public_url` bound.
const PUBLISHED: &[u8] = br#"{"format": 2, "public_url": "https://gw.example",
    "agents": {"vendor": {"pin": "cert_spki"}}}"#;

/// A2A v1.0 section 8.2, end to end through the port: with `public_url` bound, busbar's own card is served at the
/// well-known path to a caller with no grant at all; a fronted agent's card is a key holder's, so a caller without
/// the agent's grant is refused it, and nothing of the agent's is dialled or relayed (#20; the card a granted caller
/// is served, rewritten, is promised_security's C15).
#[test]
fn busbar_serves_its_own_card_where_public_url_is_bound() {
    suites::plane(
        &busbar_plane_agents::PLUGIN,
        PUBLISHED,
        FakeNeeds::new(),
        &[
            case(CARD_ROOT, "GET", "/.well-known/agent-card.json", b"", 200),
            case(
                CARD,
                "GET",
                "/a2a/agents/vendor/.well-known/agent-card.json",
                b"",
                403,
            ),
        ],
    );
}

#[test]
fn the_image_declares_only_its_own_registration_maps() {
    let harness = busbar_plugin_test::suites::harness::Harness::admit_linked(
        &busbar_plane_agents::PLUGIN,
        FakeNeeds::new(),
    )
    .expect("admitted");
    let described = harness
        .registry()
        .described(harness.identity())
        .expect("describe");
    let paths: Vec<&str> = described
        .items
        .iter()
        .filter(|(tag, _)| *tag == busbar_plugin_abi::plane::tag::D_UPSTREAM_PATH)
        .map(|(_, bytes)| std::str::from_utf8(bytes).expect("pointer text"))
        .collect();
    assert_eq!(paths, ["/agents/*"]);
}

#[test]
fn the_plane_states_its_member_sets_and_the_words_it_names_them_by() {
    let harness = busbar_plugin_test::suites::harness::Harness::admit_linked(
        &busbar_plane_agents::PLUGIN,
        FakeNeeds::new(),
    )
    .expect("admitted");
    let described = harness
        .registry()
        .described(harness.identity())
        .expect("describe");
    let groups: Vec<&str> = described
        .items
        .iter()
        .filter(|(tag, _)| *tag == busbar_plugin_abi::plane::tag::D_GROUP_PATH)
        .map(|(_, bytes)| std::str::from_utf8(bytes).expect("pointer text"))
        .collect();
    assert_eq!(groups, ["/pools/*"]);
    let words: Vec<(String, String)> = described
        .items
        .iter()
        .filter(|(tag, _)| *tag == busbar_plugin_abi::plane::tag::D_METRIC_LABEL)
        .map(|(_, bytes)| {
            let (mut slot, mut word) = (String::new(), String::new());
            for rec in busbar_plugin_abi::records::Records::new(&bytes[..]).flatten() {
                let text = String::from_utf8(rec.body.to_vec()).expect("text");
                if rec.tag == busbar_plugin_abi::plane::tag::ML_SLOT {
                    slot = text;
                } else if rec.tag == busbar_plugin_abi::plane::tag::ML_WORD {
                    word = text;
                }
            }
            (slot, word)
        })
        .collect();
    let want: Vec<(String, String)> = [
        ("member_set_label", "pool"),
        ("member_label", "agent"),
        ("noun.member_set", "pool"),
        ("noun.member_sets", "pools"),
        ("noun.member", "agent"),
        ("noun.members", "agents"),
    ]
    .iter()
    .map(|(a, b)| (a.to_string(), b.to_string()))
    .collect();
    assert_eq!(words, want);
}
