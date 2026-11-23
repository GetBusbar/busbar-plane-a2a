// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE PROVIDER LIBRARY AS THIS PLANE SEES IT (ARCH-X03, DESIGN-REFINE PROVIDERS): core's one connection
//! library names an entry's owner by its `protocol`, the admitted plane declaring that word as a provider
//! protocol (D_PROVIDER_PROTOCOL). This plane declares `a2a` and `ag-ui`, so a `providers:` entry with either
//! protocol is its own, and an inline registration stating no protocol is taken as `a2a`
//! (D_REGISTRATION_DEFAULT_PROTOCOL). The three bindings (JSON-RPC, HTTP+JSON, gRPC)
//! are negotiated from the agent's card and stay the plane's business: the entry says only that the endpoint is
//! an A2A agent. A registration at the declared path `/agents/*` is either `provider: <entry>` plus the plane's own
//! keys, or the inline connection; core resolves the connection (url, auth, tls) and the plane's visible bag never
//! holds one. A reference to an entry whose protocol is another plane's is refused by core, naming the entry, its
//! protocol and both blocks (core's own tests, `provider_library_generic`); the plugin facade does not boot core's
//! library, so what this plane owns and proves here is the one word, no auth concept, and registrations that open
//! with plane keys alone.

use busbar_plugin_abi::plane::tag;
use busbar_plugin_test::fake_needs::FakeNeeds;
use busbar_plugin_test::suites::harness::Harness;
use busbar_plugin_test::suites::{self, MigrateExpect};

fn described() -> Vec<(u16, Vec<u8>)> {
    let harness =
        Harness::admit_linked(&busbar_plane_agents::PLUGIN, FakeNeeds::new()).expect("admitted");
    harness
        .registry()
        .described(harness.identity())
        .expect("describe")
        .items
        .iter()
        .map(|(t, b)| (*t, b.to_vec()))
        .collect()
}

/// The plane declares two provider protocol words, `a2a` and `ag-ui`, and no per-binding word: the A2A binding is
/// read from the agent's card at the call.
#[test]
fn the_plane_declares_the_provider_protocol_words_a2a_and_ag_ui() {
    let words: Vec<String> = described()
        .into_iter()
        .filter(|(t, _)| *t == tag::D_PROVIDER_PROTOCOL)
        .map(|(_, b)| String::from_utf8(b).expect("text"))
        .collect();
    assert_eq!(words, ["a2a", "ag-ui"]);
}

/// An inline registration stating no protocol defaults to `a2a` (D_REGISTRATION_DEFAULT_PROTOCOL, once), and the
/// default is one of the declared words.
#[test]
fn the_plane_defaults_inline_registrations_to_a2a() {
    let all = described();
    let defaults: Vec<String> = all
        .iter()
        .filter(|(t, _)| *t == tag::D_REGISTRATION_DEFAULT_PROTOCOL)
        .map(|(_, b)| String::from_utf8(b.clone()).expect("text"))
        .collect();
    assert_eq!(defaults, ["a2a"]);
    assert!(all
        .iter()
        .any(|(t, b)| *t == tag::D_PROVIDER_PROTOCOL && b == b"a2a"));
}

/// The plane names no auth concept: no credential presentation row of any number (the entry's auth is core's;
/// D_DIALECT_AUTH 0x0186 and its DA_* rows 0x0187..=0x018D are retired).
#[test]
fn the_plane_states_no_auth_presentation() {
    let all = described();
    for number in 0x0186..=0x018D_u16 {
        assert!(
            all.iter().all(|(t, _)| *t != number),
            "a presentation row {number:#06x}"
        );
    }
}

/// The library form: `agents.<name>: { provider: <entry>, <plane keys> }`. Core resolves the entry and removes
/// `provider` and the connection before the bag is bound, so the bag the plane opens holds only its own keys
/// (pin word, cadence, hooks): it opens with nothing to write back and no url, auth or tls anywhere in it.
#[test]
fn a_registration_naming_a_library_entry_opens_on_plane_keys_alone() {
    let bag = br#"{"format": 2, "public_url": null, "agents": {"planner": {"pin": "cert_spki", "reverify_ttl": "5s", "hooks": ["planner-audit"]}}}"#;
    for banned in ["\"url\"", "\"auth\"", "\"tls\""] {
        assert!(!std::str::from_utf8(bag).unwrap().contains(banned));
    }
    suites::migrate(
        &busbar_plane_agents::PLUGIN,
        bag,
        FakeNeeds::new(),
        MigrateExpect::Settled {
            config: None,
            core_cfg: &[],
        },
    );
}

/// The inline form: the connection written in the registration. The plane hands `url` and `tls` to core in the
/// same keys an entry carries (one resolver), so the connection is core's either way.
#[test]
fn an_inline_registration_hands_its_connection_to_core_like_an_entry() {
    suites::migrate(
        &busbar_plane_agents::PLUGIN,
        br#"{"planner": {"url": "https://planner.vendor.example/a2a",
            "pin": {"mechanism": "cert_spki", "key": "sha256:AAAA"}}}"#,
        FakeNeeds::new(),
        MigrateExpect::Settled {
            config: Some(
                br#"{"format": 2, "agents": {"planner": {"pin": "cert_spki", "url": "https://planner.vendor.example/a2a", "tls": {"pin_spki": ["sha256:AAAA"]}}}}"#,
            ),
            core_cfg: &[],
        },
    );
}

/// Every D_ROUTE the image states, as `(route, flags, auth)` (`RouteRec`: route, methods, flags, auth words).
fn declared_routes(all: &[(u16, Vec<u8>)]) -> Vec<(u32, u32, u32)> {
    let word = |b: &[u8], at: usize| u32::from_le_bytes(b[at..at + 4].try_into().expect("a word"));
    all.iter()
        .filter(|(t, _)| *t == tag::D_ROUTE)
        .map(|(_, b)| (word(b, 0), word(b, 8), word(b, 12)))
        .collect()
}

/// Who may call each route is its caller class (D_ROUTE_CALLER, plane 1.6), stated exactly once per route, and
/// no route states a mask: holder and public routes, data and admin, all write RouteRec.auth 0. The admitted
/// image (the real loader) agrees.
#[test]
fn every_route_states_its_caller_class_and_no_mask() {
    use busbar_plugin_abi::plane::{CALLER_HOLDER, CALLER_PUBLIC};
    let all = described();
    let routes = declared_routes(&all);
    assert!(!routes.is_empty());
    let callers: Vec<(u32, u32)> = all
        .iter()
        .filter(|(t, _)| *t == tag::D_ROUTE_CALLER)
        .map(|(_, b)| {
            assert_eq!(b.len(), 8, "RouteCallerRec, no tail");
            let word = |at: usize| u32::from_le_bytes(b[at..at + 4].try_into().expect("a word"));
            (word(0), word(4))
        })
        .collect();
    assert_eq!(callers.len(), routes.len(), "one class per route, no more");
    for (route, _flags, auth) in &routes {
        let classes: Vec<u32> = callers
            .iter()
            .filter(|(r, _)| r == route)
            .map(|(_, c)| *c)
            .collect();
        match classes.as_slice() {
            [CALLER_HOLDER] | [CALLER_PUBLIC] => {
                assert_eq!(*auth, 0, "route {route} states a mask")
            }
            other => panic!("route {route} states classes {other:?}"),
        }
    }
}

/// The retired plane tags this plane once stated or could state, by number (E01 phase 2; their names are gone from
/// the interface): D_DIALECT 0x0181, D_DIALECT_AUTH 0x0186 and its DA_* rows 0x0187..=0x018D, D_ROUTE_CRED_HEADER
/// 0x018E, D_ROUTE_CHALLENGE 0x019B.
const RETIRED_HERE: [u16; 11] = [
    0x0181, 0x0186, 0x0187, 0x0188, 0x0189, 0x018A, 0x018B, 0x018C, 0x018D, 0x018E, 0x019B,
];

/// The admitted describe states no retired item: no tag on the plane kind's `RETIRED_TAGS` (the loader refuses
/// one), and none of the numbers this plane used to state. In particular no route states a challenge or a
/// credential header: core answers a credential route's 401 for the resource the mount names (D_MOUNT, RFC 9728),
/// and the credential a route reads is carried where the route's bound auth instances say (their D_CARRIER).
#[test]
fn the_admitted_describe_states_no_retired_item() {
    use busbar_plugin_abi::plane::RETIRED_TAGS;
    for number in RETIRED_HERE {
        assert!(
            RETIRED_TAGS.contains(&number),
            "{number:#06x} is on the plane kind's retired list"
        );
    }
    let all = described();
    assert!(!all.is_empty());
    for (t, _) in &all {
        assert!(
            !RETIRED_TAGS.contains(t),
            "the describe states retired tag {t:#06x}"
        );
        assert!(
            !RETIRED_HERE.contains(t),
            "the describe states retired tag {t:#06x}"
        );
    }
}

/// The plane states its mount once, `/a2a`: core binds every route of the instance to the resource
/// `<public_url>/a2a` (D6).
#[test]
fn the_plane_states_its_mount_a2a() {
    let mounts: Vec<String> = described()
        .into_iter()
        .filter(|(t, _)| *t == tag::D_MOUNT)
        .map(|(_, b)| String::from_utf8(b).expect("text"))
        .collect();
    assert_eq!(mounts, ["/a2a"]);
}
