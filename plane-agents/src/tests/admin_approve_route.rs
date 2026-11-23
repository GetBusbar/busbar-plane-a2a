// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! BA-A2, the plane's half (ARCH-PLAN X03). Approving a fronted agent's card is the operator's act on core's trust
//! book, and approval is never a plane verb (busbar-plugin-abi plane `AUTH_OPERATOR`, round 7: "approving an item
//! digest ... [is] core admin API only"), so the plane cannot approve what it sights itself. The route an operator
//! calls is core's generic `POST /api/v1/admin/<term>/{name}/approve` under this plane's root term, which for this
//! plane is `/agents/{name}/approve`; core re-sights, compares the fingerprint the operator reviewed, and approves.
//! What the plane owes that verb, and what these tests hold:
//! - its root term is `agents`, so the generic verb's path is the one the docs and the Console name;
//! - it declares no route of its own at that path (or any `/approve`), so core's verb is the path's one owner;
//! - the trust item it sights is the agent's `card`, under the agent's registered name, at the digest its `connect`
//!   verb reports, so the fingerprint the operator reviews is the one core compares;
//! - its admin OpenAPI fragment states no `security` anywhere: core injects the admin scheme into every operation.

use sonic_rs::{JsonContainerTrait, JsonType, JsonValueTrait, Value};

use crate::route;

#[test]
fn the_generic_approve_path_under_the_root_term_is_agents_name_approve() {
    let path = format!("/{}/{{name}}/approve", crate::ROOT_TERM);
    assert_eq!(path, "/agents/{name}/approve");
}

#[test]
fn no_plane_route_owns_the_approve_path() {
    let approve = format!("/{}/{{name}}/approve", crate::ROOT_TERM);
    for (id, _, pattern) in route::ADMIN {
        assert_ne!(*pattern, approve, "admin route {id}");
        assert!(!pattern.ends_with("/approve"), "admin route {id} {pattern}");
    }
    for (id, _, _, pattern) in route::TABLE {
        assert!(!pattern.ends_with("/approve"), "route {id} {pattern}");
    }
}

#[test]
fn the_item_core_approves_is_the_card_connect_sights() {
    assert_eq!(crate::connect::ITEM, "card");
}

/// Whether `value` names a `security` member at any depth.
fn states_security(value: &Value) -> bool {
    match value.get_type() {
        JsonType::Object => value.as_object().is_some_and(|members| {
            members
                .iter()
                .any(|(name, member)| name == "security" || states_security(member))
        }),
        JsonType::Array => value
            .as_array()
            .is_some_and(|items| items.iter().any(states_security)),
        _ => false,
    }
}

#[test]
fn the_admin_openapi_fragment_states_no_security() {
    let doc: Value = sonic_rs::from_str(crate::ADMIN_OPENAPI).expect("openapi json");
    assert!(
        !states_security(&doc),
        "core injects the admin security scheme; the plane's fragment states none"
    );
    // The fragment's operations are exactly the plane's own admin verbs.
    let paths: Vec<&str> = doc
        .as_object()
        .expect("an object")
        .iter()
        .map(|(name, _)| name)
        .filter(|name| *name != "components")
        .collect();
    let mut declared: Vec<&str> = route::ADMIN.iter().map(|(_, _, p)| *p).collect();
    let mut found = paths;
    // Stable, total order (`sort` on `&str` is refused by stable_sort_primitive, and an unstable
    // sort by the crate-wide rows).
    declared.sort_by(Ord::cmp);
    found.sort_by(Ord::cmp);
    assert_eq!(found, declared);
}
