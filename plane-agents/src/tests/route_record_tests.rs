// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Every route this plane declares states its record, once, and the record fits the route.

use busbar_plugin_abi::plane;

use crate::route::{self, ADMISSIONS, KIND_AGENT};
use crate::route_record::{Callers, Money, Scope};

#[test]
fn every_declared_route_has_exactly_one_record() {
    let declared: Vec<u32> = route::TABLE
        .iter()
        .map(|(id, ..)| *id)
        .chain(route::ADMIN.iter().map(|(id, ..)| *id))
        .collect();
    for id in &declared {
        assert_eq!(
            ADMISSIONS.iter().filter(|(route, _)| route == id).count(),
            1,
            "route {id}"
        );
    }
    assert_eq!(ADMISSIONS.len(), declared.len(), "a record names no route");
}

#[test]
fn a_call_walks_agent_with_a_unit_and_a_card_is_free() {
    // Busbar's own card is anyone's; a fronted agent's card is a key holder's (below).
    let fronted = [route::CARD, route::AGENT_CARD];
    for (id, _, class, pattern) in route::TABLE {
        if fronted.contains(id) {
            assert_eq!(*class, route::HOLDER, "{pattern}");
        }
    }
    for (id, _, class, pattern) in route::TABLE {
        let (_, admission) = ADMISSIONS
            .iter()
            .find(|(route, _)| route == id)
            .expect("a record");
        if *class == route::ANYONE {
            assert_eq!(admission.scope, Scope::None, "{pattern}");
            assert_eq!(admission.money, Money::None, "{pattern}");
            assert_eq!(admission.callers, Callers::Shared, "{pattern}");
        } else if route::is_card(*id) {
            // A fronted agent's card: judged under `agent` as a call to it is, for a key holder only, and it moves
            // no money and creates nothing a caller owns (docs/a2a.md "The three bindings": chain).
            assert_eq!(*class, route::HOLDER, "{pattern}");
            assert_eq!(admission.scope, Scope::Walk(KIND_AGENT), "{pattern}");
            assert_eq!(admission.money, Money::None, "{pattern}");
            assert_eq!(admission.callers, Callers::Shared, "{pattern}");
        } else {
            assert_eq!(*class, route::HOLDER, "{pattern}");
            assert_eq!(admission.scope, Scope::Walk(KIND_AGENT), "{pattern}");
            assert_eq!(admission.money, Money::Unit, "{pattern}");
            // A task belongs to the caller that created it.
            assert_eq!(admission.callers, Callers::Distinct, "{pattern}");
        }
    }
}

#[test]
fn the_admin_verbs_are_health_and_connect() {
    let verbs: Vec<(u32, &str)> = route::ADMIN
        .iter()
        .map(|(_, methods, pattern)| (*methods, *pattern))
        .collect();
    assert_eq!(
        verbs,
        vec![
            (route::GET, "/health"),
            (route::POST, "/agents/{name}/connect"),
        ]
    );
    for (id, ..) in route::ADMIN {
        let (_, admission) = ADMISSIONS
            .iter()
            .find(|(route, _)| route == id)
            .expect("a record");
        assert_eq!(admission.scope, Scope::None);
        assert_eq!(admission.money, Money::None);
    }
}

/// Every route states one of the two classes this plane uses, and nothing else of who may call: no mask is in
/// the table any more (D_ROUTE states 0 for every route; the plugin test `library_reference` reads the describe).
#[test]
fn every_route_is_a_holder_or_anyone_and_states_no_mask() {
    for (id, _, class, pattern) in route::TABLE {
        assert!(
            *class == plane::CALLER_HOLDER || *class == plane::CALLER_ANYONE,
            "route {id} {pattern}"
        );
    }
}
