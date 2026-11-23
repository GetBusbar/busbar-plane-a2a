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

/// Every route states one of the two classes this plane uses, and the mask its D_ROUTE carries follows from the
/// class alone: a holder's route states 0 (the class is the whole statement, plane 1.6), and the one mask still
/// written is PUBLIC on an anyone route, the bit that class admits (`route::stated_mask`, held while core reads a
/// bare ANYONE as OPTIONAL). No route states a principal, operator, optional, ticket or signed-ingress mask.
#[test]
fn a_holder_route_states_no_mask_and_an_anyone_route_only_public() {
    for (id, _, class, pattern) in route::TABLE {
        assert!(
            *class == route::HOLDER || *class == route::ANYONE,
            "route {id} {pattern}"
        );
        let mask = route::stated_mask(*class);
        if *class == route::HOLDER {
            assert_eq!(mask, 0, "route {id} {pattern}");
        } else {
            assert_eq!(mask, plane::AUTH_PUBLIC, "route {id} {pattern}");
        }
    }
    assert_eq!(route::stated_mask(route::HOLDER), 0);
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
