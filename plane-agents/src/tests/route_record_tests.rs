// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Every route this plane declares states its record, once, and the record fits the route.

use busbar_plugin_sdk::plane;

use crate::proto::{locate, parse_rest, Op};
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
fn only_the_http_json_mounts_advertise_delete() {
    // RouteRec uses the pinned core contract's DELETE method bit.
    const METHOD_DELETE: u32 = 1 << 5;
    let routes: Vec<_> = route::TABLE
        .iter()
        .filter(|(_, methods, _, _)| methods & METHOD_DELETE != 0)
        .map(|(id, _, _, pattern)| (*id, *pattern))
        .collect();
    assert_eq!(
        routes,
        [
            (route::AGENT_REST, "/a2a/agents/{agent_id}/{*rest}"),
            (route::ROOT_REST, "/a2a/{*rest}"),
        ]
    );
    assert!(route::ADMIN
        .iter()
        .all(|(_, methods, _)| methods & METHOD_DELETE == 0));

    for path in [
        "/a2a/agents/billing/tasks/t1/pushNotificationConfigs/c1",
        "/a2a/tasks/t1/pushNotificationConfigs/c1",
    ] {
        let rest = locate(path).rest;
        let delete = parse_rest("DELETE", rest).expect("delete a named push config");
        assert_eq!(delete.op, Op::PushDelete);
        assert_eq!(delete.task.as_deref(), Some("t1"));
        assert!(parse_rest("POST", rest).is_err());
    }
    assert!(parse_rest("DELETE", "/tasks/t1").is_err());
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
        if *class == route::PUBLIC {
            assert_eq!(admission.scope, Scope::None, "{pattern}");
            assert_eq!(admission.money, Money::None, "{pattern}");
            assert_eq!(admission.callers, Callers::Shared, "{pattern}");
        } else if route::is_card(*id) {
            // A fronted agent's card: judged under `agent` as a call to it is, for a key holder only. Serving it
            // fetches the card from the agent (a FORWARD), so it opens a unit: core serves a route that moves no
            // money with no unit and no upstream, and the FORWARD ends the session unanswered (an empty 502). It
            // creates nothing a caller owns, so its callers share it (docs/a2a.md "The three bindings": chain).
            assert_eq!(*admission, route::FRONTED_CARD_READ, "{pattern}");
            assert_eq!(*class, route::HOLDER, "{pattern}");
            assert_eq!(admission.scope, Scope::Walk(KIND_AGENT), "{pattern}");
            assert_eq!(admission.money, Money::Unit, "{pattern}");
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
fn every_route_is_a_holder_or_public_and_states_no_mask() {
    for (id, _, class, pattern) in route::TABLE {
        assert!(
            *class == plane::CALLER_HOLDER || *class == plane::CALLER_PUBLIC,
            "route {id} {pattern}"
        );
    }
}
