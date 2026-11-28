// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plane states its root term and, for every route, only the caller class it admits.

use busbar_plugin_sdk::plane;

use crate::route;
use crate::wire::route_caller_body;

#[test]
fn the_root_term_is_agents() {
    assert_eq!(crate::ROOT_TERM, "agents");
}

/// Exactly three routes read no busbar credential (busbar's own card, the push callback an agent calls with its
/// own token, the RFC 9728 document a caller reads before it holds a token) and are PUBLIC: core reads no
/// credential there and ignores a presented one. Every other data route admits a credential holder. No route is
/// ANYONE (which would verify, and refuse, the push agent's own bearer) or a signed sender's.
#[test]
fn a_public_route_reads_no_credential_and_every_other_admits_a_holder() {
    let public = [route::CARD_ROOT, route::PUSH_IN, route::RESOURCE_METADATA];
    for (id, _, class, pattern) in route::TABLE {
        if public.contains(id) {
            assert_eq!(*class, plane::CALLER_PUBLIC, "route {id} {pattern}");
        } else {
            assert_eq!(*class, plane::CALLER_HOLDER, "route {id} {pattern}");
        }
        assert_ne!(*class, plane::CALLER_SIGNED, "route {id} {pattern}");
        assert_ne!(*class, plane::CALLER_ANYONE, "route {id} {pattern}");
    }
    assert_eq!(route::HOLDER, plane::CALLER_HOLDER);
    assert_eq!(route::PUBLIC, plane::CALLER_PUBLIC);
}

#[test]
fn the_caller_record_is_route_then_class() {
    let body = route_caller_body(9, plane::CALLER_HOLDER);
    assert_eq!(body.len(), 8);
    assert_eq!(body[..4], 9u32.to_le_bytes());
    assert_eq!(body[4..], plane::CALLER_HOLDER.to_le_bytes());
}

/// The plane states its stream ceiling, 600 seconds (`task::STREAM_CEILING_S`: predev's `RELAY_STREAM_TIMEOUT`,
/// the site's "A stream runs at most 600 seconds"). Unstated, core would cut an A2A stream at the deployment's
/// upstream request timeout instead, a number that is not the plane's. The behaviour is proven at the plugin
/// boundary (`plane-agents-plugin/tests/native_stream_and_breaker.rs`).
#[test]
fn the_stream_ceiling_is_600_seconds() {
    assert_eq!(crate::task::STREAM_CEILING_S, 600);
}

/// THE PLANE'S LEDGER (SDK rc.2, money out of the plane ABI): the plane declares the things it counts as
/// generic `D_LEDGER` items and nothing else money-shaped. The set is exactly the two byte things the exchange
/// counts and `tasks`, the fresh tasks the plane accepted; each is named once, price-required (flags 0). The
/// retired plane classes (D_USAGE_CLASS 0x0183, D_UNIT_SUM 0x01C8) are never stated.
#[test]
fn the_ledger_things_are_the_two_byte_classes_and_tasks() {
    assert_eq!(
        crate::USAGE_CLASSES,
        ["a2a.request_bytes", "a2a.response_bytes", "tasks"]
    );
    assert_eq!(crate::CLASS_TASKS, "tasks");
    for (i, class) in crate::USAGE_CLASSES.iter().enumerate() {
        for other in &crate::USAGE_CLASSES[i + 1..] {
            assert_ne!(class, other, "a class is named once");
        }
    }
    for class in crate::USAGE_CLASSES {
        assert!(
            busbar_plugin_sdk::records::ledger::valid_thing(class),
            "{class}: a ledger thing"
        );
    }
}
