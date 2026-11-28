// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plane states its root term and, for every route, only the caller class it admits.

use busbar_plugin_sdk::plane;

use crate::route;

#[test]
fn the_root_term_is_agents() {
    assert_eq!(crate::ROOT_TERM, "agents");
}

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
fn the_stream_ceiling_is_600_seconds() {
    assert_eq!(crate::task::STREAM_CEILING_S, 600);
}

#[test]
fn the_ledger_things_are_the_two_byte_classes_and_tasks() {
    assert_eq!(
        crate::LEDGER_THINGS,
        ["a2a.request_bytes", "a2a.response_bytes", "tasks"]
    );
    assert_eq!(crate::CLASS_TASKS, "tasks");
    for (i, class) in crate::LEDGER_THINGS.iter().enumerate() {
        for other in &crate::LEDGER_THINGS[i + 1..] {
            assert_ne!(class, other, "a class is named once");
        }
    }
    for class in crate::LEDGER_THINGS {
        assert!(
            busbar_plugin_sdk::records::ledger::valid_thing(class),
            "{class}: a ledger thing"
        );
    }
}
