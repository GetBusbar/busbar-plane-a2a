// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plane states its root term and, for every route, only the caller class it admits.

use busbar_plugin_abi::plane;

use crate::route;
use crate::wire::route_caller_body;

#[test]
fn the_root_term_is_agents() {
    assert_eq!(crate::ROOT_TERM, "agents");
}

#[test]
fn a_public_route_admits_anyone_and_every_other_a_holder() {
    for (id, _, auth, pattern) in route::TABLE {
        let class = route::caller_class(*auth);
        if *auth == plane::AUTH_PUBLIC {
            assert_eq!(class, plane::CALLER_ANYONE, "route {id} {pattern}");
        } else {
            assert_eq!(class, plane::CALLER_HOLDER, "route {id} {pattern}");
        }
    }
}

#[test]
fn the_caller_record_is_route_then_class() {
    let body = route_caller_body(9, plane::CALLER_HOLDER);
    assert_eq!(body.len(), 8);
    assert_eq!(body[..4], 9u32.to_le_bytes());
    assert_eq!(body[4..], plane::CALLER_HOLDER.to_le_bytes());
}
