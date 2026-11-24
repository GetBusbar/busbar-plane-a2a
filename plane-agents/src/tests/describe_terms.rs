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

/// The plane states its stream ceiling, 600 seconds (`task::STREAM_CEILING_S`: predev's `RELAY_STREAM_TIMEOUT`,
/// the site's "A stream runs at most 600 seconds"). Unstated, core would cut an A2A stream at the deployment's
/// upstream request timeout instead, a number that is not the plane's. The behaviour is proven at the plugin
/// boundary (`plane-agents-plugin/tests/native_stream_and_breaker.rs`).
#[test]
fn the_stream_ceiling_is_600_seconds() {
    assert_eq!(crate::task::STREAM_CEILING_S, 600);
}

/// `describe` emits these method masks as D_ROUTE records. Both HTTP+JSON mounts must
/// admit the protocol's DELETE push-config operation; other routes keep their methods.
#[test]
fn both_rest_mounts_advertise_delete_and_no_other_route_does() {
    const DELETE: u32 = 1 << 5;
    for (id, methods, _, pattern) in route::TABLE {
        if matches!(*id, route::AGENT_REST | route::ROOT_REST) {
            assert_eq!(
                *methods,
                route::GET | route::POST | DELETE,
                "REST route {id} {pattern} must admit push-config deletion"
            );
        } else {
            assert_eq!(*methods & DELETE, 0, "route {id} {pattern}");
        }
    }
    for (id, methods, pattern) in route::ADMIN {
        assert_eq!(*methods & DELETE, 0, "admin route {id} {pattern}");
    }
}
