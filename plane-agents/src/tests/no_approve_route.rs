// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Approval is core's generic `POST /<term>/{name}/approve`: this plane declares no route ending `/approve`
//! and makes no trust-approval call (its only trust intents are the read, TRUST_STATE, and SIGHT).

use crate::route;

#[test]
fn no_declared_route_ends_in_approve() {
    for (id, _, pattern) in route::ADMIN {
        assert!(!pattern.ends_with("/approve"), "admin route {id} {pattern}");
    }
    for (id, _, _, pattern) in route::TABLE {
        assert!(!pattern.ends_with("/approve"), "route {id} {pattern}");
    }
}

#[test]
fn the_admin_openapi_documents_no_approve_operation() {
    let doc: sonic_rs::Value = sonic_rs::from_str(crate::ADMIN_OPENAPI).expect("openapi json");
    let paths = sonic_rs::to_string(&doc).expect("text");
    assert!(
        !paths.contains("/approve\":"),
        "an approve operation is declared"
    );
}

#[test]
fn no_source_makes_a_trust_approval_call() {
    for (name, text) in [
        ("connect.rs", include_str!("../connect.rs")),
        ("session.rs", include_str!("../session.rs")),
        ("lib.rs", include_str!("../lib.rs")),
    ] {
        for op in ["TRUST_APPROVE", "TRUST_DECIDE", "trust_approve"] {
            assert!(!text.contains(op), "{name} names {op}");
        }
    }
}

/// APPROVE-RATE: `connect` is a trust verb (it reaches an operator-named agent and replaces the recorded
/// sighting), so the plane declares it on the config budget (10/min) through its admin fragment, the one
/// mutating admin verb it adds; core applies the declared class and names no plane.
#[test]
fn the_connect_verb_declares_the_config_budget() {
    use sonic_rs::JsonValueTrait;
    let doc: sonic_rs::Value = sonic_rs::from_str(crate::ADMIN_OPENAPI).expect("openapi json");
    for (_, methods, pattern) in route::ADMIN {
        let method = if *methods == route::POST {
            "post"
        } else {
            "get"
        };
        let declared = doc
            .get(*pattern)
            .and_then(|item| item.get(method))
            .and_then(|op| op.get("x-busbar-rate-class"))
            .and_then(|class| class.as_str().map(str::to_owned));
        let expected = (*methods == route::POST).then(|| "config".to_owned());
        assert_eq!(declared, expected, "{method} {pattern}");
    }
}
