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
    assert!(!paths.contains("/approve\":"), "an approve operation is declared");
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
