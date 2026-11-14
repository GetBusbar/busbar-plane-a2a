// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
use super::*;

#[test]
fn every_unauthorized_push_refusal_challenges_bearer_authentication() {
    let (fields, n) = refusal_fields(401, None);
    assert!(fields[..n].contains(&("www-authenticate", "Bearer")));
    let (fields, n) = refusal_fields(400, None);
    assert!(!fields[..n]
        .iter()
        .any(|(name, _)| *name == "www-authenticate"));
}

#[test]
fn a_rate_limited_push_refusal_carries_the_window_and_one_content_type() {
    let (fields, n) = refusal_fields(429, Some(("retry-after", RETRY_AFTER)));
    assert_eq!(
        &fields[..n],
        &[
            ("content-type", crate::agent_arrival::JSON_MEDIA_TYPE),
            ("retry-after", "60"),
        ]
    );
    assert_eq!(
        crate::relay::json_bytes(&RefusalBody {
            error: RefusalError { message: "a \"b\"" }
        })
        .unwrap(),
        serde_json::to_vec(&serde_json::json!({ "error": { "message": "a \"b\"" } })).unwrap()
    );
}
