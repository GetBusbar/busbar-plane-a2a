// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The one thing a plane says about an upstream attempt: a fact for core to decide on (IF 8.6 ATTEMPT).

use busbar_plugin_abi::plane::{
    ATT_HARD, ATT_OK, ATT_RELAY, ATT_RETRY, FC_AUTH, FC_CLIENT, FC_NONE,
};
use busbar_plugin_abi::plane::{FC_OVERLOADED, FC_RATE_LIMIT, FC_SERVER, FC_TIMEOUT};

use crate::attempt::classify;

#[test]
fn a_success_is_ok_and_says_nothing_else() {
    for status in [200, 201, 204] {
        let v = classify(status, None);
        assert_eq!(
            (v.verdict, v.class, v.retry_after_s),
            (ATT_OK, FC_NONE, 0),
            "{status}"
        );
    }
}

#[test]
fn the_callers_own_failure_is_relayed_not_retried() {
    for status in [400, 404, 409, 422] {
        let v = classify(status, None);
        assert_eq!((v.verdict, v.class), (ATT_RELAY, FC_CLIENT), "{status}");
    }
}

#[test]
fn a_busbar_credential_the_agent_refuses_is_a_hard_failure_of_that_member() {
    for status in [401, 403] {
        let v = classify(status, None);
        assert_eq!((v.verdict, v.class), (ATT_HARD, FC_AUTH), "{status}");
    }
}

#[test]
fn a_rate_limit_carries_what_the_agent_asked() {
    let v = classify(429, Some("7"));
    assert_eq!(
        (v.verdict, v.class, v.retry_after_s),
        (ATT_RETRY, FC_RATE_LIMIT, 7)
    );
    let v = classify(429, Some("soon"));
    assert_eq!(
        (v.verdict, v.class, v.retry_after_s),
        (ATT_RETRY, FC_RATE_LIMIT, 0)
    );
}

#[test]
fn overload_carries_the_agents_retry_after() {
    for status in [503, 529] {
        for (header, delay) in [
            (Some(" \t12\t "), 12),
            (Some("+60"), 0),
            (Some("\u{a0}60\u{a0}"), 0),
            (Some("18446744073709551616"), 0),
            (Some("soon"), 0),
            (None, 0),
        ] {
            let v = classify(status, header);
            assert_eq!(
                (v.verdict, v.class, v.retry_after_s),
                (ATT_RETRY, FC_OVERLOADED, delay),
                "{status} {header:?}"
            );
        }
    }
}

#[test]
fn server_side_failures_are_retried_on_another_member() {
    assert_eq!(
        (classify(500, None).verdict, classify(500, None).class),
        (ATT_RETRY, FC_SERVER)
    );
    assert_eq!(classify(502, None).class, FC_SERVER);
    assert_eq!(classify(503, None).class, FC_OVERLOADED);
    assert_eq!(classify(529, None).class, FC_OVERLOADED);
    assert_eq!(classify(504, None).class, FC_TIMEOUT);
    assert_eq!(classify(408, None).class, FC_TIMEOUT);
}
