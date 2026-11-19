// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Busbar's own agent card: every address is built from core's `public_url`, the card is a v1.0 `AgentCard`, and it
//! names no agent and no security scheme (auth is core's, never this plane's).

use sonic_rs::{JsonContainerTrait, JsonValueTrait, Value};

use crate::card::own;

fn card(public_url: &str) -> Value {
    let bytes = own(public_url).expect("a card for an http(s) public_url");
    sonic_rs::from_slice(&bytes).expect("the card is JSON")
}

fn url_of(card: &Value, binding: &str) -> String {
    card.get("supportedInterfaces")
        .and_then(|v| v.as_array())
        .and_then(|all| {
            all.iter()
                .find(|i| i.get("protocolBinding").and_then(|b| b.as_str()) == Some(binding))
        })
        .and_then(|i| i.get("url"))
        .and_then(|u| u.as_str())
        .unwrap_or_else(|| panic!("the card offers {binding}"))
        .to_owned()
}

#[test]
fn every_address_comes_from_public_url() {
    let c = card("https://gw.example");
    assert_eq!(url_of(&c, "JSONRPC"), "https://gw.example/a2a");
    assert_eq!(url_of(&c, "HTTP+JSON"), "https://gw.example/a2a");
    assert_eq!(url_of(&c, "GRPC"), "gw.example:443");

    let c = card("http://127.0.0.1:18090");
    assert_eq!(url_of(&c, "JSONRPC"), "http://127.0.0.1:18090/a2a");
    assert_eq!(url_of(&c, "GRPC"), "127.0.0.1:18090");

    // public_url's own path, query and userinfo are not the mount's.
    let c = card("https://ops@gw.example:8443/base/?x=1");
    assert_eq!(url_of(&c, "JSONRPC"), "https://gw.example:8443/a2a");
    assert_eq!(url_of(&c, "GRPC"), "gw.example:8443");

    let c = card("http://[::1]");
    assert_eq!(url_of(&c, "GRPC"), "[::1]:80");
}

#[test]
fn a_public_url_that_is_no_http_url_serves_no_card() {
    for bad in [
        "",
        "gw.example",
        "ftp://gw.example",
        "https://",
        "https://:443/",
    ] {
        assert!(own(bad).is_none(), "{bad:?}");
    }
}

#[test]
fn the_card_is_a_v1_agent_card_naming_no_agent_and_no_scheme() {
    let c = card("https://gw.example");
    for field in [
        "name",
        "description",
        "version",
        "supportedInterfaces",
        "capabilities",
        "defaultInputModes",
        "defaultOutputModes",
        "skills",
    ] {
        assert!(c.get(field).is_some(), "the card carries `{field}`");
    }
    assert_eq!(
        c.get("skills").and_then(|s| s.as_array()).map(|s| s.len()),
        Some(0),
        "the public card enumerates no fronted agent"
    );
    for absent in ["securitySchemes", "securityRequirements", "signatures"] {
        assert!(
            c.get(absent).is_none(),
            "`{absent}` is core's to state, never the plane's"
        );
    }
}
