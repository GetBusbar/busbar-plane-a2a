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
fn conformance_v03_discovery_names_the_public_http_bindings() {
    for (public_url, endpoint) in [
        ("https://gw.example", "https://gw.example/a2a"),
        ("http://127.0.0.1:18090", "http://127.0.0.1:18090/a2a"),
        (
            "https://ops@gw.example:8443/base/?x=1",
            "https://gw.example:8443/a2a",
        ),
        ("http://[::1]", "http://[::1]/a2a"),
    ] {
        let c = card(public_url);
        assert_eq!(
            c.get("protocolVersion").and_then(|v| v.as_str()),
            Some("0.3.0")
        );
        assert_eq!(c.get("url").and_then(|v| v.as_str()), Some(endpoint));
        assert_eq!(
            c.get("preferredTransport").and_then(|v| v.as_str()),
            Some("JSONRPC")
        );
        let interfaces = c
            .get("additionalInterfaces")
            .and_then(|v| v.as_array())
            .expect("0.3 interfaces");
        for transport in ["JSONRPC", "HTTP+JSON"] {
            let interface = interfaces
                .iter()
                .find(|i| i.get("transport").and_then(|v| v.as_str()) == Some(transport))
                .expect(transport);
            assert_eq!(
                interface.get("url").and_then(|v| v.as_str()),
                Some(endpoint)
            );
        }
        // The 1.0 declaration continues to describe the same public HTTP endpoint.
        assert_eq!(url_of(&c, "JSONRPC"), endpoint);
        assert_eq!(url_of(&c, "HTTP+JSON"), endpoint);
    }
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

/// docs/a2a.md "The audience": the RFC 8707 resource is `<public_url>/a2a`, derived and never configured, and the
/// RFC 9728 document at `<public_url>/.well-known/oauth-protected-resource/a2a` names exactly it.
#[test]
fn the_protected_resource_is_public_url_a2a() {
    for (public_url, resource) in [
        ("https://gw.example", "https://gw.example/a2a"),
        ("https://gw.example/", "https://gw.example/a2a"),
        ("http://127.0.0.1:18090", "http://127.0.0.1:18090/a2a"),
    ] {
        let bytes = crate::card::protected_resource(public_url).expect("an http(s) public_url");
        let document: Value = sonic_rs::from_slice(&bytes).expect("the document is JSON");
        assert_eq!(
            document.get("resource").and_then(|v| v.as_str()),
            Some(resource),
            "{public_url}"
        );
    }
    assert!(crate::card::protected_resource("gw.example").is_none());
}

/// Every route a caller's credential is presented on states the RFC 9728 challenge naming that document (core
/// binds the route to the resource it names); the document itself is public and moves no money.
#[test]
fn every_credential_route_names_the_metadata_and_the_metadata_is_public() {
    use busbar_plugin_abi::plane::{AUTH_PRINCIPAL, AUTH_PUBLIC};
    for (id, methods, auth, pattern) in crate::route::TABLE {
        let (_, admission) = crate::route::ADMISSIONS
            .iter()
            .find(|(route, _)| route == id)
            .expect("a record");
        if *auth == AUTH_PRINCIPAL {
            assert_eq!(
                admission.challenge,
                Some(crate::card::CHALLENGE),
                "{pattern}"
            );
        } else {
            assert_eq!(admission.challenge, None, "{pattern}");
        }
        if *id == crate::route::RESOURCE_METADATA {
            assert_eq!(
                (*methods, *auth, *pattern),
                (
                    crate::route::GET,
                    AUTH_PUBLIC,
                    "/.well-known/oauth-protected-resource/a2a"
                )
            );
        }
    }
    assert!(crate::card::CHALLENGE.contains(crate::card::RESOURCE_METADATA_PATH));
}
