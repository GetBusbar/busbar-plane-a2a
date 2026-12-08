// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Busbar's own agent card: every address is built from core's `public_url`, the card is a v1.0 `AgentCard`, and it
//! names no agent and no security scheme (auth is core's, never this plane's).

use crate::card::own;
use crate::json::{self, Value};

fn card(public_url: &str) -> Value {
    let bytes = own(public_url).expect("a card for an http(s) public_url");
    json::from_slice(&bytes).expect("the card is JSON")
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
    // A2A requires a non-empty `skills` (1.0 proto `REQUIRED`; a2a-compliance `card.schema`: ">=1 items"). The
    // card states the gateway's own skill and no fronted agent.
    let skills = c
        .get("skills")
        .and_then(|s| s.as_array())
        .expect("skills is an array");
    assert_eq!(skills.len(), 1, "exactly the gateway's own skill");
    let skill = &skills[0];
    assert_eq!(
        skill.get("id").and_then(|v| v.as_str()),
        Some(crate::card::GATEWAY_SKILL),
        "the public card enumerates no fronted agent"
    );
    for field in ["id", "name", "description"] {
        assert!(
            skill
                .get(field)
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.is_empty()),
            "the skill carries a non-empty `{field}`"
        );
    }
    assert!(
        skill
            .get("tags")
            .and_then(|t| t.as_array())
            .is_some_and(|t| !t.is_empty()),
        "the skill carries a non-empty `tags`"
    );
    for absent in ["securitySchemes", "securityRequirements", "signatures"] {
        assert!(
            c.get(absent).is_none(),
            "`{absent}` is core's to state, never the plane's"
        );
    }
}

#[test]
fn the_protected_resource_is_public_url_a2a() {
    for (public_url, resource) in [
        ("https://gw.example", "https://gw.example/a2a"),
        ("https://gw.example/", "https://gw.example/a2a"),
        ("http://127.0.0.1:18090", "http://127.0.0.1:18090/a2a"),
    ] {
        let bytes = crate::card::protected_resource(public_url).expect("an http(s) public_url");
        let document: Value = json::from_slice(&bytes).expect("the document is JSON");
        assert_eq!(
            document.get("resource").and_then(|v| v.as_str()),
            Some(resource),
            "{public_url}"
        );
    }
    assert!(crate::card::protected_resource("gw.example").is_none());
}

#[test]
fn the_protected_resource_drops_the_public_urls_userinfo_path_and_query() {
    let bytes = crate::card::protected_resource("https://ops@gw.example:8443/base/?x=1")
        .expect("an http(s) public_url");
    let document: Value = json::from_slice(&bytes).expect("the document is JSON");
    assert_eq!(
        document.get("resource").and_then(|v| v.as_str()),
        Some("https://gw.example:8443/a2a")
    );
}

// Core emits RFC 9728 §5.1 401 challenges from the plane's mount; metadata path must match the mount.
#[test]
fn core_challenges_for_the_mount_and_the_metadata_is_public() {
    use crate::route::{HOLDER, PUBLIC};
    use crate::route_record::{Money, Scope};
    assert_eq!(
        crate::card::RESOURCE_METADATA_PATH,
        format!("/.well-known/oauth-protected-resource{}", crate::MOUNT)
    );
    let core_challenge = format!(
        "Bearer resource_metadata=\"{{public_url}}/.well-known/oauth-protected-resource{}\"",
        crate::MOUNT
    );
    assert_eq!(
        core_challenge,
        "Bearer resource_metadata=\"{public_url}/.well-known/oauth-protected-resource/a2a\"",
        "the 401 a caller of a credential route reads is unchanged"
    );
    let mut credential_routes = 0;
    for (id, methods, class, pattern) in crate::route::TABLE {
        let (_, admission) = crate::route::ADMISSIONS
            .iter()
            .find(|(route, _)| route == id)
            .expect("a record");
        // The record is scope, money and callers only: there is nowhere left to state a challenge.
        let item = admission.item(*id);
        let kind = match admission.scope {
            Scope::Walk(kind) => kind.len(),
            Scope::None => 0,
        };
        assert_eq!(item.len(), 16 + kind, "{pattern}");
        if *class == HOLDER {
            credential_routes += 1;
        }
        if *id == crate::route::RESOURCE_METADATA {
            assert_eq!(
                (*methods, *class, *pattern),
                (
                    crate::route::GET,
                    PUBLIC,
                    "/.well-known/oauth-protected-resource/a2a"
                )
            );
            assert_eq!(admission.scope, Scope::None);
            assert_eq!(admission.money, Money::None);
        }
    }
    assert!(credential_routes > 0);
}

#[test]
fn push_notifications_are_offered_only_over_https() {
    for (public_url, offered) in [("https://gw.example", true), ("http://gw.example", false)] {
        let stated = card(public_url)
            .get("capabilities")
            .and_then(|c| c.get("pushNotifications"))
            .and_then(Value::as_bool);
        assert_eq!(stated, Some(offered), "{public_url}");
    }
}
