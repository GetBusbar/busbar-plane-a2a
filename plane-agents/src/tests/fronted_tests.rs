// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests for rewriting a fronted agent's card on egress.

use crate::json::{self, Value};

use crate::fronted;

const AT: &str = "https://gateway.acme.example/a2a/agents/planner";

const PLANNER: &[u8] = br#"{
  "protocolVersion": "0.3.0",
  "name": "planner",
  "url": "https://internal-planner.corp.example:8443/a2a",
  "supportedInterfaces": [
    { "url": "https://internal-planner.corp.example:8443/a2a/jsonrpc", "protocolBinding": "JSONRPC" },
    { "url": "https://internal-planner.corp.example:8443/a2a/grpc", "protocolBinding": "GRPC" }
  ],
  "securitySchemes": {
    "corpMtls": { "type": "mutualTLS" },
    "vendorKey": { "type": "apiKey", "in": "header", "name": "x-internal-key" }
  },
  "security": [{ "corpMtls": [] }],
  "signatures": [{ "protected": "eyJhbGciOiJFZERTQSJ9", "signature": "AAAA" }],
  "capabilities": {},
  "x-vendor-extensions": {
    "mirrors": ["https://internal-planner.corp.example:8443/a2a/eu"]
  }
}"#;

fn rewrite(card: &[u8], at: &str) -> Result<Vec<u8>, &'static str> {
    fronted::rewrite(
        crate::json::parse(card).map_err(|_| crate::card_verify::NOT_JSON)?,
        at,
    )
}

fn payload(card: &[u8]) -> Result<Vec<u8>, &'static str> {
    crate::card_verify::payload(
        &crate::json::parse(card).map_err(|_| crate::card_verify::NOT_JSON)?,
    )
}

fn served(card: &[u8], at: &str) -> Value {
    let bytes = rewrite(card, at).expect("the card is served");
    json::from_slice(&bytes).expect("the served card is JSON")
}

#[test]
fn the_websites_example_is_served_as_the_website_shows_it() {
    let bytes = rewrite(PLANNER, AT).expect("served");
    let text = String::from_utf8(bytes.clone()).expect("utf-8");
    for gone in [
        "internal-planner",
        "corpMtls",
        "vendorKey",
        "x-internal-key",
        "AAAA",
    ] {
        assert!(!text.contains(gone), "`{gone}` survives: {text}");
    }
    let card: Value = json::from_slice(&bytes).expect("json");
    assert_eq!(card.get("url").and_then(|v| v.as_str()), Some(AT));
    let interfaces = card
        .get("supportedInterfaces")
        .and_then(|v| v.as_array())
        .expect("interfaces");
    assert_eq!(interfaces.len(), 1, "the gRPC interface is dropped: {text}");
    assert_eq!(interfaces[0].get("url").and_then(|v| v.as_str()), Some(AT));
    assert_eq!(
        interfaces[0]
            .get("protocolBinding")
            .and_then(|v| v.as_str()),
        Some("JSONRPC")
    );
    let schemes = card
        .get("securitySchemes")
        .and_then(|v| v.as_object())
        .expect("schemes");
    assert_eq!(schemes.len(), 1, "replaced, not merged: {text}");
    let bearer = card
        .get("securitySchemes")
        .and_then(|v| v.get(fronted::SCHEME))
        .and_then(|v| v.get("httpAuthSecurityScheme"))
        .and_then(|v| v.get("scheme"))
        .and_then(|v| v.as_str());
    assert_eq!(bearer, Some("Bearer"));
    let required = card
        .get("securityRequirements")
        .and_then(|v| v.get(0))
        .and_then(|v| v.get("schemes"))
        .and_then(|v| v.get(fronted::SCHEME))
        .is_some();
    assert!(required, "{text}");
    assert!(card.get("security").is_none(), "{text}");
    assert!(card.get("signatures").is_none(), "{text}");
    let mirror = card
        .get("x-vendor-extensions")
        .and_then(|v| v.get("mirrors"))
        .and_then(|v| v.get(0))
        .and_then(|v| v.as_str());
    assert_eq!(mirror, Some(AT), "an unmodelled member is swept too");
}

#[test]
fn what_is_served_is_its_own_canonical_form() {
    let bytes = rewrite(PLANNER, AT).expect("served");
    assert_eq!(payload(&bytes), Ok(bytes.clone()));
}

#[test]
fn skills_in_the_served_card_inherit_the_gateway_security_requirement() {
    let backend = br#"{
      "url": "https://planner.example/rpc",
      "supportedInterfaces": [
        {"url": "https://planner.example/rpc", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}
      ],
      "securitySchemes": {"vendor": {"httpAuthSecurityScheme": {"scheme": "Bearer"}}},
      "capabilities":{"extensions":[],"pushNotifications":false},
      "skills": [
        {"id": "modern", "name": "Modern", "description": "Build a plan", "tags": ["planning"],
         "securityRequirements": [{"schemes": {"vendor": {"list":[]}}}], "examples": []},
        {"id": "legacy", "name": "Legacy", "security": [{"vendor": []}],
         "x-metadata": {"security": "General topic"}}
      ]
    }"#;
    let bytes = rewrite(backend, AT).expect("served");
    assert_eq!(
        payload(&bytes),
        Ok(bytes.clone()),
        "served as its own canonical form"
    );

    let card: Value = json::from_slice(&bytes).expect("card");
    let expected_skills = json::json!([
        {"id": "modern", "name": "Modern", "description": "Build a plan", "tags": ["planning"]},
        {"id": "legacy", "name": "Legacy", "x-metadata": {"security": "General topic"}}
    ]);
    assert_eq!(card.get("skills"), Some(&expected_skills));
    assert_eq!(
        card.get("capabilities"),
        Some(&json::json!({"pushNotifications": false}))
    );
    assert_eq!(
        card.get("securityRequirements")
            .and_then(|v| v.get(0))
            .and_then(|v| v.get("schemes"))
            .and_then(|v| v.get(fronted::SCHEME)),
        Some(&json::json!({}))
    );
}

#[test]
fn a_card_offering_no_json_rpc_interface_is_refused() {
    let grpc_only = br#"{"name":"g","supportedInterfaces":[{"url":"https://b.example/g","protocolBinding":"GRPC"}]}"#;
    assert_eq!(rewrite(grpc_only, AT), Err(fronted::NO_BINDING));
    let v03_grpc = br#"{"name":"g","url":"https://b.example/g","preferredTransport":"GRPC"}"#;
    assert_eq!(rewrite(v03_grpc, AT), Err(fronted::NO_BINDING));
}

#[test]
fn a_v03_card_keeps_its_json_rpc_interface_only() {
    let card = served(
        br#"{"name":"v","url":"https://b.example/grpc","preferredTransport":"GRPC","additionalInterfaces":[{"url":"https://b.example/rpc","transport":"JSONRPC"},{"url":"https://b.example/rest","transport":"HTTP+JSON"}]}"#,
        AT,
    );
    assert_eq!(card.get("url").and_then(|v| v.as_str()), Some(AT));
    assert_eq!(
        card.get("preferredTransport").and_then(|v| v.as_str()),
        Some("JSONRPC")
    );
    let further = card
        .get("additionalInterfaces")
        .and_then(|v| v.as_array())
        .expect("interfaces");
    assert_eq!(further.len(), 1);
    assert_eq!(further[0].get("url").and_then(|v| v.as_str()), Some(AT));
}

#[test]
fn a_dual_version_card_keeps_json_rpc_in_both_lists() {
    let card = served(
        br#"{
          "supportedInterfaces": [
            {"url": "https://planner.example/rpc", "protocolBinding": "JSONRPC"},
            {"url": "https://planner.example/rest", "protocolBinding": "HTTP+JSON"}
          ],
          "additionalInterfaces": [
            {"url": "https://planner.example/legacy-rpc", "transport": "JSONRPC"},
            {"url": "https://planner.example/legacy-rest", "transport": "HTTP+JSON"}
          ]
        }"#,
        AT,
    );
    for (list, binding) in [
        ("supportedInterfaces", "protocolBinding"),
        ("additionalInterfaces", "transport"),
    ] {
        let interfaces = card.get(list).and_then(|v| v.as_array()).expect(list);
        assert_eq!(interfaces.len(), 1);
        assert_eq!(
            interfaces[0].get(binding).and_then(|v| v.as_str()),
            Some("JSONRPC")
        );
        assert_eq!(interfaces[0].get("url").and_then(|v| v.as_str()), Some(AT));
    }
}

#[test]
fn the_modern_list_decides_whether_a_dual_version_card_is_served() {
    let card = br#"{
      "supportedInterfaces": [{"url": "https://planner.example/rest", "protocolBinding": "HTTP+JSON"}],
      "url": "https://planner.example/rpc",
      "preferredTransport": "JSONRPC",
      "additionalInterfaces": [{"url": "https://planner.example/legacy-rpc", "transport": "JSONRPC"}]
    }"#;
    assert_eq!(rewrite(card, AT), Err(fronted::NO_BINDING));
}

#[test]
fn a_backend_address_that_survives_the_rewrite_refuses_the_card() {
    for card in [
        br#"{"name":"s","url":"https://b.example/a2a","description":"also at b.example/a2a"}"#.as_slice(),
        br#"{"name":"s","url":"https://b.example:8443/a2a","documentation":"ftp-ish b.example:8443"}"#.as_slice(),
        br#"{"name":"s","url":"https://b.example/a2a","x":{"b.example":1}}"#.as_slice(),
        br#"{
          "supportedInterfaces": [
            {"url": "https://rpc-backend.example/rpc", "protocolBinding": "JSONRPC"},
            {"url": "team_rpc.example.:7443", "protocolBinding": "GRPC"}
          ],
          "description": "See team_rpc.example for documentation."
        }"#.as_slice(),
        br#"{
          "supportedInterfaces": [
            {"url": "https://rpc-backend.example/rpc", "protocolBinding": "JSONRPC"},
            {"url": "[2001:db8::2]:7443", "protocolBinding": "GRPC"}
          ],
          "description": "Documentation host [2001:0db8:0:0:0:0:0:2]."
        }"#.as_slice(),
    ] {
        assert_eq!(
            rewrite(card, AT),
            Err(fronted::BACKEND_SURVIVES),
            "{}",
            String::from_utf8_lossy(card)
        );
    }
}

#[test]
fn a_single_label_host_is_matched_at_text_boundaries() {
    let card = |description: &str| {
        let backend = json::json!({
            "supportedInterfaces": [
                {"url": "https://rpc-backend.example/rpc", "protocolBinding": "JSONRPC"},
                {"url": "rpc:7443", "protocolBinding": "GRPC"}
            ],
            "description": description
        });
        json::to_vec(&backend).expect("backend card")
    };
    let description = "JSONRPC support and rpc_tools";
    let shown = served(&card(description), AT);
    assert_eq!(
        shown.get("description").and_then(|v| v.as_str()),
        Some(description)
    );

    for description in ["See (RPC).", "See rpc:7443/guide."] {
        assert_eq!(
            rewrite(&card(description), AT),
            Err(fronted::BACKEND_SURVIVES),
            "{description}"
        );
    }
}

#[test]
fn bare_ipv6_literals_in_metadata_are_matched_by_address() {
    for (address, description) in [
        ("[2001:db8::2]:7443", "2001:0DB8:0:0:0:0:0:2"),
        (
            "[2001:0db8:0:0:0:0:0:2]:7443",
            "Documentation host 2001:db8::2.",
        ),
    ] {
        let backend = json::json!({
            "supportedInterfaces": [
                {"url": "https://rpc-backend.example/rpc", "protocolBinding": "JSONRPC"},
                {"url": address, "protocolBinding": "GRPC"}
            ],
            "description": description
        });
        let bytes = json::to_vec(&backend).expect("backend card");
        assert_eq!(
            rewrite(&bytes, AT),
            Err(fronted::BACKEND_SURVIVES),
            "{description}"
        );
    }
}

#[test]
fn the_documentation_for_a_bare_grpc_endpoint_is_rewritten() {
    for (address, documentation) in [
        ("grpc-backend.example", "https://grpc-backend.example/guide"),
        (
            "GRPC-BACKEND.EXAMPLE:7443",
            "https://grpc-backend.example/guide",
        ),
        ("team_rpc.example:7443", "https://team_rpc.example/guide"),
        (
            "grpc-backend.example.:7443",
            "https://grpc-backend.example/guide",
        ),
        (
            "grpc-backend.example:7443",
            "https://grpc-backend.example./guide",
        ),
        ("[2001:DB8::2]:7443", "https://[2001:db8::2]/guide"),
        (
            "[2001:0db8:0:0:0:0:0:2]:7443",
            "https://[2001:db8::2]/guide",
        ),
        (
            "[2001:db8::2]:7443",
            "https://[2001:0db8:0:0:0:0:0:2]/guide",
        ),
    ] {
        let backend = json::json!({
            "supportedInterfaces": [
                {"url": "https://rpc-backend.example/rpc", "protocolBinding": "JSONRPC"},
                {"url": address, "protocolBinding": "GRPC"}
            ],
            "documentationUrl": documentation
        });
        let bytes = json::to_vec(&backend).expect("backend card");
        let card = served(&bytes, AT);
        assert_eq!(
            card.get("documentationUrl").and_then(|v| v.as_str()),
            Some(AT),
            "{address}"
        );
        let interfaces = card
            .get("supportedInterfaces")
            .and_then(|v| v.as_array())
            .expect("interfaces");
        assert_eq!(interfaces.len(), 1);
    }
}

#[test]
fn a_grpc_endpoint_with_no_identifiable_authority_refuses_the_card() {
    let card = br#"{
      "supportedInterfaces": [
        {"url": "https://rpc-backend.example/rpc", "protocolBinding": "JSONRPC"},
        {"url": "/a2a/grpc", "protocolBinding": "GRPC"}
      ]
    }"#;
    assert_eq!(rewrite(card, AT), Err(fronted::INVALID_GRPC_ENDPOINT));
}

#[test]
fn legacy_grpc_endpoints_also_contribute_their_bare_authorities() {
    let card = served(
        br#"{
          "url": "preferred-grpc.example:7443",
          "preferredTransport": "GRPC",
          "additionalInterfaces": [
            {"url": "https://rpc-backend.example/rpc", "transport": "JSONRPC"},
            {"url": "extra-grpc.example", "transport": "GRPC"}
          ],
          "documentationUrl": "https://preferred-grpc.example/guide",
          "provider": {"url": "https://extra-grpc.example/about"}
        }"#,
        AT,
    );
    assert_eq!(
        card.get("documentationUrl").and_then(|v| v.as_str()),
        Some(AT)
    );
    assert_eq!(
        card.get("provider")
            .and_then(|v| v.get("url"))
            .and_then(|v| v.as_str()),
        Some(AT)
    );
}

#[test]
fn a_bare_address_in_a_non_grpc_interface_is_a_backend_host_too() {
    let card = served(
        br#"{
          "supportedInterfaces": [
            {"url": "https://rpc-backend.example/rpc", "protocolBinding": "JSONRPC"},
            {"url": "docs.example:7443", "protocolBinding": "HTTP+JSON"}
          ],
          "documentationUrl": "https://docs.example/guide"
        }"#,
        AT,
    );
    let served = serde_json::to_string(&card).expect("card");
    assert!(!served.contains("docs.example"), "{served}");
}

#[test]
fn a_backend_on_busbars_own_host_at_another_port_is_served() {
    let at = "http://127.0.0.1:21000/a2a/agents/conformance";
    let card = served(
        br#"{"name":"c","url":"http://127.0.0.1:21008/a2a","supportedInterfaces":[{"url":"http://127.0.0.1:21008/a2a","protocolBinding":"JSONRPC"}]}"#,
        at,
    );
    assert_eq!(card.get("url").and_then(|v| v.as_str()), Some(at));
}

#[test]
fn busbars_ipv6_address_can_use_a_different_spelling_from_the_backend() {
    let at = "https://[2001:db8::2]:443/a2a/agents/planner";
    let card = served(
        br#"{"name":"planner","url":"https://[2001:0db8:0:0:0:0:0:2]:8443/a2a"}"#,
        at,
    );
    assert_eq!(card.get("url").and_then(|v| v.as_str()), Some(at));
}

#[test]
fn the_exact_public_url_is_exempt_in_metadata_prose() {
    let at = "https://shared.example/a2a/agents/planner";
    let card = |description: &str| {
        let backend = json::json!({
            "url": "https://shared.example:8443/rpc",
            "description": description
        });
        json::to_vec(&backend).expect("backend card")
    };
    let description = format!("See <{at}>.");
    let shown = served(&card(&description), at);
    assert_eq!(
        shown.get("description").and_then(|v| v.as_str()),
        Some(description.as_str())
    );

    for description in [
        format!("See {at}/guide."),
        format!("See <{at}> or shared.example:8443."),
    ] {
        assert_eq!(
            rewrite(&card(&description), at),
            Err(fronted::BACKEND_SURVIVES),
            "{description}"
        );
    }
}

#[test]
fn a_card_naming_no_endpoint_of_its_own_is_refused() {
    assert_eq!(
        rewrite(br#"{"name":"n","supportedInterfaces":[]}"#, AT),
        Err(fronted::NO_ENDPOINT)
    );
    assert_eq!(rewrite(br#"[1]"#, AT), Err(crate::card_verify::NOT_OBJECT));
}

#[test]
fn public_documentation_may_name_a_short_backend_host_in_its_path() {
    for doc in [
        "https://public.example/docs/rpc",
        "See https://public.example/docs/rpc.",
    ] {
        let bytes = json::to_vec(&json::json!({
            "url": "https://primary.example/",
            "additionalInterfaces": [{"url": "rpc:7443", "transport": "GRPC"}],
            "documentation": doc,
        }))
        .expect("card");
        assert_eq!(
            served(&bytes, AT)
                .get("documentation")
                .and_then(|v| v.as_str()),
            Some(doc)
        );
    }
}

#[test]
fn the_public_url_in_prose_preserves_port_and_path_case() {
    for (public, backend, allowed, refused) in [
        (
            "https://shared.example:443/a2a/Rpc",
            "https://shared.example:8443/rpc",
            "See endpoint=HTTPS://SHARED.EXAMPLE:443/a2a/Rpc.",
            [
                "See endpoint=https://shared.example:443/a2a/rpc.",
                "See endpoint=https://shared.example:8443/a2a/Rpc.",
            ],
        ),
        (
            "https://[2001:db8::a]:443/a2a/Rpc",
            "https://[2001:db8::a]:8443/rpc",
            "See endpoint=HTTPS://[2001:DB8::A]:443/a2a/Rpc.",
            [
                "See endpoint=https://[2001:db8::a]:443/a2a/RPC.",
                "See endpoint=https://[2001:db8::a]:8443/a2a/Rpc.",
            ],
        ),
    ] {
        let card = |description| {
            json::to_vec(&json::json!({"url": backend, "description": description})).expect("card")
        };
        assert_eq!(
            served(&card(allowed), public)
                .get("description")
                .and_then(|v| v.as_str()),
            Some(allowed)
        );
        for description in refused {
            assert_eq!(
                rewrite(&card(description), public),
                Err(fronted::BACKEND_SURVIVES)
            );
        }
    }
}

#[test]
fn legacy_cards_publish_the_gateway_security_in_the_legacy_schema() {
    let card = served(
        br#"{
        "protocolVersion": "0.3.0", "url": "https://backend.example/",
        "securitySchemes": {"old": {"type": "apiKey"}}, "securityRequirements": [],
        "security": [{"old": []}], "skills": [{"security": [{"old": []}]}]
    }"#,
        AT,
    );
    let scheme = card
        .get("securitySchemes")
        .and_then(|schemes| schemes.get(fronted::SCHEME))
        .expect("gateway scheme");
    assert_eq!(scheme.get("type").and_then(|s| s.as_str()), Some("http"));
    assert_eq!(
        scheme.get("scheme").and_then(|s| s.as_str()),
        Some("Bearer")
    );
    assert!(scheme.get("httpAuthSecurityScheme").is_none());
    assert_eq!(
        card.get("security"),
        Some(&json::json!([{"busbarA2aInbound": []}]))
    );
    assert!(card.get("securityRequirements").is_none());
    assert_eq!(card.get("skills"), Some(&json::json!([{}])));
}

#[test]
fn fronted_cards_disable_both_extended_card_declarations_and_keep_other_capabilities() {
    for input in [
        br#"{"url":"https://legacy.example/","supportsAuthenticatedExtendedCard":true,"capabilities":{"streaming":true}}"#.as_slice(),
        br#"{"supportedInterfaces":[{"url":"https://modern.example/","protocolBinding":"JSONRPC"}],"capabilities":{"streaming":true,"extendedAgentCard":true}}"#,
        br#"{"url":"https://mixed.example/","supportsAuthenticatedExtendedCard":true,"supportedInterfaces":[{"url":"https://mixed.example/","protocolBinding":"JSONRPC"}],"capabilities":{"streaming":true,"extendedAgentCard":true}}"#,
    ] {
        let card = served(input, AT);
        let caps = card.get("capabilities").expect("capabilities");
        assert_ne!(caps.get("extendedAgentCard").and_then(|v| v.as_bool()), Some(true));
        assert_ne!(card.get("supportsAuthenticatedExtendedCard").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(caps.get("streaming").and_then(|v| v.as_bool()), Some(true));
    }
}

#[test]
fn encoded_documentation_links_are_checked_without_changing_public_metadata() {
    let card = |documentation: &str| {
        json::to_vec(&json::json!({
            "supportedInterfaces": [
                {"url": "https://planner.example/rpc", "protocolBinding": "JSONRPC"},
                {"url": "service.example:7443", "protocolBinding": "GRPC"}
            ],
            "documentationUrl": documentation
        }))
        .expect("card")
    };
    let private = "https://docs.example/open?guide=https%3A%2F%2Fservice.example%2Fmanual";
    assert_eq!(rewrite(&card(private), AT), Err(fronted::BACKEND_SURVIVES));

    let public = "https://docs.example/open?guide=https%3A%2F%2Fpublic.example%2Fmanual";
    assert_eq!(
        served(&card(public), AT)
            .get("documentationUrl")
            .and_then(|v| v.as_str()),
        Some(public)
    );
}

fn card_at(url: &str, more: &str) -> String {
    format!(
        r#"{{"name":"c","supportedInterfaces":[{{"url":"{url}","protocolBinding":"JSONRPC"}}]{more}}}"#
    )
}

#[test]
fn a_backend_named_by_a_common_word_is_served() {
    // Each is a word of the gateway's own security text.
    for host in ["agent", "task", "key", "budget", "header", "busbar"] {
        let card = card_at(&format!("http://{host}:9000/a2a"), "");
        assert!(rewrite(card.as_bytes(), AT).is_ok(), "{host}");
    }
    let named = card_at("http://agent:9000/a2a", r#","description":"runs on agent""#);
    assert!(rewrite(named.as_bytes(), AT).is_err());
}

#[test]
fn a_backend_host_is_found_beside_punctuation_and_other_scripts() {
    for text in [
        "serves *.rpc.corp.example",
        "_rpc.corp.example_",
        "-rpc.corp.example-",
        "\u{63a5}\u{7d9a}\u{5148}rpc.corp.example\u{3067}\u{3059}",
    ] {
        let card = card_at(
            "https://rpc.corp.example/a2a",
            &format!(r#","description":"{text}""#),
        );
        assert!(rewrite(card.as_bytes(), AT).is_err(), "{text}");
    }
    let other = card_at(
        "https://rpc.corp.example/a2a",
        r#","description":"grpc.corp.example-two""#,
    );
    assert!(rewrite(other.as_bytes(), AT).is_ok());
}

#[test]
fn a_percent_encoded_backend_host_is_found() {
    let card = card_at(
        "https://rpc.corp.example/a2a",
        r#","documentationUrl":"https://rpc%2Ecorp%2Eexample/guide""#,
    );
    match rewrite(card.as_bytes(), AT) {
        Ok(served) => {
            let served = String::from_utf8(served).expect("utf-8");
            assert!(!served.contains("corp"), "{served}");
        }
        Err(why) => assert!(!why.is_empty()),
    }
}

#[test]
fn an_empty_modern_list_leaves_a_legacy_card_served() {
    let card = served(
        br#"{"name":"c","protocolVersion":"0.3.0","url":"https://rpc.corp.example/a2a","supportedInterfaces":[]}"#,
        AT,
    );
    assert_eq!(card.get("url").and_then(|v| v.as_str()), Some(AT));
}

#[test]
fn push_support_is_stated_only_where_a_callback_is_served() {
    let stated = |at: &str, capabilities: &str| {
        let card = card_at(
            "https://rpc.corp.example/a2a",
            &format!(r#","capabilities":{capabilities}"#),
        );
        served(card.as_bytes(), at)
            .get("capabilities")
            .and_then(|c| c.get("pushNotifications"))
            .and_then(Value::as_bool)
    };
    const PLAIN: &str = "http://gateway.acme.example/a2a/agents/planner";
    assert_eq!(stated(AT, r#"{"pushNotifications":true}"#), Some(true));
    assert_eq!(stated(PLAIN, r#"{"pushNotifications":true}"#), Some(false));
    assert_eq!(stated(PLAIN, "{}"), None);
}
