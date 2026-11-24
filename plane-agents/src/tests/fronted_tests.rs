// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A fronted agent's card, rewritten on the way out (docs/a2a.md "What Busbar publishes", "The scheme Busbar
//! advertises", "What Busbar signs"; website docs/a2a.mdx "What Busbar serves at /a2a/agents/planner").

use busbar_plugin_abi::fail::refused;
use busbar_plugin_abi::plane::{tag, SignedRec};
use busbar_plugin_abi::records::{Reply, Writer};
use sonic_rs::{JsonContainerTrait, JsonValueTrait, Value};

use crate::fronted::{self, Signature};

const AT: &str = "https://gateway.acme.example/a2a/agents/planner";

/// The website's backend card: two interfaces, two vendor schemes, a vendor signature and an extension member
/// naming the backend.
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

fn served(card: &[u8], at: &str) -> Value {
    let bytes = fronted::rewrite(card, at).expect("the card is served");
    sonic_rs::from_slice(&bytes).expect("the served card is JSON")
}

#[test]
fn the_websites_example_is_served_as_the_website_shows_it() {
    let bytes = fronted::rewrite(PLANNER, AT).expect("served");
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
    let card: Value = sonic_rs::from_slice(&bytes).expect("json");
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
        .and_then(|v| v.get("scheme"))
        .and_then(|v| v.as_str());
    assert_eq!(bearer, Some("Bearer"));
    let required = card
        .get("security")
        .and_then(|v| v.get(0))
        .and_then(|v| v.get(fronted::SCHEME))
        .is_some();
    assert!(required, "{text}");
    assert!(card.get("securityRequirements").is_none(), "{text}");
    assert!(card.get("signatures").is_none(), "{text}");
    let mirror = card
        .get("x-vendor-extensions")
        .and_then(|v| v.get("mirrors"))
        .and_then(|v| v.get(0))
        .and_then(|v| v.as_str());
    assert_eq!(mirror, Some(AT), "an unmodelled member is swept too");
}

#[test]
fn what_is_served_is_its_own_canonical_form_which_is_what_is_signed() {
    let bytes = fronted::rewrite(PLANNER, AT).expect("served");
    assert_eq!(crate::card_verify::payload(&bytes), Ok(bytes.clone()));
}

#[test]
fn a_card_offering_no_json_rpc_interface_is_refused() {
    let grpc_only = br#"{"name":"g","supportedInterfaces":[{"url":"https://b.example/g","protocolBinding":"GRPC"}]}"#;
    assert_eq!(fronted::rewrite(grpc_only, AT), Err(fronted::NO_BINDING));
    let v03_grpc = br#"{"name":"g","url":"https://b.example/g","preferredTransport":"GRPC"}"#;
    assert_eq!(fronted::rewrite(v03_grpc, AT), Err(fronted::NO_BINDING));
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
fn a_backend_address_that_survives_the_rewrite_refuses_the_card() {
    for card in [
        br#"{"name":"s","url":"https://b.example/a2a","description":"also at b.example/a2a"}"#.as_slice(),
        br#"{"name":"s","url":"https://b.example:8443/a2a","documentation":"ftp-ish b.example:8443"}"#.as_slice(),
        br#"{"name":"s","url":"https://b.example/a2a","x":{"b.example":1}}"#.as_slice(),
    ] {
        assert_eq!(
            fronted::rewrite(card, AT),
            Err(fronted::BACKEND_SURVIVES),
            "{}",
            String::from_utf8_lossy(card)
        );
    }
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
fn a_card_naming_no_endpoint_of_its_own_is_refused() {
    assert_eq!(
        fronted::rewrite(br#"{"name":"n","supportedInterfaces":[]}"#, AT),
        Err(fronted::NO_ENDPOINT)
    );
    assert_eq!(
        fronted::rewrite(br#"[1]"#, AT),
        Err(crate::card_verify::NOT_OBJECT)
    );
}

#[test]
fn busbars_signature_is_the_only_one_the_served_card_carries() {
    let bytes = fronted::rewrite(PLANNER, AT).expect("served");
    let signed = fronted::signed(&bytes, "PROT", "SIG").expect("spliced");
    let card: Value = sonic_rs::from_slice(&signed).expect("json");
    let signatures = card
        .get("signatures")
        .and_then(|v| v.as_array())
        .expect("signatures");
    assert_eq!(signatures.len(), 1);
    assert_eq!(
        signatures[0].get("protected").and_then(|v| v.as_str()),
        Some("PROT")
    );
    assert_eq!(
        signatures[0].get("signature").and_then(|v| v.as_str()),
        Some("SIG")
    );
    // What the signature covers is exactly the card served without it.
    assert_eq!(crate::card_verify::payload(&signed), Ok(bytes));
    assert_eq!(
        fronted::signed(b"{}", "P", "S").as_deref(),
        Some(br#"{"signatures":[{"protected":"P","signature":"S"}]}"#.as_slice())
    );
    assert_eq!(fronted::signed(b"[]", "P", "S"), None);
}

fn signed_answer(check: u32, status: u32, pieces: &[(u16, &str)]) -> Vec<u8> {
    let mut nested = Reply::new();
    for (piece, text) in pieces {
        nested.put_text(*piece, text).expect("piece");
    }
    let mut answer = Reply::new();
    answer
        .put_pod_tail(tag::SIGNED, &SignedRec { check, status }, nested.as_bytes())
        .expect("signed");
    answer.as_bytes().to_vec()
}

#[test]
fn no_key_serves_unsigned_and_a_key_that_will_not_sign_refuses() {
    let by = signed_answer(4, 0, &[(tag::SG_PROTECTED, "P"), (tag::SG_SIGNATURE, "S")]);
    assert_eq!(
        fronted::signature_in(&by, 4),
        Some(Signature::By {
            protected: "P".to_owned(),
            signature: "S".to_owned()
        })
    );
    assert_eq!(
        fronted::signature_in(&by, 5),
        None,
        "another check's answer"
    );
    let none = signed_answer(4, refused::R_UNSUPPORTED, &[]);
    assert_eq!(fronted::signature_in(&none, 4), Some(Signature::NoKey));
    let broken = signed_answer(4, refused::R_DENIED, &[]);
    assert_eq!(
        fronted::signature_in(&broken, 4),
        Some(Signature::Refused(refused::R_DENIED))
    );
    let half = signed_answer(4, 0, &[(tag::SG_PROTECTED, "P")]);
    assert!(matches!(
        fronted::signature_in(&half, 4),
        Some(Signature::Refused(_))
    ));
}

#[test]
fn fronted_security_matches_the_declared_protocol_version() {
    for (version, modern_interfaces, modern) in [
        ("0.3.0", false, false),
        ("0.3.0", true, false),
        ("1.0", true, true),
        ("1.1", true, true),
        ("", true, true),
        ("", false, false),
    ] {
        let interfaces = if modern_interfaces {
            r#", "supportedInterfaces": [{"url":"https://b.example/rpc","protocolBinding":"JSONRPC","protocolVersion":"1.0"}]"#
        } else {
            ""
        };
        let declared = if version.is_empty() {
            String::new()
        } else {
            format!(r#""protocolVersion":"{version}","#)
        };
        let source = format!(
            r#"{{{declared}"url":"https://b.example/rpc"{interfaces},"securitySchemes":{{"vendor":{{"type":"apiKey"}}}},"security":[{{"vendor":[]}}],"securityRequirements":[{{"schemes":{{"vendor":{{"list":[]}}}}}}]}}"#
        );
        let bytes = fronted::rewrite(source.as_bytes(), AT).expect("served");
        let card: Value = sonic_rs::from_slice(&bytes).expect("JSON");
        let scheme = card
            .get("securitySchemes")
            .unwrap()
            .get(fronted::SCHEME)
            .unwrap();
        if modern {
            assert_eq!(
                scheme
                    .get("httpAuthSecurityScheme")
                    .unwrap()
                    .get("scheme")
                    .and_then(|v| v.as_str()),
                Some("Bearer")
            );
            assert!(scheme.get("type").is_none());
            assert!(card.get("security").is_none());
            assert_eq!(
                card.get("securityRequirements")
                    .unwrap()
                    .get(0)
                    .unwrap()
                    .get("schemes")
                    .unwrap()
                    .get(fronted::SCHEME)
                    .unwrap()
                    .get("list")
                    .unwrap()
                    .as_array()
                    .unwrap()
                    .len(),
                0
            );
        } else {
            assert_eq!(scheme.get("type").and_then(|v| v.as_str()), Some("http"));
            assert_eq!(
                scheme.get("scheme").and_then(|v| v.as_str()),
                Some("Bearer")
            );
            assert!(scheme.get("httpAuthSecurityScheme").is_none());
            assert!(card.get("securityRequirements").is_none());
            assert_eq!(
                card.get("security")
                    .unwrap()
                    .get(0)
                    .unwrap()
                    .get(fronted::SCHEME)
                    .unwrap()
                    .as_array()
                    .unwrap()
                    .len(),
                0
            );
        }
        let signed = fronted::signed(&bytes, "P", "S").expect("signed");
        assert_eq!(crate::card_verify::payload(&signed), Ok(bytes));
    }
}

#[test]
fn fronted_cards_disable_extended_cards_and_preserve_other_capabilities() {
    for version in ["0.3.0", "1.0"] {
        let raw = format!(
            r#"{{"protocolVersion":"{version}","url":"https://backend.example/a2a","preferredTransport":"JSONRPC","supportsAuthenticatedExtendedCard":true,"capabilities":{{"extendedAgentCard":true,"streaming":true,"pushNotifications":true,"extensions":[{{"uri":"urn:example:extension","required":false}}]}}}}"#
        );
        let card = served(raw.as_bytes(), AT);
        assert_eq!(
            card.get("supportsAuthenticatedExtendedCard")
                .and_then(Value::as_bool),
            Some(false)
        );
        let caps = card.get("capabilities").unwrap();
        assert_eq!(
            caps.get("extendedAgentCard").and_then(Value::as_bool),
            Some(false)
        );
        assert_eq!(caps.get("streaming").and_then(Value::as_bool), Some(true));
        assert_eq!(
            caps.get("pushNotifications").and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            caps.get("extensions")
                .and_then(|v| v.get(0))
                .and_then(|v| v.get("uri"))
                .and_then(Value::as_str),
            Some("urn:example:extension")
        );
    }
}
