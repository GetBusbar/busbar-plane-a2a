// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `open` judges the bag (IF 7.2, round 31), keyed on the plane's own `format` marker: format 2 is read as it is,
//! a newer or unknown marker is refused R_VERSION, and an unmarked bag naming anything but core's `public_url` is
//! refused R_VERSION too.

use busbar_plugin_abi::fail::refused;
use serde_json::{json, Value};

use crate::migrate::settle;

fn parse(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).expect("json")
}

/// A canonical bag as core stores it: the registrations' connection fields already lifted off.
const CANONICAL: &str = r#"{"format":2,"hooks":["audit"],"agents":{
  "vendor":{"pin":"cert_spki","reverify_ttl":"30s"},
  "signed":{"pin":"jws_issuer_key"}
}}"#;

#[test]
fn a_current_visible_bag_is_a_fixed_point_and_always_returns_config() {
    let s = settle(CANONICAL.as_bytes()).expect("canonical settles");
    assert_eq!(
        parse(&s.config.expect("normalized CONFIG")),
        parse(CANONICAL.as_bytes())
    );
    assert_eq!(s.agents.len(), 2);
    assert_eq!(s.hooks, ["audit"]);
}

#[test]
fn a_bag_newer_than_the_plugin_is_refused_version_newer() {
    let f = settle(br#"{"format": 3, "agents": {}}"#).expect_err("newer");
    assert_eq!(f.code(), refused::R_VERSION);
    assert!(f.text().starts_with("NEWER"), "{}", f.text());
}

#[test]
fn an_unknown_marker_is_refused_version() {
    for marker in ["1", "0", "\"2\"", "null"] {
        let bag = format!(r#"{{"format": {marker}, "agents": {{}}}}"#);
        let f = settle(bag.as_bytes()).expect_err(&bag);
        assert_eq!(f.code(), refused::R_VERSION, "{bag}");
    }
}

/// No busbar release wrote an unmarked a2a bag: one naming a registration, `agents`, `hooks` or `push` is refused
/// R_VERSION, naming the member, and nothing is converted.
#[test]
fn an_unmarked_bag_naming_anything_but_core_public_url_is_refused_version() {
    for bag in [
        r#"{"vendor": {"url": "https://agent.example.com/a2a", "pin": {"mechanism": "cert_spki", "key": "sha256:AAAA"}}}"#,
        r#"{"agents": {"vendor": {"pin": "unpinned"}}}"#,
        r#"{"hooks": ["audit"], "public_url": null}"#,
        r#"{"push": {"ca": {"$trust": 2}}}"#,
        r#"{"upstream_credentials": "own"}"#,
    ] {
        let f = settle(bag.as_bytes()).expect_err(bag);
        assert_eq!(f.code(), refused::R_VERSION, "{bag}");
        assert!(f.text().contains("format"), "{bag}: {}", f.text());
    }
}

#[test]
fn an_empty_or_null_bag_settles_to_the_canonical_empty_bag() {
    for bag in [
        b"".as_slice(),
        b"null".as_slice(),
        b"{}".as_slice(),
        b"  \n".as_slice(),
    ] {
        let s = settle(bag).expect("settles");
        assert!(s.agents.is_empty());
        assert_eq!(
            parse(s.config.as_deref().expect("normalized CONFIG")),
            json!({"format": 2, "agents": {}})
        );
    }
}

#[test]
fn the_current_reader_refuses_a_pin_object() {
    let bag = br#"{"format":2,"agents":{"a":{"pin":{"mechanism":"unpinned"}}}}"#;
    settle(bag).expect_err("current format takes the word only");
}

#[test]
fn current_format_refuses_a_pin_object_that_is_not_exactly_a_mechanism() {
    for pin in [
        r#"{}"#,
        r#"{"mechanism":"none"}"#,
        r#"{"mechanism":"unpinned","extra":1}"#,
        r#"{"mechanism":"unpinned","key":"k"}"#,
        r#""none""#,
        r#"null"#,
    ] {
        let bag = format!(r#"{{"format":2,"agents":{{"a":{{"pin":{pin}}}}}}}"#);
        settle(bag.as_bytes()).expect_err(pin);
    }
}

#[test]
fn an_agent_name_is_a_path_segment() {
    for name in ["a/b", "..", "UPPER"] {
        let bag = format!(r#"{{"format":2,"agents":{{"{name}":{{"pin":"unpinned"}}}}}}"#);
        let f = settle(bag.as_bytes()).expect_err(name);
        assert_eq!(f.code(), refused::R_CONFIG, "{name}");
    }
}

/// PUSH-CORE: `agents.push.ca` is the reserved home of the operator CA push deliveries trust in place of the public
/// roots. Core binds the PEM at D_TRUST_PATH `/push/ca`, so the plane reads only its `$trust` handle; any other
/// shape is refused.
#[test]
fn the_push_ca_is_a_bound_trust_handle() {
    let current = settle(br#"{"format": 2, "push": {"ca": {"$trust": 4}}, "agents": {}}"#)
        .expect("a bound CA settles");
    assert_eq!(current.push_ca, Some(4));
    let none = settle(br#"{"format": 2, "agents": {}}"#).expect("no CA");
    assert_eq!(none.push_ca, None, "no CA: the public roots");
    for bad in [
        br#"{"format": 2, "push": {"ca": "-----BEGIN CERTIFICATE-----"}, "agents": {}}"#.as_slice(),
        br#"{"format": 2, "push": {"ca": {"$trust": 4}, "other": 1}, "agents": {}}"#.as_slice(),
        br#"{"format": 2, "push": {}, "agents": {}}"#.as_slice(),
    ] {
        assert_eq!(
            settle(bad).expect_err("not a bound CA").code(),
            refused::R_CONFIG
        );
    }
}

#[test]
fn protocol_version_and_egress_scopes_are_refused_in_format_2() {
    for (key, value) in [
        ("protocol_version", json!("1.0")),
        ("egress_scopes", json!(["x"])),
    ] {
        let mut current = json!({"format": 2, "agents": {"a": {"pin": "unpinned"}}});
        current["agents"]["a"][key] = value;
        let refused_current =
            settle(&serde_json::to_vec(&current).unwrap()).expect_err("format 2 names neither key");
        assert_eq!(refused_current.code(), refused::R_CONFIG, "{key}");
        assert!(refused_current.text().contains(key), "{key}");
    }
}

/// The registration's agents as the plane serves them, from one agent `x` with `fields`.
fn agents_of(
    fields: Value,
) -> Result<std::collections::BTreeMap<String, crate::Agent>, busbar_plugin_abi::fail::Fail> {
    let bag = json!({"format": 2, "agents": {"x": fields}});
    let s = settle(&serde_json::to_vec(&bag).unwrap()).expect("the bag settles");
    crate::registrations(&s.agents)
}

/// AG-UI on the A2A plane: the protocol word core lends (`a2a`, `ag-ui`) is the agent's, and absent means `a2a`.
#[test]
fn an_ag_ui_agent_loads_with_its_protocol() {
    use crate::migrate::Protocol;
    for pin in ["cert_spki", "mtls"] {
        let agents =
            agents_of(json!({"pin": pin, "protocol": "ag-ui"})).expect("an ag-ui agent loads");
        assert_eq!(agents["x"].protocol, Protocol::AgUi, "{pin}");
    }
    for fields in [
        json!({"pin": "cert_spki"}),
        json!({"pin": "cert_spki", "protocol": "a2a"}),
        json!({"pin": "jws_issuer_key", "protocol": "a2a"}),
        json!({"pin": "unpinned"}),
    ] {
        let agents = agents_of(fields.clone()).expect("an a2a agent loads");
        assert_eq!(agents["x"].protocol, Protocol::A2a, "{fields}");
    }
}

/// An ag-ui agent has no card, so nothing a card proves can pin it: `jws_issuer_key` (it signs a card that does
/// not exist) and `unpinned` refuse the config, naming the agent and the pins that hold.
#[test]
fn an_ag_ui_agent_must_pin_its_connection() {
    for pin in ["unpinned", "jws_issuer_key"] {
        let f = agents_of(json!({"pin": pin, "protocol": "ag-ui"})).expect_err(pin);
        assert_eq!(f.code(), refused::R_CONFIG, "{pin}");
        assert!(f.text().contains("agents.x"), "{pin}: {}", f.text());
        assert!(
            f.text().contains("cert_spki or mtls"),
            "{pin}: {}",
            f.text()
        );
    }
}

#[test]
fn an_unknown_protocol_word_is_refused() {
    for word in ["anthropic", "A2A", "ag_ui", ""] {
        let f = agents_of(json!({"pin": "cert_spki", "protocol": word})).expect_err(word);
        assert_eq!(f.code(), refused::R_CONFIG, "{word}");
        assert!(
            f.text().contains("agents.x.protocol"),
            "{word}: {}",
            f.text()
        );
    }
}
