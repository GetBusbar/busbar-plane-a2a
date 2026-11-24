// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `open` is the migration (IF 7.2, round 31): an older `agents:` bag converts to the canonical settings and the
//! core config it used to hold (UPSTREAM, TRUST_APPROVAL), keyed on the plane's own `format` marker.

use busbar_plugin_abi::fail::refused;
use serde_json::{json, Value};

use crate::migrate::settle;

fn parse(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).expect("json")
}

const OLD_FLAT: &str = r#"{
  "hooks": ["audit"],
  "upstream_credentials": "own",
  "pools": {"p": {"members": ["vendor"]}},
  "vendor": {
    "url": "https://agent.example.com/a2a",
    "pin": {"mechanism": "cert_spki", "key": "sha256:AAAA"},
    "reverify_ttl": "30s",
    "upstream_credential": {"secret": {"$secret": 3}, "placement": {"header": "x-key"}, "lease_ttl_ms": 2500}
  },
  "signed": {
    "url": "https://signed.example.com/",
    "pin": {"mechanism": "jws_issuer_key", "key": "ISSUERKEY", "fingerprint": "fp1"},
    "client_identity": {"module": "file", "settings": {"path": "/identity"}}
  }
}"#;

fn old_wrapped() -> String {
    format!(r#"{{"agents": {OLD_FLAT}}}"#)
}

#[test]
fn an_older_bag_converts_to_canonical_settings_and_core_config() {
    for bag in [OLD_FLAT.to_owned(), old_wrapped()] {
        let s = settle(bag.as_bytes()).expect("settles");
        let config = parse(&s.config.expect("an older shape is written back"));
        assert_eq!(config["format"], 2);
        assert_eq!(config["hooks"], json!(["audit"]));
        assert!(s.upstreams.is_empty(), "no retired UPSTREAM fragments");
        let vendor = &config["agents"]["vendor"];
        assert_eq!(vendor["pin"], "cert_spki");
        assert_eq!(vendor["reverify_ttl"], "30s");
        assert_eq!(vendor["url"], "https://agent.example.com/a2a");
        assert_eq!(vendor["tls"]["pin_spki"], json!(["sha256:AAAA"]));
        assert_eq!(
            vendor["auth"],
            json!({"api_key": {"header": "x-key", "secret": {"$secret": 3}}, "cache_max_s": 3})
        );
        let signed = &config["agents"]["signed"];
        assert_eq!(signed["pin"], "jws_issuer_key");
        assert_eq!(
            signed["tls"]["client_identity"],
            json!({"module": "file", "settings": {"path": "/identity"}})
        );
        assert_eq!(s.approvals.len(), 1);
        assert_eq!(s.approvals[0].0, "signed");
        let approval = parse(&s.approvals[0].1);
        assert_eq!(
            approval["root"],
            json!({"mechanism": "jws_issuer_key", "key": "ISSUERKEY"})
        );
        assert_eq!(approval["fingerprint"], "fp1");
    }
}

#[test]
fn a_bearer_credential_maps_to_the_bearer_auth_form() {
    for placement in [None, Some(json!("bearer")), Some(json!({"bearer": {}}))] {
        let mut bag = json!({"a": {"url": "https://a.example/", "pin": {"mechanism": "unpinned"},
            "upstream_credential": {"secret": {"$secret": 1}, "lease_ttl_ms": 1000}}});
        if let Some(placement) = placement {
            bag["a"]["upstream_credential"]["placement"] = placement;
        }
        let s = settle(&serde_json::to_vec(&bag).expect("JSON")).expect("settles");
        assert!(s.upstreams.is_empty());
        let config = parse(&s.config.expect("CONFIG"));
        let up = &config["agents"]["a"];
        assert_eq!(
            up["auth"],
            json!({"bearer": {"$secret": 1}, "cache_max_s": 1})
        );
        assert!(s.approvals.is_empty());
    }
}

#[test]
fn invalid_legacy_placement_reports_the_field_without_credential_values() {
    let bag = br#"{"a": {"pin": {"mechanism": "unpinned"},
        "upstream_credential": {"secret": "secret-placeholder", "placement": "bareer", "lease_ttl_ms": 1000}}}"#;
    let error = settle(bag).expect_err("invalid placement");
    assert_eq!(error.code(), refused::R_CONFIG);
    assert!(error
        .text()
        .contains("agents.a.upstream_credential.placement"));
    assert!(!error.text().contains("bareer"));
    assert!(!error.text().contains("secret-placeholder"));
}

#[test]
fn a_current_visible_bag_is_a_fixed_point_and_always_returns_config() {
    let first = settle(OLD_FLAT.as_bytes()).expect("settles");
    let mut canonical = parse(&first.config.expect("converted"));
    for registration in canonical["agents"]
        .as_object_mut()
        .expect("map")
        .values_mut()
    {
        let registration = registration.as_object_mut().expect("registration");
        for core in [
            "url",
            "command",
            "tls",
            "auth",
            "upstream_credentials",
            "allow_private",
        ] {
            registration.remove(core);
        }
    }
    let canonical = serde_json::to_vec(&canonical).expect("JSON");

    let again = settle(&canonical).expect("canonical settles");
    assert_eq!(
        parse(&again.config.expect("normalized CONFIG")),
        parse(&canonical)
    );
    assert!(again.upstreams.is_empty());
    assert!(again.approvals.is_empty());
    assert_eq!(again.agents.len(), 2);
}

#[test]
fn a_bag_newer_than_the_plugin_is_refused_version_newer() {
    let f = settle(br#"{"format": 3, "agents": {}}"#).expect_err("newer");
    assert_eq!(f.code(), refused::R_VERSION);
    assert!(f.text().starts_with("NEWER"), "{}", f.text());
}

#[test]
fn passthrough_credentials_are_refused_in_the_section_and_per_agent() {
    let section = settle(br#"{"upstream_credentials": "passthrough"}"#).expect_err("section");
    assert_eq!(section.code(), refused::R_CONFIG);
    assert!(section.text().contains("passthrough"));
    let agent = settle(
        br#"{"a": {"url": "https://a/", "pin": {"mechanism": "unpinned"}, "upstream_credentials": "passthrough"}}"#,
    )
    .expect_err("agent");
    assert_eq!(agent.code(), refused::R_CONFIG);
}

#[test]
fn a_registration_must_spell_its_pin_and_keep_it_consistent() {
    let missing = settle(br#"{"a": {"url": "https://a/"}}"#).expect_err("no pin");
    assert_eq!(missing.code(), refused::R_CONFIG);
    let keyless = settle(br#"{"a": {"url": "https://a/", "pin": {"mechanism": "cert_spki"}}}"#)
        .expect_err("keyless");
    assert!(keyless.text().contains("pin.key"));
    let keyed =
        settle(br#"{"a": {"url": "https://a/", "pin": {"mechanism": "unpinned", "key": "k"}}}"#)
            .expect_err("unpinned with key");
    assert!(keyed.text().contains("unpinned"));
    let mtls = settle(br#"{"a": {"url": "https://a/", "pin": {"mechanism": "mtls", "key": "k"}}}"#)
        .expect_err("mtls without identity");
    assert!(mtls.text().contains("client_identity"));
    let scopes = settle(
        br#"{"a": {"url": "https://a/", "pin": {"mechanism": "unpinned"}, "egress_scopes": ["x"]}}"#,
    )
    .expect_err("scopes");
    assert!(scopes.text().contains("egress_scopes"));
}

#[test]
fn an_agent_name_is_a_path_segment() {
    let f = settle(br#"{"a/b": {"url": "https://a/", "pin": {"mechanism": "unpinned"}}}"#)
        .expect_err("slash");
    assert_eq!(f.code(), refused::R_CONFIG);
    let f = settle(br#"{"..": {"url": "https://a/", "pin": {"mechanism": "unpinned"}}}"#)
        .expect_err("dots");
    assert_eq!(f.code(), refused::R_CONFIG);
}

#[test]
fn conversion_keeps_core_fields_in_the_registration_without_fragments() {
    let settled = settle(br#"{"vendor":{"url":"https://agent.example/a2a","pin":{"mechanism":"unpinned"},"allow_private":true}}"#).expect("legacy");
    let config = parse(&settled.config.expect("CONFIG"));
    assert_eq!(
        config["agents"]["vendor"]["url"],
        "https://agent.example/a2a"
    );
    assert_eq!(config["agents"]["vendor"]["allow_private"], true);
    assert!(settled.upstreams.is_empty());
}

#[test]
fn split_identity_refuses_with_single_reference_guidance() {
    let error = settle(br#"{"vendor":{"url":"https://agent.example/a2a","pin":{"mechanism":"unpinned"},"client_identity":{"cert":{"$secret":1},"key":{"$secret":2}}}}"#).expect_err("split identity");
    assert!(error.text().contains("agents.vendor.client_identity"));
    assert!(error.text().contains("one secret reference"));
}

#[test]
fn legacy_private_reach_is_boolean_and_names_the_registration() {
    for value in ["null", "0", "\"true\"", "[]", "{}"] {
        let bag = format!(
            r#"{{"vendor":{{"url":"https://agent.example/a2a","pin":{{"mechanism":"unpinned"}},"allow_private":{value}}}}}"#
        );
        let error = settle(bag.as_bytes()).expect_err("private reach type");
        assert!(error.text().contains("agents.vendor.allow_private"));
    }
}

#[test]
fn the_migrator_turns_a_legacy_pin_object_into_the_current_word_and_keeps_the_key() {
    let legacy =
        br#"{"a":{"url":"https://a.example/","pin":{"mechanism":"cert_spki","key":"sha256:AAAA"}},
        "b":{"url":"https://b.example/","pin":{"mechanism":"unpinned"}}}"#;
    let settled = settle(legacy).expect("legacy migrates");
    let config = parse(&settled.config.expect("CONFIG"));
    assert_eq!(config["agents"]["a"]["pin"], "cert_spki");
    assert_eq!(
        config["agents"]["a"]["tls"]["pin_spki"],
        json!(["sha256:AAAA"])
    );
    assert_eq!(config["agents"]["b"]["pin"], "unpinned");
    // the migrated output is the current form and the current reader takes it.
    let again = settle(
        &serde_json::to_vec(&json!({
            "format": 2,
            "agents": {"b": {"pin": config["agents"]["b"]["pin"]}}
        }))
        .unwrap(),
    )
    .expect("current form");
    assert_eq!(again.agents.len(), 1);
}

#[test]
fn the_current_reader_refuses_the_legacy_pin_object() {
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

/// The documented registration: core owns `url` and lifts it off the bag before the plane reads it.
const DOCUMENTED_NO_URL: &str = r#"{"agents": {"billing": {
    "allow_private": true,
    "reverify_ttl": "10m",
    "pin": {"mechanism": "jws_issuer_key", "key": "ISSUERKEY"}
}}}"#;

#[test]
fn the_documented_registration_without_url_settles_and_admits_its_root() {
    let s = settle(DOCUMENTED_NO_URL.as_bytes()).expect("settles without a url");
    let config = parse(&s.config.expect("CONFIG"));
    let billing = &config["agents"]["billing"];
    assert_eq!(billing["reverify_ttl"], "10m");
    assert_eq!(billing["pin"], "jws_issuer_key");
    assert_eq!(billing["allow_private"], true);
    assert!(
        billing.get("url").is_none(),
        "a url the bag no longer holds is never invented"
    );
    assert_eq!(s.approvals.len(), 1);
    assert_eq!(s.approvals[0].0, "billing");
    let approval = parse(&s.approvals[0].1);
    assert_eq!(
        approval["root"],
        json!({"mechanism": "jws_issuer_key", "key": "ISSUERKEY"})
    );
}

#[test]
fn the_documented_registration_with_url_still_converts_the_url() {
    let bag = r#"{"agents": {"billing": {"url": "https://billing.example/a2a",
        "pin": {"mechanism": "jws_issuer_key", "key": "ISSUERKEY"}}}}"#;
    let s = settle(bag.as_bytes()).expect("settles");
    let config = parse(&s.config.expect("CONFIG"));
    assert_eq!(
        config["agents"]["billing"]["url"],
        "https://billing.example/a2a"
    );
    assert_eq!(s.approvals.len(), 1);
}

#[test]
fn legacy_agents_and_pin_names_settle_after_core_removes_the_url() {
    for (bag, name) in [
        (
            br#"{"agents": {"pin": {"mechanism": "unpinned"}}}"#.as_slice(),
            "agents",
        ),
        (
            br#"{"agents": {"pin": {"pin": {"mechanism": "unpinned"}}}}"#.as_slice(),
            "pin",
        ),
    ] {
        let settled = settle(bag).expect("registration");
        assert_eq!(settled.agents.len(), 1);
        assert!(settled.agents.contains_key(name));
        let config = parse(&settled.config.expect("canonical settings"));
        assert_eq!(config["agents"][name]["pin"], "unpinned");
        assert!(config["agents"][name].get("url").is_none());
    }
}

#[test]
fn ambiguous_legacy_names_still_require_a_valid_pin() {
    for bag in [
        br#"{"agents": {"allow_private": true}}"#.as_slice(),
        br#"{"agents": {"pin": {"mechanism": "unknown"}}}"#.as_slice(),
        br#"{"agents": {"pin": {"pin": {"mechanism": "unknown"}}}}"#.as_slice(),
    ] {
        let failure = settle(bag).expect_err("invalid registration");
        assert_eq!(failure.code(), refused::R_CONFIG);
    }
}

#[test]
fn an_unpinned_registration_without_url_still_refuses_a_key() {
    let f = settle(br#"{"agents": {"a": {"pin": {"mechanism": "unpinned", "key": "k"}}}}"#)
        .expect_err("unpinned with key");
    assert_eq!(f.code(), refused::R_CONFIG);
    assert!(f.text().contains("unpinned"));
}

/// PUSH-CORE: `agents.push.ca` is the reserved home of the operator CA push deliveries trust in place of the public
/// roots. Core binds the PEM at D_TRUST_PATH `/push/ca`, so the plane reads only its `$trust` handle; any other
/// shape is refused, and in the older flat shape `push` is the reserved key, never an agent.
#[test]
fn the_push_ca_is_a_bound_trust_handle_and_a_reserved_key() {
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
    let older = settle(
        br#"{"push": {"ca": {"$trust": 2}}, "vendor": {"url": "https://agent.example/a2a", "pin": {"mechanism": "unpinned"}}}"#,
    )
    .expect("the older shape reserves push");
    assert_eq!(older.push_ca, Some(2));
    assert!(older.agents.contains_key("vendor") && !older.agents.contains_key("push"));
    let canonical = parse(older.config.as_deref().expect("converted"));
    assert_eq!(canonical["push"], json!({"ca": {"$trust": 2}}));
    assert!(settle(br#"{"push": {"ca": "pem"}}"#).is_err());
}

#[test]
fn protocol_version_and_egress_scopes_are_refused_in_either_format() {
    for (key, value) in [
        ("protocol_version", json!("1.0")),
        ("egress_scopes", json!(["x"])),
    ] {
        let mut current = json!({"format": 2, "agents": {"a": {"pin": "unpinned"}}});
        current["agents"]["a"][key] = value.clone();
        let refused_current =
            settle(&serde_json::to_vec(&current).unwrap()).expect_err("format 2 names neither key");
        assert_eq!(refused_current.code(), refused::R_CONFIG, "{key}");
        assert!(refused_current.text().contains(key), "{key}");

        let mut old = json!({"a": {"url": "https://a/", "pin": {"mechanism": "unpinned"}}});
        old["a"][key] = value;
        let refused_old = settle(&serde_json::to_vec(&old).unwrap())
            .expect_err("a 1.5 registration is refused the same way");
        assert_eq!(refused_old.code(), refused::R_CONFIG, "{key}");
        assert!(refused_old.text().contains(key), "{key}");
    }
}
