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
    "client_identity": {"cert": {"$secret": 4}, "key": {"$secret": 5}}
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
        assert_eq!(
            config,
            json!({
                "format": 2,
                "hooks": ["audit"],
                "agents": {
                    "vendor": {"pin": "cert_spki", "reverify_ttl": "30s"},
                    "signed": {"pin": "jws_issuer_key"}
                }
            })
        );
        let ups: Vec<(String, Value)> = s
            .upstreams
            .iter()
            .map(|(n, v)| (n.clone(), parse(v)))
            .collect();
        assert_eq!(ups.len(), 2);
        let vendor = &ups.iter().find(|(n, _)| n == "vendor").expect("vendor").1;
        assert_eq!(vendor["url"], "https://agent.example.com/a2a");
        assert_eq!(vendor["tls"]["pin_spki"], json!(["sha256:AAAA"]));
        assert_eq!(
            vendor["auth"],
            json!({"api_key": {"header": "x-key", "secret": {"$secret": 3}}, "cache_max_s": 3})
        );
        let signed = &ups.iter().find(|(n, _)| n == "signed").expect("signed").1;
        assert_eq!(
            signed["tls"]["client_identity"],
            json!({"cert": {"$secret": 4}, "key": {"$secret": 5}})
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
    let bag = r#"{"a": {"url": "https://a.example/", "pin": {"mechanism": "unpinned"},
        "upstream_credential": {"secret": {"$secret": 1}, "placement": "bearer", "lease_ttl_ms": 1000}}}"#;
    let s = settle(bag.as_bytes()).expect("settles");
    let up = parse(&s.upstreams[0].1);
    assert_eq!(
        up["auth"],
        json!({"bearer": {"$secret": 1}, "cache_max_s": 1})
    );
    assert!(s.approvals.is_empty());
}

#[test]
fn a_current_bag_is_a_fixed_point_and_writes_nothing() {
    let first = settle(OLD_FLAT.as_bytes()).expect("settles");
    let canonical = first.config.expect("converted");
    let again = settle(&canonical).expect("canonical settles");
    assert!(again.config.is_none());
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
    assert_eq!(config["agents"]["vendor"]["url"], "https://agent.example/a2a");
    assert_eq!(config["agents"]["vendor"]["allow_private"], true);
    assert!(settled.upstreams.is_empty());
}

#[test]
fn split_identity_refuses_with_single_reference_guidance() {
    let error = settle(br#"{"vendor":{"url":"https://agent.example/a2a","pin":{"mechanism":"unpinned"},"client_identity":{"cert":{"$secret":1},"key":{"$secret":2}}}}"#).expect_err("split identity");
    assert!(error.text().contains("agents.vendor.client_identity"));
    assert!(error.text().contains("one secret reference"));
}
