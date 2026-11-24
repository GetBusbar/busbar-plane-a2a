// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The native authored bag is the `a2a` section; `/agents/*` is relative to that bag.
//! Core owns dial policy and resource labels. The lifecycle parser sees neither.

use serde_json::{json, Value};

fn schema() -> Value {
    serde_json::from_str(crate::SETTINGS_SCHEMA).expect("published schema")
}

fn raw_validator() -> jsonschema::Validator {
    let mut document = schema();
    let reference = document["x-busbar-user-configuration"]["schema_ref"]
        .as_str()
        .expect("actual authored entry point")
        .to_owned();
    document.as_object_mut().unwrap().remove("anyOf");
    document["$ref"] = json!(reference);
    jsonschema::validator_for(&document).expect("raw schema compiles")
}

fn authored() -> Value {
    json!({"a2a":{"format":2,"agents":{"vendor":{
        "url":"https://agent.example.com/a2a", "pin":"unpinned"
    }}}})
}

#[test]
fn raw_entry_names_the_native_alias_and_current_registration_shape() {
    let document = schema();
    let declaration = &document["x-busbar-user-configuration"];
    assert_eq!(declaration["version"], 1);
    assert_eq!(declaration["context"], "raw_user_configuration");
    assert_eq!(declaration["reference_base"], "returned_schema_document");
    assert_eq!(declaration["roots"], json!(["a2a"]));
    assert_eq!(
        declaration["member_schema_refs"]["a2a"],
        "#/$defs/authored_agent"
    );
    let validator = raw_validator();
    assert!(validator.is_valid(&authored()));
    for pin in ["jws_issuer_key", "cert_spki", "mtls", "unpinned"] {
        let mut input = authored();
        input["a2a"]["agents"]["vendor"]["pin"] = json!(pin);
        assert!(validator.is_valid(&input), "{input}");
    }
    let mut old_pin = authored();
    old_pin["a2a"]["agents"]["vendor"]["pin"] = json!({"mechanism":"unpinned"});
    assert!(
        !validator.is_valid(&old_pin),
        "legacy pin objects require migration"
    );
}

#[test]
fn authored_registration_accepts_provider_and_inline_connection_forms() {
    let validator = raw_validator();
    let mut input = authored();
    input["a2a"]["agents"]["vendor"]["insecure_transport"] =
        json!({"accept":"plaintext", "reason":"local test endpoint"});
    assert!(validator.is_valid(&input), "inline connection policy");
    input["a2a"]["agents"]["vendor"]["insecure_transport"]["accept"] =
        json!(["plaintext", "unverified_tls"]);
    assert!(validator.is_valid(&input), "multiple transport acceptances");
    input["a2a"]["agents"]["vendor"] =
        json!({"provider":"catalog", "pin":"unpinned", "hooks":["audit"], "reverify_ttl":"5s"});
    assert!(
        validator.is_valid(&input),
        "provider connection resolved by core"
    );
    for (field, value) in [
        ("url", json!("https://agent.example.com")),
        ("tls", Value::Null),
        ("auth", json!("outbound")),
        ("upstream_credentials", json!("own")),
        ("allow_private", json!(true)),
        (
            "insecure_transport",
            json!({"accept":"plaintext", "reason":"local"}),
        ),
        ("resource", json!("route")),
    ] {
        let mut mixed = input.clone();
        mixed["a2a"]["agents"]["vendor"][field] = value;
        assert!(!validator.is_valid(&mixed), "provider plus {field}");
    }
    for provider in [json!(""), Value::Null, json!(3)] {
        input["a2a"]["agents"]["vendor"]["provider"] = provider;
        assert!(!validator.is_valid(&input), "invalid provider reference");
    }
    input["a2a"]["agents"]["vendor"] = json!({"pin":"unpinned"});
    assert!(
        !validator.is_valid(&input),
        "one connection form is required"
    );
    for policy in [
        json!({"accept":"plaintext"}),
        json!({"accept":[], "reason":"local"}),
        json!({"accept":"unknown", "reason":"local"}),
        json!({"accept":"plaintext", "reason":""}),
        json!({"accept":"plaintext", "reason":"local", "invented":true}),
    ] {
        let mut invalid = authored();
        invalid["a2a"]["agents"]["vendor"]["insecure_transport"] = policy;
        assert!(!validator.is_valid(&invalid), "{invalid}");
    }
}

#[test]
fn authored_resource_shape_is_nullable_bounded_and_closed() {
    let validator = raw_validator();
    for label in [
        None,
        Some(Value::Null),
        Some(json!("shared/route")),
        Some(json!("é".repeat(64))),
    ] {
        let mut input = authored();
        if let Some(label) = label {
            input["a2a"]["agents"]["vendor"]["resource"] = label;
        }
        assert!(validator.is_valid(&input), "{input}");
    }
    for label in [
        json!(true),
        json!(4),
        json!({}),
        json!([]),
        json!(""),
        json!("x\n"),
        json!("x\u{85}"),
        json!("x".repeat(129)),
    ] {
        let mut input = authored();
        input["a2a"]["agents"]["vendor"]["resource"] = label;
        assert!(!validator.is_valid(&input), "{input}");
    }
    let mut over_bytes = authored();
    over_bytes["a2a"]["agents"]["vendor"]["resource"] = json!("é".repeat(65));
    assert!(
        validator.is_valid(&over_bytes),
        "JSON Schema maxLength counts characters"
    );
    assert!(schema()["$defs"]["resource"]["description"]
        .as_str()
        .unwrap()
        .contains("128 UTF-8 bytes"));
    let mut unknown = authored();
    unknown["a2a"]["agents"]["vendor"]["invented"] = json!(true);
    assert!(!validator.is_valid(&unknown));
    for name in ["UPPER", "tilde~", "", "slash/name"] {
        let input = json!({"a2a":{"format":2,"agents":{name:{"pin":"unpinned","url":"https://agent.example.com"}}}});
        assert!(!validator.is_valid(&input), "{name}");
    }
}

#[test]
fn resource_never_enters_the_native_lifecycle_settings() {
    let validator = jsonschema::validator_for(&schema()).expect("lifecycle schema");
    let visible = json!({"format":2,"agents":{"vendor":{"pin":"unpinned","hooks":["audit"]}}});
    assert!(validator.is_valid(&visible));
    let bytes = serde_json::to_vec(&visible).unwrap();
    let settled = crate::migrate::settle(&bytes).expect("actual native parser");
    assert_eq!(settled.config.as_deref(), Some(bytes.as_slice()));
    for label in [Value::Null, json!("policy")] {
        let mut injected = visible.clone();
        injected["agents"]["vendor"]["resource"] = label;
        assert!(!validator.is_valid(&injected));
        assert!(crate::migrate::settle(&serde_json::to_vec(&injected).unwrap()).is_err());
    }
    assert!(
        !validator.is_valid(&authored()["a2a"]),
        "core must split first"
    );
    assert!(crate::migrate::settle(&serde_json::to_vec(&authored()["a2a"]).unwrap()).is_err());
}

#[test]
fn actual_native_migration_produces_the_authored_registration_shape() {
    let old = br#"{"vendor":{"url":"https://agent.example.com/a2a","pin":{"mechanism":"unpinned"},"allow_private":false}}"#;
    let settled = crate::migrate::settle(old).expect("native conversion");
    assert!(
        settled.upstreams.is_empty(),
        "retired CORE_CFG UPSTREAM stays absent"
    );
    let config: Value = serde_json::from_slice(&settled.config.unwrap()).unwrap();
    assert_eq!(
        config["agents"]["vendor"]["url"],
        "https://agent.example.com/a2a"
    );
    assert_eq!(config["agents"]["vendor"]["pin"], "unpinned");
    assert_eq!(config["agents"]["vendor"]["allow_private"], false);
    assert!(raw_validator().is_valid(&json!({"a2a":config})));
}
