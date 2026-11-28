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
    crate::integer_token::validator(&document).expect("raw schema compiles")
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
        "a pin object is not the format-2 pin word"
    );
}

#[test]
fn authored_endpoint_policy_and_format_tokens_match_the_native_contract() {
    let validator = raw_validator();
    let mut input = authored();
    let registration = &mut input["a2a"]["agents"]["vendor"];
    registration["insecure_transport"] =
        json!({"accept":"plaintext", "reason":"local test service"});
    assert!(validator.is_valid(&input));
    input["a2a"]["agents"]["vendor"]["provider"] = json!("catalog");
    assert!(!validator.is_valid(&input));
    input["a2a"]["agents"]["vendor"] = json!({"pin":"unpinned", "provider":"catalog"});
    assert!(validator.is_valid(&input));
    for resource in [Value::Null, json!("route")] {
        input["a2a"]["agents"]["vendor"]["resource"] = resource;
        assert!(!validator.is_valid(&input));
    }
    input["a2a"]["agents"]["vendor"]
        .as_object_mut()
        .unwrap()
        .remove("resource");
    for literal in ["2.0", "2e0"] {
        input["a2a"]["format"] = serde_json::from_str(literal).expect("JSON number");
        assert!(!validator.is_valid(&input), "{literal}");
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
fn agents_shape_does_not_require_format_2() {
    let raw = raw_validator();
    let lifecycle = crate::integer_token::validator(&schema()).expect("lifecycle schema");
    let authored_no_format = json!({"a2a":{"agents":{"vendor":{
        "url":"https://agent.example.com/a2a", "pin":"unpinned"
    }}}});
    assert!(raw.is_valid(&authored_no_format));
    assert!(raw.is_valid(&authored()));

    let visible_no_format = json!({"agents":{"vendor":{"pin":"unpinned","hooks":["audit"]}}});
    assert!(lifecycle.is_valid(&visible_no_format));
    let bytes = serde_json::to_vec(&visible_no_format).unwrap();
    let settled = crate::migrate::settle(&bytes).expect("settles without format");
    assert_eq!(settled.config.as_deref(), Some(bytes.as_slice()));

    let mut bad_no_format = visible_no_format;
    bad_no_format["agents"]["vendor"]["resource"] = json!("policy");
    assert!(!lifecycle.is_valid(&bad_no_format));
}

#[test]
fn resource_never_enters_the_native_lifecycle_settings() {
    let validator = crate::integer_token::validator(&schema()).expect("lifecycle schema");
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
fn authored_agent_names_a_library_provider_instead_of_a_url() {
    let validator = raw_validator();
    let reference = json!({"a2a":{"format":2,"agents":{"vendor":{
        "provider":"own-a2a", "pin":"cert_spki"
    }}}});
    assert!(validator.is_valid(&reference), "{reference}");
    let mut without_pin = reference.clone();
    without_pin["a2a"]["agents"]["vendor"]
        .as_object_mut()
        .unwrap()
        .remove("pin");
    assert!(!validator.is_valid(&without_pin), "pin stays required");
    let mut not_a_string = reference.clone();
    not_a_string["a2a"]["agents"]["vendor"]["provider"] = json!(4);
    assert!(!validator.is_valid(&not_a_string), "provider is a string");
    let neither = json!({"a2a":{"format":2,"agents":{"vendor":{"pin":"unpinned"}}}});
    assert!(
        !validator.is_valid(&neither),
        "an entry with no provider still needs a url"
    );
    assert!(
        validator.is_valid(&authored()),
        "inline url entry unchanged"
    );
}

#[test]
fn browser_origins_are_exact_web_origins_in_both_settings_paths() {
    let validator = raw_validator();
    for (origins, valid) in [
        (json!(["https://app.example", "http://[::1]:3000"]), true),
        (json!(["null"]), false),
        (json!(["*"]), false),
        (json!(["https://*.example"]), false),
        (json!(["https://app.example/elsewhere"]), false),
        (json!(["https://me@app.example"]), false),
        (json!(["https://a", "https://a"]), false),
    ] {
        let mut raw = authored();
        raw["a2a"]["agents"]["vendor"]["browser_origins"] = origins.clone();
        assert_eq!(validator.is_valid(&raw), valid, "{origins}");
        let bag =
            json!({"format":2, "agents":{"vendor":{"pin":"unpinned", "browser_origins":origins}}});
        assert_eq!(
            crate::migrate::settle(&serde_json::to_vec(&bag).unwrap()).is_ok(),
            valid
        );
    }
}

#[test]
fn the_lent_protocol_is_a2a_or_ag_ui_in_both_settings_paths() {
    let lifecycle = crate::integer_token::validator(&schema()).expect("lifecycle schema");
    let raw = raw_validator();
    for (word, valid) in [
        (json!("a2a"), true),
        (json!("ag-ui"), true),
        (json!("x"), false),
        (json!("anthropic"), false),
        (Value::Null, false),
    ] {
        let bag = json!({"format":2,"agents":{"vendor":{"pin":"cert_spki","protocol":word}}});
        assert_eq!(lifecycle.is_valid(&bag), valid, "{bag}");
        let mut authored = authored();
        authored["a2a"]["agents"]["vendor"]["protocol"] = word.clone();
        assert_eq!(raw.is_valid(&authored), valid, "{authored}");
    }
}

#[test]
fn the_authored_section_takes_a_default_credential_mode() {
    let validator = raw_validator();
    for (mode, valid) in [
        (json!("own"), true),
        (json!("passthrough"), true),
        (json!("connection"), true),
        (Value::Null, true),
        (json!("other"), false),
    ] {
        let mut raw = authored();
        raw["a2a"]["upstream_credentials"] = mode.clone();
        assert_eq!(validator.is_valid(&raw), valid, "{mode}");
    }
}
