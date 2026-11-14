// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The outbound binding off a held card, and the HTTP+JSON framing, against the served engine's
//! own cases (`busbar-a2a` `relay::binding_of`, `HttpJsonFraming`).

use serde_json::{json, Map};

use super::*;
use crate::answer_bytes::rewrap;

/// One path segment, percent-encoded on its own.
fn percent(raw: &str) -> String {
    let mut out = String::new();
    percent_into(&mut out, raw);
    out
}

fn card(words: &[&str]) -> Value {
    json!({ "supportedInterfaces": words.iter()
        .map(|w| json!({ "url": "https://ignored.example", "protocolBinding": w, "protocolVersion": "1.0" }))
        .collect::<Vec<_>>() })
}

#[test]
fn absent_card_defaults_but_an_invalid_card_never_invents_a_binding() {
    assert_eq!(binding_of(None), BINDING_JSONRPC);
    assert_eq!(binding_of(Some(&json!({}))), "INVALID");
    assert_eq!(binding_of(Some(&card(&[" "]))), "INVALID");
}

#[test]
fn the_first_binding_the_plane_frames_is_taken_in_the_cards_order() {
    assert_eq!(
        binding_of(Some(&card(&["HTTP+JSON", "JSONRPC"]))),
        "HTTP+JSON"
    );
    assert_eq!(
        binding_of(Some(&card(&["JSONRPC", "HTTP+JSON"]))),
        "JSONRPC"
    );
    assert_eq!(speakable("http+json"), Some(Binding::HttpJson));
    assert_eq!(speakable(" jsonrpc "), Some(Binding::JsonRpc));
}

/// gRPC IS SPOKEN (the engine's `relay::framing_for` answered all three words): a card that lists
/// it first is reached on it; a card listing only bindings the plane does not frame names its first,
/// and is refused by name. RED: `speakable("GRPC")` answered `None` and a gRPC-only card was refused.
#[test]
fn grpc_is_framed_so_a_card_that_lists_it_first_is_reached_on_it() {
    assert_eq!(speakable(BINDING_GRPC), Some(Binding::Grpc));
    assert_eq!(speakable(" grpc "), Some(Binding::Grpc));
    assert_eq!(Binding::Grpc.word(), BINDING_GRPC);
    assert_eq!(binding_of(Some(&card(&["GRPC", "HTTP+JSON"]))), "GRPC");
    assert_eq!(binding_of(Some(&card(&["GRPC"]))), "GRPC");
    assert_eq!(binding_of(Some(&card(&["SOAP", "GRPC"]))), "GRPC");

    let only = binding_of(Some(&card(&["SOAP", "CORBA"])));
    assert_eq!(only, "SOAP");
    assert_eq!(speakable(&only), None);
}

#[test]
fn the_unframable_sentence_bounds_both_words() {
    assert_eq!(
        unframable_text("GetTask", "SOAP 1.2 ://x"),
        "a2a.hop.unframable: `GetTask` could not be carried to this agent over its \
         `SOAP?1.2??//x` binding"
    );
    assert_eq!(bounded_word("").to_string(), "?");
    assert_eq!(bounded_word(&"a".repeat(60)).to_string().len(), 48);
}

const BASE: &str = "https://vendor.example/a2a/v1?tenant=t1";

#[test]
fn a_send_posts_its_params_as_the_body_under_the_operators_path() {
    let f = compose(
        BASE,
        "SendMessage",
        &json!({ "message": { "messageId": "m" } }),
    )
    .unwrap();
    assert_eq!(f.verb, "POST");
    assert_eq!(f.target, "/a2a/v1/message:send?tenant=t1");
    assert!(f.has_body);
    assert_eq!(f.body, br#"{"message":{"messageId":"m"}}"#);
}

#[test]
fn a_read_takes_its_id_into_the_path_and_its_options_onto_the_query() {
    let f = compose(
        BASE,
        "tasks/get",
        &json!({ "id": "t/1", "historyLength": 5 }),
    )
    .unwrap();
    assert_eq!(f.verb, "GET");
    assert_eq!(f.target, "/a2a/v1/tasks/t%2F1?tenant=t1&historyLength=5");
    assert!(!f.has_body);
    assert!(f.body.is_empty());
    let f = compose(BASE, "GetTask", &json!({ "task_id": "t1" })).unwrap();
    assert_eq!(f.target, "/a2a/v1/tasks/t1?tenant=t1");
}

#[test]
fn a_push_config_route_keeps_the_config_id_apart_from_the_task() {
    let f = compose(
        BASE,
        "DeleteTaskPushNotificationConfig",
        &json!({ "taskId": "t1", "id": "c1" }),
    )
    .unwrap();
    assert_eq!(f.verb, "DELETE");
    assert_eq!(
        f.target,
        "/a2a/v1/tasks/t1/pushNotificationConfigs/c1?tenant=t1"
    );
}

#[test]
fn what_the_binding_cannot_carry_is_refused_not_dropped() {
    assert!(compose(BASE, "GetTask", &json!({})).is_err());
    assert!(compose(BASE, "GetTask", &json!({ "id": "t", "extra": 1 })).is_err());
    assert!(compose(BASE, "vendor/Thing", &json!({})).is_err());
    assert!(compose(BASE, "GetTask", &json!({ "id": "" })).is_err());
}

/// Legacy metadata has no field in the vendored v1.0 GET request messages. Do not invent a
/// query encoding or silently discard it while accepting the legacy operation spelling.
#[test]
fn legacy_get_metadata_is_explicitly_unrepresentable_on_the_pinned_http_binding() {
    for method in [
        "tasks/get",
        "GetTask",
        "tasks/resubscribe",
        "SubscribeToTask",
    ] {
        for metadata in [
            json!({}),
            json!({"private-marker": "must-not-leak"}),
            Value::Null,
        ] {
            let error = compose(BASE, method, &json!({"id": "t1", "metadata": metadata}))
                .expect_err("the pinned GET request has no metadata field");
            assert!(error.contains("metadata"));
            assert!(error.contains("GET"));
            assert!(!error.contains("must-not-leak"));
        }
        let request = compose(BASE, method, &json!({"task_id": "t1"})).unwrap();
        assert_eq!(request.verb, "GET");
        assert!(request.body.is_empty());
        assert!(request.target.ends_with("?tenant=t1"));
    }
}

#[test]
fn a_success_body_is_rewrapped_as_the_result_and_an_empty_one_is_null() {
    let id = json!(7);
    assert_eq!(
        serde_json::from_slice::<Value>(&rewrap(br#"{"id":"t"}"#, &id).unwrap()).unwrap(),
        json!({ "jsonrpc": "2.0", "id": 7, "result": { "id": "t" } })
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&rewrap(b" \n", &id).unwrap()).unwrap(),
        json!({ "jsonrpc": "2.0", "id": 7, "result": null })
    );
    assert!(rewrap(b"<html>", &id).is_err());
}

/// The operator's `url:` for the engine's client-leg cells.
const AGENT: &str = "https://backend.agent.test/a2a";

/// `http_json_client_issues_send_stream_message`: the stream submission is a POST to
/// `/message:stream`, its body the params with no JSON-RPC envelope member.
#[test]
fn http_json_client_issues_send_stream_message() {
    let f = compose(
        AGENT,
        "message/stream",
        &json!({ "message": { "role": "user", "parts": [{ "kind": "text", "text": "GO" }] } }),
    )
    .unwrap();
    assert_eq!((f.verb, f.target.as_str()), ("POST", "/a2a/message:stream"));
    let body: Value = serde_json::from_slice(&f.body).unwrap();
    assert!(body.get("message").is_some());
    assert!(body.get("jsonrpc").is_none() && body.get("method").is_none());
}

/// `http_json_client_issues_cancel_task`: a POST to the task's `:cancel`, naming the id it was
/// handed (the far end's own, once the door translated it), the rest of the request as the body
/// (proto `CancelTask`: `body: "*"`), here the empty object.
#[test]
fn http_json_client_issues_cancel_task() {
    let f = compose(
        AGENT,
        "tasks/cancel",
        &json!({ "id": "BACKEND-OWN-TASK-ID" }),
    )
    .unwrap();
    assert_eq!(
        (f.verb, f.target.as_str()),
        ("POST", "/a2a/tasks/BACKEND-OWN-TASK-ID:cancel")
    );
    assert!(f.has_body);
    assert_eq!(f.body, b"{}");
}

/// `http_json_client_issues_subscribe_to_task` (and its v1.0 spelling, `task_id`): a GET of the
/// task's `:subscribe` (proto `SubscribeToTask`: `get: "/tasks/{id=*}:subscribe"`).
#[test]
fn http_json_client_issues_subscribe_to_task() {
    for (method, member) in [("tasks/resubscribe", "id"), ("SubscribeToTask", "task_id")] {
        let mut params = Map::new();
        params.insert(member.to_string(), json!("BACKEND-OWN-TASK-ID"));
        let f = compose(AGENT, method, &Value::Object(params)).unwrap();
        assert_eq!(
            (f.verb, f.target.as_str()),
            ("GET", "/a2a/tasks/BACKEND-OWN-TASK-ID:subscribe"),
            "{method}"
        );
    }
}

/// `http_json_client_issues_list_tasks`: a GET of the collection, its options on the query, no
/// body.
#[test]
fn http_json_client_issues_list_tasks() {
    let f = compose(AGENT, "ListTasks", &json!({})).unwrap();
    assert_eq!((f.verb, f.target.as_str()), ("GET", "/a2a/tasks"));
    assert!(f.body.is_empty() && !f.has_body);
    let f = compose(AGENT, "tasks/list", &json!({ "pageSize": 5 })).unwrap();
    assert_eq!(f.target, "/a2a/tasks?pageSize=5");
}

/// `http_json_client_issues_get_extended_agent_card`: a GET of the extended card, no body.
#[test]
fn http_json_client_issues_get_extended_agent_card() {
    let f = compose(AGENT, "GetExtendedAgentCard", &json!({})).unwrap();
    assert_eq!(
        (f.verb, f.target.as_str()),
        ("GET", "/a2a/extendedAgentCard")
    );
    assert!(f.body.is_empty() && !f.has_body);
}

/// `the_cards_interface_url_never_moves_the_hop`: a card says HOW, never WHERE. A card naming its
/// interface at another host is read for its binding word alone, and the request is composed under
/// the operator's own URL (the door hands the kernel a path; the kernel joins it onto the agent's
/// sealed origin).
#[test]
fn the_cards_interface_url_never_moves_the_hop() {
    let card = json!({ "supportedInterfaces": [{
        "url": "https://attacker.example/elsewhere",
        "protocolBinding": "HTTP+JSON", "protocolVersion": "1.0",
    }] });
    assert_eq!(binding_of(Some(&card)), BINDING_HTTP_JSON);
    let f = compose(AGENT, "SendMessage", &json!({ "message": {} })).unwrap();
    assert_eq!(f.target, "/a2a/message:send");
    assert!(
        !f.target.contains("attacker") && !f.target.contains("elsewhere"),
        "the card's address never reaches the request: {}",
        f.target
    );
}

/// SUBSCRIBE IS A GET on the HTTP+JSON binding (proto `SubscribeToTask`:
/// `get: "/tasks/{id=*}:subscribe"`), with no body, in both dialects' spellings.
#[test]
fn http_json_client_subscribes_with_a_get() {
    for (method, member) in [("tasks/resubscribe", "id"), ("SubscribeToTask", "id")] {
        let f = compose(AGENT, method, &json!({ member: "BACKEND-OWN-TASK-ID" })).unwrap();
        assert_eq!(
            (f.verb, f.target.as_str()),
            ("GET", "/a2a/tasks/BACKEND-OWN-TASK-ID:subscribe"),
            "{method}"
        );
        assert!(f.body.is_empty() && !f.has_body, "{method}");
    }
}

/// A CANCEL CARRIES ITS METADATA in the body (proto `CancelTask`:
/// `post: "/tasks/{id=*}:cancel" body: "*"`; `CancelTaskRequest.metadata`), never refused as
/// unframable.
#[test]
fn http_json_client_cancel_carries_its_metadata_in_the_body() {
    let f = compose(
        AGENT,
        "CancelTask",
        &json!({ "id": "BACKEND-OWN-TASK-ID", "metadata": { "why": "done" } }),
    )
    .expect("a cancel with metadata is framable");
    assert_eq!(
        (f.verb, f.target.as_str()),
        ("POST", "/a2a/tasks/BACKEND-OWN-TASK-ID:cancel")
    );
    assert!(f.has_body);
    assert_eq!(
        serde_json::from_slice::<Value>(&f.body).unwrap(),
        json!({ "metadata": { "why": "done" } })
    );
}

/// AN ID CANNOT RE-POINT THE REQUEST LINE: a dot segment (`.`, `..`), the one value the
/// percent-encoding allowlist passes that still moves a path, is refused rather than composed.
#[test]
fn a_dot_segment_id_is_refused_rather_than_composed() {
    for id in [".", ".."] {
        let err = compose(BASE, "GetTask", &json!({ "id": id }))
            .expect_err("a dot segment is not carried");
        assert!(err.contains("dot segment"), "{err}");
    }
    let f = compose(BASE, "GetTask", &json!({ "id": "...", "historyLength": 1 })).unwrap();
    assert!(f.target.contains("/tasks/..."), "{}", f.target);
}

#[test]
fn missing_interfaces_do_not_infer_a_legacy_binding() {
    for card in [
        json!({"url":"https://agent.example", "preferredTransport":"JSONRPC"}),
        json!({"protocolVersion":"1.0", "url":"https://agent.example"}),
        json!({"supportedInterfaces":null}),
        json!({"supportedInterfaces":{}}),
        json!({"supportedInterfaces":[]}),
    ] {
        assert_eq!(binding_of(Some(&card)), "INVALID");
    }
    let mut declared = card(&["JSONRPC"]);
    for field in ["url", "protocolBinding", "protocolVersion"] {
        let mut malformed = declared.clone();
        malformed["supportedInterfaces"][0]
            .as_object_mut()
            .unwrap()
            .remove(field);
        assert_eq!(binding_of(Some(&malformed)), "INVALID", "{field}");
    }
    declared["supportedInterfaces"][0]["protocolVersion"] = json!("0.3");
    assert_eq!(binding_of(Some(&declared)), "JSONRPC");
}

#[test]
fn named_tenants_are_path_segments_and_not_request_body_members() {
    let read = compose(AGENT, "GetTask", &json!({"id":"t","tenant":"acme"})).unwrap();
    assert_eq!(read.target, "/a2a/acme/tasks/t");
    let send = compose(
        AGENT,
        "SendMessage",
        &json!({"tenant":"acme/x","message":{}}),
    )
    .unwrap();
    assert_eq!(send.target, "/a2a/acme%2Fx/message:send");
    assert_eq!(
        serde_json::from_slice::<Value>(&send.body).unwrap(),
        json!({"message":{}})
    );
    assert_eq!(
        compose(AGENT, "GetTask", &json!({"id":"t","tenant":""}))
            .unwrap()
            .target,
        "/a2a/tasks/t"
    );
    for tenant in [".", ".."] {
        assert!(compose(AGENT, "GetTask", &json!({"id":"t","tenant":tenant})).is_err());
    }
}

#[test]
fn the_operator_query_precedes_the_operation_query_members() {
    let framed = compose(
        "https://agent.example/root?code=K&api-version=1",
        "GetTask",
        &json!({"id":"t","historyLength":2}),
    )
    .unwrap();
    assert_eq!(
        framed.target,
        "/root/tasks/t?code=K&api-version=1&historyLength=2"
    );
}

#[test]
fn endpoint_selection_keeps_the_operator_target_and_uses_declared_interfaces() {
    let card = json!({"supportedInterfaces": [
        {"url":"https://public.example/rest", "protocolBinding":"HTTP+JSON", "protocolVersion":"1.0"},
        {"url":"https://private.example/pinned?key=K", "protocolBinding":"GRPC", "protocolVersion":"1.0"}
    ]});
    let selected = select(Some(&card), "https://private.example/pinned?key=K");
    assert_eq!(selected.endpoint, "https://private.example/pinned?key=K");
    assert_eq!(selected.word, BINDING_GRPC);
    let alias = select(Some(&card), "https://operator-alias.example/pinned?key=K");
    assert_eq!(
        alias.endpoint,
        "https://operator-alias.example/pinned?key=K"
    );
    assert_eq!(alias.word, BINDING_HTTP_JSON);

    let card = json!({"supportedInterfaces": [
        {"url":"https://public.example/rest", "protocolBinding":"HTTP+JSON", "protocolVersion":"1.0"},
        {"url":"https://private.example/a%2Fb?x=1&y=2", "protocolBinding":"JSONRPC", "protocolVersion":"1.0"}
    ]});
    for target in [
        "https://private.example/a/b?x=1&y=2",
        "https://private.example/a%2Fb?y=2&x=1",
    ] {
        assert_eq!(select(Some(&card), target).word, BINDING_HTTP_JSON);
    }
}

#[test]
fn rest_binding_refuses_nonobject_params_and_nonstring_path_identifiers() {
    for params in [
        serde_json::json!(null),
        serde_json::json!([]),
        serde_json::json!(1),
    ] {
        assert!(compose("https://agent.example", "SendMessage", &params).is_err());
    }
    for id in [
        serde_json::json!(null),
        serde_json::json!(1),
        serde_json::json!({}),
        serde_json::json!([]),
    ] {
        assert!(compose(
            "https://agent.example",
            "GetTask",
            &serde_json::json!({"id":id})
        )
        .is_err());
    }
    let framed = compose(
        "https://agent.example",
        "GetTask",
        &serde_json::json!({"id":"t", "historyLength":null}),
    )
    .unwrap();
    assert_eq!(framed.target, "/tasks/t");
}

/// The binding at the card's primary endpoint. Consumers with an operator endpoint use
/// [`select`] so a matching additional interface is chosen coherently with that endpoint.
#[must_use]
pub fn binding_of(card: Option<&Value>) -> String {
    let endpoint = card
        .and_then(|card| card.get("url"))
        .and_then(Value::as_str)
        .unwrap_or("");
    select(card, endpoint).word.to_string()
}

#[test]
fn advertised_empty_interfaces_do_not_silently_select_jsonrpc() {
    assert!(speakable(&select(Some(&card(&[])), "https://example.test").word).is_none());
}

#[test]
fn escaped_path_bytes_keep_uppercase_hex_without_per_byte_formatting() {
    let mut out = String::new();
    percent_into(&mut out, "a/é%");
    assert_eq!(out, "a%2F%C3%A9%25");
}

/// THE PATH-SEGMENT ENCODER'S TABLE, pinned byte for byte: the unreserved set passes, every other
/// byte (each byte of a multi-byte character too) is `%XX` in upper case.
#[test]
fn a_path_segment_is_percent_encoded_byte_for_byte() {
    for (raw, want) in [
        ("", ""),
        ("Az09-._~", "Az09-._~"),
        ("a/b?c#d%e", "a%2Fb%3Fc%23d%25e"),
        ("a b+c", "a%20b%2Bc"),
        ("✓", "%E2%9C%93"),
        ("\u{0}\u{7f}", "%00%7F"),
    ] {
        assert_eq!(percent(raw), want, "{raw:?}");
    }
}
