// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The hook projection of an A2A request: one `user` turn whose text is the params as JSON, the size facts a
//! hook screens on, and a hook's rewrite read back as the params (core #460; the boundary is
//! `plane-a2a-plugin/tests/native_hooks.rs`).

use sonic_rs::{JsonValueTrait, Value};

use crate::projection::{project, rewritten, with_params, Unfit};
use crate::proto::{Binding, Op};

const PARAMS: &str =
    r#"{"message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"say \"hi\" ☃"}]}}"#;

fn rpc(params: &str) -> Vec<u8> {
    format!(r#"{{"jsonrpc":"2.0","id":7,"method":"SendMessage","params":{params}}}"#).into_bytes()
}

fn content(conversation: &[u8]) -> String {
    let value: Value = sonic_rs::from_slice(conversation).expect("the conversation is JSON");
    let messages = value["messages"].as_array().expect("a messages list");
    assert_eq!(messages.len(), 1, "one turn");
    assert_eq!(messages[0]["role"].as_str(), Some("user"));
    messages[0]["content"]
        .as_str()
        .expect("the content is text")
        .to_owned()
}

#[test]
fn the_params_are_one_user_turn_and_the_size_facts_count_their_text() {
    let p = project(Binding::JsonRpc, Op::Send, &rpc(PARAMS)).expect("projected");
    assert_eq!(content(&p.conversation), PARAMS);
    assert_eq!(
        p.total_chars,
        u64::try_from(PARAMS.chars().count()).unwrap()
    );
    assert!(!p.stream);

    let p = project(Binding::Grpc, Op::Stream, &rpc(PARAMS)).expect("projected");
    assert_eq!(content(&p.conversation), PARAMS);
    assert!(p.stream, "a streamed method says so");

    let p = project(Binding::Rest, Op::Send, PARAMS.as_bytes()).expect("projected");
    assert_eq!(
        content(&p.conversation),
        PARAMS,
        "an HTTP+JSON body is the params"
    );
}

#[test]
fn absent_params_are_the_empty_object_and_a_bodiless_request_is_not_projected() {
    let body = br#"{"jsonrpc":"2.0","id":7,"method":"GetExtendedAgentCard"}"#;
    let p = project(Binding::JsonRpc, Op::ExtendedCard, body).expect("projected");
    assert_eq!(content(&p.conversation), "{}");
    assert_eq!(p.total_chars, 2);

    assert_eq!(project(Binding::Rest, Op::GetTask, b""), None);
    assert_eq!(project(Binding::JsonRpc, Op::Send, b"[1]"), None);
    assert_eq!(
        project(Binding::JsonRpc, Op::Send, &rpc(r#""text""#)),
        None,
        "params that are not an object are not projected"
    );
}

#[test]
fn a_rewrite_reads_back_the_last_turns_params() {
    let object = format!(r#"{{"messages":[{{"role":"user","content":{PARAMS}}}]}}"#);
    let params = rewritten(object.as_bytes()).expect("an object content");
    assert_eq!(sonic_rs::to_string(&params).unwrap(), PARAMS);

    let text = br#"{"messages":[{"role":"user","content":"{\"a\":1}"},{"role":"user","content":"{\"b\":2}"}]}"#;
    let params = rewritten(text).expect("a JSON string content");
    assert_eq!(params["b"].as_u64(), Some(2), "the last turn's params");

    let bare = br#"{"messages":[{"c":3}]}"#;
    let params = rewritten(bare).expect("a role-less turn is the params");
    assert_eq!(params["c"].as_u64(), Some(3));

    assert_eq!(
        rewritten(br#"{"messages":[{"role":"user","content":"[REDACTED]"}]}"#).err(),
        Some(Unfit::NoParams)
    );
    assert_eq!(
        rewritten(br#"{"messages":[{"role":"user","content":{"a":1}},{"role":"user"}]}"#).err(),
        Some(Unfit::NoParams),
        "a last turn with no content leaves no params"
    );
    assert_eq!(rewritten(b"not json").err(), Some(Unfit::Unreadable));
    assert_eq!(rewritten(br#"{"turns":[]}"#).err(), Some(Unfit::Unreadable));
}

#[test]
fn a_rewrite_replaces_the_params_and_keeps_every_other_member() {
    let params: Value = sonic_rs::from_str(r#"{"x":1}"#).unwrap();
    let body = with_params(Binding::JsonRpc, &rpc(PARAMS), params.clone()).expect("replaced");
    assert_eq!(body, rpc(r#"{"x":1}"#));

    let body = with_params(Binding::Rest, PARAMS.as_bytes(), params.clone()).expect("replaced");
    assert_eq!(body, br#"{"x":1}"#);

    assert_eq!(
        with_params(Binding::Rest, b"", params),
        None,
        "no params to replace"
    );
}
